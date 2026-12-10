//! Minimal Chrome DevTools Protocol client used by the enrollment flow.
//!
//! The SSO page drops an `elb-sso-jwt` cookie in the browser that is launched
//! for enrollment. Reading it needs a single `Network.getCookies` call over the
//! DevTools WebSocket. A stock macOS install ships neither a Python 3 runtime
//! guaranteed to exist nor the `websockets` package, so instead of depending on
//! that we speak the small subset of the WebSocket protocol the DevTools
//! endpoint needs, directly over loopback TCP.

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use serde_json::Value;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_FRAME_BYTES: u64 = 8 * 1024 * 1024;

pub struct DevToolsSocket {
    stream: TcpStream,
}

impl DevToolsSocket {
    /// Opens a WebSocket connection to a `ws://host:port/path` DevTools target.
    pub async fn connect(ws_url: &str) -> Result<Self> {
        let (host, port, path) = split_ws_url(ws_url)?;
        let mut stream = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .context("DevTools connection timed out")?
        .context("Could not reach the DevTools endpoint")?;

        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let key = STANDARD.encode(nonce);
        let request = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;

        let head = read_handshake(&mut stream).await?;
        if !head.starts_with("HTTP/1.1 101") {
            let status = head.lines().next().unwrap_or("no status line");
            bail!("DevTools rejected the WebSocket handshake ({status})");
        }

        Ok(Self { stream })
    }

    /// Issues `Network.getCookies` and returns the matching response payload.
    pub async fn request_cookies(&mut self, id: u64) -> Result<Value> {
        let request = format!(r#"{{"id":{id},"method":"Network.getCookies"}}"#);
        self.send_frame(OP_TEXT, request.as_bytes()).await?;

        loop {
            let text = self.read_text().await?;
            let value: Value = match serde_json::from_str(&text) {
                Ok(value) => value,
                Err(_) => continue,
            };
            if value.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(error) = value.get("error") {
                bail!("DevTools getCookies failed: {error}");
            }
            return Ok(value);
        }
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        match payload.len() {
            len @ 0..=125 => frame.push(0x80 | len as u8),
            len @ 126..=65535 => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(len as u16).to_be_bytes());
            }
            len => {
                frame.push(0x80 | 127);
                frame.extend_from_slice(&(len as u64).to_be_bytes());
            }
        }

        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));

        self.stream.write_all(&frame).await?;
        Ok(())
    }

    /// Reads frames until a complete text message is assembled, answering pings.
    async fn read_text(&mut self) -> Result<String> {
        let mut message: Option<Vec<u8>> = None;
        loop {
            let (fin, opcode, payload) = self.read_frame().await?;
            match opcode {
                OP_PING => {
                    self.send_frame(OP_PONG, &payload).await?;
                    continue;
                }
                OP_PONG => continue,
                OP_CLOSE => bail!("DevTools closed the WebSocket"),
                OP_TEXT | OP_BINARY => message = Some(payload),
                OP_CONTINUATION => match message.as_mut() {
                    Some(buffer) => buffer.extend_from_slice(&payload),
                    None => bail!("DevTools sent a continuation frame without a message"),
                },
                other => bail!("Unexpected WebSocket opcode {other} from DevTools"),
            }

            if fin {
                if let Some(buffer) = message.take() {
                    return Ok(String::from_utf8_lossy(&buffer).into_owned());
                }
            }
        }
    }

    async fn read_frame(&mut self) -> Result<(bool, u8, Vec<u8>)> {
        let mut header = [0u8; 2];
        self.stream.read_exact(&mut header).await?;

        let fin = header[0] & 0x80 != 0;
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let mut length = u64::from(header[1] & 0x7f);

        if length == 126 {
            let mut extended = [0u8; 2];
            self.stream.read_exact(&mut extended).await?;
            length = u64::from(u16::from_be_bytes(extended));
        } else if length == 127 {
            let mut extended = [0u8; 8];
            self.stream.read_exact(&mut extended).await?;
            length = u64::from_be_bytes(extended);
        }

        if length > MAX_FRAME_BYTES {
            bail!("DevTools frame too large ({length} bytes)");
        }

        let mut mask = [0u8; 4];
        if masked {
            self.stream.read_exact(&mut mask).await?;
        }

        let mut payload = vec![0u8; length as usize];
        self.stream.read_exact(&mut payload).await?;
        if masked {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i % 4];
            }
        }

        Ok((fin, opcode, payload))
    }
}

async fn read_handshake(stream: &mut TcpStream) -> Result<String> {
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        if response.len() > 8192 {
            bail!("DevTools handshake response is too large");
        }
        let read = tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read(&mut byte))
            .await
            .context("DevTools handshake timed out")??;
        if read == 0 {
            bail!("DevTools closed the connection during the handshake");
        }
        response.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&response).into_owned())
}

fn split_ws_url(ws_url: &str) -> Result<(String, u16, String)> {
    let rest = ws_url
        .strip_prefix("ws://")
        .with_context(|| format!("Unsupported DevTools URL '{ws_url}'"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>()
                .with_context(|| format!("Invalid DevTools port in '{ws_url}'"))?,
        ),
        None => bail!("DevTools URL '{ws_url}' has no port"),
    };
    Ok((host.trim_matches(['[', ']']).to_string(), port, path.to_string()))
}

fn cookie_value(response: &Value, name: &str) -> Option<String> {
    response
        .get("result")?
        .get("cookies")?
        .as_array()?
        .iter()
        .find(|cookie| cookie.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|cookie| cookie.get("value").and_then(Value::as_str))
        .filter(|value| !value.is_empty())
        .map(String::from)
}

/// Polls the DevTools endpoint of a freshly launched browser until `name`
/// shows up as a cookie, or `deadline` passes.
pub async fn capture_cookie(port: u16, name: &str, deadline: Instant) -> Result<Option<String>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let list_url = format!("http://127.0.0.1:{port}/json/list");
    let mut last_error: Option<anyhow::Error> = None;

    while Instant::now() < deadline {
        match query_once(&client, &list_url, name).await {
            Ok(Some(token)) => return Ok(Some(token)),
            Ok(None) => {}
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    if let Some(error) = last_error {
        tracing::debug!("SSO cookie capture finished without a token: {error:#}");
    }
    Ok(None)
}

async fn query_once(
    client: &reqwest::Client,
    list_url: &str,
    name: &str,
) -> Result<Option<String>> {
    let targets: Vec<Value> = client.get(list_url).send().await?.json().await?;
    let ws_url = targets
        .iter()
        .filter(|target| target.get("type").and_then(Value::as_str) == Some("page"))
        .find_map(|target| {
            target
                .get("webSocketDebuggerUrl")
                .and_then(Value::as_str)
                .map(String::from)
        });
    let Some(ws_url) = ws_url else {
        return Ok(None);
    };

    let mut socket = DevToolsSocket::connect(&ws_url).await?;
    let response = socket.request_cookies(1).await?;
    Ok(cookie_value(&response, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    const TOKEN: &str = "synthetic-elb-sso-jwt-value";

    fn server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x80 | opcode];
        assert!(payload.len() <= 125, "test fixture keeps frames short");
        frame.push(payload.len() as u8);
        frame.extend_from_slice(payload);
        frame
    }

    /// Reads one masked client frame and returns `opcode` followed by payload.
    async fn read_client_frame(
        stream: &mut TcpStream,
        buffer: &mut Vec<u8>,
    ) -> anyhow::Result<Vec<u8>> {
        loop {
            if buffer.len() >= 2 {
                let opcode = buffer[0] & 0x0f;
                let masked = buffer[1] & 0x80 != 0;
                let length = usize::from(buffer[1] & 0x7f);
                anyhow::ensure!(length < 126, "test fixture expects short frames");
                let total = 2 + 4 * usize::from(masked) + length;
                if buffer.len() >= total {
                    anyhow::ensure!(masked, "the client must mask its frames");
                    let mask = buffer[2..6].to_vec();
                    let mut frame = Vec::with_capacity(length + 1);
                    frame.push(opcode);
                    frame.extend(
                        buffer[6..total]
                            .iter()
                            .enumerate()
                            .map(|(i, byte)| byte ^ mask[i % 4]),
                    );
                    buffer.drain(..total);
                    return Ok(frame);
                }
            }
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await?;
            anyhow::ensure!(read > 0, "client closed the socket");
            buffer.extend_from_slice(&chunk[..read]);
        }
    }

    #[test]
    fn splits_devtools_urls() {
        let (host, port, path) =
            split_ws_url("ws://127.0.0.1:9222/devtools/page/ABC").expect("valid url");
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 9222);
        assert_eq!(path, "/devtools/page/ABC");

        let (host, port, path) = split_ws_url("ws://localhost:9338").expect("valid url");
        assert_eq!((host.as_str(), port, path.as_str()), ("localhost", 9338, "/"));
    }

    #[test]
    fn extracts_only_the_named_cookie() {
        let response = serde_json::json!({
            "id": 1,
            "result": {
                "cookies": [
                    { "name": "session", "value": "ignore-me" },
                    { "name": "elb-sso-jwt", "value": TOKEN }
                ]
            }
        });
        assert_eq!(cookie_value(&response, "elb-sso-jwt").as_deref(), Some(TOKEN));
        assert_eq!(cookie_value(&response, "missing"), None);
    }

    #[tokio::test]
    async fn captures_a_cookie_and_answers_pings() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let fixture = async move {
            let (mut stream, _) = listener.accept().await?;
            let mut buffer = Vec::new();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                let read = stream.read(&mut byte).await?;
                anyhow::ensure!(read > 0, "client closed during handshake");
                request.push(byte[0]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: fixture\r\n\r\n",
                )
                .await?;

            let request_frame = read_client_frame(&mut stream, &mut buffer).await?;
            anyhow::ensure!(request_frame[0] == OP_TEXT, "expected a text frame");
            let request_json = String::from_utf8_lossy(&request_frame[1..]).into_owned();
            anyhow::ensure!(
                request_json.contains("Network.getCookies"),
                "unexpected CDP request: {request_json}"
            );

            stream.write_all(&server_frame(OP_PING, b"keepalive")).await?;
            let pong = read_client_frame(&mut stream, &mut buffer).await?;
            anyhow::ensure!(pong[0] == OP_PONG, "client did not answer the ping");

            let payload = serde_json::json!({
                "id": 1,
                "result": { "cookies": [{ "name": "elb-sso-jwt", "value": TOKEN }] }
            })
            .to_string();
            stream
                .write_all(&server_frame(OP_TEXT, payload.as_bytes()))
                .await?;
            Ok::<_, anyhow::Error>(())
        };

        let client = async move {
            let url = format!("ws://127.0.0.1:{port}/devtools/page/TEST");
            let mut socket = DevToolsSocket::connect(&url).await?;
            let response = socket.request_cookies(1).await?;
            Ok::<_, anyhow::Error>(cookie_value(&response, "elb-sso-jwt"))
        };

        let (server, token) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(fixture, client)
        })
        .await?;

        server?;
        assert_eq!(token?, Some(TOKEN.to_string()));
        Ok(())
    }
}
