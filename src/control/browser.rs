use anyhow::{Context, Result};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// How long the enrollment flow waits for the SSO cookie in the browser.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(180);

pub struct AutoCookieCapture;

impl AutoCookieCapture {
    pub fn find_python() -> Option<String> {
        for candidate in &["python3", "python", "py"] {
            if Command::new(candidate)
                .args(["-c", "import sys; sys.exit(0)"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                return Some(candidate.to_string());
            }
        }
        None
    }

    /// Automated capture needs a Chromium-family browser. The DevTools client is
    /// built into the binary, so no Python runtime is required.
    pub fn is_available() -> bool {
        Self::detect_browser().is_some()
    }

    pub fn detect_browser() -> Option<(String, Vec<String>)> {
        // 1. macOS application bundles
        #[cfg(target_os = "macos")]
        {
            let mut roots = vec![
                std::path::PathBuf::from("/Applications"),
                std::path::PathBuf::from("/System/Applications"),
            ];
            if let Ok(home) = std::env::var("HOME") {
                roots.push(std::path::PathBuf::from(home).join("Applications"));
            }
            let bundles = [
                "Google Chrome.app/Contents/MacOS/Google Chrome",
                "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                "Brave Browser.app/Contents/MacOS/Brave Browser",
                "Chromium.app/Contents/MacOS/Chromium",
            ];
            for root in roots {
                for bundle in bundles {
                    let path = root.join(bundle);
                    if path.exists() {
                        return Some((path.to_string_lossy().into_owned(), vec![]));
                    }
                }
            }
        }

        // 2. Windows standard paths & registry/PATH lookups
        #[cfg(target_os = "windows")]
        {
            let mut candidates = Vec::new();
            if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
                candidates.push(format!(r"{}\Microsoft\Edge\Application\msedge.exe", pf86));
                candidates.push(format!(r"{}\Google\Chrome\Application\chrome.exe", pf86));
            }
            // `ProgramFiles(x86)` is not always well-formed: on this host it is
            // literally `C:\Program Files(x86)` (no space before the paren),
            // which silently misses every 32-bit install. Add the canonical
            // spelling as a fallback so a mangled environment variable cannot
            // hide an installed browser.
            candidates.push(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string());
            candidates.push(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe".to_string());
            if let Ok(pf) = std::env::var("ProgramFiles") {
                candidates.push(format!(r"{}\Microsoft\Edge\Application\msedge.exe", pf));
                candidates.push(format!(r"{}\Google\Chrome\Application\chrome.exe", pf));
                candidates.push(format!(r"{}\BraveSoftware\Brave-Browser\Application\brave.exe", pf));
            }
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                candidates.push(format!(r"{}\Microsoft\Edge\Application\msedge.exe", local));
                candidates.push(format!(r"{}\Google\Chrome\Application\chrome.exe", local));
                candidates.push(format!(r"{}\BraveSoftware\Brave-Browser\Application\brave.exe", local));
            }

            for path in candidates {
                if std::path::Path::new(&path).exists() {
                    return Some((path, vec![]));
                }
            }

            for c in &["msedge.exe", "chrome.exe", "brave.exe"] {
                if Command::new("where")
                    .arg(c)
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
                {
                    return Some((c.to_string(), vec![]));
                }
            }
        }

        // 3. Linux via Flatpak
        #[cfg(target_os = "linux")]
        if Command::new("flatpak")
            .args(["info", "com.brave.Browser"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return Some((
                "flatpak".to_string(),
                vec!["run".to_string(), "com.brave.Browser".to_string()],
            ));
        }

        // 4. Unix PATH lookups
        #[cfg(not(target_os = "windows"))]
        {
            let candidates = [
                "google-chrome-stable",
                "google-chrome",
                "chromium-browser",
                "chromium",
                "brave-browser",
                "brave",
                "microsoft-edge",
            ];

            for c in candidates {
                if Command::new("which")
                    .arg(c)
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
                {
                    return Some((c.to_string(), vec![]));
                }
            }
        }

        None
    }

    /// Opens `url` in the user's default browser without cookie automation.
    pub fn open_url(url: &str) {
        #[cfg(target_os = "macos")]
        let launched = Command::new("open").arg(url).spawn();
        #[cfg(target_os = "windows")]
        let launched = Command::new("cmd").args(["/C", "start", "", url]).spawn();
        #[cfg(all(unix, not(target_os = "macos")))]
        let launched = Command::new("xdg-open").arg(url).spawn();

        if let Err(error) = launched {
            tracing::debug!("Could not launch a browser for {url}: {error}");
        }
    }

    /// Launches a throwaway browser profile and waits for the SSO cookie.
    pub async fn capture(url: &str) -> Result<Option<String>> {
        let (prog, base_args) = match Self::detect_browser() {
            Some(b) => b,
            None => return Ok(None),
        };

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .unwrap_or(9338);
        let user_data_dir = std::env::temp_dir()
            .join(format!("open_cisco_zta_enroll_{}", std::process::id()));

        let mut browser_cmd = Command::new(&prog);
        for a in &base_args {
            browser_cmd.arg(a);
        }
        browser_cmd
            .arg(format!("--user-data-dir={}", user_data_dir.display()))
            .arg(format!("--remote-debugging-port={}", port))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg(url)
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut child = browser_cmd
            .spawn()
            .with_context(|| format!("Failed to spawn browser {:?}", prog))?;

        let deadline = Instant::now() + CAPTURE_TIMEOUT;
        let mut token = match crate::control::cdp::capture_cookie(port, "elb-sso-jwt", deadline).await
        {
            Ok(token) => token,
            Err(error) => {
                tracing::debug!("Built-in DevTools capture failed: {error:#}");
                None
            }
        };

        // Fallback for environments where the DevTools endpoint is unreachable
        // but a Python runtime with `websockets` happens to be installed.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if token.is_none() && remaining > Duration::from_secs(5) && Self::find_python().is_some() {
            token = Self::capture_with_python(port, remaining).await;
        }

        terminate(&mut child);
        let _ = std::fs::remove_dir_all(&user_data_dir);

        Ok(token)
    }

    async fn capture_with_python(port: u16, budget: Duration) -> Option<String> {
        let py_cmd = Self::find_python()?;
        let timeout_secs = budget.as_secs().to_string();

        let helper_script = r#"
import sys, json, time, urllib.request, asyncio, websockets

async def grab_cookie(port, timeout=600):
    start = time.time()
    while time.time() - start < timeout:
        try:
            req = urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=1)
            tabs = json.loads(req.read().decode())
            for tab in tabs:
                if tab.get("type") not in ("page", None, ""):
                    continue
                ws_url = tab.get("webSocketDebuggerUrl")
                if not ws_url:
                    continue
                try:
                    async with websockets.connect(ws_url, open_timeout=3) as ws:
                        # Network.getAllCookies returns ALL cookies in the
                        # browser session (no URL filter) — the elb-sso-jwt
                        # cookie may be scoped to enroll-ui or a parent domain.
                        await ws.send(json.dumps({
                            "id": 77,
                            "method": "Network.getAllCookies",
                            "params": {}
                        }))
                        # CRITICAL: recv() in a loop and match by id — CDP
                        # pushes event messages before our response arrives.
                        for _ in range(100):
                            msg = json.loads(await ws.recv())
                            if msg.get("id") == 77:
                                cookies = msg.get("result", {}).get("cookies", [])
                                for c in cookies:
                                    if c.get("name") == "elb-sso-jwt" and c.get("value"):
                                        print(c["value"])
                                        return
                                break
                except Exception:
                    pass
        except Exception:
            pass
        await asyncio.sleep(1)

asyncio.run(grab_cookie(int(sys.argv[1]), float(sys.argv[2])))
"#;

        let output = tokio::task::spawn_blocking(move || {
            Command::new(&py_cmd)
                .args(["-c", helper_script, &port.to_string(), &timeout_secs])
                .output()
        })
        .await;

        let token = String::from_utf8_lossy(&output.ok()?.ok()?.stdout)
            .trim()
            .to_string();
        if token.is_empty() {
            None
        } else {
            Some(token)
        }
    }
}

fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
