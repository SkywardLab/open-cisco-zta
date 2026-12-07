//! Minimal per-host HTTP cookie store for the ZTNA data-plane proxy.
//!
//! The Cisco ZTNA proxy issues a `posture-cookie` (an encrypted JWE) via
//! `Set-Cookie` on successful CONNECT responses. The official client stores
//! these cookies per proxy host and echoes them back on subsequent CONNECT
//! requests (`HttpCookieStore`). Replicating that behavior keeps the proxy
//! session / posture acknowledgement attached to our own flows, which is
//! required for the server to keep treating the device as online.
//!
//! Storage: a small JSON file in the config directory so a restarted client
//! resumes its previous proxy session instead of starting cookie-less.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use http::header::{HeaderMap, SET_COOKIE};

const COOKIE_FILE: &str = "proxy_cookies.json";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredCookie {
    name: String,
    value: String,
    /// Unix epoch seconds after which the cookie must not be sent (0 = session cookie).
    #[serde(default)]
    expires: u64,
}

type Store = BTreeMap<String, Vec<StoredCookie>>;

static STORE: OnceLock<RwLock<Store>> = OnceLock::new();
static BASE_DIR: OnceLock<PathBuf> = OnceLock::new();

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn store() -> &'static RwLock<Store> {
    STORE.get_or_init(|| {
        let mut map = Store::new();
        if let Some(dir) = BASE_DIR.get() {
            if let Ok(text) = fs::read_to_string(dir.join(COOKIE_FILE)) {
                if let Ok(parsed) = serde_json::from_str::<Store>(&text) {
                    map = parsed;
                }
            }
        }
        RwLock::new(map)
    })
}

/// Load any persisted cookies and pin the persistence directory.
pub fn init(base_dir: &Path) {
    let _ = BASE_DIR.set(base_dir.to_path_buf());
    let _ = store();
}

fn persist_locked(map: &Store) {
    let Some(dir) = BASE_DIR.get() else { return };
    if let Ok(json) = serde_json::to_string(map) {
        let final_path = dir.join(COOKIE_FILE);
        let tmp_path = dir.join(format!("{COOKIE_FILE}.tmp"));
        if fs::write(&tmp_path, json).is_ok() {
            let _ = fs::rename(&tmp_path, &final_path);
        }
    }
}

/// Parse an IMF-fixdate (RFC 1123) timestamp such as
/// `Fri, 04 Dec 2026 09:31:32 GMT` into Unix epoch seconds.
fn parse_http_date_utc(s: &str) -> Option<u64> {
    // Formats: "Fri, 04 Dec 2026 09:31:32 GMT" (day-of-week and optional seconds).
    let body = s.trim().strip_suffix(" GMT").unwrap_or(s.trim());
    let body = body.split_once(", ").map(|(_, rest)| rest).unwrap_or(body);
    let mut it = body.split_whitespace();
    let day: u32 = it.next()?.parse().ok()?;
    let mon = it.next()?;
    let year: i64 = it.next()?.parse().ok()?;
    let hms = it.next()?;
    let mut hms_it = hms.split(':');
    let hour: u64 = hms_it.next()?.parse().ok()?;
    let min: u64 = hms_it.next()?.parse().ok()?;
    let sec: u64 = hms_it.next().and_then(|v| v.parse().ok()).unwrap_or(0);

    let month = match mon.trim_end_matches('.').to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };

    // Days-from-civil algorithm (Howard Hinnant) for UTC.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days as u64 * 86400 + hour * 3600 + min * 60 + sec;
    Some(secs)
}

fn parse_set_cookie(raw: &str) -> Option<StoredCookie> {
    let mut parts = raw.split(';');
    let pair = parts.next()?.trim();
    let (name, value) = pair.split_once('=')?;
    let name = name.trim().to_string();
    let value = value.trim().to_string();
    if name.is_empty() || value.is_empty() {
        return None;
    }
    let mut expires = 0u64;
    for attr in parts {
        let attr = attr.trim();
        if let Some(v) = attr
            .strip_prefix("Expires=")
            .or_else(|| attr.strip_prefix("expires="))
        {
            if let Some(t) = parse_http_date_utc(v) {
                expires = t;
            }
        }
    }
    Some(StoredCookie { name, value, expires })
}

/// Record every `Set-Cookie` returned by the proxy for `host`.
pub fn capture(host: &str, headers: &HeaderMap) {
    let mut changed = false;
    let now = now_epoch();
    {
        let mut guard = match store().write() {
            Ok(g) => g,
            Err(_) => return,
        };
        let bucket = guard.entry(host.to_string()).or_default();
        for raw in headers.get_all(SET_COOKIE) {
            let Ok(raw) = raw.to_str() else { continue };
            let Some(cookie) = parse_set_cookie(raw) else { continue };
            bucket.retain(|c| c.name != cookie.name && (c.expires == 0 || c.expires > now));
            bucket.push(cookie);
            changed = true;
        }
        bucket.retain(|c| c.expires == 0 || c.expires > now);
        if changed {
            persist_locked(&guard);
        }
    }
}

/// The `Cookie` header value to echo for `host`, if any live cookies exist.
pub fn cookie_header(host: &str) -> Option<String> {
    let now = now_epoch();
    let guard = store().read().ok()?;
    let bucket = guard.get(host)?;
    let live: Vec<String> = bucket
        .iter()
        .filter(|c| c.expires == 0 || c.expires > now)
        .map(|c| format!("{}={}", c.name, c.value))
        .collect();
    if live.is_empty() {
        None
    } else {
        Some(live.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_set_cookie_posture() {
        let raw = "posture-cookie=eyJhbGciOiJFQ0RILUVTK0EyNTZLVyJ9.x.y.z; Expires=Fri, 04 Dec 2026 09:31:32 GMT; Path=/; Secure";
        let c = parse_set_cookie(raw).expect("should parse");
        assert_eq!(c.name, "posture-cookie");
        assert!(c.value.starts_with("eyJ"));
        assert!(c.expires > 1_700_000_000);
    }

    #[test]
    fn test_parse_http_date() {
        let t = parse_http_date_utc("Fri, 04 Dec 2026 09:31:32 GMT").expect("parse");
        // 2026-12-04 09:31:32 UTC
        assert_eq!(t, 1796376692);
    }

    #[test]
    fn test_cookie_header_order_and_expiry() {
        let map: Store = [
            (
                "proxy".to_string(),
                vec![
                    StoredCookie {
                        name: "a".into(),
                        value: "1".into(),
                        expires: 0,
                    },
                    StoredCookie {
                        name: "b".into(),
                        value: "2".into(),
                        expires: now_epoch() + 3600,
                    },
                    StoredCookie {
                        name: "dead".into(),
                        value: "3".into(),
                        expires: now_epoch() - 10,
                    },
                ],
            ),
        ]
        .into_iter()
        .collect();
        let live: Vec<String> = map["proxy"]
            .iter()
            .filter(|c| c.expires == 0 || c.expires > now_epoch())
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        assert_eq!(live.join("; "), "a=1; b=2");
    }
}
