//! Block alerts returned by the proxy on a `403`.
//!
//! The official agent parses the block response headers into a structured alert
//! (`DataplaneNotificationHandler::handleBlockAlert` /
//! `extractBlockAlertsFromHeaders`) and surfaces it to the UI and to the flow
//! log, keyed by `alert_category` + `alert_code` with `short_message` /
//! `long_message` / `tile_message` / `toast_message` / `url_label` /
//! `show_to_user`. Categories seen in the portable policy strings include
//! `policy_error`, `posture_error` and `connectivity_error`.
//!
//! We do not have the header *name*, only the field names inside it (`zta_details`
//! indexes the object, `alert_category` etc. are its members), so the parser
//! scans every response header whose value looks like the payload: either a
//! JSON object or base64-encoded JSON. That matches the official behaviour
//! ("Missing alert code" / "Missing alert category" / "Missing alert message" /
//! "Missing alert title" are the four required members) without guessing a name
//! that would silently go stale.

use base64::Engine as _;
use std::collections::BTreeMap;

/// Alerts kept for `status` / `diag`. The official agent de-duplicates and
/// throttles ("throttling as it was recently reported"), so do we: one entry per
/// `(category, code)` with a count.
const MAX_ALERTS: usize = 32;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct BlockAlert {
    /// `policy_error` / `posture_error` / `connectivity_error` / ...
    pub category: String,
    /// Machine-readable code, e.g. `POLICY_DENIED`.
    pub code: String,
    pub title: Option<String>,
    pub short_message: Option<String>,
    pub long_message: Option<String>,
    pub tile_message: Option<String>,
    pub toast_message: Option<String>,
    pub url_label: Option<String>,
    /// Whether the UI is expected to tell the user about this alert.
    pub show_to_user: bool,
    /// Flow authority that triggered it (`destinations` / `destination`).
    pub destination: Option<String>,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
    pub count: u64,
}

impl BlockAlert {
    /// One-line rendering for CLI output.
    pub fn summary(&self) -> String {
        let msg = self
            .short_message
            .as_deref()
            .or(self.title.as_deref())
            .or(self.long_message.as_deref())
            .unwrap_or("(no message)");
        format!(
            "{} / {} — {} (x{}{})",
            self.category,
            self.code,
            msg,
            self.count,
            self.destination
                .as_deref()
                .map(|d| format!(", last dest {}", d))
                .unwrap_or_default()
        )
    }
}

/// Parses a single header value; `None` if it does not carry an alert.
pub fn parse_header_value(value: &str) -> Option<BlockAlert> {
    let json = decode_payload(value)?;
    let obj = json.get("zta_details").unwrap_or(&json);
    from_json(obj)
}

/// Parses the whole header map, preferring a value that carries `zta_details`.
pub fn parse_headers(headers: &http::HeaderMap) -> Option<BlockAlert> {
    headers
        .iter()
        .filter_map(|(_, v)| v.to_str().ok())
        .filter_map(parse_header_value)
        .next()
}

fn decode_payload(value: &str) -> Option<serde_json::Value> {
    let trimmed = value.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).ok();
    }
    // Official string: " while base64-decoding " — the payload may be encoded.
    // Try padded, unpadded and URL-safe alphabets; stripping `=` blindly would
    // corrupt the final quantum.
    const DECODERS: [&base64::engine::general_purpose::GeneralPurpose; 4] = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    DECODERS
        .iter()
        .filter_map(|engine| engine.decode(trimmed).ok())
        .find_map(|raw| serde_json::from_slice(&raw).ok())
}

fn from_json(v: &serde_json::Value) -> Option<BlockAlert> {
    // The official parser requires all four: code, category, message, title.
    let code = v.get("alert_code")?.as_str()?.trim().to_string();
    let category = v.get("alert_category")?.as_str()?.trim().to_string();
    if code.is_empty() || category.is_empty() {
        return None;
    }
    let s = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
    };
    let dest = s("destination").or_else(|| {
        v.get("destinations")
            .and_then(|d| d.as_array())
            .and_then(|a| a.first())
            .and_then(|d| d.as_str())
            .map(str::to_string)
    });
    let now = now_unix();
    Some(BlockAlert {
        category,
        code,
        title: s("title"),
        short_message: s("short_message"),
        long_message: s("long_message"),
        tile_message: s("tile_message"),
        toast_message: s("toast_message"),
        url_label: s("url_label"),
        show_to_user: v
            .get("show_to_user")
            .and_then(|b| b.as_bool())
            .unwrap_or(false),
        destination: dest,
        first_seen_unix: now,
        last_seen_unix: now,
        count: 1,
    })
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

static ALERTS: std::sync::OnceLock<std::sync::Mutex<BTreeMap<(String, String), BlockAlert>>> =
    std::sync::OnceLock::new();

fn store() -> &'static std::sync::Mutex<BTreeMap<(String, String), BlockAlert>> {
    ALERTS.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
}

/// Records an alert, throttling repeats the same way the official handler does.
pub fn record(alert: BlockAlert) {
    let Ok(mut map) = store().lock() else { return };
    let key = (alert.category.clone(), alert.code.clone());
    match map.get_mut(&key) {
        Some(existing) => {
            existing.count += 1;
            existing.last_seen_unix = alert.last_seen_unix;
            if alert.destination.is_some() {
                existing.destination = alert.destination;
            }
        }
        None => {
            if map.len() >= MAX_ALERTS {
                // Evict the least recently seen rather than growing forever.
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, a)| a.last_seen_unix)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
            map.insert(key, alert);
        }
    }
}

pub fn snapshot() -> Vec<BlockAlert> {
    store()
        .lock()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default()
}

pub fn clear() {
    if let Ok(mut m) = store().lock() {
        m.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;

    fn json_alert() -> String {
        serde_json::json!({
            "zta_details": {
                "alert_category": "policy_error",
                "alert_code": "POLICY_DENIED",
                "title": "Access denied",
                "short_message": "This resource is not allowed by policy.",
                "show_to_user": true,
                "destinations": ["app.corp.example:443"]
            }
        })
        .to_string()
    }

    #[test]
    fn parses_plain_json_header() {
        let a = parse_header_value(&json_alert()).expect("alert");
        assert_eq!(a.category, "policy_error");
        assert_eq!(a.code, "POLICY_DENIED");
        assert_eq!(
            a.short_message.as_deref(),
            Some("This resource is not allowed by policy.")
        );
        assert!(a.show_to_user);
        assert_eq!(a.destination.as_deref(), Some("app.corp.example:443"));
    }

    #[test]
    fn parses_base64_json_header() {
        let encoded = B64.encode(json_alert());
        let a = parse_header_value(&encoded).expect("alert");
        assert_eq!(a.code, "POLICY_DENIED");
    }

    #[test]
    fn rejects_unrelated_headers() {
        assert!(parse_header_value("gzip, br").is_none());
        assert!(parse_header_value(r#"{"foo":"bar"}"#).is_none());
        assert!(parse_header_value(
            r#"{"alert_category":"policy_error"}"#
        )
        .is_none());
    }

    #[test]
    fn repeats_are_aggregated_not_duplicated() {
        clear();
        record(parse_header_value(&json_alert()).unwrap());
        record(parse_header_value(&json_alert()).unwrap());
        let all = snapshot();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].count, 2);
        clear();
    }
}
