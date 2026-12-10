//! Captive-portal detection, mirroring `CaptivePortalDetectionService`.
//!
//! Why this matters for a ZTNA client: on a hotel/airport network the portal
//! intercepts *everything* until the user authenticates. If we keep the TUN
//! takeover and the fake-IP DNS answers in place, the portal's redirect page
//! resolves to a fake IP, the user's browser talks to the ZTNA proxy about an
//! address it cannot reach, and the login page never loads — the machine looks
//! broken. The official agent detects the portal and then
//! **"captive portal detected, will disable interception"**.
//!
//! Detection uses the same probes Windows itself uses:
//! `http://www.msftconnecttest.com/connecttest.txt` (and the IPv6 twin), which
//! must return exactly `Microsoft Connect Test` with a `200`. Any other body or
//! status — a redirect, a portal's HTML page — means we are behind a portal.

use std::time::Duration;

/// Same probe URL the official agent adds first (`addProbeUrl`).
pub const PROBE_URL: &str = "http://www.msftconnecttest.com/connecttest.txt";
/// IPv6 twin, also present in the official binary.
pub const PROBE_URL_V6: &str = "http://ipv6.msftconnecttest.com/connecttest.txt";
/// Exact body Windows expects (`'Microsoft Connect Test'` in the official log).
pub const EXPECTED_BODY: &str = "Microsoft Connect Test";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortalState {
    /// Probes answered with the expected body: normal connectivity.
    Inactive,
    /// A probe was intercepted or answered unexpectedly.
    Active { probe_url: String, detail: String },
    /// The probe failed at the network layer; say nothing about portals.
    Unknown { detail: String },
}

impl PortalState {
    pub fn is_active(&self) -> bool {
        matches!(self, PortalState::Active { .. })
    }

    /// Persisted into the pause book as a `source`, so a portal pause is
    /// distinguishable from a user pause and survives a restart.
    pub fn as_source(&self) -> &'static str {
        "captive-portal"
    }
}

/// Probes the given URLs sequentially and stops at the first conclusive answer.
pub async fn detect(probe_urls: &[String]) -> PortalState {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        // A portal's redirect must be visible, not silently followed.
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return PortalState::Unknown {
                detail: format!("http client: {:#}", e),
            }
        }
    };

    let mut last: Option<PortalState> = None;
    for url in probe_urls {
        match client.get(url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let location = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let body = resp.text().await.unwrap_or_default();
                if status.is_redirection() {
                    return PortalState::Active {
                        probe_url: url.clone(),
                        detail: format!(
                            "HTTP {} redirect to {}",
                            status.as_u16(),
                            location.as_deref().unwrap_or("(no Location)")
                        ),
                    };
                }
                if !status.is_success() {
                    return PortalState::Active {
                        probe_url: url.clone(),
                        detail: format!("HTTP {}", status.as_u16()),
                    };
                }
                if body.trim() != EXPECTED_BODY {
                    return PortalState::Active {
                        probe_url: url.clone(),
                        detail: format!("unexpected body {:?}", truncate(&body, 80)),
                    };
                }
                return PortalState::Inactive;
            }
            Err(e) => {
                last = Some(PortalState::Unknown {
                    detail: format!("{}: {:#}", url, e),
                });
            }
        }
    }
    last.unwrap_or(PortalState::Unknown {
        detail: "no probe URL configured".to_string(),
    })
}

fn truncate(s: &str, n: usize) -> String {
    let clean = s.trim();
    if clean.chars().count() <= n {
        return clean.to_string();
    }
    clean.chars().take(n).collect::<String>() + "…"
}

/// Probes for the configured URLs, falling back to the Windows defaults.
pub async fn default_probes(configured: Option<&str>) -> PortalState {
    let urls: Vec<String> = match configured {
        Some(c) if !c.trim().is_empty() => c
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => vec![PROBE_URL.to_string(), PROBE_URL_V6.to_string()],
    };
    detect(&urls).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_state_is_reported_as_active() {
        let s = PortalState::Active {
            probe_url: PROBE_URL.to_string(),
            detail: "HTTP 302".to_string(),
        };
        assert!(s.is_active());
        assert!(!PortalState::Inactive.is_active());
        assert!(!PortalState::Unknown {
            detail: String::new()
        }
        .is_active());
    }

    #[test]
    fn body_truncation_is_char_safe() {
        let long = "é".repeat(200);
        let t = truncate(&long, 80);
        assert_eq!(t.chars().count(), 81); // 80 + ellipsis
    }
}
