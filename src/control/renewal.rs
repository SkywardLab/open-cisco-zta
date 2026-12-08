//! Certificate expiry monitoring and ACME renewal scheduling.
//!
//! Two hard constraints shape this module (verified 2026-12, see
//! `docs/tpm-computer-key.md` and `docs/uninstall-identity-sop.md`):
//!
//! 1. The CA's issuance policy is not controllable from the client. A brand
//!    new device id is still answered with `rejectedIdentifier`; only renewal
//!    against an *existing, officially-issued* certificate stands a chance.
//!    So renewal is best-effort, never assumed to succeed.
//! 2. The active mTLS identity lives in `LocalMachine\MY` as a non-exportable
//!    CNG/TPM key (`cert_source: windows-store`). `issue_certificate_renewal`
//!    writes a software PEM key/cert pair. Installing that pair back into the
//!    store (and rebuilding the CNG association) is a destructive, not-yet-
//!    validated step — this module deliberately does NOT do it silently. It
//!    generates a *candidate* pair and prints the exact install guidance.
//!
//! The automatic part is therefore: detect days-to-expiry, warn inside the
//! window, and (opt-in) run `acme-renew` to produce the candidate pair.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How many days before expiry the renewal window opens.
pub const DEFAULT_WINDOW_DAYS: i64 = 30;
/// How often the daemon re-checks expiry (6 hours).
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// Env switch: opt-in to actually spawning `acme-renew`. Detection + warning
/// always run regardless of this switch.
pub const AUTO_RENEW_ENV: &str = "ZTA_AUTO_RENEW";
/// Env override for the window (days).
pub const WINDOW_DAYS_ENV: &str = "ZTA_RENEW_WINDOW_DAYS";

#[derive(Debug, Clone)]
pub struct RenewalStatus {
    /// Whole days until the current leaf cert expires (negative = expired).
    pub days_remaining: i64,
    /// The device id parsed from the leaf cert CN, when available.
    pub device_id: Option<String>,
    /// Whether the cert is inside the renewal window.
    pub in_window: bool,
    /// The window threshold in days.
    pub window_days: i64,
    /// Human-readable identity source ("windows-store" or a PEM path).
    pub identity_source: String,
}

impl RenewalStatus {
    pub fn summary(&self) -> String {
        let state = if self.days_remaining < 0 {
            "EXPIRED"
        } else if self.in_window {
            "RENEWAL WINDOW OPEN"
        } else {
            "OK"
        };
        format!(
            "cert expires in {} day(s) [{}]; window={}d; source={}; device={}",
            self.days_remaining,
            state,
            self.window_days,
            self.identity_source,
            self.device_id.as_deref().unwrap_or("?")
        )
    }
}

/// Resolve the current leaf certificate DER and its device id.
#[cfg(windows)]
fn current_identity(base_dir: &Path) -> Result<(Vec<u8>, Option<String>, String)> {
    match crate::crypto::schannel_identity::locate_ztna_cng_identity(None) {
        Ok(id) => Ok((id.leaf_der, Some(id.device_id), "windows-store".to_string())),
        Err(e) => {
            // Fall back to a PEM file in the config dir for non-store setups.
            let pem = base_dir.join("client_cert.pem");
            if pem.exists() {
                let der = crate::crypto::cert_pem_to_der(&std::fs::read(&pem)?)?;
                Ok((der, None, pem.display().to_string()))
            } else {
                Err(e).context("No current mTLS identity found (store or PEM)")
            }
        }
    }
}

#[cfg(not(windows))]
fn current_identity(base_dir: &Path) -> Result<(Vec<u8>, Option<String>, String)> {
    let pem = base_dir.join("client_cert.pem");
    if !pem.exists() {
        anyhow::bail!("No client_cert.pem in {:?} and windows-store is unavailable", base_dir);
    }
    let der = crate::crypto::cert_pem_to_der(&std::fs::read(&pem)?)?;
    Ok((der, None, pem.display().to_string()))
}

/// Compute renewal status from the current identity on disk / in the store.
pub fn check_renewal_status(base_dir: &Path) -> Result<RenewalStatus> {
    let window_days = std::env::var(WINDOW_DAYS_ENV)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_WINDOW_DAYS)
        .max(0);

    let (der, device_id, source) = current_identity(base_dir)?;
    let days = crate::crypto::days_until_expiry(&der)?;

    Ok(RenewalStatus {
        days_remaining: days,
        device_id,
        in_window: days <= window_days,
        window_days,
        identity_source: source,
    })
}

/// Spawn a daemon task that periodically checks expiry and, inside the
/// window, warns and (opt-in) produces a renewal candidate by invoking our
/// own `acme-renew` subcommand in a child process.
///
/// A child process is used deliberately: renewal collects CNG keys and drives
/// the ACME state machine synchronously; re-entering it inside the running
/// tokio runtime risks locking the same CNG container the data plane uses.
/// It also keeps the running service's identity untouched until the operator
/// explicitly installs the candidate.
pub fn spawn_renewal_watch(base_dir: PathBuf) {
    let auto_renew = std::env::var(AUTO_RENEW_ENV)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CHECK_INTERVAL);
        interval.tick().await; // run the first check immediately at startup
        let mut last_attempt_day: Option<i64> = None;
        loop {
            interval.tick().await;
            let status = match check_renewal_status(&base_dir) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("renew-watch: expiry check unavailable: {:#}", e);
                    continue;
                }
            };
            tracing::info!("renew-watch: {}", status.summary());

            if !status.in_window {
                last_attempt_day = None;
                continue;
            }

            tracing::warn!(
                "renew-watch: certificate is inside the {}d renewal window ({} day(s) left). \
                 candidate command: open-cisco-zta acme-renew (writes client_cert_renewed.pem \
                 + client_key_renewed.pem; installing it back into LocalMachine\\MY requires \
                 certutil -addstore/-repairstore and a service restart — see \
                 docs/uninstall-identity-sop.md).",
                status.window_days,
                status.days_remaining
            );

            if !auto_renew {
                tracing::info!(
                    "renew-watch: auto-renew disabled (set {}=1 to generate a candidate automatically)",
                    AUTO_RENEW_ENV
                );
                continue;
            }

            // Avoid re-attempting more than once per whole-day value.
            if last_attempt_day == Some(status.days_remaining) {
                continue;
            }

            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!("renew-watch: cannot locate current exe: {:#}", e);
                    continue;
                }
            };
            tracing::warn!(
                "renew-watch: auto-renew ENABLED — spawning {:?} acme-renew (candidate only)",
                exe
            );
            match tokio::process::Command::new(&exe)
                .arg("-c")
                .arg(&base_dir)
                .arg("acme-renew")
                .output()
                .await
            {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if out.status.success() {
                        tracing::warn!(
                            "renew-watch: candidate pair generated at {:?}; NOT installed. {}",
                            base_dir,
                            stdout.lines().last().unwrap_or("")
                        );
                    } else {
                        tracing::warn!(
                            "renew-watch: acme-renew failed (exit {:?}): {} {}",
                            out.status,
                            stdout.lines().last().unwrap_or(""),
                            stderr.lines().last().unwrap_or("")
                        );
                    }
                    last_attempt_day = Some(status.days_remaining);
                }
                Err(e) => {
                    tracing::warn!("renew-watch: failed to spawn acme-renew: {:#}", e);
                }
            }
        }
    });
}
