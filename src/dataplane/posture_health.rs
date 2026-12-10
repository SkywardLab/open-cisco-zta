//! Posture freshness tracking ("stale posture").
//!
//! The official agent distinguishes *transport* trouble from *posture* trouble:
//! a `posture_error` alert carries an `is_stale_posture` flag in the flow log,
//! and `DataplaneNotificationHandler::IsStalePostureAlert` /
//! `DataplanePostureHandler::HandleStalePostureAlert` drive a banner telling the
//! user to fix something, while `shouldSuppressAlertFromUI` deliberately hides
//! it during sleep or when it is "not user actionable".
//!
//! For us the practical problem is the opposite: posture re-posts happen on a
//! ~5 min replay window, and when they start failing the device silently
//! degrades to "non-compliant" with nothing in `status` to show it. This module
//! keeps that state explicit and lets the periodic re-report back-off instead of
//! hammering a server that just rejected us.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Consecutive failures after which posture is reported as stale.
pub const STALE_AFTER_FAILURES: u32 = 2;
/// A successful report younger than this is "fresh".
pub const FRESH_WINDOW: Duration = Duration::from_secs(660);
/// Upper bound on the back-off, so a recovered server is noticed quickly.
const MAX_BACKOFF: Duration = Duration::from_secs(660);

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct PostureHealth {
    pub last_success_unix: u64,
    pub last_failure_unix: u64,
    pub consecutive_failures: u32,
    pub total_successes: u64,
    pub last_error: Option<String>,
    /// Suppress the user-facing alert for this failure, matching
    /// `shouldSuppressAlertFromUI` (sleep, non-actionable transport errors).
    pub suppressed: bool,
}

static HEALTH: Mutex<Option<PostureHealth>> = Mutex::new(None);
static LAST_SUCCESS_INSTANT: Mutex<Option<Instant>> = Mutex::new(None);
static SUCCESS_COUNT: AtomicU64 = AtomicU64::new(0);

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn update(f: impl FnOnce(&mut PostureHealth)) -> PostureHealth {
    let mut guard = match HEALTH.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let h = guard.get_or_insert_with(PostureHealth::default);
    f(h);
    h.clone()
}

/// Records an accepted report.
pub fn record_success() {
    SUCCESS_COUNT.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut g) = LAST_SUCCESS_INSTANT.lock() {
        *g = Some(Instant::now());
    }
    let h = update(|h| {
        h.last_success_unix = now_unix();
        h.consecutive_failures = 0;
        h.total_successes += 1;
        h.last_error = None;
        h.suppressed = false;
    });
    if h.total_successes == 1 {
        tracing::info!("posture: first accepted report; device posture is fresh");
    }
}

/// Records a rejected report. Returns `true` when the failure is "user
/// actionable" — i.e. worth surfacing, not just a transport hiccup.
pub fn record_failure(err: &str) -> bool {
    let actionable = is_actionable(err);
    let h = update(|h| {
        h.last_failure_unix = now_unix();
        h.consecutive_failures = h.consecutive_failures.saturating_add(1);
        h.last_error = Some(err.to_string());
        h.suppressed = !actionable;
    });
    if h.consecutive_failures == STALE_AFTER_FAILURES {
        tracing::warn!(
            "posture is now STALE after {} consecutive failures: {}",
            h.consecutive_failures,
            err
        );
    }
    actionable
}

/// `true` when we have no recent successful report.
pub fn is_stale() -> bool {
    let fresh = LAST_SUCCESS_INSTANT
        .lock()
        .ok()
        .and_then(|g| *g)
        .map(|t| t.elapsed() < FRESH_WINDOW)
        .unwrap_or(false);
    if fresh {
        return false;
    }
    // Never reported at all is "unknown", not stale: that is a configuration
    // problem, and reporting it as stale would be noise.
    SUCCESS_COUNT.load(Ordering::Relaxed) > 0
}

pub fn snapshot() -> PostureHealth {
    HEALTH
        .lock()
        .map(|g| g.clone().unwrap_or_default())
        .unwrap_or_default()
}

/// Parses `HTTP 4xx` out of our own error strings to decide whether the user can
/// do anything about it. `403`/`409` mean the server rejected the payload (a
/// genuinely stale or stolen baseline); timeouts and connection errors do not.
fn is_actionable(err: &str) -> bool {
    if let Some(rest) = err.strip_prefix("HTTP ") {
        let code: u16 = rest
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        return matches!(code, 403 | 409 | 410 | 422);
    }
    // Anything that is not an HTTP status is treated as transport-level and
    // suppressed, which matches "not user actionable".
    false
}

/// Delay before the next attempt after `failures` consecutive rejections.
pub fn backoff(failures: u32) -> Duration {
    let base = Duration::from_secs(320);
    match failures {
        0 | 1 => base,
        2 => base * 2,
        3 => base * 3,
        _ => MAX_BACKOFF,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_server_rejections_are_actionable() {
        assert!(is_actionable("HTTP 403 Forbidden: baseline stolen"));
        assert!(is_actionable("HTTP 409: conflict"));
        assert!(!is_actionable("POST to SSE posture endpoint failed"));
        assert!(!is_actionable("HTTP 500: upstream error"));
        assert!(!is_actionable("HTTP 503"));
    }

    #[test]
    fn backoff_is_bounded() {
        assert_eq!(backoff(0), Duration::from_secs(320));
        assert_eq!(backoff(2), Duration::from_secs(640));
        assert_eq!(backoff(9), MAX_BACKOFF);
        assert!(backoff(9) <= MAX_BACKOFF);
    }

    #[test]
    fn failures_reset_on_success() {
        record_failure("HTTP 403 nope");
        record_failure("HTTP 403 nope");
        assert!(snapshot().consecutive_failures >= 2);
        record_success();
        let h = snapshot();
        assert_eq!(h.consecutive_failures, 0);
        assert!(!h.suppressed);
        assert!(!is_stale());
    }
}
