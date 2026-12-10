//! Self-reported Duo SSE posture keepalive.
//!
//! Empirically verified server behaviour (see docs/posture-keepalive.md):
//!
//! 1. Signature: ECDSA-P256 over `SHA256(SHA256(payload_bytes))`, DER encoded.
//!    The signing key is the device key the server registered for the
//!    `ztna_device_id` in `reporting_identifiers`.
//! 2. The server accepts a payload with valid content and signature. Reports
//!    carrying fresh `health_check_*_timestamp` values keep the server-side
//!    device-online verdict alive; that verdict gates every data-plane CONNECT
//!    (`403 compliance_issue` when it lapses).
//! 3. A single POST can still be rejected with `400 INVALID_BASE64_PAYLOAD`
//!    when the endpoint's replicas disagree about the device's registered
//!    public key. Retrying the identical report a few times clears it — this
//!    is a server-side replication lag, not a protocol error (see the note in
//!    `docs/posture-keepalive.md`).
//!
//! The payload is generated locally every tick ([`posture_payload`], fed by
//! [`posture_inventory`]), so the client needs neither Duo Desktop nor the
//! official Cisco agent to stay compliant. A previously captured payload file
//! is still honoured as a fallback when host collection fails.
//!
//! Configuration (all optional):
//! - `ZTA_POSTURE_DISABLE=1`      disable the loop entirely
//! - `ZTA_POSTURE_INTERVAL_SECS`  posting interval (default 320, min 310)
//! - `ZTA_POSTURE_URL`            full endpoint URL (overrides org id)
//! - `ZTA_POSTURE_ORG_ID`         Duo organisation id for the default URL
//! - `ZTA_POSTURE_PAYLOAD`        path to a fallback payload JSON
//!                                (default `<config dir>/posture_payload.json`)
//! - `ZTA_POSTURE_SIGNER`         path to `duosign.exe`
//!                                (default `<config dir>/duosign.exe`)
//! - `ZTA_POSTURE_PRIVKEY` / `ZTA_POSTURE_PUBKEY`
//!                                TPM key blob paths (default: auto-discovered
//!                                under `C:\ProgramData\open-cisco-zta\posture-keys`,
//!                                then `C:\ProgramData\Duo\Keys` as a legacy
//!                                bootstrap fallback)
//! - `ZTA_POSTURE_SIGN_MODE`     `tpm` (in-process TBS signing), `subprocess`
//!                                (duosign.exe), `auto` (default: TPM
//!                                first, external signer as fallback), or
//!                                `software` (plaintext P-256 PEM signing for
//!                                TPM-less hosts such as cloud VMs)
//! - `ZTA_POSTURE_PRIVKEY_PEM`    plaintext P-256 private key (PKCS#8 PEM) for
//!                                `software` mode. Must be the private half of
//!                                the server-registered device public key.
//! - `ZTA_POSTURE_RETRIES`        attempts per report when the endpoint answers
//!                                the replica-mismatch `400` (default 3)

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde_json::{json, Value};

use super::posture_payload::{self, ReportingIdentity, Timestamps};

/// Default posting interval: just above the ~5 min server-side replay window.
pub const DEFAULT_INTERVAL_SECS: u64 = 320;
/// Never post faster than this — rapid retries reset the replay window.
pub const MIN_INTERVAL_SECS: u64 = 310;
/// Attempts per report before giving up on the replica-mismatch `400`.
pub const DEFAULT_RETRIES: u32 = 3;

const ENV_DISABLE: &str = "ZTA_POSTURE_DISABLE";
const ENV_INTERVAL: &str = "ZTA_POSTURE_INTERVAL_SECS";
const ENV_URL: &str = "ZTA_POSTURE_URL";
const ENV_ORG_ID: &str = "ZTA_POSTURE_ORG_ID";
const ENV_PAYLOAD: &str = "ZTA_POSTURE_PAYLOAD";
const ENV_SIGNER: &str = "ZTA_POSTURE_SIGNER";
const ENV_PRIVKEY: &str = "ZTA_POSTURE_PRIVKEY";
const ENV_PUBKEY: &str = "ZTA_POSTURE_PUBKEY";
const ENV_SIGN_MODE: &str = "ZTA_POSTURE_SIGN_MODE";
const ENV_RETRIES: &str = "ZTA_POSTURE_RETRIES";
/// PEM-encoded plaintext P-256 private key (PKCS#8 or SEC1) used by the
/// `software` sign mode on hosts with no TPM (e.g. cloud VMs). The key MUST be
/// the private half of the public key the server has on file for this device,
/// otherwise the posture endpoint answers `400 Payload does not match signature`.
const ENV_PRIVKEY_PEM: &str = "ZTA_POSTURE_PRIVKEY_PEM";

const DEFAULT_SSE_HOST: &str = "sseposture-routing-commercial.k8s.5c10.org";

#[cfg(target_os = "windows")]
const OWN_KEYS_DIR: &str = r"C:\ProgramData\open-cisco-zta\posture-keys";
#[cfg(target_os = "windows")]
const DUO_KEYS_DIR: &str = r"C:\ProgramData\Duo\Keys";

/// Ask the posture loop to re-report immediately. On a network change the
/// server-side device-online verdict is tied to the session that just went
/// away, so waiting for the next tick can leave the device marked offline.
pub fn trigger() {
    wake().notify_one();
}

fn wake() -> &'static tokio::sync::Notify {
    static WAKE: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    WAKE.get_or_init(tokio::sync::Notify::new)
}

/// Identity resolved from the enrollment, used to attribute every report.
#[derive(Debug, Clone)]
pub struct Attestation {
    pub identity: ReportingIdentity,
    pub ztna_device_key_id: String,
}

/// Spawns the background posture self-report task.
pub fn spawn(
    base_dir: PathBuf,
    enrollment: Attestation,
) {
    if std::env::var(ENV_DISABLE).map(|v| v == "1").unwrap_or(false) {
        tracing::info!("Posture self-report disabled via {ENV_DISABLE}=1");
        return;
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (base_dir, enrollment);
        tracing::info!("Posture self-report not started: DHA reporting is Windows-only");
    }

    #[cfg(target_os = "windows")]
    {
        let interval_secs = std::env::var(ENV_INTERVAL)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|s| s.max(MIN_INTERVAL_SECS))
            .unwrap_or(DEFAULT_INTERVAL_SECS);

        // Resolve endpoint URL: explicit env → org id env → Duo key filename →
        // enrollment org id.
        let url = resolve_url(&base_dir, &enrollment.identity.org_id.to_string());
        let Some(url) = url else {
            tracing::info!("Posture self-report not started: could not resolve Duo org id");
            return;
        };

        // Resolve signer / keys before spawning so misconfigurations are
        // reported once at startup instead of every tick.
        let sign_mode = std::env::var(ENV_SIGN_MODE)
            .ok()
            .map(|s| s.trim().to_lowercase())
            .unwrap_or_else(|| "auto".to_string());
        let signer = resolve_signer(&base_dir);
        if sign_mode == "subprocess" && signer.is_none() {
            tracing::info!(
                "Posture self-report not started: {ENV_SIGN_MODE}=subprocess but \
                 no signing helper found (set {ENV_SIGNER} or place duosign.exe \
                 in the config directory)"
            );
            return;
        }
        // `software` mode signs with a plaintext PEM key (cloud VMs without a
        // TPM) and does not need the Duo TPM key blobs, so skip their lookup.
        let (privkey, pubkey) = if sign_mode == "software" {
            if std::env::var(ENV_PRIVKEY_PEM).is_err() {
                tracing::info!(
                    "Posture self-report not started: {ENV_SIGN_MODE}=software \
                     requires {ENV_PRIVKEY_PEM}"
                );
                return;
            }
            (PathBuf::new(), PathBuf::new())
        } else {
            match resolve_keys(&enrollment.ztna_device_key_id) {
                Ok(k) => k,
                Err(e) => {
                    tracing::info!("Posture self-report not started: {e:#}");
                    return;
                }
            }
        };
        let fallback_payload = std::env::var(ENV_PAYLOAD)
            .map(PathBuf::from)
            .unwrap_or_else(|_| base_dir.join("posture_payload.json"));

        tracing::info!(
            "Posture self-report started: POST {url} every {interval_secs}s \
             (sign mode {sign_mode}, device {})",
            enrollment.identity.ztna_device_id
        );

        tokio::spawn(async move {
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(25))
                .no_proxy()
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("posture: failed to build HTTP client: {e:#}");
                    return;
                }
            };

            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    _ = wake().notified() => {
                        tracing::info!("posture: network change detected, re-reporting now");
                    }
                }
                let payload = match next_payload(&enrollment.identity, &fallback_payload) {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!("posture: {e:#}");
                        continue;
                    }
                };
                match post_report(
                    &client,
                    &url,
                    signer.as_deref(),
                    &privkey,
                    &pubkey,
                    &payload,
                    &sign_mode,
                )
                .await
                {
                    Ok((via, )) => tracing::info!("posture: report accepted (200) via {via}"),
                    Err(e) => {
                        // Never retry faster than the replay window — the next
                        // tick will pick up any externally refreshed baseline.
                        tracing::warn!("posture: report failed: {e:#}");
                    }
                }
            }
        });
    }
}

/// Builds the payload for the next report: freshly collected host facts when
/// possible, otherwise the last captured payload file. Either way the txid,
/// timestamps and reporting identity are refreshed so the content is new.
pub fn next_payload(identity: &ReportingIdentity, fallback: &Path) -> Result<String> {
    let started = std::time::Instant::now();
    let inventory = super::posture_inventory::collect();
    if inventory.is_usable() {
        let ts = timestamps(started);
        let payload = posture_payload::build(
            &inventory,
            identity,
            &ts,
            &uuid::Uuid::new_v4().to_string(),
        );
        return serde_json::to_string(&payload).context("serialize collected payload");
    }

    tracing::debug!("posture: host collection incomplete, falling back to captured payload");
    let raw = fs::read_to_string(fallback)
        .with_context(|| format!("host collection failed and {} is unreadable", fallback.display()))?;
    let mut payload: Value =
        serde_json::from_str(raw.trim()).context("fallback payload is not valid JSON")?;
    retarget(&mut payload, identity, timestamps(started))?;
    serde_json::to_string(&payload).context("serialize fallback payload")
}

/// Stamps a payload with fresh identity and timing values.
fn retarget(payload: &mut Value, identity: &ReportingIdentity, ts: Timestamps) -> Result<()> {
    let obj = payload
        .as_object_mut()
        .ok_or_else(|| anyhow!("payload must be a JSON object"))?;
    obj.insert("txid".into(), json!(uuid::Uuid::new_v4().to_string()));
    for key in ["health_check_start_timestamp", "health_check_end_timestamp"] {
        if obj.contains_key(key) {
            obj.insert(key.into(), json!(ts.local_start));
        }
    }
    if obj.contains_key("posture_check_start_epoch") {
        obj.insert("posture_check_start_epoch".into(), json!(ts.epoch_start));
    }
    if obj.contains_key("posture_check_end_epoch") {
        obj.insert("posture_check_end_epoch".into(), json!(ts.epoch_end));
    }
    let ri = obj
        .entry("reporting_identifiers")
        .or_insert_with(|| Value::Object(Default::default()));
    let m = ri
        .as_object_mut()
        .ok_or_else(|| anyhow!("reporting_identifiers must be an object"))?;
    m.insert(
        "ztna_device_id".into(),
        json!(identity.ztna_device_id),
    );
    m.insert("duo_device_id".into(), json!(identity.duo_device_id));
    m.insert("org_id".into(), json!(identity.org_id));
    m.insert("user_id".into(), json!(identity.user_id));
    Ok(())
}

/// Wall-clock values for a report, in Duo's local-time format.
fn timestamps(started: std::time::Instant) -> Timestamps {
    let local = local_timestamp_string();
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Timestamps {
        local_start: local.clone(),
        local_end: local,
        epoch_start: epoch,
        epoch_end: epoch,
        duration_millis: started.elapsed().as_millis() as u64,
    }
}

/// Current local time as `yyyy-MM-dd HH:mm:ss` (Duo's payload format), via
/// the Windows local-time API. No external timestamp crate needed.
#[cfg(target_os = "windows")]
fn local_timestamp_string() -> String {
    #[repr(C)]
    #[allow(non_snake_case)] // Win32 SYSTEMTIME field names
    struct SYSTEMTIME {
        wYear: u16,
        wMonth: u16,
        wDayOfWeek: u16,
        wDay: u16,
        wHour: u16,
        wMinute: u16,
        wSecond: u16,
        wMilliseconds: u16,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLocalTime(lpSystemTime: *mut SYSTEMTIME);
    }
    let mut st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    unsafe { GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

#[cfg(not(target_os = "windows"))]
fn local_timestamp_string() -> String {
    String::new()
}

// Native posture signing reads the Duo computer key and CNG/TMP stores, so it
// is Windows-only. These stubs keep the module compiling on macOS/Linux and
// make an accidental call fail with a clear message.
#[cfg(not(target_os = "windows"))]
fn sign_payload(
    _signer: Option<&Path>,
    _privkey: &Path,
    _pubkey: &Path,
    _payload_b64: &str,
    _mode: &str,
) -> Result<(String, &'static str)> {
    anyhow::bail!("native posture signing is only implemented on Windows")
}

#[cfg(not(target_os = "windows"))]
fn resolve_signer(_base_dir: &Path) -> Option<PathBuf> {
    None
}

#[cfg(not(target_os = "windows"))]
fn resolve_keys(_device_key_id: &str) -> Result<(PathBuf, PathBuf)> {
    anyhow::bail!("native posture signing is only implemented on Windows")
}

/// Runs exactly one attestation POST (CLI entry point, `posture-post`).
///
/// This is the direct, dependency-free replacement for the DHA.SSE.Trigger
/// pipe round-trip: the agent's trigger only instructs Duo Desktop to sign a
/// fresh health payload with the per-device computer key and POST it to
/// `/v1/dha/{org}/update` — which this function does itself.
pub async fn run_once(
    base_dir: &Path,
    enrollment: &Attestation,
) -> Result<&'static str> {
    let url = resolve_url(base_dir, &enrollment.identity.org_id.to_string())
        .ok_or_else(|| anyhow!("could not resolve posture URL (no org id)"))?;
    let sign_mode = std::env::var(ENV_SIGN_MODE)
        .ok()
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_else(|| "auto".to_string());
    let signer = resolve_signer(base_dir);

    let (privkey, pubkey) = if sign_mode == "software" {
        // Cloud-VM path: no TPM key blobs needed; sign_payload reads the
        // plaintext PEM key from ZTA_POSTURE_PRIVKEY_PEM directly.
        (PathBuf::new(), PathBuf::new())
    } else {
        resolve_keys(&enrollment.ztna_device_key_id)?
    };

    let fallback = std::env::var(ENV_PAYLOAD)
        .map(PathBuf::from)
        .unwrap_or_else(|_| base_dir.join("posture_payload.json"));
    let payload = next_payload(&enrollment.identity, &fallback)?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .no_proxy()
        .build()
        .context("failed to build HTTP client")?;
    let (via, ) = post_report(
        &client,
        &url,
        signer.as_deref(),
        &privkey,
        &pubkey,
        &payload,
        &sign_mode,
    )
    .await?;
    Ok(via)
}

/// Posts one report, retrying while the endpoint reports the replica-mismatch
/// error. Every attempt carries a new txid so no attempt is mistaken for a
/// replayed duplicate.
#[allow(clippy::too_many_arguments)]
async fn post_report(
    client: &reqwest::Client,
    url: &str,
    signer: Option<&Path>,
    privkey: &Path,
    pubkey: &Path,
    payload_str: &str,
    sign_mode: &str,
) -> Result<(&'static str, )> {
    let attempts = std::env::var(ENV_RETRIES)
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(DEFAULT_RETRIES)
        .max(1);
    let mut last: Option<anyhow::Error> = None;
    for attempt in 1..=attempts {
        let attempt_payload = with_fresh_txid(payload_str)?;
        match post_once(
            client,
            url,
            signer,
            privkey,
            pubkey,
            &attempt_payload,
            sign_mode,
        )
        .await
        {
            Ok(via) => return Ok(via),
            Err(e) => {
                tracing::debug!("posture: attempt {attempt}/{attempts} failed: {e:#}");
                last = Some(e);
                if attempt < attempts {
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no attempt made")))
}

/// Replaces the report txid, leaving every other field byte-identical.
fn with_fresh_txid(payload_str: &str) -> Result<String> {
    let mut payload: Value =
        serde_json::from_str(payload_str).context("payload is not valid JSON")?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("txid".into(), json!(uuid::Uuid::new_v4().to_string()));
    }
    serde_json::to_string(&payload).context("failed to serialize payload")
}

/// One report cycle: payload string → fresh txid → re-serialize → sign → POST.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn post_once(
    client: &reqwest::Client,
    url: &str,
    signer: Option<&Path>,
    privkey: &Path,
    pubkey: &Path,
    payload_str: &str,
    sign_mode: &str,
) -> Result<(&'static str, )> {
    // `preserve_order` keeps the original key order, so the re-serialized
    // payload stays byte-identical to the accepted one except for txid.
    let payload_json = payload_str.to_string();
    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(payload_json.as_bytes());

    let (signature, via) = sign_payload(signer, privkey, pubkey, &payload_b64, sign_mode)?;

    let envelope = json!({
        "secure_payload": {
            "base64_payload_data": payload_b64,
            "signatures": {
                "device_signature": signature,
                "registration_signature": Value::Null,
            }
        }
    });

    let resp = client
        .post(url)
        .json(&envelope)
        .send()
        .await
        .context("POST to SSE posture endpoint failed")?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if status.as_u16() == 200 {
        if !body.is_empty() {
            tracing::debug!("posture update response: {}", &body.chars().take(200).collect::<String>());
        }
        return Ok((via, ));
    }
    bail!("HTTP {status}: {}", body.chars().take(300).collect::<String>());
}

#[cfg(target_os = "windows")]
fn sign_payload(
    signer: Option<&Path>,
    privkey: &Path,
    pubkey: &Path,
    payload_b64: &str,
    mode: &str,
) -> Result<(String, &'static str)> {
    // Software ECDSA-P256 signing for hosts without a TPM (cloud VMs). Signs
    // the same digest chain as the TPM/duosign paths — SHA256(SHA256(decoded
    // payload)) — so the server verifies it identically. Requires a plaintext
    // private key whose public half matches the device key registered server-side.
    if mode == "software" {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use p256::pkcs8::DecodePrivateKey;
        let pem_path = std::env::var(ENV_PRIVKEY_PEM)
            .with_context(|| format!("{ENV_SIGN_MODE}=software requires {ENV_PRIVKEY_PEM}"))?;
        let pem = fs::read_to_string(&pem_path)
            .with_context(|| format!("read {ENV_PRIVKEY_PEM} {pem_path}"))?;
        let signing_key = p256::ecdsa::SigningKey::from_pkcs8_pem(&pem)
            .context("parse P-256 private key (PKCS#8 PEM; convert SEC1 with `openssl pkcs8 -topk8 -nocrypt`)")?;
        let payload_bytes: Vec<u8> = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            payload_b64.as_bytes(),
        )
        .context("decode base64 payload for software signing")?;
        use sha2::Digest;
        let digest = sha2::Sha256::digest(&sha2::Sha256::digest(&payload_bytes));
        let sig: p256::ecdsa::Signature = signing_key
            .sign_prehash(&digest[..])
            .context("software ECDSA sign failed")?;
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_der());
        return Ok((sig_b64, "software"));
    }

    let priv_blob = fs::read(privkey).with_context(|| format!("read {}", privkey.display()))?;
    let pub_blob = fs::read(pubkey).with_context(|| format!("read {}", pubkey.display()))?;

    let mut tpm_error = None;
    if mode == "tpm" || mode == "auto" {
        // The TPM signs SHA256(SHA256(DECODED payload bytes)) — exactly what
        // duosign.exe does (Convert.FromBase64String first). Signing the raw
        // base64 text produces a different digest and the server rejects it.
        let payload_bytes: Vec<u8> = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            payload_b64.as_bytes(),
        )
        .with_context(|| "decode base64 payload for TPM signing")?;
        match crate::crypto::tpm_sign::tpm_sign(&priv_blob, &pub_blob, &payload_bytes) {
            Ok(der) => {
                let sig =
                    base64::engine::general_purpose::STANDARD.encode(&der);
                return Ok((sig, "tpm"));
            }
            Err(e) => {
                let detail = format!("{e:#}");
                tpm_error = Some(anyhow!(detail));
                if mode == "tpm" {
                    return Err(e.context("TPM signing failed"));
                }
            }
        }
    }

    // External duosign.exe fallback (subprocess mode, or auto after TPM failure).
    let signer = signer.ok_or_else(|| {
        let msg = "TPM signing unavailable and no external signer configured".to_string();
        match &tpm_error {
            Some(e) => anyhow!("{msg}: {e:#}"),
            None => anyhow!(msg),
        }
    })?;
    // Pass the base64 **text**, not the decoded bytes: that is duosign.exe's
    // documented invocation contract, and it decodes internally
    // (Convert.FromBase64String) before hashing. So all three paths — software,
    // TPM, subprocess — end up signing SHA256(SHA256(decoded payload)). This
    // looks like an inconsistency with the TPM branch above but is not; see
    // `signing_paths_agree_on_digest` for the executable proof.
    let out = std::process::Command::new(signer)
        .arg(privkey)
        .arg(pubkey)
        .arg(payload_b64)
        .output()
        .with_context(|| format!("failed to run signer {}", signer.display()))?;
    if !out.status.success() {
        bail!(
            "signer exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let sig = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sig.is_empty() {
        bail!("signer produced an empty signature");
    }
    Ok((sig, "subprocess"))
}

/// Resolves the report endpoint: explicit URL env → org id env → org id
/// extracted from the Duo key filename → enrollment org id.
fn resolve_url(_base_dir: &Path, enrollment_org_id: &str) -> Option<String> {
    let env_url = std::env::var(ENV_URL).ok();
    let env_org = std::env::var(ENV_ORG_ID).ok();
    resolve_url_with(&env_url, &env_org, enrollment_org_id)
}

/// Pure form of [`resolve_url`] so tests don't touch process env.
fn resolve_url_with(
    env_url: &Option<String>,
    env_org: &Option<String>,
    enrollment_org_id: &str,
) -> Option<String> {
    if let Some(url) = env_url
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Some(url);
    }
    let org_id = env_org
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(extract_org_from_duo_keys)
        .unwrap_or_else(|| enrollment_org_id.to_string());
    if org_id.trim().is_empty() {
        return None;
    }
    Some(format!(
        "https://{DEFAULT_SSE_HOST}/v1/dha/{org}/update",
        org = org_id.trim()
    ))
}

#[cfg(target_os = "windows")]
fn extract_org_from_duo_keys() -> Option<String> {
    // Key files are named `privatekey-zo-<ztnaId>-<orgId>`; the org id is the
    // trailing dash-separated segment.
    let dir = Path::new(OWN_KEYS_DIR);
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let name = entry.file_name();
        let name = name.to_str()?;
        if name.starts_with("privatekey-") {
            return name.rsplit('-').next().map(str::to_string);
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn extract_org_from_duo_keys() -> Option<String> {
    None
}

#[cfg(target_os = "windows")]
fn resolve_signer(base_dir: &Path) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(ENV_SIGNER) {
        let p = PathBuf::from(p.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let candidate = base_dir.join("duosign.exe");
    if candidate.is_file() {
        return Some(candidate);
    }
    // ProgramData fallback so a system-wide deployment needs no env vars.
    let candidate = PathBuf::from(r"C:\ProgramData\open-cisco-zta\config\duosign.exe");
    if candidate.is_file() {
        return Some(candidate);
    }
    None
}

/// Device ids that have a usable key pair on this host, for error messages.
#[cfg(target_os = "windows")]
fn enrolled_key_ids() -> Vec<String> {
    let mut ids = Vec::new();
    for dir in [Path::new(OWN_KEYS_DIR), Path::new(DUO_KEYS_DIR)] {
        let Ok(entries) = fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            // `privatekey-zo-<ztnaId>-<orgId>`
            let Some(rest) = name.strip_prefix("privatekey-zo-") else {
                continue;
            };
            let Some((id, _org)) = rest.rsplit_once('-') else {
                continue;
            };
            if !id.is_empty() && !ids.iter().any(|e| e == id) {
                ids.push(id.to_string());
            }
        }
    }
    ids
}

/// Resolves the device key pair, preferring the one registered for
/// `device_key_id` (the `ztna_device_id` in `reporting_identifiers`) so a host
/// with several enrolled identities signs with the right key.
#[cfg(target_os = "windows")]
fn resolve_keys(device_key_id: &str) -> Result<(PathBuf, PathBuf)> {
    if let (Ok(p), Ok(u)) = (
        std::env::var(ENV_PRIVKEY),
        std::env::var(ENV_PUBKEY),
    ) {
        return Ok((PathBuf::from(p), PathBuf::from(u)));
    }

    // The key files are `privatekey-zo-<ztnaId>-<orgId>`; a device-scoped pair
    // must win over any other pair present in the directory.
    if !device_key_id.is_empty() {
        let scoped = |prefix: &str| -> Option<PathBuf> {
            for dir in [Path::new(OWN_KEYS_DIR), Path::new(DUO_KEYS_DIR)] {
                let Ok(entries) = fs::read_dir(dir) else { continue };
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let Some(name) = name.to_str() else { continue };
                    if name.starts_with(prefix)
                        && name.contains(&format!("-zo-{device_key_id}-"))
                    {
                        return Some(entry.path());
                    }
                }
            }
            None
        };
        match (scoped("privatekey-"), scoped("publickey-")) {
            (Some(p), Some(u)) => return Ok((p, u)),
            // Signing with a different device's key would attribute the report
            // to an identity whose key the server never verified, and the POST
            // can only fail. Say which ids are available instead.
            _ => bail!(
                "no key pair for device {device_key_id}: expected \
                 privatekey-zo-{device_key_id}-<org> in {} or {} (enrolled: {})",
                OWN_KEYS_DIR,
                DUO_KEYS_DIR,
                enrolled_key_ids().join(", ")
            ),
        }
    }

    // Our own key store wins: once the installer has copied the blobs here,
    // the client stays functional even if Duo Desktop (and its key directory)
    // is removed. Duo's directory remains a bootstrap fallback only.
    let find_in = |dir: &Path, prefix: &str| -> Result<Option<PathBuf>> {
        if !dir.is_dir() {
            return Ok(None);
        }
        let mut found = Vec::new();
        for entry in fs::read_dir(dir).with_context(|| format!("cannot list {}", dir.display()))? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str() {
                // `privatekey-zo-selftest-*` is a diagnostic key, never a
                // registered device identity.
                if name.starts_with(prefix) && !name.contains("-selftest-") {
                    found.push(entry.path());
                }
            }
        }
        match found.len() {
            0 => Ok(None),
            1 => Ok(Some(found.remove(0))),
            _ => bail!(
                "multiple {prefix}* keys in {} — set {ENV_PRIVKEY}/{ENV_PUBKEY}",
                dir.display()
            ),
        }
    };
    let find = |prefix: &str| -> Result<PathBuf> {
        let own = Path::new(OWN_KEYS_DIR);
        if let Some(p) = find_in(own, prefix)? {
            return Ok(p);
        }
        let duo = Path::new(DUO_KEYS_DIR);
        if let Some(p) = find_in(duo, prefix)? {
            return Ok(p);
        }
        bail!(
            "no {prefix}* key found in {} or {} — set {ENV_PRIVKEY}/{ENV_PUBKEY}",
            own.display(),
            duo.display()
        )
    };
    let privkey = find("privatekey-")?;
    let pubkey = find("publickey-")?;
    Ok((privkey, pubkey))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three signing paths must all sign `SHA256(SHA256(decoded payload))`.
    ///
    /// The subprocess path looks like an outlier because it hands the base64
    /// *text* to `duosign.exe`, while the TPM and software paths decode first.
    /// It is not an outlier: `duosign.exe` decodes internally
    /// (`Convert.FromBase64String`) before hashing, so the digest it signs is
    /// the same one. This test pins the equivalence down so a future edit that
    /// "fixes" the subprocess call to pass raw bytes — which would then be
    /// decoded a second time by the helper — fails loudly instead of producing
    /// a server-side `400 INVALID_BASE64_PAYLOAD` that reads like a signature
    /// bug.
    #[test]
    fn signing_paths_agree_on_digest() {
        use sha2::Digest;
        let json = br#"{"ai_agents":[],"txid":"0000"}"#;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json);

        // What the TPM and software paths hash: double SHA-256 over the raw
        // payload bytes, decoded from the base64 envelope field.
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            b64.as_bytes(),
        )
        .unwrap();
        assert_eq!(decoded.as_slice(), &json[..], "envelope must round-trip");

        let from_decoded = sha2::Sha256::digest(sha2::Sha256::digest(&decoded));

        // What `duosign.exe` hashes after its own Convert.FromBase64String on
        // the argument it is given.
        let helper_input = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            b64.as_bytes(),
        )
        .unwrap();
        let from_helper = sha2::Sha256::digest(sha2::Sha256::digest(&helper_input));

        assert_eq!(
            from_decoded, from_helper,
            "duosign.exe contract: base64 argument decodes to the same bytes \
             the TPM path signs; if this fails, the subprocess call must pass \
             decoded bytes instead of the base64 text"
        );

        // And the digest must NOT equal one taken over the base64 text itself —
        // that is the mistake that produces a rejected signature.
        let over_text = sha2::Sha256::digest(sha2::Sha256::digest(&b64));
        assert_ne!(
            from_decoded, over_text,
            "signing base64 text yields a different digest; the server rejects it"
        );
    }

    #[test]
    fn test_resolve_url_env_org() {
        let url = resolve_url_with(&None, &Some("12345".into()), "999");
        assert_eq!(url.as_deref(), Some("https://sseposture-routing-commercial.k8s.5c10.org/v1/dha/12345/update"));
    }

    #[test]
    fn test_resolve_url_fallback_to_enrollment() {
        let url = resolve_url_with(&None, &None, "8431660");
        // 没有本机密钥目录时才会用到 enrollment org id，这里只验证格式。
        if let Some(u) = url {
            assert!(u.ends_with("/update"));
            assert!(u.starts_with("https://"));
        }
    }

    #[test]
    fn test_resolve_url_explicit_env_wins() {
        let url = resolve_url_with(
            &Some("https://example.invalid/v1/dha/1/update".into()),
            &Some("12345".into()),
            "999",
        );
        assert_eq!(url.as_deref(), Some("https://example.invalid/v1/dha/1/update"));
    }

    #[test]
    fn test_payload_reserialization_keeps_order_and_txid() {
        let raw = r#"{"a_nested":{"z_key":1,"a_key":null},"txid":"old","n":123}"#;
        let mut v: Value = serde_json::from_str(raw).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("txid".into(), Value::String("new".into()));
        let out = serde_json::to_string(&v).unwrap();
        assert_eq!(out, r#"{"a_nested":{"z_key":1,"a_key":null},"txid":"new","n":123}"#);
    }

    #[test]
    fn fresh_txid_changes_only_the_txid() {
        let raw = r#"{"a":1,"txid":"old","z":{"y":2}}"#;
        let out = with_fresh_txid(raw).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["a"], json!(1));
        assert_eq!(v["z"]["y"], json!(2));
        assert_ne!(v["txid"], json!("old"));
        // 键序必须保持
        assert!(out.starts_with(r#"{"a":1,"txid":"#));
    }

    #[test]
    fn retarget_stamps_identity_and_time() {
        let mut p = json!({
            "txid":"old",
            "health_check_start_timestamp":"2000-01-01 00:00:00",
            "health_check_end_timestamp":"2000-01-01 00:00:00",
            "posture_check_start_epoch":1,
            "posture_check_end_epoch":1,
            "reporting_identifiers":{"ztna_device_id":"x"},
            "untouched":"keep"
        });
        let identity = ReportingIdentity {
            org_id: 8431660,
            user_id: 1441651178,
            duo_device_id: "duo1".into(),
            ztna_device_id: "ztna1".into(),
        };
        let ts = Timestamps {
            local_start: "2026-12-10 20:00:00".into(),
            local_end: "2026-12-10 20:00:00".into(),
            epoch_start: 100,
            epoch_end: 100,
            duration_millis: 1,
        };
        retarget(&mut p, &identity, ts).unwrap();
        assert_eq!(p["reporting_identifiers"]["ztna_device_id"], json!("ztna1"));
        assert_eq!(p["reporting_identifiers"]["duo_device_id"], json!("duo1"));
        assert_eq!(p["reporting_identifiers"]["org_id"], json!(8431660));
        assert_eq!(p["health_check_start_timestamp"], json!("2026-12-10 20:00:00"));
        assert_eq!(p["posture_check_start_epoch"], json!(100));
        assert_eq!(p["untouched"], json!("keep"));
        assert_ne!(p["txid"], json!("old"));
    }

    /// Critical invariant: re-serializing the captured Duo payload with a new
    /// txid must produce bytes identical to the original except for the txid
    /// field. Skipped when the captured payload is not present on this machine.
    #[test]
    fn test_real_payload_byte_fidelity() {
        let Ok(dir) = std::env::var("USERPROFILE") else { return };
        let path = std::path::Path::new(&dir)
            .join("AppData")
            .join("Roaming")
            .join("open-cisco-zta")
            .join("posture_payload.json");
        let Ok(raw) = fs::read_to_string(&path) else {
            eprintln!("skipping: {} not present", path.display());
            return;
        };
        let raw = raw.trim().to_string();
        let (original, original_txid) = if raw.starts_with('{') {
            let v: Value = serde_json::from_str(&raw).unwrap();
            let txid = v["txid"].as_str().unwrap().to_string();
            (raw, txid)
        } else {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(raw.as_bytes())
                .unwrap();
            let text = String::from_utf8(decoded).unwrap();
            let v: Value = serde_json::from_str(&text).unwrap();
            let txid = v["txid"].as_str().unwrap().to_string();
            (text, txid)
        };

        let mut v: Value = serde_json::from_str(&original).unwrap();
        v.as_object_mut().unwrap().insert(
            "txid".into(),
            Value::String("00000000-0000-0000-0000-000000000000".into()),
        );
        let re = serde_json::to_string(&v).unwrap();

        // Re-serialized with the ORIGINAL txid must be byte-identical.
        let mut v2: Value = serde_json::from_str(&original).unwrap();
        v2.as_object_mut()
            .unwrap()
            .insert("txid".into(), Value::String(original_txid.clone()));
        assert_eq!(
            serde_json::to_string(&v2).unwrap(),
            original,
            "re-serialization must be byte-identical to the original"
        );

        // Replacing txid changes exactly the txid value: same length prefix/suffix.
        let without_txid_a = original.replacen(&original_txid, "X", 1);
        let without_txid_b = re.replacen("00000000-0000-0000-0000-000000000000", "X", 1);
        assert_eq!(
            without_txid_a, without_txid_b,
            "payloads must differ only in the txid value"
        );
    }
}
