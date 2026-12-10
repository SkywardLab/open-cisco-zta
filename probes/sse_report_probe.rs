//! Manual probe: build and sign an SSE posture report, optionally delivering it.
//!
//! Not part of the test suite — it needs real posture state and, to deliver,
//! network access to the Cisco SSE endpoint. Gated behind the `probes` feature.
//!
//! Two modes:
//!
//! * **Local (default).** Assemble the report, sign it with the TPM, and check
//!   the signature against the embedded public key. No network traffic. This is
//!   what `cargo test --features probes --test sse_report_probe` does.
//! * **Delivery.** Set `ZTA_PROBE_DELIVER=1` *and* `ZTA_PROBE_URL`, plus
//!   `ZTA_PROBE_TXID` (otherwise the txid is synthesised). This POSTs to a live
//!   endpoint, which mutates server-side posture state, so it is opt-in.
//!
//! ```text
//! ZTA_PROBE_DELIVER=1 ZTA_PROBE_URL=<reportUrl> ZTA_PROBE_TXID=<txid> \
//!   cargo test --features probes,vendored-openssl --test sse_report_probe -- --nocapture
//! ```
use open_cisco_zta::crypto::tpm_sign::tpm_sign;

const DEFAULT_KEY_DIR: &str = r"C:\ProgramData\Duo\Keys";
const PAYLOAD_ENV: &str = "ZTA_POSTURE_PAYLOAD";

/// Locate `(private_blob, public_blob)` for the first enrolled key pair.
fn load_key_pair() -> (Vec<u8>, Vec<u8>) {
    if let (Ok(priv_path), Ok(pub_path)) = (
        std::env::var("ZTA_TPM_KEY"),
        std::env::var("ZTA_TPM_KEY_PUB"),
    ) {
        if !priv_path.is_empty() && !pub_path.is_empty() {
            return (
                std::fs::read(&priv_path).expect("read ZTA_TPM_KEY"),
                std::fs::read(&pub_path).expect("read ZTA_TPM_KEY_PUB"),
            );
        }
    }
    let dir = std::env::var("ZTA_DUO_KEY_DIR").unwrap_or_else(|_| DEFAULT_KEY_DIR.to_string());
    let mut privs: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read key dir {dir}: {e}"))
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("privatekey-"))
        .collect();
    privs.sort_by_key(|e| e.file_name());
    let entry = privs.first().expect("no privatekey-* under key dir");
    let suffix = entry
        .file_name()
        .to_string_lossy()
        .trim_start_matches("privatekey-")
        .to_string();
    let pub_path = std::path::Path::new(&dir).join(format!("publickey-{suffix}"));
    (std::fs::read(entry.path()).unwrap(), std::fs::read(&pub_path).unwrap())
}

/// Verify a DER ECDSA signature over `SHA256(SHA256(data))` using the public key
/// embedded in a TPM2B_PUBLIC blob.
fn verify_against_pub_blob(pub_blob: &[u8], data: &[u8], sig: &[u8]) -> Result<(), String> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::EncodedPoint;

    let mut corners: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    while i + 2 + 32 <= pub_blob.len() {
        if pub_blob[i] == 0x00 && pub_blob[i + 1] == 0x20 {
            corners.push(&pub_blob[i + 2..i + 2 + 32]);
            i += 2 + 32;
        } else {
            i += 1;
        }
    }
    if corners.len() < 2 {
        return Err(format!("no coordinates in {} B pub blob", pub_blob.len()));
    }
    let point =
        EncodedPoint::from_affine_coordinates(corners[0].into(), corners[1].into(), false);
    let vk = VerifyingKey::from_encoded_point(&point)
        .map_err(|e| format!("bad public key point: {e}"))?;
    let signature = Signature::from_der(sig).map_err(|e| format!("bad DER sig: {e}"))?;

    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(Sha256::digest(data));
    vk.verify_prehash(&digest, &signature)
        .map_err(|e| format!("signature does not verify: {e}"))
}

/// Resolve the posture payload path: `ZTA_POSTURE_PAYLOAD` wins, else the
/// client's own harvested copy.
fn payload_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var(PAYLOAD_ENV) {
        if !p.is_empty() {
            return std::path::PathBuf::from(p);
        }
    }
    let appdata = std::env::var("APPDATA").unwrap_or_else(|_| r"C:\Users\Public".to_string());
    std::path::PathBuf::from(appdata)
        .join("open-cisco-zta")
        .join("posture_payload.json")
}

/// Assemble `{secure_payload:{base64_payload_data, signatures}}` for `body`.
fn build_wire(pub_blob_needed: (Vec<u8>, Vec<u8>), body: &[u8]) -> (serde_json::Value, Vec<u8>) {
    let (priv_blob, pub_blob) = pub_blob_needed;
    let sig = tpm_sign(&priv_blob, &pub_blob, body).expect("tpm sign");
    let engine = base64::engine::general_purpose::STANDARD;
    let wire = serde_json::json!({
        "secure_payload": {
            "base64_payload_data": base64::Engine::encode(&engine, body),
            "signatures": {
                "device_signature": base64::Engine::encode(&engine, &sig),
                "registration_signature": serde_json::Value::Null
            }
        }
    });
    (wire, sig)
}

#[test]
fn probe_sse_report() {
    let (priv_blob, pub_blob) = load_key_pair();
    let path = payload_path();
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read posture payload {}: {e}", path.display()));
    let mut payload: serde_json::Value =
        serde_json::from_str(&raw).expect("posture payload is not valid JSON");

    // The txid is the report's identity. Synthesise one when not supplied so the
    // local mode needs no captured trigger.
    let txid = std::env::var("ZTA_PROBE_TXID")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let obj = payload.as_object_mut().expect("payload is not an object");
    obj.insert("txid".into(), txid.as_str().into());
    // Preserve whatever reporting_identifiers the harvested payload already
    // carries; only synthesise the block when it is absent.
    if !obj.contains_key("reporting_identifiers") {
        println!("payload had no reporting_identifiers; leaving it out rather than inventing one");
    }
    let body = serde_json::to_vec(&payload).expect("serialise payload");

    println!("payload : {}", path.display());
    println!("txid    : {txid}");
    println!("body    : {} bytes", body.len());

    // Sign, then verify locally. This part is always exercised.
    let (wire, sig) = build_wire((priv_blob, pub_blob.clone()), &body);
    println!("signature: {} bytes DER", sig.len());
    verify_against_pub_blob(&pub_blob, &body, &sig)
        .expect("signature does not validate against the embedded public key");
    println!("VERIFIED: signature validates against pub blob");

    // Delivery is opt-in: it mutates server-side posture state.
    if std::env::var("ZTA_PROBE_DELIVER").as_deref() != Ok("1") {
        println!("local mode only; set ZTA_PROBE_DELIVER=1 and ZTA_PROBE_URL to POST");
        return;
    }
    let url = std::env::var("ZTA_PROBE_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .expect("ZTA_PROBE_DELIVER=1 requires ZTA_PROBE_URL");

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let status = rt.block_on(async {
        let client = reqwest::Client::new();
        let resp = client
            .post(&url)
            .json(&wire)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .expect("post");
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        println!("POST {url} -> {st}");
        println!("body: {text}");
        st
    });
    assert!(status.is_success(), "server rejected: {status}");
}
