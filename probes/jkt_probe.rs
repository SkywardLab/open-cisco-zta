//! Manual probe: check that the persisted enrollment keypairs match the
//! key hashes recorded in the init JWT.
//!
//! `dha-register` fails with `INVALID_BASE64_PAYLOAD: Payload does not match
//! signature` when the key that signs the payload is not the one the server
//! bound to the enrollment. The server identifies keys by RFC 7638 thumbprint
//! (`jkt`), so comparing the local `jkt()` values against the `*_pub_key_hash`
//! claims says directly whether the right key is being used.
//!
//! Gated behind the `probes` feature:
//!   cargo test --features probes,vendored-openssl --test jkt_probe -- --nocapture
use open_cisco_zta::crypto::dpop::DpopSigner;

/// Read `init_jwt.txt` and return the two key-hash claims plus a few others.
fn init_jwt_claims(dir: &std::path::Path) -> Option<serde_json::Value> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    let jwt = std::fs::read_to_string(dir.join("init_jwt.txt")).ok()?;
    let jwt = jwt.trim().trim_matches('"');
    let payload = jwt.split('.').nth(1)?;
    let raw = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&raw).ok()
}

#[test]
fn probe_key_hashes_match_init_jwt() {
    let dir = std::env::var("ZTA_CONFIG_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            let appdata = std::env::var("APPDATA").unwrap_or_else(|_| r"C:\Users\Public".to_string());
            std::path::PathBuf::from(appdata).join("open-cisco-zta")
        });
    println!("config dir: {}", dir.display());

    let claims = init_jwt_claims(&dir).expect("cannot read/parse init_jwt.txt");
    let enroll_hash = claims["enroll_pub_key_hash"].as_str().unwrap_or("");
    let dha_hash = claims["dha_pub_key_hash"].as_str().unwrap_or("");
    println!("init jwt enroll_pub_key_hash: {enroll_hash}");
    println!("init jwt dha_pub_key_hash   : {dha_hash}");
    println!(
        "init jwt duo_enrollment_token: {}",
        claims["duo_enrollment_token"].as_str().unwrap_or("<none>")
    );

    let mut problems = Vec::new();
    for (file, want, label) in [
        ("dpop_key.pem", enroll_hash, "enroll"),
        ("dha_dpop_key.pem", dha_hash, "dha"),
    ] {
        let pem = std::fs::read_to_string(dir.join(file))
            .unwrap_or_else(|e| panic!("cannot read {file}: {e}"));
        let signer = DpopSigner::from_pem(&pem).unwrap_or_else(|e| panic!("bad {file}: {e}"));
        let got = signer.jkt();
        let ok = !want.is_empty() && got == want;
        println!(
            "{file:18} jkt {got} {} ({label})",
            if ok {
                "MATCHES"
            } else if want.is_empty() {
                "no claim to compare"
            } else {
                "DOES NOT MATCH"
            }
        );
        if !want.is_empty() && !ok {
            problems.push(format!("{file}: jkt {got} != {label}_pub_key_hash {want}"));
        }
    }

    assert!(
        problems.is_empty(),
        "key/hash mismatch:\n  {}",
        problems.join("\n  ")
    );
}
