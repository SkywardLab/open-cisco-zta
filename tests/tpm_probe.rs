//! Temporary diagnostic: reproduce the posture-signing TPM failure against the
//! real Duo key blobs (new d817dd rewritten 2026-12-06 12:00 vs older e514fa).
use open_cisco_zta::crypto::tpm_sign::tpm_sign;

const KEYS: &[(&str, &str, &str)] = &[
    (
        "d817dd (current, rewritten 12:00)",
        r"C:\ProgramData\Duo\Keys\privatekey-zo-1000000028d817dd-8431660",
        r"C:\ProgramData\Duo\Keys\publickey-zo-1000000028d817dd-8431660",
    ),
    (
        "e514fa (older, 12-05)",
        r"C:\ProgramData\Duo\Keys\privatekey-zo-1000000028e514fa-8431660",
        r"C:\ProgramData\Duo\Keys\publickey-zo-1000000028e514fa-8431660",
    ),
];

#[test]
fn probe_tpm_sign_real_blobs() {
    for (label, priv_path, pub_path) in KEYS {
        let priv_blob = std::fs::read(priv_path).expect("read priv");
        let pub_blob = std::fs::read(pub_path).expect("read pub");
        println!("--- {label}: priv {} B, pub {} B", priv_blob.len(), pub_blob.len());
        match tpm_sign(&priv_blob, &pub_blob, b"probe-payload") {
            Ok(sig) => println!("    OK: {}-byte DER sig", sig.len()),
            Err(e) => println!("    FAIL: {e:#}"),
        }
    }
}
