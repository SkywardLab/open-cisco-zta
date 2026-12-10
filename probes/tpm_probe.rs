//! Manual probe: exercise `tpm_sign` against real TPM key blobs.
//!
//! Not part of the test suite — it needs a TPM and a pair of Duo key blobs, and
//! it is gated behind the `probes` feature in `Cargo.toml`. Run it with:
//!
//! ```text
//! cargo test --features probes,vendored-openssl --test tpm_probe -- --nocapture
//! ```
//!
//! Key locations, in priority order:
//!   1. `ZTA_TPM_KEY` / `ZTA_TPM_KEY_PUB`, if set (a single explicit pair).
//!   2. Every `privatekey-*` under `ZTA_DUO_KEY_DIR` (default
//!      `C:\ProgramData\Duo\Keys`), paired with the sibling `publickey-*`.
//!
//! With no Duo enrolment the directory still holds the self-test pair
//! (`*-selftest-000000`), which is enough to prove the TPM command chain works
//! end to end without touching production key material.
use open_cisco_zta::crypto::tpm_sign::tpm_sign;

const DEFAULT_KEY_DIR: &str = r"C:\ProgramData\Duo\Keys";

/// Pull the raw X and Y coordinates out of a TPM2B_PUBLIC ECC blob and verify
/// that `sig` is a valid ECDSA-P256 signature over `double_sha256(data)`.
///
/// Verified against the embedded public key rather than just checking the
/// signature length: a TPM that signs with the wrong template or the wrong
/// digest still yields a plausible-looking 70-72 byte DER blob.
fn verify_against_pub_blob(pub_blob: &[u8], data: &[u8], sig: &[u8]) -> Result<(), String> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::EncodedPoint;

    // TPM2B_PUBLIC for an ECC P-256 key, as Duo writes it:
    //   00 23             outer size (35 bytes follow)
    //   00 0b             TPM_ALG_SHA256 (nameAlg)
    //   00 04             TPM_ALG_... (type discriminator as Duo emits it)
    //   00 72             00 00 00 10 | 00 18 | 00 0b ... attributes/params
    //   00 03             curve NIST_P256
    //   00 10             kdf NULL
    //   00 20 <32 bytes>  unique.x
    //   00 20 <32 bytes>  unique.y
    // Rather than hard-code offsets, walk to the two `00 20` length prefixes
    // that introduce the coordinates; everything before them is parameters.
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
        return Err(format!(
            "could not locate two 32-byte coordinates in {} B pub blob",
            pub_blob.len()
        ));
    }
    let (x, y) = (corners[0], corners[1]);

    let point = EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
    let vk = VerifyingKey::from_encoded_point(&point)
        .map_err(|e| format!("bad public key point: {e}"))?;
    let signature = Signature::from_der(sig).map_err(|e| format!("bad DER sig: {e}"))?;

    // `tpm_sign` submits SHA256(SHA256(payload)) to TPM2_Sign with a NULL
    // scheme, and the TPM signs that digest as-is, so verify with the
    // prehash API — `verify()` would hash the message a second time.
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(Sha256::digest(data));

    vk.verify_prehash(&digest, &signature)
        .map_err(|e| format!("signature does not verify: {e}"))
}


/// Collect `(label, priv_path, pub_path)` triples to run against.
fn key_pairs() -> Vec<(String, String, String)> {
    // 1. Explicit override wins, so a specific device key can be pinned.
    if let (Ok(priv_path), Ok(pub_path)) = (
        std::env::var("ZTA_TPM_KEY"),
        std::env::var("ZTA_TPM_KEY_PUB"),
    ) {
        if !priv_path.is_empty() && !pub_path.is_empty() {
            return vec![("explicit (ZTA_TPM_KEY)".to_string(), priv_path, pub_path)];
        }
    }

    // 2. Otherwise scan the key directory for every enrolled pair.
    let dir = std::env::var("ZTA_DUO_KEY_DIR").unwrap_or_else(|_| DEFAULT_KEY_DIR.to_string());
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) => {
            println!("cannot read key dir {dir}: {e}");
            return out;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(suffix) = name.strip_prefix("privatekey-") else {
            continue;
        };
        let pub_path = std::path::Path::new(&dir).join(format!("publickey-{suffix}"));
        if !pub_path.exists() {
            continue;
        }
        let label = if suffix.contains("selftest") {
            format!("{suffix} (self-test)")
        } else {
            suffix.to_string()
        };
        out.push((
            label,
            entry.path().to_string_lossy().into_owned(),
            pub_path.to_string_lossy().into_owned(),
        ));
    }
    out.sort();
    out
}

#[test]
fn probe_tpm_sign() {
    let pairs = key_pairs();
    assert!(
        !pairs.is_empty(),
        "no privatekey-*/publickey-* pair found; set ZTA_TPM_KEY/ZTA_TPM_KEY_PUB \
         or ZTA_DUO_KEY_DIR"
    );

    let mut ok = 0usize;
    let mut failures = Vec::new();
    for (label, priv_path, pub_path) in &pairs {
        let (priv_blob, pub_blob) = match (
            std::fs::read(priv_path),
            std::fs::read(pub_path),
        ) {
            (Ok(p), Ok(q)) => (p, q),
            (a, b) => {
                failures.push(format!("{label}: unreadable ({:?} / {:?})", a.err(), b.err()));
                continue;
            }
        };
        println!(
            "--- {label}: priv {} B, pub {} B",
            priv_blob.len(),
            pub_blob.len()
        );
        match tpm_sign(&priv_blob, &pub_blob, b"probe-payload") {
            Ok(sig) => {
                // A P-256 DER signature is 70-72 bytes; anything else means the
                // TPM returned something structurally wrong.
                let plausible = (68..=72).contains(&sig.len());
                println!(
                    "    OK: {}-byte DER sig{}",
                    sig.len(),
                    if plausible { "" } else { " (UNEXPECTED LENGTH)" }
                );
                if !plausible {
                    failures.push(format!("{label}: signature length {}", sig.len()));
                    continue;
                }
                // Confirm the signature is actually valid under the embedded
                // public key, not merely well-formed.
                match verify_against_pub_blob(&pub_blob, b"probe-payload", &sig) {
                    Ok(()) => {
                        println!("    VERIFIED: signature validates against pub blob");
                        ok += 1;
                    }
                    Err(e) => {
                        println!("    INVALID: {e}");
                        failures.push(format!("{label}: {e}"));
                    }
                }
            }
            Err(e) => {
                println!("    FAIL: {e:#}");
                failures.push(format!("{label}: {e:#}"));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "{ok}/{} key pair(s) signed; failures:\n  {}",
        pairs.len(),
        failures.join("\n  ")
    );
}

/// Signing the same payload twice must yield two *different* signatures that
/// both verify: ECDSA uses a random nonce, so a repeated byte-identical
/// signature would mean the TPM is not actually producing fresh randomness.
#[test]
fn probe_tpm_sign_is_randomised_and_stable() {
    let pairs = key_pairs();
    assert!(
        !pairs.is_empty(),
        "no privatekey-*/publickey-* pair found; set ZTA_TPM_KEY/ZTA_TPM_KEY_PUB \
         or ZTA_DUO_KEY_DIR"
    );
    let (label, priv_path, pub_path) = &pairs[0];
    let priv_blob = std::fs::read(priv_path).unwrap();
    let pub_blob = std::fs::read(pub_path).unwrap();
    println!("--- {label}");

    let payload = b"probe-payload";
    let a = tpm_sign(&priv_blob, &pub_blob, payload).expect("first sign");
    let b = tpm_sign(&priv_blob, &pub_blob, payload).expect("second sign");
    assert_ne!(a, b, "two signatures over the same payload were identical");
    verify_against_pub_blob(&pub_blob, payload, &a).expect("first sig verifies");
    verify_against_pub_blob(&pub_blob, payload, &b).expect("second sig verifies");
    println!(
        "    two distinct signatures, both verified ({} / {} bytes)",
        a.len(),
        b.len()
    );

    // A signature must not verify against different content.
    let other = b"probe-payload-tampered";
    assert!(
        verify_against_pub_blob(&pub_blob, other, &a).is_err(),
        "signature verified against unrelated content"
    );
    println!("    signature correctly rejected for tampered payload");
}
