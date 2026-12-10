#[cfg(target_os = "windows")]
use anyhow::Context;
use anyhow::Result;
#[cfg(target_os = "windows")]
use std::fs;
use std::path::PathBuf;

#[cfg(target_os = "windows")]
pub(crate) async fn cmd_tpm_create_key(
    out_dir: PathBuf,
    suffix: Option<String>,
    force: bool,
    sign_test: bool,
) -> Result<()> {
    use open_cisco_zta::crypto::tpm_sign;

    let suffix = suffix.unwrap_or_else(|| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        secs.to_string()
    });
    let priv_path = out_dir.join(format!("privatekey-{}", suffix));
    let pub_path = out_dir.join(format!("publickey-{}", suffix));
    if !force && (priv_path.exists() || pub_path.exists()) {
        anyhow::bail!(
            "Refusing to overwrite {} / {} (pass --force)",
            priv_path.display(),
            pub_path.display()
        );
    }

    let (priv_blob, pub_blob) =
        tpm_sign::create_signing_key().context("failed to create TPM signing key")?;

    fs::create_dir_all(&out_dir)
        .with_context(|| format!("failed to create {}", out_dir.display()))?;
    fs::write(&priv_path, &priv_blob)
        .with_context(|| format!("failed to write {}", priv_path.display()))?;
    fs::write(&pub_path, &pub_blob)
        .with_context(|| format!("failed to write {}", pub_path.display()))?;

    println!("[+] Created TPM-resident ECDSA P-256 key under the Duo storage primary");
    println!(
        "    private: {} ({} bytes, TPM2B_PRIVATE)",
        priv_path.display(),
        priv_blob.len()
    );
    println!(
        "    public : {} ({} bytes, TPMT_PUBLIC)",
        pub_path.display(),
        pub_blob.len()
    );

    if sign_test {
        let sig = tpm_sign::tpm_sign(&priv_blob, &pub_blob, b"open-cisco-zta tpm self-test")
            .context("TPM self-test signing failed")?;
        println!("[+] Self-test signature OK ({} bytes DER)", sig.len());
    }

    println!("    Note: DHA-accepted; Cisco ACME still decides separately whether to issue a");
    println!("    certificate, and a device that never enrolled officially is normally rejected.");
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub(crate) async fn cmd_tpm_create_key(
    _out_dir: PathBuf,
    _suffix: Option<String>,
    _force: bool,
    _sign_test: bool,
) -> Result<()> {
    anyhow::bail!("creating a TPM-resident key is only available on Windows")
}
