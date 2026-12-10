#![cfg(target_os = "macos")]

//! macOS Keychain identity storage.
//!
//! The upstream enrollment flow writes `client_key.pem` as a plain file (0600).
//! On macOS we additionally seal the certificate chain and private key into the
//! user Keychain as generic-password items, restricted to the current binary.
//! The TLS layer prefers the Keychain copy and falls back to the PEM files so a
//! failed/unlockable Keychain never breaks an already working enrollment.

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::path::PathBuf;
use std::process::Command;

const SERVICE: &str = "open-cisco-zta";
const CERT_KIND: &str = "client-cert";
const KEY_KIND: &str = "client-key";

/// `ZTA_MACOS_KEYCHAIN=0|false|off` disables Keychain integration.
pub fn enabled() -> bool {
    !matches!(
        std::env::var("ZTA_MACOS_KEYCHAIN")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "0" | "false" | "off"
    )
}

/// Multiple enrollments can be separated with `ZTA_MACOS_KEYCHAIN_LABEL`.
fn label() -> String {
    std::env::var("ZTA_MACOS_KEYCHAIN_LABEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "default".to_string())
}

fn account(label: &str, kind: &str) -> String {
    format!("{label}:{kind}")
}

fn trusted_app() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/bin/security"))
}

fn add_item(account_name: &str, pem: &str) -> Result<()> {
    // Base64 keeps the argv value from starting with '-' (PEM starts with
    // "-----BEGIN"), which the `security` option parser would reject.
    let encoded = STANDARD.encode(pem.as_bytes());
    let output = Command::new("security")
        .arg("add-generic-password")
        .args(["-U", "-s", SERVICE, "-a", account_name, "-w", encoded.as_str(), "-T"])
        .arg(trusted_app())
        .output()
        .context("Failed to run security add-generic-password")?;
    if !output.status.success() {
        anyhow::bail!(
            "security add-generic-password failed for {} (exit {:?})",
            account_name,
            output.status.code()
        );
    }
    Ok(())
}

fn find_item(account_name: &str) -> Result<Option<String>> {
    let output = Command::new("security")
        .arg("find-generic-password")
        .args(["-s", SERVICE, "-a", account_name, "-w"])
        .output()
        .context("Failed to run security find-generic-password")?;
    if !output.status.success() {
        return Ok(None);
    }
    let encoded = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if encoded.is_empty() {
        return Ok(None);
    }
    let pem = STANDARD
        .decode(encoded.as_bytes())
        .context("Keychain identity item is not valid base64")?;
    Ok(Some(String::from_utf8(pem).context("Keychain identity item is not UTF-8")?))
}

/// Store the issued identity in the user Keychain. Called after enrollment
/// writes the PEM files; failures are logged but do not fail enrollment.
pub fn store(cert_pem: &str, key_pem: &str) -> Result<()> {
    let label = label();
    add_item(&account(&label, CERT_KIND), cert_pem)?;
    add_item(&account(&label, KEY_KIND), key_pem)?;
    Ok(())
}

/// Load the Keychain identity as `(certificate_chain_pem, private_key_pem)`.
pub fn load() -> Result<Option<(String, String)>> {
    if !enabled() {
        return Ok(None);
    }
    let label = label();
    let Some(cert) = find_item(&account(&label, CERT_KIND))? else {
        return Ok(None);
    };
    let Some(key) = find_item(&account(&label, KEY_KIND))? else {
        return Ok(None);
    };
    Ok(Some((cert, key)))
}

/// Delete both Keychain items for the current label (used by uninstall/reset).
pub fn delete() -> Result<()> {
    let label = label();
    for kind in [CERT_KIND, KEY_KIND] {
        let item = account(&label, kind);
        let _ = Command::new("security")
            .arg("delete-generic-password")
            .args(["-s", SERVICE, "-a", item.as_str()])
            .output();
    }
    Ok(())
}
