use anyhow::{Context, Result};
use open_cisco_zta::config::ConfigManager;
use open_cisco_zta::control::{ConfigSync, SyncResult};
use open_cisco_zta::crypto::inspect_certificate;
use open_cisco_zta::dataplane::router::RouteMatcher;
use std::fs;
use std::path::PathBuf;

pub(crate) async fn cmd_renewal_status(mgr: &ConfigManager) -> Result<()> {
    use open_cisco_zta::control::renewal;
    println!("=== Certificate renewal status (dry-run) ===");
    match renewal::check_renewal_status(mgr.base_dir()) {
        Ok(s) => {
            println!("  {}", s.summary());
            if s.in_window {
                println!(
                    "  [!] INSIDE renewal window. Generate a candidate with:\n\
                     \x20     open-cisco-zta -c {:?} acme-renew\n\
                     \x20     (writes client_cert_renewed.pem + client_key_renewed.pem;\n\
                     \x20      installing back into LocalMachine\\MY is manual — see docs/uninstall-identity-sop.md)",
                    mgr.base_dir()
                );
            } else {
                println!("  OK — no renewal needed yet.");
            }
            println!(
                "  Auto-renew: set {}=1 to have the daemon generate a candidate automatically.",
                renewal::AUTO_RENEW_ENV
            );
            Ok(())
        }
        Err(e) => {
            println!("  [!] Unable to determine expiry: {:#}", e);
            Err(e)
        }
    }
}

pub(crate) async fn cmd_status(mgr: &ConfigManager) -> Result<()> {
    println!("=== Open Cisco ZTNA Client Status ===");
    println!("Config Directory: {:?}", mgr.base_dir());
    println!("Client Version  : v{}", env!("CARGO_PKG_VERSION"));
    if let Some(latest) = open_cisco_zta::control::get_cached_update(mgr.base_dir()) {
        println!("Latest Version  : v{} (UPDATE AVAILABLE)", latest);
    } else {
        println!("Latest Version  : Up to date (or check pending)");
    }

    match mgr.load_enrollment() {
        Ok(enrollment) => {
            println!("\n[Enrollment Information]");
            println!("  Organization ID : {}", enrollment.org_id);
            println!("  User ID         : {}", enrollment.user_id);
            println!("  ZTNA Device ID  : {}", enrollment.ztna_device_id);
            println!("  Config Sync URL : {}", enrollment.config_sync_url);
            println!(
                "  Config ETag     : {}",
                enrollment.config_etag.as_deref().unwrap_or("(none)")
            );
            println!(
                "  Sync Interval   : {} min",
                enrollment.config_sync_interval.as_deref().unwrap_or("10")
            );
            println!(
                "  Client Alias    : {}",
                enrollment.client_cert_alias.as_deref().unwrap_or("(none)")
            );
            println!(
                "  OS Profile      : {}",
                enrollment.os_profile.as_deref().unwrap_or("auto")
            );
            let source = match enrollment.cert_source.as_deref() {
                Some("windows-store") => "Windows cert store (TPM / official client)",
                Some(other) => other,
                None => "local PEM (enrolled)",
            };
            println!("  Identity Source : {}", source);
        }
        Err(e) => {
            println!("\n[!] Enrollment info not found: {:?}", e);
        }
    }

    match mgr.load_ztna_config() {
        Ok(ztna_config) => {
            let matcher = RouteMatcher::from_resource_configs(&ztna_config.resource_configs);
            println!("\n[Routing Policies]");
            println!("  CIDR Include Subnets : {}", matcher.cidr_includes_count());
            println!("  FQDN Include Rules   : {}", matcher.fqdn_includes_count());
            println!("  FQDN Exclude Rules   : {}", matcher.fqdn_excludes.len());

            println!("\nSample Corporate CIDRs:");
            for net in matcher.cidr_includes.iter().take(5) {
                println!("    - {}", net);
            }
            if matcher.cidr_includes.len() > 5 {
                println!("    ... and {} more subnets", matcher.cidr_includes.len() - 5);
            }

            println!("\nSample Corporate FQDNs:");
            for fqdn in matcher.fqdn_includes.iter().take(5) {
                match fqdn {
                    open_cisco_zta::dataplane::router::DomainPattern::Exact(e) => {
                        println!("    - {}", e);
                    }
                    open_cisco_zta::dataplane::router::DomainPattern::Wildcard(w) => {
                        println!("    - *.{}", w);
                    }
                }
            }
            if matcher.fqdn_includes.len() > 5 {
                println!("    ... and {} more rules", matcher.fqdn_includes.len() - 5);
            }
        }
        Err(e) => {
            println!("\n[!] ZTNA Config not found: {:?}", e);
        }
    }

    let cert_path = mgr.cert_path();
    let store_identity = mgr
        .load_enrollment()
        .ok()
        .map(|e| e.cert_source.as_deref() == Some("windows-store"))
        .unwrap_or(false);
    println!("\n[Client Certificate]");
    if store_identity {
        // The identity lives in the Windows certificate store (TPM-protected,
        // non-exportable). No PEM file is expected in this mode — report the
        // actual store state instead of a misleading "file not found" warning.
        #[cfg(target_os = "windows")]
        {
            match open_cisco_zta::crypto::rustls_cng::verify_identity() {
                Ok((fp, detail)) => {
                    println!("  Source      : Windows certificate store (LocalMachine\\MY)");
                    println!("  Fingerprint : {}", fp);
                    println!("  Private Key : TPM/CNG, non-exportable - in-place signing OK");
                    println!("  CNG Signing : {}", detail);
                    println!("  TLS backend : rustls (Schannel bypassed)");
                    println!("  PEM files   : not used (identity supplied in place by CNG)");
                }
                Err(e) => println!("  [!] Windows-store identity unavailable: {:?}", e),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            println!("  [!] 'windows-store' identity requires Windows; no PEM certificate present");
        }
    } else if cert_path.exists() {
        println!("  Certificate Path: {:?}", cert_path);
        match inspect_certificate(&cert_path) {
            Ok(info) => {
                println!("  Subject   : {}", info.subject);
                println!("  Issuer    : {}", info.issuer);
                println!("  Valid From: {}", info.not_before);
                println!("  Valid To  : {}", info.not_after);
                println!("  SAN URIs  :");
                for san in &info.san_entries {
                    println!("    - {}", san);
                }
            }
            Err(e) => {
                println!("  [!] Failed to parse certificate: {:?}", e);
            }
        }
    } else {
        println!("  [!] Client certificate not found at {:?}", cert_path);
        println!("         (Run `open-cisco-zta enroll` to generate client credentials)");
    }

    let key_path = mgr.key_path();
    println!("\n[Client Private Key]");
    if store_identity {
        println!("  Managed by Windows CNG/TPM; no software PEM key is used in this mode.");
    } else if key_path.exists() {
        println!("  Key Path: {:?}", key_path);
    } else {
        println!("  [NOTE] Software PEM key not found at {:?}", key_path);
        println!("         (Run `open-cisco-zta enroll` to generate client credentials)");
    }

    println!("\n======================================");
    Ok(())
}

/// Run the ACME certificate issuance from persisted state (done_jwt.txt).
/// The DPoP signer is auto-matched against the done-jwt `dha_pub_key_hash`
/// (RFC 7638 thumbprint): CNG KSP container, dha_dpop_key.pem, or dpop_key.pem.
pub(crate) async fn cmd_posture_post(mgr: &ConfigManager, device_id: Option<&str>) -> Result<()> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;

    let dir = mgr.base_dir();
    // Device + org ids from the done-jwt (identifiers map), falling back to
    // enrollment.json so the command also works before ACME is attempted.
    let (auto_device, org_id, duo_device_id) = {
        let jwt = fs::read_to_string(dir.join("done_jwt.txt")).ok();
        if let Some(jwt) = jwt {
            let b64 = jwt.trim().trim_matches('"').split('.').nth(1).unwrap_or("");
            let v: serde_json::Value =
                serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default();
            let dev = v["ztna_device_id"].as_str().unwrap_or("").to_string();
            let org = v["identifiers"]["urn:cisco:sse:orgid"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let duo = v["duo_device_id"].as_str().unwrap_or("").to_string();
            (dev, org, duo)
        } else {
            let raw = fs::read_to_string(dir.join("enrollment.json"))
                .context("Neither done_jwt.txt nor enrollment.json found")?;
            let v: serde_json::Value = serde_json::from_str(&raw)?;
            (
                v["ztna_device_id"].as_str().unwrap_or("").to_string(),
                v["org_id"].as_str().unwrap_or("").to_string(),
                String::new(),
            )
        }
    };
    let device_id = device_id.map(|s| s.to_string()).filter(|s| !s.is_empty()).unwrap_or(auto_device);
    if org_id.is_empty() {
        anyhow::bail!("could not determine org id");
    }
    println!("Posture attestation: device {device_id} org {org_id}");
    let via = open_cisco_zta::dataplane::posture_report::run_once(
        dir,
        &org_id,
        Some(&device_id),
        Some(duo_device_id.as_str()).filter(|s| !s.is_empty()),
    )
    .await?;
    println!("  Accepted (200) via {via}");
    Ok(())
}

pub(crate) async fn cmd_sync(mgr: &ConfigManager) -> Result<()> {
    let syncer = ConfigSync::new(ConfigManager::with_dir(mgr.base_dir()));
    match syncer.sync_once().await {
        Ok(SyncResult::NotModified { etag, interval }) => {
            println!("ConfigSync: 304 Not Modified. ETag: {}, interval: {:?} min", etag, interval);
            Ok(())
        }
        Ok(SyncResult::Updated { etag, interval, new_config }) => {
            println!(
                "ConfigSync: 200 OK! Updated config with {} resource configs. ETag: {}, interval: {:?} min",
                new_config.resource_configs.len(),
                etag,
                interval
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("ConfigSync error: {:?}", e);
            Err(e)
        }
    }
}

pub(crate) async fn cmd_import_official(
    mgr: &ConfigManager,
    enrollment: Option<PathBuf>,
    config: Option<PathBuf>,
) -> Result<()> {
    println!("=== Import Official Cisco Secure Client Enrollment ===");
    println!("Config Directory: {:?}\n", mgr.base_dir());

    let outcome = open_cisco_zta::control::import_official::import(mgr, enrollment, config)?;

    println!("  Enrollment Source : {:?}", outcome.enrollment_source);
    if let Some(ref cp) = outcome.config_source {
        println!("  Config Source     : {:?} ({} resources)", cp, outcome.resource_count);
    } else {
        println!("  Config Source     : (none found; will fetch via ConfigSync)");
    }
    println!("  Organization ID   : {}", outcome.org_id);
    println!("  User ID           : {}", outcome.user_id);
    println!("  ZTNA Device ID    : {}", outcome.ztna_device_id);
    if let Some(ref fp) = outcome.cert_fingerprint {
        println!("  Cert Fingerprint  : {}", fp);
    }
    println!("  Identity Source   : Windows certificate store (TPM, Schannel)");

    println!("\n[OK] Imported. mTLS will use the official client's TPM-backed certificate.");
    println!("     No ACME enrollment is required. You can now run:");
    #[cfg(target_os = "windows")]
    println!("       open-cisco-zta.exe status | sync | run\n");
    #[cfg(not(target_os = "windows"))]
    println!("       open-cisco-zta status | sync | run\n");
    Ok(())
}

/// Probe the ZTNA token endpoint with an arbitrary OAuth2 grant over the device
/// mTLS identity.
///
/// Purpose: decide whether silent token renewal can bypass the `407` round-trip.
/// The production exchange uses `authorization_code`, which needs a browser to
/// produce the code. `client_credentials` would not. This command just prints
/// what the endpoint answers — it never stores or uses the returned token.
pub(crate) async fn cmd_token_grant(
    mgr: &ConfigManager,
    grant: &str,
    code: Option<&str>,
    host: Option<&str>,
    path: Option<&str>,
) -> Result<()> {
    use open_cisco_zta::dataplane::proxy_auth;

    let (default_host, default_path, callback) = proxy_auth::stored_token_endpoint();
    let host = host.unwrap_or(&default_host);
    let path = path.unwrap_or(&default_path);
    let enrollment = mgr
        .load_enrollment()
        .map(|e| e.ztna_device_id)
        .unwrap_or_default();
    let enrollment = if enrollment.is_empty() {
        "00000000-0000-0000-0000-000000000000".to_string()
    } else {
        enrollment
    };

    println!("=== Token grant probe (read-only) ===");
    println!("  Endpoint   : https://{}{}", host, path);
    println!("  Grant      : {}", grant);
    println!("  Enrollment : {}", enrollment);
    println!("  Transport  : mTLS via the Windows CNG (TPM) device identity");
    println!();

    if grant == "authorization_code" && code.is_none() {
        anyhow::bail!("--grant authorization_code needs --code <value>");
    }

    let (status, body) = proxy_auth::probe_grant(
        host,
        path,
        &enrollment,
        grant,
        code,
        code.map(|_| callback.as_str()),
    )
    .await?;

    println!("  HTTP status: {}", status);
    if status == 200 && body.contains("access_token") {
        // Never echo a live token: report field names only.
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(body.trim()) {
            if let Some(obj) = json.as_object() {
                let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
                keys.sort_unstable();
                println!("  Body fields: {}", keys.join(","));
            }
        }
        println!();
        println!("[+] The endpoint minted a token for this grant.");
        println!("    => browser-free renewal is possible; 407 need not be the trigger.");
    } else {
        // Error documents are short and the exact `error` code is the whole point
        // (unsupported_grant_type / invalid_grant / invalid_client / ...).
        println!("  Body       : {}", body.trim());
        println!();
        println!("[!] No access_token returned for this grant.");
        println!("    => this grant is not a usable browser-free renewal path.");
    }
    Ok(())
}
