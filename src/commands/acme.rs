use anyhow::{Context, Result};
use open_cisco_zta::config::ConfigManager;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub(crate) async fn cmd_acme(mgr: &ConfigManager, reg_sig_key: &str) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;

    let dir = mgr.base_dir();
    let auth_jwt = fs::read_to_string(dir.join("done_jwt.txt"))
        .context("Missing done_jwt.txt: run `enroll` + `dha-init --pubkey ...` + injection first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let sso_jwt = fs::read_to_string(dir.join("sso_jwt.txt"))
        .context("Missing sso_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();

    let done_claims: serde_json::Value = {
        let b64 = auth_jwt.split('.').nth(1).unwrap_or("");
        serde_json::from_slice(&B64.decode(b64).context("invalid done-jwt payload")?)
            .context("invalid done-jwt claims")?
    };
    let device_id = done_claims["ztna_device_id"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();

    // DPoP signer selection: match dha_pub_key_hash (RFC 7638 jkt) against
    // the CNG container key first, then the persisted PEM keys.
    let target = done_claims["dha_pub_key_hash"].as_str().unwrap_or("").to_string();
    let dpop = if !target.is_empty() {
        let mut matched: Option<DpopSigner> = None;
        #[cfg(windows)]
        if let Ok(cng) = DpopSigner::from_cng(reg_sig_key) {
            if cng.jkt() == target {
                println!("  DPoP signer: CNG KSP key {:?} (jkt match)", reg_sig_key);
                matched = Some(cng);
            }
        }
        if matched.is_none() {
            for name in ["dha_dpop_key.pem", "dpop_key.pem"] {
                if let Ok(pem) = fs::read_to_string(dir.join(name)) {
                    if let Ok(s) = DpopSigner::from_pem(&pem) {
                        if s.jkt() == target {
                            println!("  DPoP signer: {} (jkt match)", name);
                            matched = Some(s);
                            break;
                        }
                    }
                }
            }
        }
        match matched {
            Some(s) => s,
            None => anyhow::bail!(
                "no DPoP key matches dha_pub_key_hash {target} — was enrollInit run with the right --pubkey?"
            ),
        }
    } else if let Ok(pem) = fs::read_to_string(dir.join("dha_dpop_key.pem")) {
        println!("  DPoP signer: dha_dpop_key.pem (no hash claim)");
        DpopSigner::from_pem(&pem)?
    } else {
        anyhow::bail!("no dha_pub_key_hash in done-jwt and no dha_dpop_key.pem")
    };

    // SAN map: done-jwt identifiers are authoritative.
    let mut san_map = std::collections::HashMap::new();
    if let Some(idents) = done_claims["identifiers"].as_object() {
        for (k, v) in idents {
            if let Some(s) = v.as_str() {
                san_map.insert(k.clone(), s.to_string());
            }
        }
    }
    if san_map.is_empty() {
        anyhow::bail!("done-jwt has no identifiers — cannot build ZtnaUriList SANs");
    }
    // ---- Experiment X4: SAN dhaid override at the ACME issuance entry ----
    // The dha-done path already honours ZTA_SAN_DHAID when it builds the
    // done-jwt. When replaying ACME against an existing done-jwt, honour it
    // here too so the identifier can be swapped without re-running DHA.
    if let Ok(v) = std::env::var("ZTA_SAN_DHAID") {
        println!("  SAN override: urn:cisco:sse:dhaid = {}", v);
        san_map.insert("urn:cisco:sse:dhaid".to_string(), v);
    }
    // ---- Experiment X5: whole SAN map override ----
    // `enroll` has always accepted ZTA_SAN_MAP_FILE; the standalone `acme`
    // replay did not, which made identifier experiments impossible to run
    // against an existing done-jwt. Mirror the same contract here so a full
    // map (including dropping keys) can be tried without re-running DHA.
    if let Ok(path) = std::env::var("ZTA_SAN_MAP_FILE") {
        let js = fs::read_to_string(&path)
            .with_context(|| format!("failed to read ZTA_SAN_MAP_FILE {path}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&js).with_context(|| format!("{path} is not valid JSON"))?;
        let obj = v
            .as_object()
            .with_context(|| format!("{path} must contain a JSON object"))?;
        san_map.clear();
        for (k, val) in obj {
            if let Some(sv) = val.as_str() {
                san_map.insert(k.clone(), sv.to_string());
            }
        }
        println!("  SAN map override from {} ({} entries)", path, san_map.len());
        if san_map.is_empty() {
            anyhow::bail!("ZTA_SAN_MAP_FILE {path} produced an empty SAN map");
        }
    }

    // ACME directory URL from the SSO JWT claims, or the production default.
    let sso_claims: serde_json::Value = {
        let b64 = sso_jwt.split('.').nth(1).unwrap_or("");
        serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default()
    };
    let acme_dir_url = sso_claims["acme_dir_url"]
        .as_str()
        .unwrap_or("https://prod.acme.sse.cisco.com/acme/acme/directory")
        .to_string();

    println!("  Device: {} | ACME dir: {}", device_id, acme_dir_url);

    // Enrollment GUID for x-zta-enrollment-id (DR JWT module_device_key).
    let dr_jwt = fs::read_to_string(dir.join("dr_jwt.txt"))
        .context("Missing dr_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let enrollment_id_guid: String = {
        let b64 = dr_jwt.split('.').nth(1).unwrap_or("");
        let v: serde_json::Value =
            serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default();
        v["module_device_key"]
            .as_str()
            .and_then(|s| s.split("::").next())
            .unwrap_or(&device_id)
            .to_string()
    };
    println!("  Enrollment ID: {}", enrollment_id_guid);

    // Which value goes into `x-zta-enrollment-id`. Historically this was the
    // numeric device id; the ACME server binds authorizations to the DR-JWT
    // `module_device_key` GUID, so make that selectable for experiments.
    let xzta_enrollment_id = match std::env::var("ZTA_ACME_ENROLLMENT_ID").as_deref() {
        Ok("guid") => {
            println!("  x-zta-enrollment-id: GUID {}", enrollment_id_guid);
            enrollment_id_guid.clone()
        }
        Ok("device") | Ok("") | Err(_) => device_id.clone(),
        Ok(other) => {
            println!("  x-zta-enrollment-id: literal {}", other);
            other.to_string()
        }
    };

    let svc = EnrollmentService::new();
    svc.issue_certificate(
        &acme_dir_url,
        &device_id,
        &xzta_enrollment_id,
        &san_map,
        &auth_jwt,
        &dpop,
        dir,
    )
    .await
    .context("ACME certificate issuance failed")?;
    Ok(())
}

/// RENEWAL: run the full ACME order flow for the OFFICIAL enrollment and
/// answer the ztna-c-renew (ztna-renew) challenge with a renewal JWT signed
/// by the official client certificate's CNG (TPM) key. The new certificate
/// chain is written next to the config dir for `run` mode consumption.
///
/// Auto-discovery (default): locate the newest time-valid ZTNA certificate in
/// LocalMachine\MY, read its CNG key container/provider via
/// CERT_KEY_PROV_INFO_PROP_ID, parse device id + SAN URIs from the leaf and
/// find the issuing intermediate in the local-machine stores. All steps can
/// be overridden via explicit arguments.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn cmd_acme_renew(
    mgr: &ConfigManager,
    device_id_filter: Option<&str>,
    enrollment_id_override: Option<&str>,
    key_container_override: Option<&str>,
    key_provider_override: Option<&str>,
    leaf_cert_override: Option<&Path>,
    intermediate_cert_override: Option<&Path>,
    output_dir_override: Option<&Path>,
) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
    use base64::Engine as _;

    let out_dir = output_dir_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| mgr.base_dir().to_path_buf());

    // --- Leaf certificate + device id -----------------------------------
    let (leaf_der, device_id, container, provider) = match leaf_cert_override {
        Some(p) => {
            let pem = fs::read_to_string(p)
                .with_context(|| format!("missing cert PEM {:?}", p))?;
            let b64_body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD
                .decode(b64_body.trim())
                .with_context(|| format!("bad base64 in {:?}", p))?;
            let x = openssl::x509::X509::from_der(&der)
                .context("failed to parse leaf PEM as X509")?;
            let device_id = x
                .subject_name()
                .entries()
                .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
                .and_then(|e| e.data().to_string().ok())
                .and_then(|cn| cn.strip_prefix("urn:cisco:sse:ztna:deviceid:").map(str::to_string))
                .context("leaf PEM has no urn:cisco:sse:ztna:deviceid CN")?;
            let container = key_container_override
                .context("--key-container is required together with --leaf-cert")?
                .to_string();
            let provider = key_provider_override
                .map(str::to_string)
                .unwrap_or_else(|| {
                    open_cisco_zta::crypto::cng_sign::MS_PLATFORM_CRYPTO_PROVIDER.to_string()
                });
            (der, device_id, container, provider)
        }
        None => {
            #[cfg(windows)]
            {
                let id = open_cisco_zta::crypto::schannel_identity::locate_ztna_cng_identity(
                    device_id_filter,
                )
                .context(
                    "No official ZTNA certificate with a CNG private key found in \
                     LocalMachine\\MY — pass --leaf-cert + --key-container manually",
                )?;
                println!("  [auto] leaf device id : {}", id.device_id);
                println!("  [auto] CNG container  : {}", id.key_container);
                println!("  [auto] CNG provider   : {}", id.key_provider);
                let provider = key_provider_override
                    .map(str::to_string)
                    .unwrap_or(id.key_provider);
                let container = key_container_override
                    .map(str::to_string)
                    .unwrap_or(id.key_container);
                (id.leaf_der, id.device_id, container, provider)
            }
            #[cfg(not(windows))]
            {
                let _ = (device_id_filter, key_container_override, key_provider_override);
                anyhow::bail!(
                    "acme-renew auto-discovery requires Windows; pass --leaf-cert \
                     + --key-container manually on this platform"
                )
            }
        }
    };

    // --- x5c chain (leaf first) ------------------------------------------
    let mut x5c = vec![B64.encode(&leaf_der)];
    let intermediate_der = match intermediate_cert_override {
        Some(p) => {
            let pem = fs::read_to_string(p)
                .with_context(|| format!("missing cert PEM {:?}", p))?;
            let b64_body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            STANDARD
                .decode(b64_body.trim())
                .with_context(|| format!("bad base64 in {:?}", p))?
        }
        None => {
            #[cfg(windows)]
            {
                open_cisco_zta::crypto::schannel_identity::find_issuer_der(&leaf_der)
                    .context("Intermediate certificate lookup failed")?
            }
            #[cfg(not(windows))]
            {
                anyhow::bail!("--intermediate-cert is required on non-Windows")
            }
        }
    };
    x5c.push(B64.encode(&intermediate_der));
    println!("  x5c chain: leaf ({} B DER) + intermediate ({} B DER)", leaf_der.len(), intermediate_der.len());

    // --- SAN map from the leaf's URI SANs ---------------------------------
    let leaf_x = openssl::x509::X509::from_der(&leaf_der).context("leaf DER parse")?;
    let mut san_map = HashMap::new();
    if let Some(sans) = leaf_x.subject_alt_names() {
        for name in sans {
            if let Some(uri) = name.uri() {
                if let Some((k, v)) = uri.rsplit_once(':') {
                    if k.starts_with("urn:") && !v.is_empty() {
                        san_map.insert(k.to_string(), v.to_string());
                    }
                }
            }
        }
    }
    if san_map.is_empty() {
        anyhow::bail!("leaf certificate has no urn:* SAN URIs — cannot build ZtnaUriList");
    }
    println!("  SAN map ({} entries): {:?}", san_map.len(), {
        let mut keys: Vec<&String> = san_map.keys().collect();
        keys.sort();
        keys
    });

    // --- DPoP signer over the TPM key -------------------------------------
    let dpop = DpopSigner::from_cng_prov(&container, &provider)
        .with_context(|| format!("CNG key {container:?} unavailable (provider {provider:?})"))?;
    println!("  DPoP signer: CNG container {container:?} (official cert key)");

    // --- Enrollment id + ACME directory ------------------------------------
    let enrollment_id = enrollment_id_override
        .map(|s| s.to_string())
        .or_else(|| {
            fs::read_to_string(mgr.base_dir().join("dr_jwt.txt"))
                .ok()
                .and_then(|t| acme_enrollment_id_from_dr_jwt(&t))
        })
        .unwrap_or_else(|| device_id.clone());

    let mut acme_dir_url = "https://prod.acme.sse.cisco.com/acme/acme/directory".to_string();
    if let Ok(sso_jwt) = fs::read_to_string(mgr.base_dir().join("sso_jwt.txt")) {
        let b64 = sso_jwt.trim().trim_matches('"').split('.').nth(1).unwrap_or("");
        if let Ok(claims) = serde_json::from_slice::<serde_json::Value>(
            &B64.decode(b64).unwrap_or_default(),
        ) {
            if let Some(u) = claims["acme_dir_url"].as_str() {
                acme_dir_url = u.to_string();
            }
        }
    }
    println!("  Device: {} | enrollment: {} | ACME dir: {}", device_id, enrollment_id, acme_dir_url);

    let svc = EnrollmentService::new();
    svc.issue_certificate_renewal(
        &acme_dir_url,
        &device_id,
        &enrollment_id,
        &san_map,
        &dpop,
        &container,
        &x5c,
        &out_dir,
    )
    .await
    .context("ACME renewal failed")?;
    println!("  Renewed pair written to {:?}", out_dir);
    Ok(())
}

/// Install `client_cert_renewed.pem` + `client_key_renewed.pem` into
/// `LocalMachine\MY` so the running data plane picks the renewed identity up.
pub(crate) async fn cmd_acme_install(
    mgr: &ConfigManager,
    cert: Option<&Path>,
    key: Option<&Path>,
    dry_run: bool,
) -> Result<()> {
    let dir = mgr.base_dir();
    let cert_path = cert
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join("client_cert_renewed.pem"));
    let key_path = key
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join("client_key_renewed.pem"));

    let info = open_cisco_zta::control::cert_install::inspect_renewed_pair(&cert_path, &key_path)
        .context("renewed pair failed validation")?;

    println!("  certificate : {}", cert_path.display());
    println!("  private key : {}", key_path.display());
    println!("  device id   : {}", info.device_id);
    println!("  thumbprint  : {}", info.thumbprint);
    println!("  valid for   : {} day(s)", info.days_remaining);

    if dry_run {
        println!("\n[=] Dry run: the pair is valid and would be installed into LocalMachine\\MY.");
        return Ok(());
    }

    let backup = open_cisco_zta::control::cert_install::backup_store_identities(dir)
        .context("failed to back up the current certificate-store identities")?;
    println!("  backup      : {}", backup.display());

    let thumbprint = open_cisco_zta::control::cert_install::install_renewed_pair(
        &cert_path, &key_path, dir,
    )
    .context("failed to install the renewed identity")?;

    println!("\n[+] Installed {} into LocalMachine\\MY", thumbprint);
    println!("    Roll back with: certutil -delstore My {}", thumbprint);
    println!("    The new identity is used the next time the tunnel is re-established");
    println!("    (a running `run` picks it up automatically; otherwise restart it).");
    Ok(())
}

/// Cisco's ACME server binds orders to the `module_device_key` GUID from the
/// DR JWT (`x-zta-enrollment-id`), while the certificate CN/SANs use the
/// numeric ztna device id. Passing the numeric id yields rejectedIdentifier.
pub(crate) fn acme_enrollment_id_from_dr_jwt(jwt: &str) -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;
    let b64 = jwt.trim().trim_matches('"').split('.').nth(1)?;
    let v: serde_json::Value = serde_json::from_slice(&B64.decode(b64).ok()?).ok()?;
    v["module_device_key"]
        .as_str()
        .and_then(|s| s.split("::").next())
        .map(|s| s.to_string())
}

pub(crate) async fn cmd_acme_create_key(
    container: &str,
    provider: &str,
    machine: bool,
    force: bool,
) -> Result<()> {
    use open_cisco_zta::crypto::cng_sign;

    cng_sign::create_p256_key_prov(container, provider, machine, force)
        .context("failed to create persisted ACME account key")?;

    println!("[+] Created persisted ECDSA P-256 ACME account key");
    println!("    container : {}", container);
    println!("    provider  : {}", provider);
    println!("    scope     : {}", if machine { "machine (LM)" } else { "user" });

    // Export the public coordinates so the operator can confirm the key is
    // readable and stable across runs (the JWS `jwk` header uses these).
    match cng_sign::export_pubkey_coords_prov(container, provider) {
        Ok((x, y)) => println!(
            "    public x  : {}...\n    public y  : {}...",
            hex_prefix(&x, 8),
            hex_prefix(&y, 8)
        ),
        Err(e) => eprintln!("WARN: could not export public coords: {e:#}"),
    }

    println!("\nUse it as the ACME account key with:");
    println!("    $env:ZTA_ACME_ACCOUNT_CNG=\"{}\"", container);
    println!("    $env:ZTA_ACME_ACCOUNT_CNG_PROVIDER=\"{}\"", provider);
    println!("    open-cisco-zta -c <config-dir> enroll --os-profile windows");
    println!("\nNote: this does not bypass Cisco's server-side issuance policy; a device");
    println!("that never completed official enrollment may still be rejected.");
    Ok(())
}

fn hex_prefix(bytes: &[u8], n: usize) -> String {
    bytes
        .iter()
        .take(n)
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join("")
}
