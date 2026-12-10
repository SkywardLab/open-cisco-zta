//! Native construction of the Duo DHA `HealthCheckData` payload.
//!
//! The posture endpoint accepts any health payload signed with the device's
//! registered key, but the *device-online verdict* that gates every data-plane
//! CONNECT is driven by fresh, self-consistent content. Generating that content
//! locally — instead of re-posted bytes captured from somewhere else — is what
//! makes this client self-sufficient: no Duo Desktop, no official agent, no
//! frozen payload file to keep re-capturing.
//!
//! Every field is either
//! * collected from the OS by [`super::posture_inventory`],
//! * a protocol constant the official agent always sends (see the
//!   `communication_scheme` / `deployment_track` fields), or
//! * a null/empty placeholder for facts this client does not observe
//!   (browser integration, biometric enrolment, Wi-Fi fingerprint).
//!
//! Field order follows the official payload so a report is byte-comparable
//! against a captured one when debugging.

use serde_json::{json, Map, Value};

use super::posture_inventory::Inventory;

/// Identity the report is attributed to. All four values come from the
/// enrollment (`done_jwt` / `enrollment.json`), never from the payload itself.
#[derive(Debug, Clone, Default)]
pub struct ReportingIdentity {
    pub org_id: i64,
    pub user_id: i64,
    pub duo_device_id: String,
    pub ztna_device_id: String,
}

/// Wall-clock values stamped onto the report.
#[derive(Debug, Clone)]
pub struct Timestamps {
    /// `yyyy-MM-dd HH:mm:ss` in **local** time — what Duo's agent sends.
    pub local_start: String,
    pub local_end: String,
    pub epoch_start: u64,
    pub epoch_end: u64,
    pub duration_millis: u64,
}

/// Builds a complete `HealthCheckData` object from local facts.
///
/// `txid` is the report's identity: pass a fresh UUID per report, or reuse one
/// to answer a specific server trigger.
pub fn build(
    inventory: &Inventory,
    identity: &ReportingIdentity,
    ts: &Timestamps,
    txid: &str,
) -> Value {
    let inv = inventory.clone().normalize();

    let system_configuration = json!({
        "automatic_updates_enabled": inv.is_os_auto_update_enabled,
        "row_encryption_hidden": false,
        "row_firewall_hidden": false,
        "row_password_hidden": false,
        "row_updates_hidden": false,
        "updater_disabled_by_admin": false,
    });

    let user_configuration = json!({
        "auto_launch_enabled": true,
        "desktop_sessions_enabled": true,
        "diagnostic_log_enabled": false,
    });

    // Per-check durations are a diagnostic aid, not a compliance signal. The
    // aggregate is measured; individual entries stay 0 for checks this client
    // does not perform.
    let durations = json!({
        "ai_agents_total": 0,
        "amp_guid": 0,
        "biometrics_enrollment_status": 1,
        "ble_status": 0,
        "browser_info": 0,
        "caller_pid": 0,
        "caller_uid": 0,
        "compkey_decryption": 0,
        "compkey_encryption": 0,
        "computer_sid": 0,
        "cpu_id": 0,
        "crowdstrike_agent_id": 0,
        "dakey_decryption": 0,
        "desktop_session": 0,
        "device_id": 0,
        "device_name": 0,
        "domain_name": 0,
        "domain_sid": 0,
        "duoconnect": 0,
        "encryption": 0,
        "firewall": 0,
        "host_name": 0,
        "installed_net_runtimes": 0,
        "intune_id": 0,
        "is_mdm_device": 0,
        "is_os_auto_update_enabled": 0,
        "is_windows_server": 0,
        "lock_screen": 0,
        "machine_guid": 0,
        "management_agents_total": 0,
        "omadm_device_client_id": 0,
        "os_user_id": 0,
        "os_version": 0,
        "password": 0,
        "registration_user_keypair_creation": 0,
        "security_agents_total": 0,
        "sign_payload_as_computer": 0,
        "sign_payload_as_user": 0,
        "signature_validation": 0,
        "supports_auto_registration": 0,
        "supports_hardware_security": 0,
        "virtual_machine": 0,
        "wifi_fingerprint": 0,
        "windows_computer_system_product_id": 0,
    });

    let mut payload = Map::new();
    payload.insert("ai_agents".into(), Value::Null);
    payload.insert(
        "biometrics_enrollment_status".into(),
        json!("unsupported"),
    );
    payload.insert("ble_status".into(), json!("unsupported"));
    payload.insert("browser_label".into(), Value::Null);
    payload.insert("browser_process_name".into(), Value::Null);
    payload.insert("browser_version".into(), Value::Null);
    // IPC transport between the agent and the health checker; "rpc" is the
    // value the official agent always reports on Windows.
    payload.insert("communication_scheme".into(), json!("rpc"));
    payload.insert("compkey".into(), Value::Null);
    payload.insert("deployment_track".into(), json!("release"));
    payload.insert("device_id".into(), json!(inv.device_id));
    payload.insert("device_name".into(), json!(inv.host_name));
    payload.insert("domain_name".into(), json!(inv.host_name));
    payload.insert("dot_net_version".into(), json!(inv.dotnet_version));
    // Reported by the health-checking component; this client does not ship
    // Duo Desktop, so report the protocol-compatible value it would send.
    payload.insert("duo_client_version".into(), json!("7.23.0"));
    payload.insert(
        "duoconnect".into(),
        json!({"connected_hostnames": [], "feature_enabled": false}),
    );
    payload.insert(
        "health_check_end_timestamp".into(),
        json!(ts.local_end),
    );
    payload.insert(
        "health_check_length_millis".into(),
        json!(ts.duration_millis),
    );
    payload.insert(
        "health_check_start_timestamp".into(),
        json!(ts.local_start),
    );
    payload.insert("host_name".into(), json!(inv.host_name));
    payload.insert("http_origin".into(), Value::Null);
    payload.insert(
        "identifiers".into(),
        json!({
            "amp_guid": "",
            "computer_sid": inv.computer_sid,
            "cpu_id": inv.cpu_id,
            "crowdstrike_agent_id": Value::Null,
            "domain_sid": "",
            "entra": Value::Null,
            "found_intune_ids": Value::Null,
            "intune_id": Value::Null,
            "machine_guid": inv.machine_guid,
            "omadm_device_client_id": "",
            "os_user_id": inv.user_sid,
            "windows_computer_system_product_id": inv.product_id,
        }),
    );
    payload.insert(
        "individual_health_check_durations_millis".into(),
        durations,
    );
    payload.insert("installed_net_runtimes".into(), json!(inv.net_runtimes));    payload.insert(
        "is_encryption_enabled".into(),
        json!(inv.is_encryption_enabled),
    );
    payload.insert(
        "is_encryption_supported".into(),
        json!(inv.is_encryption_supported),
    );
    payload.insert(
        "is_firewall_enabled".into(),
        json!(inv.is_firewall_enabled),
    );
    payload.insert("is_health_check_retrying".into(), json!(false));
    payload.insert("is_mdm_device".into(), json!(inv.is_mdm_device));
    payload.insert(
        "is_os_auto_update_enabled".into(),
        json!(inv.is_os_auto_update_enabled),
    );
    payload.insert("is_password_set".into(), json!(inv.is_password_set));
    payload.insert(
        "is_screen_lock_enabled".into(),
        json!(inv.is_screen_lock_enabled),
    );
    payload.insert(
        "is_virtual_machine".into(),
        json!(inv.is_virtual_machine),
    );
    payload.insert("is_windows_server".into(), json!(inv.is_windows_server));
    payload.insert("linux_distro".into(), Value::Null);
    payload.insert("management_agents".into(), json!([]));
    payload.insert("mdm_id_collection_errors".into(), json!(""));
    payload.insert("os".into(), json!("Win32NT"));
    payload.insert("os_build".into(), Value::Null);
    payload.insert("os_edition".into(), json!(inv.os_edition));
    payload.insert("os_version".into(), json!(inv.os_version));
    payload.insert(
        "posture_check_end_epoch".into(),
        json!(ts.epoch_end),
    );
    payload.insert(
        "posture_check_start_epoch".into(),
        json!(ts.epoch_start),
    );
    payload.insert(
        "reporting_identifiers".into(),
        json!({
            "akey": Value::Null,
            "compkey": Value::Null,
            "dakey": Value::Null,
            "duo_device_id": identity.duo_device_id,
            "org_id": identity.org_id,
            "ukey": Value::Null,
            "user_id": identity.user_id,
            "ztna_device_id": identity.ztna_device_id,
        }),
    );
    payload.insert(
        "seconds_before_screen_lock".into(),
        json!(inv.seconds_before_screen_lock),
    );
    payload.insert(
        "security_agents".into(),
        Value::Array(
            inv.security_agents
                .iter()
                .map(|a| security_agent_json(a))
                .collect(),
        ),
    );
    payload.insert("supports_auto_registration".into(), json!(true));
    payload.insert(
        "supports_hardware_security".into(),
        json!(inv.supports_hardware_security),
    );
    payload.insert("supports_open_system_browser".into(), json!(true));
    payload.insert("system_configuration".into(), system_configuration);
    payload.insert("txid".into(), json!(txid));
    payload.insert("used_real_time_password_check".into(), json!(false));
    payload.insert("user_configuration".into(), user_configuration);
    payload.insert("wifi_fingerprint".into(), json!([]));
    payload.insert("wifi_fingerprint_age_seconds".into(), json!(0));
    payload.insert("wifi_fingerprint_includes_bssid".into(), json!(true));

    Value::Object(payload)
}

/// Duo's `security_agents` element shape.
fn security_agent_json(a: &super::posture_inventory::SecurityAgent) -> Value {
    let label = if a.display_name.to_lowercase().contains("defender") {
        "windows-defender".to_string()
    } else {
        a.display_name.to_lowercase().replace(' ', "-")
    };
    let mut definitions = Vec::new();
    if !a.signature_version.is_empty() {
        definitions.push(json!({
            "definition_name": "antivirus",
            "definition_version": a.signature_version,
        }));
        definitions.push(json!({
            "definition_name": "antispyware",
            "definition_version": a.signature_version,
        }));
    }
    json!({
        "definitions": definitions,
        "instance_guid": a.instance_guid,
        "is_active": a.is_active,
        "product_label": label,
        "version": a.version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::posture_inventory::{Inventory, SecurityAgent};

    fn sample() -> Inventory {
        Inventory {
            host_name: "HOST1".into(),
            device_id: "CPU123".into(),
            machine_guid: "11111111-2222-3333-4444-555555555555".into(),
            computer_sid: "S-1-5-21-1-2-3".into(),
            user_sid: "S-1-5-21-1-2-3-500".into(),
            product_id: "AAAAA-BBBBB".into(),
            os_version: "10.0.26100.9974".into(),
            os_edition: "Microsoft Windows 11 IoT 企业版 LTSC".into(),
            is_firewall_enabled: true,
            is_encryption_enabled: true,
            is_encryption_supported: true,
            is_password_set: true,
            supports_hardware_security: true,
            dotnet_version: "4.8.1".into(),
            security_agents: vec![SecurityAgent {
                display_name: "Windows Defender".into(),
                instance_guid: "D68DDC3A-831F-4fae-9E44-DA132C1ACF46".into(),
                version: "4.18.26100.4".into(),
                signature_version: "1.463.639.0".into(),
                is_active: true,
            }],
            ..Default::default()
        }
    }

    fn ts() -> Timestamps {
        Timestamps {
            local_start: "2026-12-10 20:00:00".into(),
            local_end: "2026-12-10 20:00:00".into(),
            epoch_start: 1796906400,
            epoch_end: 1796906400,
            duration_millis: 12,
        }
    }

    fn identity() -> ReportingIdentity {
        ReportingIdentity {
            org_id: 8431660,
            user_id: 1441651178,
            duo_device_id: "c14b1bea9e5e456491556049ddb7c036".into(),
            ztna_device_id: "1000000028d817dd".into(),
        }
    }

    #[test]
    fn builds_the_full_schema() {
        let v = build(&sample(), &identity(), &ts(), "tx-1");
        let obj = v.as_object().unwrap();
        // 官方 payload 是 55 个顶层字段，缺一个就说明 schema 漂移了。
        assert_eq!(obj.len(), 55, "top-level field count drifted");
        for key in [
            "txid",
            "reporting_identifiers",
            "identifiers",
            "security_agents",
            "health_check_start_timestamp",
            "posture_check_start_epoch",
        ] {
            assert!(obj.contains_key(key), "missing {key}");
        }
        assert_eq!(obj["txid"], json!("tx-1"));
        assert_eq!(obj["device_id"], json!("CPU123"));
    }

    #[test]
    fn cpu_id_mirrors_device_id_when_unset() {
        let v = build(&sample(), &identity(), &ts(), "t");
        assert_eq!(v["identifiers"]["cpu_id"], json!("CPU123"));
    }

    #[test]
    fn identity_is_embedded_verbatim() {
        let v = build(&sample(), &identity(), &ts(), "t");
        let ri = &v["reporting_identifiers"];
        assert_eq!(ri["org_id"], json!(8431660));
        assert_eq!(ri["duo_device_id"], json!("c14b1bea9e5e456491556049ddb7c036"));
        assert_eq!(ri["ztna_device_id"], json!("1000000028d817dd"));
    }

    #[test]
    fn timestamps_are_taken_as_given() {
        let v = build(&sample(), &identity(), &ts(), "t");
        assert_eq!(v["health_check_start_timestamp"], json!("2026-12-10 20:00:00"));
        assert_eq!(v["health_check_end_timestamp"], json!("2026-12-10 20:00:00"));
        assert_eq!(v["posture_check_start_epoch"], json!(1796906400));
    }

    #[test]
    fn defender_becomes_a_windows_defender_agent() {
        let v = build(&sample(), &identity(), &ts(), "t");
        let agents = v["security_agents"].as_array().unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0]["product_label"], json!("windows-defender"));
        assert_eq!(agents[0]["version"], json!("4.18.26100.4"));
        assert_eq!(agents[0]["definitions"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn key_order_matches_the_official_payload() {
        let v = build(&sample(), &identity(), &ts(), "t");
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        // 抽查几个锚点，确认没有被打乱成字母序。
        assert_eq!(keys[0], "ai_agents");
        assert_eq!(keys[1], "biometrics_enrollment_status");
        assert_eq!(*keys.last().unwrap(), "wifi_fingerprint_includes_bssid");
    }
}
