use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum, Default)]
#[serde(rename_all = "lowercase")]
pub enum OsProfile {
    #[default]
    Auto,
    Linux,
    Windows,
    Macos,
}

impl std::fmt::Display for OsProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OsProfile::Auto => write!(f, "auto"),
            OsProfile::Linux => write!(f, "linux"),
            OsProfile::Windows => write!(f, "windows"),
            OsProfile::Macos => write!(f, "macos"),
        }
    }
}

impl std::str::FromStr for OsProfile {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "auto" => Ok(OsProfile::Auto),
            "linux" => Ok(OsProfile::Linux),
            "windows" | "win" => Ok(OsProfile::Windows),
            "macos" | "mac" => Ok(OsProfile::Macos),
            other => anyhow::bail!(
                "Unknown OS profile: '{}'. Supported: auto, linux, windows, macos",
                other
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcidexPayload {
    pub status: OriginStatus,
    pub acidex: AcidexDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginStatus {
    #[serde(rename = "originTypeName")]
    pub origin_type_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcidexDetail {
    pub client: ClientDetail,
    pub os: OsDetail,
    pub system: SystemDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientDetail {
    pub name: String,
    pub version: String,
    pub platform: String,
    pub global_udid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsDetail {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemDetail {
    pub hostname: String,
    pub hardware_vendor: String,
    pub hardware_model: String,
    pub hardware_serial: String,
    pub udid: String,
}

fn read_sys_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn detect_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        if !h.is_empty() {
            return h;
        }
    }
    if let Ok(h) = std::env::var("COMPUTERNAME") {
        if !h.is_empty() {
            return h;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(h) = read_sys_file("/etc/hostname") {
            return h;
        }
    }
    "ZTA-Client".to_string()
}

fn detect_or_create_machine_id() -> String {
    let config_dir = crate::config::ConfigManager::default_dir();
    let machine_file = config_dir.join("machine_id");

    if let Ok(id) = std::fs::read_to_string(&machine_file) {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(uuid) = read_sys_file("/sys/class/dmi/id/product_uuid") {
            return uuid;
        }
        if let Some(id) = read_sys_file("/etc/machine-id") {
            return id;
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(uuid) = detect_macos_info().uuid {
            return uuid;
        }
    }

    let new_id = uuid::Uuid::new_v4().to_string();
    let _ = std::fs::create_dir_all(&config_dir);
    let _ = std::fs::write(&machine_file, &new_id);
    new_id
}

fn detect_os_info() -> (String, String) {
    if let Ok(content) = std::fs::read_to_string("/etc/os-release") {
        let mut name = None;
        let mut version = None;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("NAME=") {
                name = Some(rest.trim_matches('"').to_string());
            } else if let Some(rest) = line.strip_prefix("VERSION=") {
                version = Some(rest.trim_matches('"').to_string());
            }
        }
        if let (Some(n), Some(v)) = (name, version) {
            return (n, v);
        }
    }
    ("Linux".to_string(), "Generic".to_string())
}

/// Hardware and OS facts reported by the macOS posture profile.
struct MacosInfo {
    version: String,
    model: String,
    serial: String,
    uuid: Option<String>,
}

#[cfg(target_os = "macos")]
fn detect_macos_info() -> MacosInfo {
    fn command_output(program: &str, args: &[&str]) -> Option<String> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        (!text.is_empty()).then_some(text)
    }

    fn ioreg_value(text: &str, key: &str) -> Option<String> {
        text.lines()
            .find(|line| line.contains(key))
            .and_then(|line| line.split('=').nth(1))
            .map(|value| value.trim().trim_matches('"').to_string())
            .filter(|value| !value.is_empty())
    }

    let version =
        command_output("sw_vers", &["-productVersion"]).unwrap_or_else(|| "14.0".to_string());
    let model = command_output("sysctl", &["-n", "hw.model"]).unwrap_or_else(|| "Mac".to_string());
    let ioreg =
        command_output("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]).unwrap_or_default();
    let serial =
        ioreg_value(&ioreg, "IOPlatformSerialNumber").unwrap_or_else(|| "0123456789".to_string());
    let uuid = ioreg_value(&ioreg, "IOPlatformUUID");

    MacosInfo {
        version,
        model,
        serial,
        uuid,
    }
}

#[cfg(not(target_os = "macos"))]
fn detect_macos_info() -> MacosInfo {
    MacosInfo {
        version: "14.0".to_string(),
        model: "Mac".to_string(),
        serial: "0123456789".to_string(),
        uuid: None,
    }
}

fn macos_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    }
}

impl AcidexPayload {
    pub fn with_profile(profile: OsProfile) -> Self {
        let effective_profile = match profile {
            OsProfile::Auto => {
                #[cfg(target_os = "windows")]
                {
                    OsProfile::Windows
                }
                #[cfg(target_os = "macos")]
                {
                    OsProfile::Macos
                }
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                {
                    OsProfile::Linux
                }
            }
            p => p,
        };

        let hostname = detect_hostname();
        let udid = detect_or_create_machine_id();
        let global_udid = udid.replace('-', "").to_uppercase();

        match effective_profile {
            OsProfile::Linux => {
                let (os_name, os_version) = if cfg!(target_os = "linux") {
                    detect_os_info()
                } else {
                    ("Ubuntu 22.04.4 LTS".to_string(), "22.04".to_string())
                };

                let vendor = read_sys_file("/sys/class/dmi/id/sys_vendor")
                    .unwrap_or_else(|| "Generic".to_string());
                let model = read_sys_file("/sys/class/dmi/id/product_name")
                    .unwrap_or_else(|| "Workstation".to_string());
                let serial = read_sys_file("/sys/class/dmi/id/product_serial")
                    .unwrap_or_else(|| "0123456789".to_string());

                Self {
                    status: OriginStatus {
                        origin_type_name: "ztna_client".to_string(),
                    },
                    acidex: AcidexDetail {
                        client: ClientDetail {
                            name: "Zero Trust Access".to_string(),
                            version: "5.1.17.5300".to_string(),
                            platform: "linux-x86_64".to_string(),
                            global_udid,
                        },
                        os: OsDetail {
                            name: os_name,
                            version: os_version,
                            arch: "x86_64".to_string(),
                            platform: "linux".to_string(),
                        },
                        system: SystemDetail {
                            hostname,
                            hardware_vendor: vendor,
                            hardware_model: model,
                            hardware_serial: serial,
                            udid,
                        },
                    },
                }
            }
            OsProfile::Windows => {
                Self {
                    status: OriginStatus {
                        origin_type_name: "ztna_client".to_string(),
                    },
                    acidex: AcidexDetail {
                        client: ClientDetail {
                            name: "Zero Trust Access".to_string(),
                            version: "5.1.17.5300".to_string(),
                            platform: "win-x86_64".to_string(),
                            global_udid,
                        },
                        os: OsDetail {
                            name: "Windows 11 Pro".to_string(),
                            version: "10.0.22631".to_string(),
                            arch: "x86_64".to_string(),
                            platform: "win".to_string(),
                        },
                        system: SystemDetail {
                            hostname,
                            hardware_vendor: "Microsoft Corporation".to_string(),
                            hardware_model: "Surface Laptop".to_string(),
                            hardware_serial: "0123456789".to_string(),
                            udid,
                        },
                    },
                }
            }
            OsProfile::Macos => {
                let info = detect_macos_info();
                Self {
                    status: OriginStatus {
                        origin_type_name: "ztna_client".to_string(),
                    },
                    acidex: AcidexDetail {
                        client: ClientDetail {
                            name: "Zero Trust Access".to_string(),
                            version: "5.1.17.5300".to_string(),
                            platform: "mac".to_string(),
                            global_udid,
                        },
                        os: OsDetail {
                            name: "macOS".to_string(),
                            version: info.version,
                            arch: macos_arch().to_string(),
                            platform: "mac".to_string(),
                        },
                        system: SystemDetail {
                            hostname,
                            hardware_vendor: "Apple Inc.".to_string(),
                            hardware_model: info.model,
                            hardware_serial: info.serial,
                            udid,
                        },
                    },
                }
            }
            OsProfile::Auto => unreachable!(),
        }
    }
}

impl Default for AcidexPayload {
    fn default() -> Self {
        Self::with_profile(OsProfile::Auto)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_os_profile_parsing() {
        assert_eq!("auto".parse::<OsProfile>().unwrap(), OsProfile::Auto);
        assert_eq!("linux".parse::<OsProfile>().unwrap(), OsProfile::Linux);
        assert_eq!("windows".parse::<OsProfile>().unwrap(), OsProfile::Windows);
        assert_eq!("win".parse::<OsProfile>().unwrap(), OsProfile::Windows);
        assert_eq!("macos".parse::<OsProfile>().unwrap(), OsProfile::Macos);
        assert_eq!("mac".parse::<OsProfile>().unwrap(), OsProfile::Macos);
    }

    #[test]
    fn test_spoofed_linux_profile() {
        let payload = AcidexPayload::with_profile(OsProfile::Linux);
        assert_eq!(payload.acidex.client.platform, "linux-x86_64");
        assert_eq!(payload.acidex.os.platform, "linux");
        assert_eq!(payload.acidex.os.arch, "x86_64");
        assert!(!payload.acidex.system.udid.is_empty());
        assert_eq!(
            payload.acidex.client.global_udid,
            payload.acidex.system.udid.replace('-', "").to_uppercase()
        );
    }

    #[test]
    fn test_spoofed_windows_profile() {
        let payload = AcidexPayload::with_profile(OsProfile::Windows);
        assert_eq!(payload.acidex.client.platform, "win-x86_64");
        assert_eq!(payload.acidex.os.platform, "win");
        assert_eq!(payload.acidex.os.name, "Windows 11 Pro");
        assert_eq!(payload.acidex.os.arch, "x86_64");
        assert!(!payload.acidex.system.udid.is_empty());
    }

    #[test]
    fn test_spoofed_macos_profile() {
        let payload = AcidexPayload::with_profile(OsProfile::Macos);
        assert_eq!(payload.acidex.client.platform, "mac");
        assert_eq!(payload.acidex.os.platform, "mac");
        assert_eq!(payload.acidex.os.name, "macOS");
        assert_eq!(
            payload.acidex.system.hardware_vendor,
            "Apple Inc.".to_string()
        );
        assert!(!payload.acidex.os.version.is_empty());
        assert!(!payload.acidex.system.hardware_serial.is_empty());
        assert!(!payload.acidex.system.udid.is_empty());
        assert_eq!(
            payload.acidex.client.global_udid,
            payload.acidex.system.udid.replace('-', "").to_uppercase()
        );
    }
}

