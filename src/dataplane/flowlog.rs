//! Compact JSONL flow log with process attribution.
//!
//! The official agent writes a 55-column SQLite flow log (`FlowLogSql`,
//! `FlowLogWriter`) whose most useful columns are the ones we cannot get from
//! `tracing`: which **process** opened a flow, which rule matched, what the
//! verdict was, and a correlatable `traceparent`.
//!
//! This module writes one JSON object per line instead of a database, for two
//! reasons: no new dependency (and therefore no C toolchain in the build), and
//! `diag export` can `grep`/`jq` it without a SQLite shell. Fields follow the
//! official names where they exist (`process_name`, `process_pid`, `dest_fqdn`,
//! `dest_port`, `synthetic_ip_address`, `verdict`, `match_rule_type`,
//! `tunnel_type`, `upload_bytes`, `download_bytes`, `error`, `traceparent`).
//!
//! Writes are dropped rather than queued without bound: a full disk or a slow
//! consumer must never stall the data plane, so every entry goes through a
//! bounded channel and overflow increments `dropped_entries`.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

/// Environment switch: `1` enables the flow log, `0` disables it. Absent means
/// enabled on Windows/Linux where the TUN path runs.
pub const ENABLE_ENV: &str = "ZTA_FLOWLOG";
/// Overrides the log directory (default `<config dir>/flowlog`).
pub const DIR_ENV: &str = "ZTA_FLOWLOG_DIR";
/// File name inside the log directory.
pub const FILE_NAME: &str = "flows.jsonl";
/// Rotate once the active file passes this size.
const MAX_BYTES_PER_FILE: u64 = 32 * 1024 * 1024;
/// Keep this many rotated files.
const MAX_ROTATED: usize = 3;
const CHANNEL_DEPTH: usize = 4096;

static DROPPED: AtomicU64 = AtomicU64::new(0);
static SENDER: OnceLock<mpsc::Sender<Entry>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Tunnelled through ZTNA.
    Tunnelled,
    /// Policy allows a direct connection.
    Direct,
    /// Blocked (no matching rule, paused config, or proxy refusal).
    Blocked,
    /// Policy matched but the flow never established.
    Failed,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Verdict::Tunnelled => "tunnelled",
            Verdict::Direct => "direct",
            Verdict::Blocked => "blocked",
            Verdict::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Entry {
    pub ts_unix: u64,
    /// `tcp` or `udp`.
    pub protocol: &'static str,
    /// `h2-connect` or `connect-udp`.
    pub tunnel_type: &'static str,
    pub verdict: &'static str,
    /// The original destination as the application asked for it.
    pub dest_fqdn: Option<String>,
    pub dest_ip: Option<IpAddr>,
    pub dest_port: u16,
    /// Our allocated 198.18/15 or fd00:64::/96 address, when relevant.
    pub synthetic_ip_address: Option<IpAddr>,
    pub src_port: u16,
    /// `fqdn`, `cidr`, or `default` — the rule family that matched.
    pub match_rule_type: &'static str,
    pub process_name: Option<String>,
    pub process_pid: Option<u32>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub duration_ms: u64,
    pub error: Option<String>,
    /// Same-format random 128-bit id, correlatable with a proxy request id.
    pub traceparent: String,
}

impl Entry {
    pub fn new(protocol: &'static str, tunnel_type: &'static str) -> Self {
        Self {
            ts_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            protocol,
            tunnel_type,
            verdict: Verdict::Blocked.as_str(),
            dest_fqdn: None,
            dest_ip: None,
            dest_port: 0,
            synthetic_ip_address: None,
            src_port: 0,
            match_rule_type: "default",
            process_name: None,
            process_pid: None,
            upload_bytes: 0,
            download_bytes: 0,
            duration_ms: 0,
            error: None,
            traceparent: new_traceparent(),
        }
    }

    pub fn verdict(mut self, v: Verdict) -> Self {
        self.verdict = v.as_str();
        self
    }

    pub fn dest(mut self, ip: Option<IpAddr>, port: u16) -> Self {
        self.dest_ip = ip;
        self.dest_port = port;
        self
    }

    pub fn src(mut self, src: SocketAddr) -> Self {
        self.src_port = src.port();
        self
    }

    pub fn bytes(mut self, up: u64, down: u64) -> Self {
        self.upload_bytes = up;
        self.download_bytes = down;
        self
    }

    pub fn error(mut self, e: impl ToString) -> Self {
        self.error = Some(e.to_string());
        self
    }

    pub fn process(mut self, p: Option<ProcessId>) -> Self {
        if let Some(p) = p {
            self.process_name = p.name;
            self.process_pid = Some(p.pid);
        }
        self
    }

    pub fn match_rule(mut self, rule_type: &'static str) -> Self {
        self.match_rule_type = rule_type;
        self
    }

    pub fn fqdn(mut self, fqdn: Option<String>) -> Self {
        self.dest_fqdn = fqdn;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessId {
    pub pid: u32,
    pub name: Option<String>,
}

/// `00-<32 hex>-<16 hex>-01`, i.e. a W3C-traceparent-compatible prefix without
/// the flags being meaningful (we are not in a trace context).
fn new_traceparent() -> String {
    let mut buf = [0u8; 24];
    if openssl::rand::rand_bytes(&mut buf).is_err() {
        for b in buf.iter_mut() {
            *b = rand::random();
        }
    }
    let hex: String = buf.iter().map(|b| format!("{:02x}", b)).collect();
    format!("00-{}-{}-01", &hex[..32], &hex[32..])
}

fn enabled() -> bool {
    match std::env::var(ENABLE_ENV).ok().as_deref() {
        Some("0") | Some("false") => false,
        Some("1") | Some("true") => true,
        _ => cfg!(any(target_os = "linux", target_os = "windows")),
    }
}

/// Starts the writer task. Idempotent; a second call is a no-op.
pub fn init(base_dir: &Path) -> bool {
    if !enabled() {
        tracing::info!("flow log disabled ({}=0)", ENABLE_ENV);
        return false;
    }
    if SENDER.get().is_some() {
        return true;
    }
    let dir = std::env::var(DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| base_dir.join("flowlog"));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::warn!("flow log disabled: cannot create {:?}: {}", dir, e);
        return false;
    }
    let (tx, mut rx) = mpsc::channel::<Entry>(CHANNEL_DEPTH);
    if SENDER.set(tx).is_err() {
        return true;
    }

    tracing::info!(
        "flow log: {:?} (max {} MiB x {})",
        dir.join(FILE_NAME),
        MAX_BYTES_PER_FILE / 1048576,
        MAX_ROTATED
    );

    tokio::spawn(async move {
        let mut file = None;
        while let Some(entry) = rx.recv().await {
            if file.is_none() {
                match open_active(&dir) {
                    Ok(f) => file = Some(f),
                    Err(e) => {
                        tracing::warn!("flow log: cannot open {:?}: {}", dir, e);
                        continue;
                    }
                }
            }
            let Some(f) = file.as_mut() else { continue };
            match serde_json::to_string(&entry) {
                Ok(line) => {
                    if writeln!(f, "{}", line).is_err() || f.flush().is_err() {
                        // Most likely a full disk: close and try a fresh file
                        // on the next entry rather than dropping everything.
                        tracing::warn!("flow log write failed; rotating");
                        file = None;
                    } else if f.metadata().map(|m| m.len() > MAX_BYTES_PER_FILE).unwrap_or(false) {
                        file = None;
                        rotate(&dir);
                    }
                }
                Err(e) => tracing::debug!("flow log serialization failed: {}", e),
            }
        }
    });

    true
}

fn open_active(dir: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(FILE_NAME))
}

fn rotate(dir: &Path) {
    for i in (1..MAX_ROTATED).rev() {
        let from = dir.join(format!("{}.{}", FILE_NAME, i));
        let to = dir.join(format!("{}.{}", FILE_NAME, i + 1));
        let _ = std::fs::rename(from, to);
    }
    let _ = std::fs::rename(dir.join(FILE_NAME), dir.join(format!("{}.1", FILE_NAME)));
}

/// Records a flow. Never blocks and never fails the caller.
pub fn record(entry: Entry) {
    let Some(tx) = SENDER.get() else { return };
    if tx.try_send(entry).is_err() {
        let n = DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
        if n == 1 || n % 1000 == 0 {
            tracing::warn!("flow log backlog: {} entries dropped", n);
        }
    }
}

pub fn dropped_entries() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

/// Counts derived from the current process lifetime, used by `status`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct FlowCounters {
    pub tunnelled_tcp: u64,
    pub tunnelled_udp: u64,
    pub direct_tcp: u64,
    pub blocked_tcp: u64,
    pub blocked_udp: u64,
    pub failed: u64,
}

static COUNTERS: OnceLock<std::sync::Mutex<FlowCounters>> = OnceLock::new();

fn counters() -> &'static std::sync::Mutex<FlowCounters> {
    COUNTERS.get_or_init(|| std::sync::Mutex::new(FlowCounters::default()))
}

pub fn bump(protocol: &str, verdict: Verdict) {
    let Ok(mut c) = counters().lock() else { return };
    match (protocol, verdict) {
        ("tcp", Verdict::Tunnelled) => c.tunnelled_tcp += 1,
        ("udp", Verdict::Tunnelled) => c.tunnelled_udp += 1,
        ("tcp", Verdict::Direct) => c.direct_tcp += 1,
        ("tcp", Verdict::Blocked) => c.blocked_tcp += 1,
        ("udp", Verdict::Blocked) => c.blocked_udp += 1,
        (_, Verdict::Failed) => c.failed += 1,
        _ => {}
    }
}

pub fn counters_snapshot() -> FlowCounters {
    counters().lock().map(|c| c.clone()).unwrap_or_default()
}

/// Best-effort process attribution for a local socket.
pub fn lookup_process(local: SocketAddr) -> Option<ProcessId> {
    #[cfg(target_os = "windows")]
    {
        return windows::lookup_process(local);
    }
    #[cfg(target_os = "linux")]
    {
        return linux::lookup_process(local);
    }
    #[allow(unreachable_code)]
    {
        let _ = local;
        None
    }
}

/// `lookup_process` for a `SocketAddr` that may be absent.
pub fn lookup_process_opt(local: Option<SocketAddr>) -> Option<ProcessId> {
    local.and_then(lookup_process)
}

#[cfg(target_os = "windows")]
mod windows {
    use super::ProcessId;
    use std::net::SocketAddr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    struct Table(Vec<u8>);

    impl Table {
        fn load() -> Option<Self> {
            let mut size: u32 = 0;
            // First call sizes the buffer; ERROR_INSUFFICIENT_BUFFER (122) is
            // the expected "success" here.
            unsafe {
                GetExtendedTcpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
            }
            if size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            let rc = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if rc != 0 {
                return None;
            }
            Some(Self(buf))
        }

        fn rows(&self) -> (u32, *const MIB_TCPROW_OWNER_PID) {
            let table = self.0.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            unsafe {
                (
                    (*table).dwNumEntries,
                    std::ptr::addr_of!((*table).table) as *const MIB_TCPROW_OWNER_PID,
                )
            }
        }
    }

    /// Windows stores addresses in network byte order inside a `u32` and ports
    /// in the **low** two bytes, already big-endian.
    fn decode_port(raw: u32) -> u16 {
        u16::from_be((raw & 0xFFFF) as u16)
    }

    fn decode_ip(raw: u32) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::from(raw.to_be())
    }

    pub fn lookup_process(local: SocketAddr) -> Option<ProcessId> {
        let std::net::IpAddr::V4(want) = local.ip() else {
            return None;
        };
        let want_port = local.port();
        let table = Table::load()?;
        let (n, rows) = table.rows();
        for i in 0..n as usize {
            let row = unsafe { &*rows.add(i) };
            if decode_port(row.dwLocalPort) == want_port && decode_ip(row.dwLocalAddr) == want {
                let pid = row.dwOwningPid;
                return Some(ProcessId {
                    pid,
                    name: process_name(pid),
                });
            }
        }
        None
    }

    fn process_name(pid: u32) -> Option<String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        if pid == 0 {
            return None;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok == 0 {
                return None;
            }
            let path = String::from_utf16_lossy(&buf[..len as usize]);
            Some(
                path.rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&path)
                    .to_string(),
            )
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::ProcessId;
    use std::net::SocketAddr;

    /// Walks `/proc/net/tcp{,6}` and maps the inode to a pid via `/proc/*/fd`.
    /// Deliberately best-effort: a missing entry is `None`, never an error.
    pub fn lookup_process(local: SocketAddr) -> Option<ProcessId> {
        let port_hex = format!("{:04X}", local.port());
        let ip_hex = match local.ip() {
            std::net::IpAddr::V4(v4) => v4
                .octets()
                .iter()
                .rev()
                .map(|b| format!("{:02X}", b))
                .collect::<String>(),
            std::net::IpAddr::V6(v6) => v6
                .segments()
                .iter()
                .map(|s| format!("{:04X}", s))
                .collect::<String>(),
        };
        let path = if local.is_ipv4() {
            "/proc/net/tcp"
        } else {
            "/proc/net/tcp6"
        };
        let table = std::fs::read_to_string(path).ok()?;
        let inode = table.lines().skip(1).find_map(|line| {
            let mut cols = line.split_whitespace();
            let local_field = cols.next()?;
            let _remote = cols.next()?;
            let (addr, port) = local_field.split_once(':')?;
            if !port.eq_ignore_ascii_case(&port_hex) || !addr.eq_ignore_ascii_case(&ip_hex) {
                return None;
            }
            // `inode` is the 10th column (1-based) of /proc/net/tcp.
            line.split_whitespace().nth(9).map(|s| s.to_string())
        })?;

        let needle = format!("socket:[{}]", inode);
        for entry in std::fs::read_dir("/proc").ok()?.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let fd_dir = entry.path().join("fd");
            let Ok(fds) = std::fs::read_dir(&fd_dir) else {
                continue;
            };
            for fd in fds.flatten() {
                if std::fs::read_link(fd.path())
                    .map(|p| p.to_string_lossy() == needle)
                    .unwrap_or(false)
                {
                    return Some(ProcessId {
                        pid,
                        name: std::fs::read_to_string(entry.path().join("comm"))
                            .ok()
                            .map(|s| s.trim().to_string()),
                    });
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_has_w3c_shape() {
        let t = new_traceparent();
        let parts: Vec<_> = t.split('-').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "00");
        assert_eq!(parts[1].len(), 32);
        assert_eq!(parts[2].len(), 16);
        assert!(parts[1].chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(new_traceparent(), t);
    }

    #[test]
    fn verdict_serializes_as_snake_case() {
        let e = Entry::new("tcp", "h2-connect").verdict(Verdict::Tunnelled);
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains("\"verdict\":\"tunnelled\""), "{s}");
        assert!(s.contains("\"protocol\":\"tcp\""));
    }

    #[test]
    fn counters_accumulate() {
        let before = counters_snapshot();
        bump("tcp", Verdict::Blocked);
        let after = counters_snapshot();
        assert_eq!(after.blocked_tcp, before.blocked_tcp + 1);
    }
}
