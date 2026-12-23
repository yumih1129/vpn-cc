use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const DETECT_TIMEOUT: Duration = Duration::from_secs(8);
const COMMAND_POLL: Duration = Duration::from_millis(10);
static OUTPUT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallState {
    Allowed,
    Blocked,
    Unknown,
}

impl FirewallState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allowed => "已放行",
            Self::Blocked => "未放行",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LanSnapshot {
    pub addresses: Vec<String>,
    pub firewall: FirewallState,
}

impl Default for LanSnapshot {
    fn default() -> Self {
        Self {
            addresses: Vec::new(),
            firewall: FirewallState::Unknown,
        }
    }
}

pub fn detect(port: u16, program: Option<&Path>) -> LanSnapshot {
    let deadline = Instant::now() + DETECT_TIMEOUT;
    LanSnapshot {
        addresses: local_ipv4_addresses(deadline),
        firewall: detect_firewall(port, program, deadline),
    }
}

fn usable_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(octets[0] == 0
        || octets[0] == 127
        || octets[0] >= 224
        || (octets[0] == 169 && octets[1] == 254))
}

fn hotspot_priority(ip: Ipv4Addr) -> u8 {
    match ip.octets() {
        [192, 168, 137, 1] | [192, 168, 2, 1] | [10, 42, 0, 1] => 0,
        _ => 1,
    }
}

fn extract_ipv4(text: &str) -> Option<Ipv4Addr> {
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|ch: char| matches!(ch, ',' | ';' | '(' | ')'));
        let candidate = cleaned.split('/').next().unwrap_or(cleaned);
        if let Ok(ip) = Ipv4Addr::from_str(candidate) {
            if usable_ipv4(ip) {
                return Some(ip);
            }
        }
    }
    None
}

fn push_ip(found: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    if usable_ipv4(ip) && !found.contains(&ip) {
        found.push(ip);
    }
}

fn primary_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if usable_ipv4(ip) => Some(ip),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
const UFW: [&str; 3] = ["/usr/sbin/ufw", "/usr/bin/ufw", "ufw"];
#[cfg(target_os = "linux")]
const FIREWALL_CMD: [&str; 3] = ["/usr/bin/firewall-cmd", "/bin/firewall-cmd", "firewall-cmd"];
#[cfg(target_os = "linux")]
const SYSTEMCTL: [&str; 3] = ["/bin/systemctl", "/usr/bin/systemctl", "systemctl"];
#[cfg(windows)]
const NETSH: [&str; 1] = ["netsh"];
#[cfg(target_os = "macos")]
const SOCKETFILTERFW: [&str; 1] = ["/usr/libexec/ApplicationFirewall/socketfilterfw"];
#[cfg(target_os = "macos")]
const PFCTL: [&str; 1] = ["/sbin/pfctl"];

fn local_ipv4_addresses(deadline: Instant) -> Vec<String> {
    let mut found: Vec<Ipv4Addr> = Vec::new();
    #[cfg(windows)]
    if let Some(text) = command_output_until(&["ipconfig"], &[], deadline) {
        collect_windows_addresses(&text, &mut found);
    }
    #[cfg(unix)]
    {
        let text = command_output_until(
            &["ip", "/sbin/ip", "/usr/sbin/ip"],
            &["-4", "addr", "show"],
            deadline,
        )
        .or_else(|| {
            command_output_until(
                &["ifconfig", "/sbin/ifconfig", "/usr/sbin/ifconfig"],
                &[],
                deadline,
            )
        })
        .unwrap_or_default();
        collect_unix_addresses(&text, &mut found);
    }
    if found.is_empty() {
        if let Some(ip) = primary_ipv4() {
            push_ip(&mut found, ip);
        }
    }
    found.sort_by_key(|ip| (hotspot_priority(*ip), *ip));
    found.into_iter().map(|ip| ip.to_string()).collect()
}

#[cfg(unix)]
fn collect_unix_addresses(text: &str, found: &mut Vec<Ipv4Addr>) {
    let mut skipped = false;
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            let mut parts = line
                .split(|ch: char| ch == ':' || ch.is_whitespace())
                .filter(|part| !part.is_empty());
            let first = parts.next().unwrap_or_default();
            let name = if first.chars().all(|ch| ch.is_ascii_digit()) {
                parts.next().unwrap_or_default()
            } else {
                first
            };
            skipped = interface_excluded(name);
            continue;
        }
        if skipped {
            continue;
        }
        let trimmed = line.trim_start();
        if !trimmed.starts_with("inet ") {
            continue;
        }
        if let Some(ip) = extract_ipv4(trimmed) {
            push_ip(found, ip);
        }
    }
}

#[cfg(any(unix, test))]
fn interface_excluded(name: &str) -> bool {
    const EXCLUDED: [&str; 33] = [
        "lo",
        "docker",
        "br-",
        "veth",
        "virbr",
        "vmnet",
        "vboxnet",
        "utun",
        "tun",
        "tap",
        "bridge",
        "podman",
        "cni",
        "flannel",
        "tailscale",
        "zerotier",
        "zt",
        "wg",
        "wireguard",
        "nordlynx",
        "mullvad",
        "proton",
        "warp",
        "cloudflarewarp",
        "cilium",
        "calico",
        "vxlan",
        "ipsec",
        "gif",
        "stf",
        "awdl",
        "llw",
        "anpi",
    ];
    let lower = name.trim().to_ascii_lowercase();
    !lower.is_empty() && EXCLUDED.iter().any(|prefix| lower.starts_with(prefix))
}

#[cfg(windows)]
fn collect_windows_addresses(text: &str, found: &mut Vec<Ipv4Addr>) {
    let mut skipped = false;
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            skipped = adapter_excluded(line);
            continue;
        }
        if skipped || !line.contains("IPv4") {
            continue;
        }
        if let Some(ip) = extract_ipv4(line) {
            push_ip(found, ip);
        }
    }
}

#[cfg(any(windows, test))]
fn adapter_excluded(header: &str) -> bool {
    const EXCLUDED: [&str; 29] = [
        "vethernet",
        "hyper-v",
        "wsl",
        "loopback",
        "回环",
        "环回",
        "teredo",
        "isatap",
        "bluetooth",
        "蓝牙",
        "vmware",
        "virtualbox",
        "virtual",
        "虚拟",
        "docker",
        "tailscale",
        "zerotier",
        "tap-windows",
        "6to4",
        "pseudo-interface",
        "nordlynx",
        "mullvad",
        "proton",
        "warp",
        "cilium",
        "calico",
        "wi-fi direct",
        "local area connection*",
        "本地连接*",
    ];
    let lower = header.to_ascii_lowercase();
    EXCLUDED.iter().any(|keyword| lower.contains(keyword))
}

struct CommandOutput {
    path: std::path::PathBuf,
    file: std::fs::File,
}

impl CommandOutput {
    fn new() -> Option<Self> {
        let sequence = OUTPUT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("vpn-cc-lan-{}-{sequence}.out", std::process::id()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .ok()?;
        Some(Self { path, file })
    }

    fn read(mut self) -> Option<String> {
        self.file.seek(SeekFrom::Start(0)).ok()?;
        let mut bytes = Vec::new();
        self.file.read_to_end(&mut bytes).ok()?;
        Some(crate::console::decode_output(&bytes))
    }
}

impl Drop for CommandOutput {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn command_output_until(programs: &[&str], args: &[&str], deadline: Instant) -> Option<String> {
    command_output_until_impl(programs, args, deadline, true)
}

#[cfg(target_os = "linux")]
fn command_stdout_until(programs: &[&str], args: &[&str], deadline: Instant) -> Option<String> {
    command_output_until_impl(programs, args, deadline, false)
}

fn command_output_until_impl(
    programs: &[&str],
    args: &[&str],
    deadline: Instant,
    require_success: bool,
) -> Option<String> {
    for program in programs {
        let timeout = COMMAND_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()));
        if timeout.is_zero() {
            return None;
        }
        let Some(capture) = CommandOutput::new() else {
            continue;
        };
        let mut command = Command::new(program);
        command.args(args);
        let Ok(stdout) = capture.file.try_clone() else {
            continue;
        };
        command.stdout(Stdio::from(stdout));
        command.stderr(Stdio::null());
        #[cfg(unix)]
        command.env("LC_ALL", "C");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(_) => continue,
        };
        let command_deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= command_deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(COMMAND_POLL);
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let Some(status) = status else {
            continue;
        };
        if !require_success || status.success() {
            return capture.read();
        }
    }
    None
}

fn detect_firewall(port: u16, program: Option<&Path>, deadline: Instant) -> FirewallState {
    #[cfg(windows)]
    {
        windows_firewall(port, program, deadline)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = program;
        macos_firewall(port, deadline)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = program;
        linux_firewall(port, deadline)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (port, program, deadline);
        FirewallState::Unknown
    }
}

#[cfg(windows)]
fn windows_firewall(port: u16, program: Option<&Path>, deadline: Instant) -> FirewallState {
    let Some(state) = command_output_until(
        &NETSH,
        &["advfirewall", "show", "allprofiles", "state"],
        deadline,
    ) else {
        return FirewallState::Unknown;
    };
    let active = netsh_active_profiles(&state).unwrap_or([true, true, true]);
    if active == [false, false, false] {
        return FirewallState::Allowed;
    }
    match command_output_until(
        &NETSH,
        &[
            "advfirewall",
            "firewall",
            "show",
            "rule",
            "name=all",
            "dir=in",
            "verbose",
        ],
        deadline,
    ) {
        Some(rules) => {
            let program = program.map(|path| path.to_string_lossy().to_string());
            netsh_rules_firewall(&rules, port, active, program.as_deref())
        }
        None => FirewallState::Unknown,
    }
}

#[cfg(any(windows, test))]
struct NetshRule {
    enabled: bool,
    inbound: bool,
    allow: bool,
    block: bool,
    protocol_tcp: bool,
    local_port: Option<String>,
    program_any: bool,
    program: Option<String>,
    profiles: [bool; 3],
    profiles_any: bool,
}

#[cfg(any(windows, test))]
impl Default for NetshRule {
    fn default() -> Self {
        Self {
            enabled: false,
            inbound: false,
            allow: false,
            block: false,
            protocol_tcp: false,
            local_port: None,
            program_any: true,
            program: None,
            profiles: [false; 3],
            profiles_any: true,
        }
    }
}

#[cfg(any(windows, test))]
fn netsh_profile_header(line: &str) -> Option<usize> {
    let compact: String = line
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let header = compact.contains("profilesettings")
        || compact.contains("配置文件设置")
        || compact.contains("設定檔設定");
    if !header {
        return None;
    }
    let lower = line.to_ascii_lowercase();
    if lower.contains("domain") || line.contains("域") || line.contains("網域") {
        Some(0)
    } else if lower.contains("private")
        || line.contains("专用")
        || line.contains("專用")
        || line.contains("私人")
    {
        Some(1)
    } else if lower.contains("public") || line.contains("公用") {
        Some(2)
    } else {
        None
    }
}

#[cfg(any(windows, test))]
fn netsh_state_flag(line: &str) -> Option<bool> {
    let (key, value) = match line.split_once(':') {
        Some((key, value)) => (key.trim(), value.trim()),
        None => {
            let mut parts = line.split_whitespace();
            (parts.next()?, parts.next()?)
        }
    };
    let key_lower = key.to_ascii_lowercase();
    if !(key_lower == "state" || key == "状态" || key == "狀態") {
        return None;
    }
    let value = value.trim_matches(|ch: char| !ch.is_alphanumeric());
    let value_lower = value.to_ascii_lowercase();
    if value_lower == "on"
        || value == "启用"
        || value == "啟用"
        || value == "开启"
        || value == "開啟"
        || value == "是"
    {
        Some(true)
    } else if value_lower == "off"
        || value == "禁用"
        || value == "停用"
        || value == "关闭"
        || value == "關閉"
        || value == "否"
    {
        Some(false)
    } else {
        None
    }
}

#[cfg(any(windows, test))]
fn netsh_active_profiles(state: &str) -> Option<[bool; 3]> {
    let mut active = [false; 3];
    let mut current: Option<usize> = None;
    let mut found = false;
    for line in state.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(index) = netsh_profile_header(trimmed) {
            current = Some(index);
            found = true;
            continue;
        }
        let Some(index) = current else {
            continue;
        };
        if let Some(flag) = netsh_state_flag(trimmed) {
            active[index] = flag;
        }
    }
    found.then_some(active)
}

#[cfg(any(windows, test))]
fn netsh_port_match(raw: &str, port: u16) -> bool {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("any") || raw == "任何" {
        return true;
    }
    for token in raw.split(',') {
        let token = token.trim();
        if token.eq_ignore_ascii_case("any") || token == "任何" {
            return true;
        }
        if let Some((start, end)) = token.split_once('-') {
            if let (Ok(start), Ok(end)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
                if port >= start && port <= end {
                    return true;
                }
            }
            continue;
        }
        if token.parse::<u16>() == Ok(port) {
            return true;
        }
    }
    false
}

#[cfg(any(windows, test))]
fn normalize_program_path(raw: &str) -> String {
    let mut value = raw.trim().trim_matches('"').to_string();
    while let Some(start) = value.find('%') {
        let Some(offset) = value[start + 1..].find('%') else {
            break;
        };
        let end = start + 1 + offset;
        let name = value[start + 1..end].to_string();
        let Ok(expanded) = std::env::var(name) else {
            break;
        };
        value.replace_range(start..=end, &expanded);
    }
    value.replace('/', "\\").to_ascii_lowercase()
}

#[cfg(any(windows, test))]
fn program_paths_match(rule_program: &str, target: &str) -> bool {
    normalize_program_path(rule_program) == normalize_program_path(target)
}

#[cfg(any(windows, test))]
fn netsh_rule_applies(
    rule: &NetshRule,
    port: u16,
    active: [bool; 3],
    program: Option<&str>,
) -> bool {
    let profile_active =
        rule.profiles_any || (0..3).any(|index| rule.profiles[index] && active[index]);
    if !(rule.enabled && rule.inbound && rule.protocol_tcp && profile_active) {
        return false;
    }
    if !rule
        .local_port
        .as_deref()
        .is_some_and(|value| netsh_port_match(value, port))
    {
        return false;
    }
    if rule.program_any {
        return true;
    }
    match (rule.program.as_deref(), program) {
        (Some(rule_program), Some(target)) => program_paths_match(rule_program, target),
        _ => false,
    }
}

#[cfg(any(windows, test))]
fn netsh_rule_profiles(value: &str) -> [bool; 3] {
    let mut profiles = [false; 3];
    for token in value.split(',') {
        let token = token.trim();
        let lower = token.to_ascii_lowercase();
        if lower == "any" || lower == "all" || token == "任何" || token == "全部" {
            return [true; 3];
        }
        if lower.contains("domain") || token.contains("域") || token.contains("網域") {
            profiles[0] = true;
        } else if lower.contains("private")
            || token.contains("专用")
            || token.contains("專用")
            || token.contains("私人")
        {
            profiles[1] = true;
        } else if lower.contains("public") || token.contains("公用") {
            profiles[2] = true;
        }
    }
    profiles
}

#[cfg(any(windows, test))]
fn netsh_rules_firewall(
    rules: &str,
    port: u16,
    active: [bool; 3],
    program: Option<&str>,
) -> FirewallState {
    let mut parsed: Vec<NetshRule> = Vec::new();
    let mut current = NetshRule::default();
    let mut current_parsed = false;
    for line in rules.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if current_parsed {
                parsed.push(std::mem::take(&mut current));
            } else {
                current = NetshRule::default();
            }
            current_parsed = false;
            continue;
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        let recognized = match key.as_str() {
            "enabled" | "已启用" | "已啟用" => {
                current.enabled = value.eq_ignore_ascii_case("yes")
                    || value == "是"
                    || value == "启用"
                    || value == "啟用";
                true
            }
            "direction" | "方向" => {
                current.inbound = value.eq_ignore_ascii_case("in")
                    || value == "入"
                    || value == "入站"
                    || value == "inbound";
                true
            }
            "action" | "操作" | "動作" => {
                current.allow =
                    value.eq_ignore_ascii_case("allow") || value == "允许" || value == "允許";
                current.block = value.eq_ignore_ascii_case("block")
                    || value == "阻止"
                    || value == "封锁"
                    || value == "封鎖";
                true
            }
            "protocol" | "协议" | "協定" | "通訊協定" => {
                current.protocol_tcp = value.eq_ignore_ascii_case("tcp")
                    || value.eq_ignore_ascii_case("any")
                    || value == "任何";
                true
            }
            "localport" | "本地端口" | "本機連接埠" => {
                current.local_port = Some(value.to_string());
                true
            }
            "program" | "程序" | "程式" => {
                let program_any =
                    value.is_empty() || value.eq_ignore_ascii_case("any") || value == "任何";
                current.program_any = program_any;
                current.program = if program_any {
                    None
                } else {
                    Some(value.to_string())
                };
                true
            }
            "profiles" | "配置文件" | "設定檔" => {
                let profiles = netsh_rule_profiles(value);
                current.profiles = profiles;
                current.profiles_any = profiles == [true; 3];
                true
            }
            _ => false,
        };
        if recognized {
            current_parsed = true;
        }
    }
    if current_parsed {
        parsed.push(current);
    }
    let mut allowed = false;
    let mut blocked = false;
    for rule in &parsed {
        if !netsh_rule_applies(rule, port, active, program) {
            continue;
        }
        if rule.block {
            blocked = true;
        } else if rule.allow {
            allowed = true;
        }
    }
    if blocked {
        FirewallState::Blocked
    } else if allowed {
        FirewallState::Allowed
    } else if parsed.is_empty() {
        FirewallState::Unknown
    } else {
        FirewallState::Blocked
    }
}

#[cfg(any(test, target_os = "macos"))]
fn macos_global_state(text: &str) -> Option<FirewallState> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("disabled") || lower.contains("state = 0") {
        return Some(FirewallState::Allowed);
    }
    if lower.contains("state = 2") || lower.contains("block all") {
        return Some(FirewallState::Blocked);
    }
    if lower.contains("enabled") || lower.contains("state = 1") {
        return None;
    }
    Some(FirewallState::Unknown)
}

#[cfg(any(test, target_os = "macos"))]
fn macos_block_all_enabled(text: &str) -> Option<bool> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("not block") || lower.contains("disabled") || lower.contains("state = 0") {
        return Some(false);
    }
    if lower.contains("block all") || lower.contains("blocking all") || lower.contains("state = 2")
    {
        return Some(true);
    }
    None
}

#[cfg(any(test, target_os = "macos"))]
fn contains_port_token(lower: &str, needle: &str) -> bool {
    let mut start = 0usize;
    while let Some(found) = lower[start..].find(needle) {
        let at = start + found;
        let before_ok = lower[..at]
            .chars()
            .next_back()
            .map_or(true, |ch| !ch.is_ascii_digit());
        let after_ok = lower[at + needle.len()..]
            .chars()
            .next()
            .map_or(true, |ch| !ch.is_ascii_digit());
        if before_ok && after_ok {
            return true;
        }
        start = at + needle.len();
    }
    false
}

#[cfg(any(test, target_os = "macos"))]
fn pf_rules_firewall(rules: &str, port: u16) -> Option<FirewallState> {
    let port = port.to_string();
    let mut state = None;
    for line in rules.lines() {
        let lower = line.to_ascii_lowercase();
        let mentions_port = contains_port_token(&lower, &format!("port = {port}"))
            || contains_port_token(&lower, &format!("port = {{{port}"))
            || contains_port_token(&lower, &format!("{port}/tcp"));
        if !mentions_port {
            continue;
        }
        let tokens: Vec<&str> = lower.split_whitespace().collect();
        if tokens.contains(&"pass") {
            state = Some(FirewallState::Allowed);
        } else if tokens
            .iter()
            .any(|token| matches!(*token, "block" | "drop" | "reject"))
        {
            state = Some(FirewallState::Blocked);
        }
    }
    state
}

#[cfg(target_os = "macos")]
fn macos_firewall(port: u16, deadline: Instant) -> FirewallState {
    let Some(global) = command_output_until(&SOCKETFILTERFW, &["--getglobalstate"], deadline)
    else {
        return FirewallState::Unknown;
    };
    if let Some(state) = macos_global_state(&global) {
        return state;
    }
    if let Some(block_all) = command_output_until(&SOCKETFILTERFW, &["--getblockall"], deadline) {
        if macos_block_all_enabled(&block_all) == Some(true) {
            return FirewallState::Blocked;
        }
    }
    if let Some(rules) = command_output_until(&PFCTL, &["-s", "rules"], deadline) {
        if let Some(state) = pf_rules_firewall(&rules, port) {
            return state;
        }
    }
    FirewallState::Unknown
}

#[cfg(any(test, target_os = "linux"))]
fn ufw_target_matches(target: &str, port: u16) -> bool {
    let target = target.trim();
    if target.eq_ignore_ascii_case("anywhere") || target.eq_ignore_ascii_case("any") {
        return true;
    }
    let (base, proto) = match target.split_once('/') {
        Some((base, proto)) => (base, Some(proto)),
        None => (target, None),
    };
    if let Some(proto) = proto {
        if !(proto.eq_ignore_ascii_case("tcp")
            || proto.eq_ignore_ascii_case("any")
            || proto.eq_ignore_ascii_case("both"))
        {
            return false;
        }
    }
    if let Some((start, end)) = base.split_once(':') {
        if let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) {
            return port >= start && port <= end;
        }
        return false;
    }
    base.parse::<u16>() == Ok(port)
}

#[cfg(any(test, target_os = "linux"))]
fn ufw_status_firewall(status: &str, port: u16) -> FirewallState {
    let lower = status.to_ascii_lowercase();
    if lower.contains("status: inactive") {
        return FirewallState::Allowed;
    }
    for line in status.lines() {
        let lower_line = line.trim().to_ascii_lowercase();
        if lower_line.starts_with("default:") && lower_line.contains("allow (incoming)") {
            return FirewallState::Allowed;
        }
    }
    for line in status.lines() {
        let upper = line.to_ascii_uppercase();
        if !upper.contains("ALLOW") {
            continue;
        }
        let target = line.split_whitespace().next().unwrap_or_default();
        if ufw_target_matches(target, port) {
            return FirewallState::Allowed;
        }
    }
    if lower.contains("status: active") {
        FirewallState::Blocked
    } else {
        FirewallState::Unknown
    }
}

#[cfg(any(test, target_os = "linux"))]
fn ufw_conf_enabled(text: &str) -> Option<bool> {
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(value) = trimmed.strip_prefix("ENABLED=") else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        if value.eq_ignore_ascii_case("no") {
            return Some(false);
        }
        if value.eq_ignore_ascii_case("yes") {
            return Some(true);
        }
    }
    None
}

#[cfg(any(test, target_os = "linux"))]
fn firewalld_ports_allow(ports: &str, port: u16) -> bool {
    for token in ports.split_whitespace() {
        let (base, proto) = match token.split_once('/') {
            Some((base, proto)) => (base, Some(proto)),
            None => (token, None),
        };
        if let Some(proto) = proto {
            if !proto.eq_ignore_ascii_case("tcp") {
                continue;
            }
        }
        if let Some((start, end)) = base.split_once('-') {
            if let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) {
                if port >= start && port <= end {
                    return true;
                }
            }
            continue;
        }
        if base.parse::<u16>() == Ok(port) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn command_any_stdout(programs: &[&str], args: &[&str], deadline: Instant) -> Option<String> {
    command_stdout_until(programs, args, deadline)
}

#[cfg(target_os = "linux")]
fn linux_firewall(port: u16, deadline: Instant) -> FirewallState {
    if let Some(status) = command_output_until(&UFW, &["status"], deadline) {
        return ufw_status_firewall(&status, port);
    }
    if let Ok(conf) = std::fs::read_to_string("/etc/ufw/ufw.conf") {
        if ufw_conf_enabled(&conf) == Some(false) {
            return FirewallState::Allowed;
        }
    }
    if let Some(state) = command_any_stdout(&SYSTEMCTL, &["is-active", "ufw"], deadline) {
        match state.trim() {
            "inactive" | "failed" => return FirewallState::Allowed,
            "active" | "activating" => return FirewallState::Unknown,
            _ => {}
        }
    }
    if let Some(state) = command_output_until(&FIREWALL_CMD, &["--state"], deadline) {
        match state.trim() {
            "not running" => return FirewallState::Allowed,
            "running" => {
                if let Some(ports) =
                    command_output_until(&FIREWALL_CMD, &["--list-ports"], deadline)
                {
                    return if firewalld_ports_allow(&ports, port) {
                        FirewallState::Allowed
                    } else {
                        FirewallState::Blocked
                    };
                }
                return FirewallState::Unknown;
            }
            _ => {}
        }
    }
    if let Some(state) = command_any_stdout(&SYSTEMCTL, &["is-active", "firewalld"], deadline) {
        match state.trim() {
            "inactive" | "failed" => return FirewallState::Allowed,
            "active" | "activating" => return FirewallState::Unknown,
            _ => {}
        }
    }
    FirewallState::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_unknown_when_netsh_rules_unparsable() {
        assert_eq!(
            netsh_rules_firewall("", 7890, [true; 3], None),
            FirewallState::Unknown
        );
        assert_eq!(
            netsh_rules_firewall("規則名稱:  x\n已啟用2:  是\n", 7890, [true; 3], None),
            FirewallState::Unknown
        );
    }

    #[test]
    fn excludes_virtual_interfaces_from_lan_addresses() {
        assert!(interface_excluded("docker0"));
        assert!(interface_excluded("br-1a2b3c"));
        assert!(interface_excluded("veth9f1c"));
        assert!(interface_excluded("utun3"));
        assert!(interface_excluded("lo0"));
        assert!(interface_excluded("tailscale0"));
        assert!(interface_excluded("zt7a1b2c3"));
        assert!(interface_excluded("wg0"));
        assert!(interface_excluded("nordlynx"));
        assert!(interface_excluded("mullvad0"));
        assert!(interface_excluded("proton0"));
        assert!(interface_excluded("awdl0"));
        assert!(interface_excluded("llw0"));
        assert!(!interface_excluded("eth0"));
        assert!(!interface_excluded("en0"));
        assert!(adapter_excluded("以太网适配器 vEthernet (WSL):"));
        assert!(adapter_excluded("以太网适配器 vEthernet (Default Switch):"));
        assert!(adapter_excluded("蓝牙网络连接:"));
        assert!(adapter_excluded("回环伪接口 1:"));
        assert!(adapter_excluded("NordLynx"));
        assert!(adapter_excluded("Proton VPN Tunneling Adapter"));
        assert!(adapter_excluded("Microsoft Wi-Fi Direct Virtual Adapter"));
        assert!(adapter_excluded("无线局域网适配器 本地连接* 10:"));
        assert!(adapter_excluded(
            "Wireless LAN adapter Local Area Connection* 10:"
        ));
        assert!(!adapter_excluded("以太网适配器 以太网:"));
        assert!(!adapter_excluded("Wireless LAN adapter Wi-Fi:"));
    }
    #[test]
    fn extracts_first_usable_ipv4() {
        assert_eq!(
            extract_ipv4("   IPv4 地址 . . . . . . . . . . . . : 192.168.137.1"),
            Some(Ipv4Addr::new(192, 168, 137, 1))
        );
        assert_eq!(
            extract_ipv4("        inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0"),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(extract_ipv4("        inet 127.0.0.1/8 scope host lo"), None);
        assert_eq!(extract_ipv4("        inet 169.254.1.2/16 scope link"), None);
    }

    #[test]
    fn orders_hotspot_addresses_first() {
        assert_eq!(hotspot_priority(Ipv4Addr::new(192, 168, 137, 1)), 0);
        assert_eq!(hotspot_priority(Ipv4Addr::new(192, 168, 1, 20)), 1);
    }

    #[test]
    fn parses_netsh_allow_rules_for_port() {
        let rules = "\
Rule Name:                            vpn-cc 7890
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private,Public
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             TCP
LocalPort:                            7890
RemotePort:                           Any
Edge traversal:                       No
Action:                               Allow

Rule Name:                            Other App
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Private
Program:                              C:\\App\\other.exe
Protocol:                             TCP
LocalPort:                            7890
Action:                               Allow

Rule Name:                            Disabled 7890
----------------------------------------------------------------------
Enabled:                              No
Direction:                            In
Protocol:                             TCP
LocalPort:                            7890
Action:                               Allow

Rule Name:                            Range 8080-8090
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Protocol:                             TCP
LocalPort:                            8080-8090
Action:                               Allow
";
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true; 3], None),
            FirewallState::Allowed
        );
        assert_eq!(
            netsh_rules_firewall(rules, 7891, [true; 3], None),
            FirewallState::Blocked
        );
        assert_eq!(
            netsh_rules_firewall(rules, 8085, [true; 3], None),
            FirewallState::Allowed
        );
        assert_eq!(
            netsh_rules_firewall(rules, 8091, [true; 3], None),
            FirewallState::Blocked
        );
        assert_eq!(FirewallState::Allowed.label(), "已放行");
        assert_eq!(FirewallState::Blocked.label(), "未放行");
        assert_eq!(FirewallState::Unknown.label(), "未知");
    }

    #[test]
    fn parses_localized_netsh_rules() {
        let rules = "\
规则名称:                              vpn-cc 7890
----------------------------------------------------------------------
已启用:                               是
方向:                                 入
配置文件:                             域,专用,公用
本地 IP:                              任何
远程 IP:                              任何
协议:                                 TCP
本地端口:                             7890
远程端口:                             任何
边缘遍历:                             否
操作:                                 允许

规则名称:                              其他程序
----------------------------------------------------------------------
已启用:                               是
方向:                                 入
程序:                                 C:\\App\\other.exe
协议:                                 TCP
本地端口:                             7890
操作:                                 允许

规则名称:                              允许任意端口程序
----------------------------------------------------------------------
已启用:                               是
方向:                                 入
程序:                                 C:\\App\\other.exe
协议:                                 任何
本地端口:                             任何
操作:                                 允许
";
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true; 3], None),
            FirewallState::Allowed
        );
        assert_eq!(
            netsh_rules_firewall(rules, 7891, [true; 3], None),
            FirewallState::Blocked
        );
    }

    #[test]
    fn netsh_active_profiles_parses_localized_and_english_state() {
        let localized = "\
域配置文件  设置:
----------------------------------------------------------------------
状态                                 启用

专用配置文件  设置:
----------------------------------------------------------------------
状态                                 禁用

公用配置文件  设置:
----------------------------------------------------------------------
状态                                 启用
";
        assert_eq!(netsh_active_profiles(localized), Some([true, false, true]));
        let english = "\
Domain  Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 OFF

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
";
        assert_eq!(netsh_active_profiles(english), Some([true, false, true]));
        assert_eq!(netsh_active_profiles("unexpected output"), None);
    }

    #[test]
    fn netsh_rule_only_counts_active_profile() {
        let rules = "\
Rule Name:                            public only
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Public
Protocol:                             TCP
LocalPort:                            7890
Action:                               Allow
";
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [false, true, true], None),
            FirewallState::Allowed
        );
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true, true, false], None),
            FirewallState::Blocked
        );
    }

    #[test]
    fn netsh_matches_program_scoped_rules_by_core_path() {
        let rules = "\
Rule Name:                            mihomo
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Public
Protocol:                             TCP
LocalPort:                            Any
Program:                              D:\\github\\vpn-cc\\dist\\core\\mihomo.exe
Action:                               Allow
";
        let mihomo = "D:\\Github\\vpn-cc\\dist\\core\\mihomo.exe";
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true; 3], Some(mihomo)),
            FirewallState::Allowed
        );
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true; 3], Some("D:\\core\\xray.exe")),
            FirewallState::Blocked
        );
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true; 3], None),
            FirewallState::Blocked
        );
    }

    #[test]
    fn netsh_block_rule_overrides_allow_rule() {
        let rules = "\
Rule Name:                            port allow
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Public
Protocol:                             TCP
LocalPort:                            7890
Action:                               Allow

Rule Name:                            block core
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Public
Program:                              C:\\core\\mihomo.exe
Protocol:                             TCP
LocalPort:                            Any
Action:                               Block
";
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true; 3], Some("C:\\core\\mihomo.exe")),
            FirewallState::Blocked
        );
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true; 3], Some("C:\\core\\xray.exe")),
            FirewallState::Allowed
        );
    }

    #[test]
    fn netsh_localized_program_rule_matches_core_path() {
        let rules = "\
规则名称:                              mihomo
----------------------------------------------------------------------
已启用:                               是
方向:                                 入
配置文件:                             公用
程序:                                 C:\\core\\mihomo.exe
协议:                                 TCP
本地端口:                             任何
操作:                                 允许
";
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true; 3], Some("C:/core/mihomo.exe")),
            FirewallState::Allowed
        );
        assert_eq!(
            netsh_rules_firewall(rules, 7890, [true; 3], Some("C:\\core\\xray.exe")),
            FirewallState::Blocked
        );
    }

    #[test]
    fn parses_macos_firewall_outputs() {
        assert_eq!(
            macos_global_state("Firewall is disabled. (State = 0)"),
            Some(FirewallState::Allowed)
        );
        assert_eq!(macos_global_state("Firewall is enabled. (State = 1)"), None);
        assert_eq!(
            macos_global_state("Firewall is enabled. (State = 2)"),
            Some(FirewallState::Blocked)
        );
        assert_eq!(
            macos_block_all_enabled("Firewall is not blocking all incoming connections."),
            Some(false)
        );
        assert_eq!(
            macos_block_all_enabled("Firewall is blocking all incoming connections."),
            Some(true)
        );
    }

    #[test]
    fn parses_macos_pf_rules_for_port() {
        let rules = "\
pass in proto tcp from any to any port = 7890
block in proto tcp from any to any port = 7891
";
        assert_eq!(pf_rules_firewall(rules, 7890), Some(FirewallState::Allowed));
        assert_eq!(pf_rules_firewall(rules, 7891), Some(FirewallState::Blocked));
        assert_eq!(pf_rules_firewall(rules, 7892), None);
        let prefix_rules = "pass in proto tcp from any to any port = 78900\n";
        assert_eq!(
            pf_rules_firewall(prefix_rules, 7890),
            None,
            "端口匹配应按数字边界，78900 不应命中 7890"
        );
    }

    #[test]
    fn parses_ufw_status_and_config() {
        let active = "\
Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
7890/tcp                   ALLOW       Anywhere
";
        assert_eq!(ufw_status_firewall(active, 7890), FirewallState::Allowed);
        assert_eq!(ufw_status_firewall(active, 7891), FirewallState::Blocked);
        assert_eq!(
            ufw_status_firewall("Status: inactive\n", 7890),
            FirewallState::Allowed
        );
        assert_eq!(
            ufw_status_firewall(
                "Status: active\nDefault: allow (incoming), deny (outgoing)\n",
                7891
            ),
            FirewallState::Allowed
        );
        assert_eq!(ufw_conf_enabled("ENABLED=no\n"), Some(false));
        assert_eq!(ufw_conf_enabled("ENABLED=yes\n"), Some(true));
        assert_eq!(ufw_conf_enabled("IPV6=yes\n"), None);
    }

    #[test]
    fn parses_firewalld_ports() {
        assert!(firewalld_ports_allow("7890/tcp 8000-8010/tcp 53/udp", 7890));
        assert!(firewalld_ports_allow("8000-8010/tcp", 8005));
        assert!(!firewalld_ports_allow("53/udp 7890/udp", 7890));
        assert!(!firewalld_ports_allow("7891/tcp", 7890));
    }
}
