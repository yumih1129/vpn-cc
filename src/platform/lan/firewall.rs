use std::path::Path;
use std::time::Instant;

#[cfg(target_os = "linux")]
use super::command_stdout_until;
use super::command_output_until;
use super::FirewallState;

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

pub(super) fn detect_firewall(port: u16, program: Option<&Path>, deadline: Instant) -> FirewallState {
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
pub(super) fn windows_firewall(port: u16, program: Option<&Path>, deadline: Instant) -> FirewallState {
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
pub(super) struct NetshRule {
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
pub(super) fn netsh_profile_header(line: &str) -> Option<usize> {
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
pub(super) fn netsh_state_flag(line: &str) -> Option<bool> {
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
pub(super) fn netsh_active_profiles(state: &str) -> Option<[bool; 3]> {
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
pub(super) fn netsh_port_match(raw: &str, port: u16) -> bool {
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
pub(super) fn normalize_program_path(raw: &str) -> String {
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
pub(super) fn program_paths_match(rule_program: &str, target: &str) -> bool {
    normalize_program_path(rule_program) == normalize_program_path(target)
}

#[cfg(any(windows, test))]
pub(super) fn netsh_rule_applies(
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
pub(super) fn netsh_rule_profiles(value: &str) -> [bool; 3] {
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
pub(super) fn netsh_rules_firewall(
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
pub(super) fn macos_global_state(text: &str) -> Option<FirewallState> {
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
pub(super) fn macos_block_all_enabled(text: &str) -> Option<bool> {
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
pub(super) fn contains_port_token(lower: &str, needle: &str) -> bool {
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
pub(super) fn pf_rules_firewall(rules: &str, port: u16) -> Option<FirewallState> {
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
pub(super) fn macos_firewall(port: u16, deadline: Instant) -> FirewallState {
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
pub(super) fn ufw_target_matches(target: &str, port: u16) -> bool {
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
pub(super) fn ufw_status_firewall(status: &str, port: u16) -> FirewallState {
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
pub(super) fn ufw_conf_enabled(text: &str) -> Option<bool> {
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
pub(super) fn firewalld_ports_allow(ports: &str, port: u16) -> bool {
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
pub(super) fn command_any_stdout(programs: &[&str], args: &[&str], deadline: Instant) -> Option<String> {
    command_stdout_until(programs, args, deadline)
}

#[cfg(target_os = "linux")]
pub(super) fn linux_firewall(port: u16, deadline: Instant) -> FirewallState {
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

