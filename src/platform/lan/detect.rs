use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::str::FromStr;
use std::time::Instant;

use super::command_output_until;

pub(super) fn usable_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(octets[0] == 0
        || octets[0] == 127
        || octets[0] >= 224
        || (octets[0] == 169 && octets[1] == 254))
}

pub(super) fn hotspot_priority(ip: Ipv4Addr) -> u8 {
    match ip.octets() {
        [192, 168, 137, 1] | [192, 168, 2, 1] | [10, 42, 0, 1] => 0,
        _ => 1,
    }
}

pub(super) fn extract_ipv4(text: &str) -> Option<Ipv4Addr> {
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

pub(super) fn push_ip(found: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    if usable_ipv4(ip) && !found.contains(&ip) {
        found.push(ip);
    }
}

pub(super) fn primary_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if usable_ipv4(ip) => Some(ip),
        _ => None,
    }
}

pub(super) fn local_ipv4_addresses(deadline: Instant) -> Vec<String> {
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
pub(super) fn collect_unix_addresses(text: &str, found: &mut Vec<Ipv4Addr>) {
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
pub(super) fn interface_excluded(name: &str) -> bool {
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
pub(super) fn collect_windows_addresses(text: &str, found: &mut Vec<Ipv4Addr>) {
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
pub(super) fn adapter_excluded(header: &str) -> bool {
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

