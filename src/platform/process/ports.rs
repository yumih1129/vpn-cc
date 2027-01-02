use std::collections::{HashMap, HashSet};

pub fn resolve(ports: &[u16]) -> HashMap<u16, String> {
    let mut wanted = ports.to_vec();
    wanted.sort_unstable();
    wanted.dedup();
    if wanted.is_empty() {
        return HashMap::new();
    }
    platform::resolve(&wanted)
}

pub fn resolve_pids(ports: &[u16]) -> HashMap<u16, Vec<u32>> {
    let mut wanted = ports.to_vec();
    wanted.sort_unstable();
    wanted.dedup();
    if wanted.is_empty() {
        return HashMap::new();
    }
    platform::resolve_pids(&wanted)
}

pub fn listening(ports: &[u16]) -> HashSet<u16> {
    let mut wanted = ports.to_vec();
    wanted.sort_unstable();
    wanted.dedup();
    if wanted.is_empty() {
        return HashSet::new();
    }
    platform::listening(&wanted)
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_net(content: &str, ports: &[u16]) -> Vec<(String, u16)> {
    let mut sockets = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some(port) = fields[1]
            .rsplit_once(':')
            .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
        else {
            continue;
        };
        if !ports.contains(&port) || fields[9] == "0" {
            continue;
        }
        sockets.push((fields[9].to_string(), port));
    }
    sockets
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_listening(content: &str, ports: &[u16]) -> Vec<u16> {
    let mut matched = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[3] != "0A" {
            continue;
        }
        let Some(port) = fields[1]
            .rsplit_once(':')
            .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
        else {
            continue;
        };
        if ports.contains(&port) && !matched.contains(&port) {
            matched.push(port);
        }
    }
    matched
}

#[cfg(any(windows, test))]
fn parse_windows_netstat_listening(output: &str, ports: &[u16]) -> Vec<u16> {
    let mut matched = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4
            || !fields[0].eq_ignore_ascii_case("TCP")
            || !fields[3].eq_ignore_ascii_case("LISTENING")
        {
            continue;
        }
        let Some(port) = fields[1]
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
        else {
            continue;
        };
        if ports.contains(&port) && !matched.contains(&port) {
            matched.push(port);
        }
    }
    matched
}

#[cfg(any(target_os = "macos", test))]
fn basename(path: &str) -> String {
    path.trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string()
}

#[cfg(any(target_os = "macos", test))]
fn parse_lsof(output: &str, ports: &[u16]) -> Vec<(u16, u32)> {
    let mut matched = Vec::new();
    let mut pid = 0u32;
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            pid = rest.trim().parse::<u32>().unwrap_or(0);
            continue;
        }
        let Some(name) = line.strip_prefix('n') else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let Some(local) = name
            .split_whitespace()
            .next()
            .and_then(|value| value.split("->").next())
        else {
            continue;
        };
        let Some(port) = local
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
        else {
            continue;
        };
        if ports.contains(&port) {
            matched.push((port, pid));
        }
    }
    matched
}

#[cfg(any(target_os = "macos", test))]
fn parse_ps(output: &str) -> HashMap<u32, String> {
    let mut table = HashMap::new();
    for line in output.lines() {
        let Some((pid, comm)) = line.trim().split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid.parse::<u32>() else {
            continue;
        };
        let name = basename(comm);
        if !name.is_empty() {
            table.insert(pid, name);
        }
    }
    table
}

#[cfg(any(windows, test))]
fn parse_netstat(output: &str, ports: &[u16]) -> Vec<(u16, u32)> {
    let mut matched = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4
            || !fields[0].eq_ignore_ascii_case("TCP") && !fields[0].eq_ignore_ascii_case("UDP")
        {
            continue;
        }
        let Some(port) = fields[1]
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
        else {
            continue;
        };
        let Some(pid) = fields.last().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        if ports.contains(&port) {
            matched.push((port, pid));
        }
    }
    matched
}

#[cfg(any(windows, test))]
fn parse_tasklist(output: &str) -> HashMap<u32, String> {
    let mut table = HashMap::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split("\",\"").collect();
        if fields.len() < 2 {
            continue;
        }
        let name = fields[0].trim_matches('"');
        let Ok(pid) = fields[1].trim_matches('"').parse::<u32>() else {
            continue;
        };
        if !name.is_empty() {
            table.insert(pid, name.to_string());
        }
    }
    table
}

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::{HashMap, HashSet};
    use std::fs;

    const TABLES: [&str; 4] = [
        "/proc/net/tcp",
        "/proc/net/tcp6",
        "/proc/net/udp",
        "/proc/net/udp6",
    ];

    pub(super) fn resolve(ports: &[u16]) -> HashMap<u16, String> {
        let mut sockets: Vec<(String, u16)> = Vec::new();
        for table in TABLES {
            let Ok(content) = fs::read_to_string(table) else {
                continue;
            };
            sockets.extend(super::parse_proc_net(&content, ports));
        }
        let mut result = HashMap::new();
        if sockets.is_empty() {
            return result;
        }
        let Ok(entries) = fs::read_dir("/proc") else {
            return result;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|value| value.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let Some(inode) = target
                    .to_str()
                    .and_then(|value| value.strip_prefix("socket:["))
                    .and_then(|value| value.strip_suffix(']'))
                else {
                    continue;
                };
                let Some((_, port)) = sockets.iter().find(|(item, _)| item == inode) else {
                    continue;
                };
                if result.contains_key(port) {
                    continue;
                }
                if let Some(process) = process_name(pid) {
                    result.insert(*port, process);
                }
            }
            if result.len() == ports.len() {
                break;
            }
        }
        result
    }

    pub(super) fn listening(ports: &[u16]) -> HashSet<u16> {
        let mut matched: HashSet<u16> = HashSet::new();
        for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let Ok(content) = fs::read_to_string(table) else {
                continue;
            };
            matched.extend(super::parse_proc_net_listening(&content, ports));
        }
        matched
    }

    pub(super) fn resolve_pids(ports: &[u16]) -> HashMap<u16, Vec<u32>> {
        let mut sockets: Vec<(String, u16)> = Vec::new();
        for table in TABLES {
            let Ok(content) = fs::read_to_string(table) else {
                continue;
            };
            sockets.extend(super::parse_proc_net(&content, ports));
        }
        let mut result: HashMap<u16, Vec<u32>> = HashMap::new();
        if sockets.is_empty() {
            return result;
        }
        let Ok(entries) = fs::read_dir("/proc") else {
            return result;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|value| value.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            let mut matched_ports: Vec<u16> = Vec::new();
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let Some(inode) = target
                    .to_str()
                    .and_then(|value| value.strip_prefix("socket:["))
                    .and_then(|value| value.strip_suffix(']'))
                else {
                    continue;
                };
                for (item, port) in &sockets {
                    if item == inode {
                        matched_ports.push(*port);
                    }
                }
            }
            for port in matched_ports {
                let owners = result.entry(port).or_default();
                if !owners.contains(&pid) {
                    owners.push(pid);
                }
            }
        }
        result
    }

    fn process_name(pid: u32) -> Option<String> {
        if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
            if let Some(name) = exe.file_name().and_then(|value| value.to_str()) {
                let name = name.strip_suffix(" (deleted)").unwrap_or(name).trim();
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
        let content = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
        let name = content.trim();
        if name.is_empty() {
            None
        } else {
            Some(name.to_string())
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::collections::{HashMap, HashSet};
    use std::process::Command;

    const LSOF: &str = "/usr/sbin/lsof";
    const PS: &str = "/bin/ps";

    fn run(programs: [&str; 2], args: &[&str]) -> Option<std::process::Output> {
        programs.into_iter().find_map(|program| {
            Command::new(program)
                .args(args)
                .env("LC_ALL", "C")
                .output()
                .ok()
                .filter(|output| output.status.success())
        })
    }

    pub(super) fn resolve(ports: &[u16]) -> HashMap<u16, String> {
        let mut result = HashMap::new();
        let Some(output) = run([LSOF, "lsof"], &["-nP", "-Fpn", "-i"]) else {
            return result;
        };
        let text = String::from_utf8_lossy(&output.stdout);
        let matched = super::parse_lsof(&text, ports);
        if matched.is_empty() {
            return result;
        }
        let mut pids: Vec<u32> = matched.iter().map(|(_, pid)| *pid).collect();
        pids.sort_unstable();
        pids.dedup();
        let list = pids
            .iter()
            .map(|pid| pid.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let Some(names) = run([PS, "ps"], &["-o", "pid=,comm=", "-p", &list]) else {
            return result;
        };
        let table = super::parse_ps(&String::from_utf8_lossy(&names.stdout));
        for (port, pid) in matched {
            if let Some(name) = table.get(&pid) {
                result.insert(port, name.clone());
            }
        }
        result
    }

    pub(super) fn listening(ports: &[u16]) -> HashSet<u16> {
        let Some(output) = run([LSOF, "lsof"], &["-nP", "-Fpn", "-iTCP", "-sTCP:LISTEN"])
        else {
            return HashSet::new();
        };
        let text = String::from_utf8_lossy(&output.stdout);
        super::parse_lsof(&text, ports)
            .into_iter()
            .map(|(port, _)| port)
            .collect()
    }

    pub(super) fn resolve_pids(ports: &[u16]) -> HashMap<u16, Vec<u32>> {
        let mut result: HashMap<u16, Vec<u32>> = HashMap::new();
        let Some(output) = run([LSOF, "lsof"], &["-nP", "-Fpn", "-i"]) else {
            return result;
        };
        let text = String::from_utf8_lossy(&output.stdout);
        for (port, pid) in super::parse_lsof(&text, ports) {
            let owners = result.entry(port).or_default();
            if !owners.contains(&pid) {
                owners.push(pid);
            }
        }
        result
    }
}

#[cfg(windows)]
mod platform {
    use std::collections::{HashMap, HashSet};
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub(super) fn resolve(ports: &[u16]) -> HashMap<u16, String> {
        let mut result = HashMap::new();
        let mut matched = Vec::new();
        for protocol in ["tcp", "udp", "tcpv6", "udpv6"] {
            let Ok(output) = Command::new("netstat")
                .args(["-ano", "-p", protocol])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            else {
                continue;
            };
            matched.extend(super::parse_netstat(
                &crate::console::decode_output(&output.stdout),
                ports,
            ));
        }
        if matched.is_empty() {
            return result;
        }
        let Ok(output) = Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return result;
        };
        let table = super::parse_tasklist(&crate::console::decode_output(&output.stdout));
        for (port, pid) in matched {
            if let Some(name) = table.get(&pid) {
                result.insert(port, name.clone());
            }
        }
        result
    }

    pub(super) fn listening(ports: &[u16]) -> HashSet<u16> {
        let mut matched: HashSet<u16> = HashSet::new();
        for protocol in ["tcp", "tcpv6"] {
            let Ok(output) = Command::new("netstat")
                .args(["-ano", "-p", protocol])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            else {
                continue;
            };
            matched.extend(super::parse_windows_netstat_listening(
                &crate::console::decode_output(&output.stdout),
                ports,
            ));
        }
        matched
    }

    pub(super) fn resolve_pids(ports: &[u16]) -> HashMap<u16, Vec<u32>> {
        let mut result: HashMap<u16, Vec<u32>> = HashMap::new();
        for protocol in ["tcp", "udp", "tcpv6", "udpv6"] {
            let Ok(output) = Command::new("netstat")
                .args(["-ano", "-p", protocol])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            else {
                continue;
            };
            for (port, pid) in
                super::parse_netstat(&crate::console::decode_output(&output.stdout), ports)
            {
                let owners = result.entry(port).or_default();
                if !owners.contains(&pid) {
                    owners.push(pid);
                }
            }
        }
        result
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use std::collections::{HashMap, HashSet};

    pub(super) fn resolve(_ports: &[u16]) -> HashMap<u16, String> {
        HashMap::new()
    }

    pub(super) fn resolve_pids(_ports: &[u16]) -> HashMap<u16, Vec<u32>> {
        HashMap::new()
    }

    pub(super) fn listening(ports: &[u16]) -> HashSet<u16> {
        ports
            .iter()
            .copied()
            .filter(|port| std::net::TcpListener::bind(("127.0.0.1", *port)).is_err())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lsof_and_ps_output() {
        let lsof = "p27268\nf10\nn127.0.0.1:47891->127.0.0.1:57428\np27427\nf5\nn127.0.0.1:57428->127.0.0.1:47891\nf6\nn*:5353\n";
        assert_eq!(
            parse_lsof(lsof, &[57428, 5353]),
            vec![(57428, 27427), (5353, 27427)]
        );
        let ps = "27427 /usr/bin/curl\n27268 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n";
        let table = parse_ps(ps);
        assert_eq!(table.get(&27427).map(String::as_str), Some("curl"));
        assert_eq!(table.get(&27268).map(String::as_str), Some("Google Chrome"));
    }

    #[test]
    fn parses_proc_net_tables() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:E020 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 123456 1 0 100 0 0 10 0\n   1: 0100007F:1F90 0100007F:E020 01 00000000:00000000 00:00000000 00000000  1000        0 654321 1 0 100 0 0 10 0\n";
        assert_eq!(
            parse_proc_net(table, &[57376]),
            vec![("123456".to_string(), 57376)]
        );
        assert!(parse_proc_net(table, &[9090]).is_empty());
        let listening = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:2382 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 123456 1 0 100 0 0 10 0\n   1: 0100007F:2383 00000000:0000 06 00000000:00000000 00:00000000 00000000  1000        0 654321 1 0 100 0 0 10 0\n";
        assert_eq!(parse_proc_net_listening(listening, &[9090, 9091]), vec![9090]);
    }

    #[test]
    fn parses_windows_tools_output() {
        let netstat = "\n活动连接\n\n  协议  本地地址          外部地址        状态           PID\n  TCP    127.0.0.1:57428        127.0.0.1:7890         ESTABLISHED     27427\n  UDP    [::1]:5353         *:*                                    1234\n  TCP    127.0.0.1:9090         0.0.0.0:0              LISTENING       4321\n";
        assert_eq!(
            parse_netstat(netstat, &[57428, 5353]),
            vec![(57428, 27427), (5353, 1234)]
        );
        let netstat_v6 =
            "  TCP    [::1]:57428        [::1]:7890             ESTABLISHED     27427\n";
        assert_eq!(
            parse_netstat(netstat_v6, &[57428]),
            vec![(57428, 27427)]
        );
        assert_eq!(
            parse_windows_netstat_listening(netstat, &[9090, 7890]),
            vec![9090]
        );
        let tasklist = "\"curl.exe\",\"27427\",\"Console\",\"1\",\"12,345 K\"\r\n\"chrome.exe\",\"1234\",\"Console\",\"1\",\"99,000 K\"\r\n";
        let table = parse_tasklist(tasklist);
        assert_eq!(table.get(&27427).map(String::as_str), Some("curl.exe"));
        assert_eq!(table.get(&1234).map(String::as_str), Some("chrome.exe"));
    }
}
