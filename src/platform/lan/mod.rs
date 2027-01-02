use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(test)]
use std::net::Ipv4Addr;

mod detect;
mod firewall;

pub use detect::default_physical_interface;
use detect::*;
use firewall::*;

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
        assert!(interface_excluded("vpn-cc-tun"));
        assert!(interface_excluded("sing-box"));
        assert!(interface_excluded("Meta"));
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
        assert_eq!(
            parse_windows_interface_lines("utun8\nvpn-cc-tun\nWi-Fi\n"),
            Some("Wi-Fi".to_string())
        );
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
    fn detects_default_physical_interface_from_route_outputs() {
        assert_eq!(
            parse_route_get_interface("destination: default\n  interface: en0\n"),
            Some("en0".to_string())
        );
        assert_eq!(
            parse_route_get_interface("destination: default\n  interface: utun8\n"),
            None
        );
        assert_eq!(
            parse_scutil_interfaces("Network interfaces: utun8 en0\n"),
            Some("en0".to_string())
        );
        assert_eq!(
            parse_netstat_default_interface(
                "Destination Gateway Flags Netif\n\
                 default 192.168.2.1 UGScg en0\n\
                 default link#1 UGScg utun8\n"
            ),
            Some("en0".to_string())
        );
        let proc_route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            utun8\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n\
            eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\n";
        assert_eq!(
            parse_proc_net_route_interface(proc_route),
            Some("eth0".to_string())
        );
        assert_eq!(
            parse_ip_route_default_interface(
                "default via 192.168.2.1 dev utun8 metric 0\n\
                 default via 192.168.2.1 dev en0 metric 100\n"
            ),
            Some("en0".to_string())
        );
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
