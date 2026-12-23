use std::time::Duration;

use chrono::Local;

use crate::system_proxy::Platform;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug)]
pub struct PlatformInfo {
    pub platform: String,
    pub detected_at: String,
    pub cpu: String,
    pub memory: String,
}

impl PlatformInfo {
    pub fn unknown() -> Self {
        Self {
            platform: "—".to_string(),
            detected_at: "—".to_string(),
            cpu: "—".to_string(),
            memory: "—".to_string(),
        }
    }
}

pub async fn detect() -> PlatformInfo {
    let (platform, cpu, memory) = match std::env::consts::OS {
        "macos" => detect_macos().await,
        "linux" => detect_linux(),
        "windows" => detect_windows().await,
        _ => (None, None, None),
    };
    let fallback = Platform::current().as_str().to_string();
    PlatformInfo {
        platform: platform.unwrap_or(fallback),
        detected_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
        cpu: cpu.unwrap_or_else(|| "—".to_string()),
        memory: memory.unwrap_or_else(|| "—".to_string()),
    }
}

async fn run(program: &str, args: &[&str]) -> Option<String> {
    let mut command = tokio::process::Command::new(program);
    command.args(args);
    command.kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = tokio::time::timeout(PROBE_TIMEOUT, command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = crate::console::decode_output(&output.stdout)
        .trim()
        .to_string();
    (!text.is_empty()).then_some(text)
}

async fn detect_macos() -> (Option<String>, Option<String>, Option<String>) {
    let platform = run("sw_vers", &["-productVersion"])
        .await
        .map(|version| format!("macOS {version}"));
    let brand = run("sysctl", &["-n", "machdep.cpu.brand_string"]).await;
    let cores = run("sysctl", &["-n", "hw.ncpu"]).await;
    let cpu = format_cpu(brand, cores);
    let memory = run("sysctl", &["-n", "hw.memsize"])
        .await
        .and_then(|raw| raw.parse::<u64>().ok())
        .map(format_memory);
    (platform, cpu, memory)
}

fn detect_linux() -> (Option<String>, Option<String>, Option<String>) {
    let os_release = std::fs::read_to_string("/etc/os-release").ok();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok();
    let platform = format_linux_platform(os_release.as_deref(), kernel.as_deref());
    let cpu = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|text| format_linux_cpu(&text));
    let memory = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| parse_meminfo_total(&text))
        .map(format_memory);
    (platform, cpu, memory)
}

async fn detect_windows() -> (Option<String>, Option<String>, Option<String>) {
    let platform = run(
        "reg",
        &[
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        ],
    )
    .await
    .as_deref()
    .and_then(format_windows_platform);
    let brand = run(
        "reg",
        &[
            "query",
            r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "/v",
            "ProcessorNameString",
        ],
    )
    .await
    .as_deref()
    .and_then(|text| reg_value(text, "ProcessorNameString"))
    .or_else(|| std::env::var("PROCESSOR_IDENTIFIER").ok());
    let cores = std::env::var("NUMBER_OF_PROCESSORS").ok();
    let cpu = format_cpu(brand, cores);
    let memory = windows_total_memory().map(format_memory);
    (platform, cpu, memory)
}

pub(crate) fn format_memory(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
}

fn format_cpu(brand: Option<String>, cores: Option<String>) -> Option<String> {
    let brand = brand
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let cores = cores
        .map(|value| value.trim().to_string())
        .filter(|value| value.chars().all(|ch| ch.is_ascii_digit()) && !value.is_empty());
    match (brand, cores) {
        (Some(brand), Some(cores)) => Some(format!("{brand}（{cores} 核）")),
        (Some(brand), None) => Some(brand),
        (None, Some(cores)) => Some(format!("{cores} 核")),
        (None, None) => None,
    }
}

fn format_linux_platform(os_release: Option<&str>, kernel: Option<&str>) -> Option<String> {
    let name = os_release.and_then(os_pretty_name);
    let kernel = kernel
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    match (name, kernel) {
        (Some(name), Some(kernel)) => Some(format!("{name}（{kernel}）")),
        (Some(name), None) => Some(name),
        (None, Some(kernel)) => Some(kernel),
        (None, None) => None,
    }
}

fn os_pretty_name(text: &str) -> Option<String> {
    let pretty = text.lines().find_map(|line| {
        let value = line.strip_prefix("PRETTY_NAME=")?;
        Some(value.trim().trim_matches('"').to_string())
    });
    if let Some(pretty) = pretty.filter(|value| !value.is_empty()) {
        return Some(pretty);
    }
    let name = text.lines().find_map(|line| {
        let value = line.strip_prefix("NAME=")?;
        Some(value.trim().trim_matches('"').to_string())
    })?;
    let version = text.lines().find_map(|line| {
        let value = line.strip_prefix("VERSION_ID=")?;
        Some(value.trim().trim_matches('"').to_string())
    });
    match version.filter(|value| !value.is_empty()) {
        Some(version) => Some(format!("{name} {version}")),
        None => Some(name),
    }
}

pub(crate) fn format_linux_cpu(text: &str) -> Option<String> {
    let cores = text
        .lines()
        .filter(|line| line.trim_start().starts_with("processor"))
        .count();
    let cores = (cores > 0).then(|| cores.to_string());
    let brand = ["model name", "Hardware", "Processor"]
        .iter()
        .find_map(|key| {
            text.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case(key) {
                    let value = value.trim();
                    (!value.is_empty()).then(|| value.to_string())
                } else {
                    None
                }
            })
        })
        .or_else(|| Some(std::env::consts::ARCH.to_string()));
    format_cpu(brand, cores)
}

pub(crate) fn parse_meminfo_total(text: &str) -> Option<u64> {
    let line = text.lines().find(|line| line.starts_with("MemTotal:"))?;
    let value = line.split_once(':')?.1.trim();
    let number = value.split_whitespace().next()?.parse::<u64>().ok()?;
    Some(number * 1024)
}

fn reg_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let trimmed = line.trim_start();
        let rest = trimmed.strip_prefix(key)?;
        let rest = rest.trim_start();
        let type_at = rest.find("REG_")?;
        let value = rest[type_at..]
            .split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ");
        (!value.is_empty()).then_some(value)
    })
}

pub(crate) fn format_windows_platform(text: &str) -> Option<String> {
    let product = reg_value(text, "ProductName")?;
    let build = reg_value(text, "CurrentBuild");
    let display = reg_value(text, "DisplayVersion");
    let is_windows_11 = build
        .as_deref()
        .and_then(|value| value.parse::<u32>().ok())
        .is_some_and(|build| build >= 22000);
    let name = if is_windows_11 && product.contains("Windows 10") {
        product.replace("Windows 10", "Windows 11")
    } else {
        product
    };
    let mut label = name;
    if let Some(display) = display {
        label.push(' ');
        label.push_str(&display);
    }
    if let Some(build) = build {
        label.push_str(&format!("（{build}）"));
    }
    Some(label)
}

#[cfg(windows)]
fn windows_total_memory() -> Option<u64> {
    #[repr(C)]
    #[derive(Default)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
    }

    let mut status = MemoryStatusEx {
        length: std::mem::size_of::<MemoryStatusEx>() as u32,
        ..Default::default()
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    (ok != 0).then_some(status.total_phys)
}

#[cfg(not(windows))]
fn windows_total_memory() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_memory_and_cpu() {
        assert_eq!(format_memory(34_359_738_368), "32.0 GB");
        assert_eq!(
            format_cpu(Some("Apple M1 Pro".to_string()), Some("10".to_string())).as_deref(),
            Some("Apple M1 Pro（10 核）")
        );
        assert_eq!(
            format_cpu(Some("Apple M1 Pro".to_string()), None).as_deref(),
            Some("Apple M1 Pro")
        );
        assert_eq!(format_cpu(None, None), None);
    }

    #[test]
    fn parses_linux_platform_and_cpu() {
        let os_release =
            "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nVERSION_ID=\"24.04\"\n";
        assert_eq!(
            format_linux_platform(Some(os_release), Some("6.8.0-45-generic\n")).as_deref(),
            Some("Ubuntu 24.04.1 LTS（6.8.0-45-generic）")
        );
        let cpuinfo = "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) CPU @ 2.20GHz\n\nprocessor\t: 1\nmodel name\t: Intel(R) Xeon(R) CPU @ 2.20GHz\n";
        assert_eq!(
            format_linux_cpu(cpuinfo).as_deref(),
            Some("Intel(R) Xeon(R) CPU @ 2.20GHz（2 核）")
        );
        let arm = "processor\t: 0\nHardware\t: BCM2835\n";
        assert_eq!(format_linux_cpu(arm).as_deref(), Some("BCM2835（1 核）"));
        assert_eq!(
            parse_meminfo_total("MemTotal:       16302064 kB\n"),
            Some(16_693_313_536)
        );
    }

    #[test]
    fn parses_windows_registry_output() {
        let version = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\n    ProductName    REG_SZ    Windows 10 Pro\n    DisplayVersion    REG_SZ    23H2\n    CurrentBuild    REG_SZ    22631\n";
        assert_eq!(
            format_windows_platform(version).as_deref(),
            Some("Windows 11 Pro 23H2（22631）")
        );
        let cpu = "HKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0\n    ProcessorNameString    REG_SZ    AMD Ryzen 9 5900X 12-Core Processor\n";
        assert_eq!(
            reg_value(cpu, "ProcessorNameString").as_deref(),
            Some("AMD Ryzen 9 5900X 12-Core Processor")
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn detects_current_macos() {
        let info = detect().await;
        assert!(
            info.platform.starts_with("macOS "),
            "platform={}",
            info.platform
        );
        assert!(
            info.cpu.contains('核') || !info.cpu.is_empty(),
            "cpu={}",
            info.cpu
        );
        assert!(info.memory.ends_with(" GB"), "memory={}", info.memory);
        assert_eq!(
            info.detected_at.len(),
            16,
            "detected_at={}",
            info.detected_at
        );
    }
}
