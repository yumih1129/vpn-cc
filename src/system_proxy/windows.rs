use serde::{Deserialize, Serialize};

use crate::error::AppResult;

use super::run_command;

const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const VALUES: [&str; 5] = [
    "ProxyEnable",
    "ProxyServer",
    "ProxyOverride",
    "AutoConfigURL",
    "AutoDetect",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RegValue {
    #[serde(rename = "type")]
    kind: String,
    data: String,
}

fn split_token(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    match text.find(|ch: char| ch.is_whitespace()) {
        Some(index) => Some((&text[..index], &text[index..])),
        None => Some((text, "")),
    }
}

fn parse_values(output: &str) -> Vec<(String, RegValue)> {
    let mut values = Vec::new();
    for line in output.lines() {
        let Some((name, after_name)) = split_token(line) else {
            continue;
        };
        let Some((kind, after_kind)) = split_token(after_name) else {
            continue;
        };
        if !kind.starts_with("REG_") {
            continue;
        }
        values.push((
            name.to_string(),
            RegValue {
                kind: kind.to_string(),
                data: after_kind.trim().to_string(),
            },
        ));
    }
    values
}

async fn write_value(name: &str, value: Option<&RegValue>) -> AppResult<()> {
    match value {
        None => {
            let _ = run_command("reg", &["delete", KEY, "/v", name, "/f"]).await;
            Ok(())
        }
        Some(value) => run_command(
            "reg",
            &["add", KEY, "/v", name, "/t", &value.kind, "/d", &value.data, "/f"],
        )
        .await
        .map(|_| ()),
    }
}

pub(super) async fn capture() -> AppResult<serde_json::Value> {
    let output = run_command("reg", &["query", KEY]).await?;
    let mut map = serde_json::Map::new();
    for (name, value) in parse_values(&output) {
        if VALUES.contains(&name.as_str()) {
            map.insert(name, serde_json::to_value(value)?);
        }
    }
    Ok(serde_json::Value::Object(map))
}

pub(super) async fn enable(
    port: u16,
    socks_port: Option<u16>,
    snapshot: &serde_json::Value,
) -> AppResult<()> {
    let previous_bypass = snapshot
        .get("ProxyOverride")
        .and_then(|value| value.get("data"))
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let mut bypass: Vec<String> = previous_bypass
        .split(';')
        .filter(|item| !item.is_empty())
        .map(|item| item.to_string())
        .collect();
    for required in ["localhost", "127.*", "[::1]", "<local>"] {
        if !bypass.iter().any(|item| item == required) {
            bypass.push(required.to_string());
        }
    }
    let text_value = |data: String| RegValue {
        kind: "REG_SZ".to_string(),
        data,
    };
    write_value(
        "ProxyEnable",
        Some(&RegValue {
            kind: "REG_DWORD".to_string(),
            data: "1".to_string(),
        }),
    )
    .await?;
    let mut server = format!("http=127.0.0.1:{port};https=127.0.0.1:{port}");
    if let Some(socks_port) = socks_port {
        server.push_str(&format!(";socks=127.0.0.1:{socks_port}"));
    }
    write_value("ProxyServer", Some(&text_value(server))).await?;
    write_value("ProxyOverride", Some(&text_value(bypass.join(";")))).await?;
    write_value("AutoConfigURL", None).await?;
    write_value(
        "AutoDetect",
        Some(&RegValue {
            kind: "REG_DWORD".to_string(),
            data: "0".to_string(),
        }),
    )
    .await?;
    notify().await;
    Ok(())
}

pub(super) async fn restore(snapshot: &serde_json::Value) -> AppResult<()> {
    for name in VALUES {
        let value = snapshot
            .get(name)
            .and_then(|value| serde_json::from_value::<RegValue>(value.clone()).ok());
        write_value(name, value.as_ref()).await?;
    }
    notify().await;
    Ok(())
}

async fn notify() {
    let script = r#"Add-Type -Namespace VpnTui -Name WinInet -MemberDefinition '[DllImport("wininet.dll", SetLastError=true)] public static extern bool InternetSetOption(System.IntPtr hInternet, int option, System.IntPtr buffer, int length);'; [VpnTui.WinInet]::InternetSetOption([System.IntPtr]::Zero, 39, [System.IntPtr]::Zero, 0) | Out-Null; [VpnTui.WinInet]::InternetSetOption([System.IntPtr]::Zero, 37, [System.IntPtr]::Zero, 0) | Out-Null"#;
    let _ = run_command(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_spacing_inside_registry_values() {
        let output = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyOverride    REG_SZ    localhost;127.*;a  b\r\n";
        let values = parse_values(output);
        let (name, value) = values.first().expect("解析注册表值");
        assert_eq!(name, "ProxyOverride");
        assert_eq!(value.kind, "REG_SZ");
        assert_eq!(value.data, "localhost;127.*;a  b");
    }

    #[test]
    fn parses_multiple_values_and_ignores_other_lines() {
        let output = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyEnable    REG_DWORD    0x1\r\n    ProxyServer    REG_SZ    127.0.0.1:7890\r\n";
        let values = parse_values(output);
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].0, "ProxyEnable");
        assert_eq!(values[1].1.data, "127.0.0.1:7890");
    }

    #[test]
    fn ignores_lines_without_registry_type() {
        assert!(parse_values("\r\nHKEY_CURRENT_USER\\Software\r\n").is_empty());
        assert!(
            parse_values("ERROR: The system was unable to find the specified registry key")
                .is_empty()
        );
    }
}
