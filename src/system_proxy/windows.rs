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

async fn read_value(name: &str) -> AppResult<Option<RegValue>> {
    match run_command("reg", &["query", KEY, "/v", name]).await {
        Ok(output) => Ok(parse_value(&output)),
        Err(_) => Ok(None),
    }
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

fn parse_value(output: &str) -> Option<RegValue> {
    for line in output.lines() {
        let Some((_, after_name)) = split_token(line) else {
            continue;
        };
        let Some((kind, after_kind)) = split_token(after_name) else {
            continue;
        };
        if !kind.starts_with("REG_") {
            continue;
        }
        return Some(RegValue {
            kind: kind.to_string(),
            data: after_kind.trim().to_string(),
        });
    }
    None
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
    let mut map = serde_json::Map::new();
    for name in VALUES {
        if let Some(value) = read_value(name).await? {
            map.insert(name.to_string(), serde_json::to_value(value)?);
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
        let value = parse_value(output).expect("解析注册表值");
        assert_eq!(value.kind, "REG_SZ");
        assert_eq!(value.data, "localhost;127.*;a  b");
    }

    #[test]
    fn ignores_lines_without_registry_type() {
        assert!(parse_value("\r\nHKEY_CURRENT_USER\\Software\r\n").is_none());
        assert!(parse_value("ERROR: The system was unable to find the specified registry key").is_none());
    }
}
