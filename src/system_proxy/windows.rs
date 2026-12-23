use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

use super::{command_error, run_command, run_command_status};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegDeleteOutcome {
    Deleted,
    Failed,
}

fn classify_reg_delete(success: bool, _output: &str) -> RegDeleteOutcome {
    if success {
        RegDeleteOutcome::Deleted
    } else {
        RegDeleteOutcome::Failed
    }
}

fn registry_delete_script(name: &str) -> String {
    let name = name.replace('\'', "''");
    format!(
        r#"$ErrorActionPreference = 'Stop'
$base = $null
try {{
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Default)
    $key = $base.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Internet Settings', $true)
    if ($null -ne $key) {{
        try {{ $key.DeleteValue('{name}', $false) }} finally {{ $key.Dispose() }}
    }}
    exit 0
}} catch {{
    [Console]::Error.WriteLine($_.Exception.GetType().FullName + ': ' + $_.Exception.Message)
    exit 1
}} finally {{
    if ($null -ne $base) {{ $base.Dispose() }}
}}"#
    )
}

async fn delete_value(name: &str) -> AppResult<()> {
    let script = registry_delete_script(name);
    let output = run_command_status(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    )
    .await?;
    let detail = format!(
        "{}{}",
        crate::console::decode_output(&output.stdout),
        crate::console::decode_output(&output.stderr)
    );
    match classify_reg_delete(output.status.success(), &detail) {
        RegDeleteOutcome::Deleted => Ok(()),
        RegDeleteOutcome::Failed => Err(command_error("powershell.exe", &output)),
    }
}

async fn write_value(name: &str, value: Option<&RegValue>) -> AppResult<()> {
    match value {
        None => delete_value(name).await,
        Some(value) => run_command(
            "reg",
            &[
                "add",
                KEY,
                "/v",
                name,
                "/t",
                &value.kind,
                "/d",
                &value.data,
                "/f",
            ],
        )
        .await
        .map(|_| ()),
    }
}

pub(super) fn validate_settings(settings: &serde_json::Value) -> bool {
    let Some(values) = settings.as_object() else {
        return false;
    };
    VALUES.iter().all(|name| match values.get(*name) {
        Some(serde_json::Value::Null) | None => true,
        Some(value) => serde_json::from_value::<RegValue>(value.clone()).is_ok(),
    })
}

pub(super) async fn capture() -> AppResult<serde_json::Value> {
    let output = run_command("reg", &["query", KEY]).await?;
    let values = parse_values(&output);
    let mut map = serde_json::Map::new();
    for name in VALUES {
        let value = values
            .iter()
            .find(|(found, _)| found.as_str() == name)
            .map(|(_, value)| serde_json::to_value(value))
            .transpose()?
            .unwrap_or(serde_json::Value::Null);
        map.insert(name.to_string(), value);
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
    notify().await?;
    Ok(())
}

pub(super) async fn restore(snapshot: &serde_json::Value) -> AppResult<()> {
    let mut failures = Vec::new();
    for name in VALUES {
        let value = match snapshot.get(name) {
            Some(serde_json::Value::Null) => None,
            Some(value) => match serde_json::from_value::<RegValue>(value.clone()) {
                Ok(value) => Some(value),
                Err(error) => {
                    failures.push(format!("{name}: 备份值无效：{error}"));
                    continue;
                }
            },
            None => None,
        };
        if let Err(error) = write_value(name, value.as_ref()).await {
            failures.push(format!("{name}: {}", error.message));
        }
    }
    let notify_result = notify().await;
    finish_restore(failures, notify_result)
}

fn finish_restore(mut failures: Vec<String>, notify_result: AppResult<()>) -> AppResult<()> {
    if let Err(error) = notify_result {
        failures.push(format!("notify: {}", error.message));
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(AppError::internal(format!(
            "还原注册表值失败：{}",
            failures.join("；")
        )))
    }
}

const NOTIFY_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'; Add-Type -Namespace VpnTui -Name WinInet -MemberDefinition '[DllImport("wininet.dll", SetLastError=true)] public static extern bool InternetSetOption(System.IntPtr hInternet, int option, System.IntPtr buffer, int length);'; if (-not [VpnTui.WinInet]::InternetSetOption([System.IntPtr]::Zero, 39, [System.IntPtr]::Zero, 0)) { throw 'InternetSetOption(39) failed' }; if (-not [VpnTui.WinInet]::InternetSetOption([System.IntPtr]::Zero, 37, [System.IntPtr]::Zero, 0)) { throw 'InternetSetOption(37) failed' }"#;

async fn notify() -> AppResult<()> {
    run_command(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", NOTIFY_SCRIPT],
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_allow_missing_legacy_values_and_reject_invalid_types() {
        let mut settings = serde_json::Map::new();
        for name in VALUES {
            settings.insert(name.to_string(), serde_json::Value::Null);
        }
        assert!(validate_settings(&serde_json::Value::Object(
            settings.clone()
        )));

        settings.insert(
            "ProxyEnable".to_string(),
            serde_json::json!({"type": "REG_DWORD", "data": "0x1"}),
        );
        settings.insert(
            "ProxyServer".to_string(),
            serde_json::json!({"type": "REG_SZ", "data": "127.0.0.1:7890"}),
        );
        assert!(validate_settings(&serde_json::Value::Object(
            settings.clone()
        )));

        settings.remove("AutoDetect");
        assert!(validate_settings(&serde_json::Value::Object(
            settings.clone()
        )));
        settings.insert("AutoDetect".to_string(), serde_json::Value::Null);
        settings.insert(
            "ProxyEnable".to_string(),
            serde_json::json!({"type": 1, "data": "1"}),
        );
        assert!(!validate_settings(&serde_json::Value::Object(settings)));
        assert!(!validate_settings(&serde_json::json!([])));
    }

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
    fn registry_delete_uses_language_independent_status() {
        assert_eq!(
            classify_reg_delete(true, "The operation completed successfully.\r\n"),
            RegDeleteOutcome::Deleted
        );
        for output in [
            "ERROR: Access is denied.\r\n",
            "ERROR: The registry key is in use.\r\n",
            "ERROR: 拒绝访问。\r\n",
            "ERROR: 系统找不到指定的注册表项或值。\r\n",
            "ERROR: The system was unable to find the specified registry key or value.\r\n",
        ] {
            assert_eq!(
                classify_reg_delete(false, output),
                RegDeleteOutcome::Failed,
                "{output}"
            );
        }
    }

    #[test]
    fn registry_delete_script_uses_registry_api() {
        let script = registry_delete_script("AutoConfigURL");
        assert!(script.contains("DeleteValue('AutoConfigURL', $false)"));
        assert!(script.contains("[Microsoft.Win32.RegistryKey]::OpenBaseKey"));
        assert!(!script.contains("reg.exe delete"));
    }

    #[test]
    fn notify_failure_prevents_successful_restore() {
        let error = finish_restore(Vec::new(), Err(AppError::internal("notify failed")))
            .expect_err("通知失败不应报告还原成功");
        assert!(error.message.contains("notify failed"), "{}", error.message);

        let error = finish_restore(
            vec!["ProxyEnable: access denied".to_string()],
            Err(AppError::internal("notify failed")),
        )
        .expect_err("注册表与通知失败应合并返回");
        assert!(error.message.contains("ProxyEnable"), "{}", error.message);
        assert!(error.message.contains("notify failed"), "{}", error.message);
        assert!(finish_restore(Vec::new(), Ok(())).is_ok());
    }

    #[test]
    fn notify_script_checks_internet_set_option_result() {
        assert!(NOTIFY_SCRIPT.contains("if (-not [VpnTui.WinInet]::InternetSetOption"));
        assert!(NOTIFY_SCRIPT.contains("InternetSetOption(39) failed"));
        assert!(NOTIFY_SCRIPT.contains("InternetSetOption(37) failed"));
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
