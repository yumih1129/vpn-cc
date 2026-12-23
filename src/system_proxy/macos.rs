use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

use super::run_command;

const NETWORKSETUP: &str = "/usr/sbin/networksetup";
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct MacProxy {
    enabled: bool,
    server: String,
    port: String,
}

fn parse_proxy(output: &str) -> MacProxy {
    let field = |label: &str| {
        output.lines().find_map(|line| {
            line.trim()
                .strip_prefix(label)
                .map(|value| value.trim().to_string())
        })
    };
    MacProxy {
        enabled: field("Enabled:")
            .map(|value| value.eq_ignore_ascii_case("yes"))
            .unwrap_or(false),
        server: field("Server:").unwrap_or_default(),
        port: field("Port:").unwrap_or_else(|| "0".to_string()),
    }
}

fn parse_autoproxy(output: &str) -> MacProxy {
    let field = |label: &str| {
        output.lines().find_map(|line| {
            line.trim()
                .strip_prefix(label)
                .map(|value| value.trim().to_string())
        })
    };
    MacProxy {
        enabled: field("Enabled:")
            .map(|value| value.eq_ignore_ascii_case("yes"))
            .unwrap_or(false),
        server: field("URL:").unwrap_or_default(),
        port: "0".to_string(),
    }
}

async fn require_admin() -> AppResult<()> {
    let uid = run_command("/usr/bin/id", &["-u"]).await?;
    if uid.trim() == "0" {
        Ok(())
    } else {
        Err(AppError::internal(
            "macOS 修改系统代理需要管理员权限，请使用 sudo 运行 vpn-cc",
        ))
    }
}

pub(super) async fn preflight() -> AppResult<()> {
    require_admin().await
}

async fn services() -> AppResult<Vec<String>> {
    let output = run_command(NETWORKSETUP, &["-listallnetworkservices"]).await?;
    Ok(output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !line.to_ascii_lowercase().contains("asterisk"))
        .filter(|line| !line.starts_with('*'))
        .map(str::to_string)
        .collect())
}

pub(super) fn validate_settings(settings: &serde_json::Value) -> bool {
    settings.as_object().is_some_and(|services| {
        services.values().all(|service| {
            service.as_object().is_some_and(|entry| {
                ["http", "https", "socks", "pac"].iter().all(|key| {
                    entry.get(*key).is_some_and(|value| {
                        serde_json::from_value::<MacProxy>(value.clone()).is_ok()
                    })
                })
            })
        })
    })
}

pub(super) async fn capture() -> AppResult<serde_json::Value> {
    let mut services_map = serde_json::Map::new();
    for service in services().await? {
        let mut entry = serde_json::Map::new();
        for (key, command) in [
            ("http", "getwebproxy"),
            ("https", "getsecurewebproxy"),
            ("socks", "getsocksfirewallproxy"),
        ] {
            let output = run_command(NETWORKSETUP, &[&format!("-{command}"), &service]).await?;
            entry.insert(key.to_string(), serde_json::to_value(parse_proxy(&output))?);
        }
        let pac_output = run_command(NETWORKSETUP, &["-getautoproxyurl", &service]).await?;
        entry.insert(
            "pac".to_string(),
            serde_json::to_value(parse_autoproxy(&pac_output))?,
        );
        services_map.insert(service, serde_json::Value::Object(entry));
    }
    Ok(serde_json::Value::Object(services_map))
}

fn record(first_error: &mut Option<AppError>, result: AppResult<String>) {
    if let Err(error) = result {
        if first_error.is_none() {
            *first_error = Some(error);
        }
    }
}

async fn run_ignoring_error(first_error: &mut Option<AppError>, args: &[String]) {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = run_command(NETWORKSETUP, &refs).await;
    record(first_error, result);
}

pub(super) async fn enable(
    port: u16,
    socks_port: Option<u16>,
    snapshot: &serde_json::Value,
) -> AppResult<()> {
    let port_text = port.to_string();
    let socks_text = socks_port.map(|value| value.to_string());
    let mut first_error: Option<AppError> = None;
    let disable_pac = snapshot.as_object().is_some_and(|services| {
        !services.is_empty() && services.values().all(|entry| entry.get("pac").is_some())
    });
    for service in services().await? {
        if disable_pac {
            run_ignoring_error(
                &mut first_error,
                &[
                    "-setautoproxystate".to_string(),
                    service.clone(),
                    "off".to_string(),
                ],
            )
            .await;
        }
        for (command, state_command) in [
            ("-setwebproxy", "-setwebproxystate"),
            ("-setsecurewebproxy", "-setsecurewebproxystate"),
        ] {
            run_ignoring_error(
                &mut first_error,
                &[
                    command.to_string(),
                    service.clone(),
                    "127.0.0.1".to_string(),
                    port_text.clone(),
                ],
            )
            .await;
            run_ignoring_error(
                &mut first_error,
                &[state_command.to_string(), service.clone(), "on".to_string()],
            )
            .await;
        }
        match &socks_text {
            Some(socks_text) => {
                run_ignoring_error(
                    &mut first_error,
                    &[
                        "-setsocksfirewallproxy".to_string(),
                        service.clone(),
                        "127.0.0.1".to_string(),
                        socks_text.clone(),
                    ],
                )
                .await;
                run_ignoring_error(
                    &mut first_error,
                    &[
                        "-setsocksfirewallproxystate".to_string(),
                        service.clone(),
                        "on".to_string(),
                    ],
                )
                .await;
            }
            None => {
                run_ignoring_error(
                    &mut first_error,
                    &[
                        "-setsocksfirewallproxystate".to_string(),
                        service.clone(),
                        "off".to_string(),
                    ],
                )
                .await;
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

pub(super) async fn restore(snapshot: &serde_json::Value) -> AppResult<()> {
    let Some(services_map) = snapshot.as_object() else {
        return Ok(());
    };
    let mut first_error: Option<AppError> = None;
    for (service, settings) in services_map {
        for (key, setters) in [
            ("http", ("setwebproxy", "setwebproxystate")),
            ("https", ("setsecurewebproxy", "setsecurewebproxystate")),
            (
                "socks",
                ("setsocksfirewallproxy", "setsocksfirewallproxystate"),
            ),
            ("pac", ("setautoproxyurl", "setautoproxystate")),
        ] {
            let Some(previous) = settings
                .get(key)
                .and_then(|value| serde_json::from_value::<MacProxy>(value.clone()).ok())
            else {
                continue;
            };
            let mut args: Vec<String> = Vec::new();
            if !previous.server.is_empty() {
                args = vec![
                    format!("-{}", setters.0),
                    service.clone(),
                    previous.server.clone(),
                ];
                if key != "pac" {
                    args.push(previous.port.clone());
                }
            } else {
                let mut clear = vec![format!("-{}", setters.0), service.clone(), String::new()];
                if key != "pac" {
                    clear.push("0".to_string());
                }
                let refs: Vec<&str> = clear.iter().map(String::as_str).collect();
                record(&mut first_error, run_command(NETWORKSETUP, &refs).await);
            }
            let state_args = vec![
                format!("-{}", setters.1),
                service.clone(),
                if previous.enabled { "on" } else { "off" }.to_string(),
            ];
            for group in [args, state_args] {
                if group.is_empty() {
                    continue;
                }
                let refs: Vec<&str> = group.iter().map(String::as_str).collect();
                if let Err(error) = run_command(NETWORKSETUP, &refs).await {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_require_recognizable_service_entries() {
        let proxy = serde_json::json!({
            "enabled": true,
            "server": "127.0.0.1",
            "port": "7890"
        });
        let service = serde_json::json!({
            "http": proxy.clone(),
            "https": proxy.clone(),
            "socks": proxy.clone(),
            "pac": {"enabled": false, "server": "", "port": "0"}
        });
        assert!(validate_settings(&serde_json::json!({
            "Wi-Fi": service
        })));
        assert!(validate_settings(&serde_json::json!({})));

        assert!(!validate_settings(&serde_json::json!({
            "Wi-Fi": {"http": proxy.clone()}
        })));
        assert!(!validate_settings(&serde_json::json!({
            "Wi-Fi": {
                "http": proxy,
                "https": proxy,
                "socks": proxy,
                "pac": {"enabled": "no", "server": "", "port": "0"}
            }
        })));
        assert!(!validate_settings(&serde_json::json!([])));
    }

    #[test]
    fn parses_networksetup_proxy_output() {
        let enabled =
            "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n";
        let parsed = parse_proxy(enabled);
        assert!(parsed.enabled);
        assert_eq!(parsed.server, "127.0.0.1");
        assert_eq!(parsed.port, "7890");

        let disabled = "Enabled: No\nServer: \nPort: 0\n";
        let parsed = parse_proxy(disabled);
        assert!(!parsed.enabled);
        assert_eq!(parsed.server, "");
        assert_eq!(parsed.port, "0");
    }
}
