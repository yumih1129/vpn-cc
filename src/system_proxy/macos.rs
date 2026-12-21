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

async fn services() -> AppResult<Vec<String>> {
    let output = run_command(NETWORKSETUP, &["-listallnetworkservices"]).await?;
    Ok(output
        .lines()
        .skip(1)
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty() && !line.starts_with('*') && !line.contains("disabled"))
        .collect())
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
    _snapshot: &serde_json::Value,
) -> AppResult<()> {
    let port_text = port.to_string();
    let socks_text = socks_port.map(|value| value.to_string());
    let mut first_error: Option<AppError> = None;
    for service in services().await? {
        for command in ["-setwebproxy", "-setsecurewebproxy"] {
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
            ("socks", ("setsocksfirewallproxy", "setsocksfirewallproxystate")),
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
                    previous.port.clone(),
                ];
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
    fn parses_networksetup_proxy_output() {
        let enabled = "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n";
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
