use serde_json::{Map, Value as JsonValue};

use crate::error::{AppError, AppResult};

use super::run_command;

const GNOME_KEYS: [(&str, &str); 8] = [
    ("", "mode"),
    ("http", "host"),
    ("http", "port"),
    ("https", "host"),
    ("https", "port"),
    ("socks", "host"),
    ("socks", "port"),
    ("", "ignore-hosts"),
];

fn schema(group: &str) -> String {
    if group.is_empty() {
        "org.gnome.system.proxy".to_string()
    } else {
        format!("org.gnome.system.proxy.{group}")
    }
}

const REQUIRED_IGNORE_HOSTS: [&str; 4] = ["localhost", "127.0.0.0/8", "::1", "<local>"];

fn parse_ignore_hosts(value: &str) -> Option<Vec<String>> {
    let trimmed = value.trim();
    let trimmed = trimmed.strip_prefix("@as ").unwrap_or(trimmed).trim();
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    let mut chars = inner.chars().peekable();
    let mut hosts = Vec::new();
    loop {
        while matches!(chars.peek(), Some(' ' | '\t' | '\n' | '\r' | ',')) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let quote = chars.next()?;
        if quote != '\'' && quote != '"' {
            return None;
        }
        let mut host = String::new();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            if ch == quote {
                closed = true;
                break;
            }
            if ch == '\\' {
                let escaped = chars.next()?;
                host.push(match escaped {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    other => other,
                });
            } else {
                host.push(ch);
            }
        }
        if !closed {
            return None;
        }
        hosts.push(host);
    }
    Some(hosts)
}

fn format_ignore_hosts(hosts: &[String]) -> String {
    let hosts = hosts
        .iter()
        .map(|host| format!("'{}'", host.replace('\\', "\\\\").replace('\'', "\\'")))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{hosts}]")
}

fn merged_ignore_hosts(previous: Option<&str>) -> AppResult<Vec<String>> {
    let mut hosts = match previous {
        Some(value) => parse_ignore_hosts(value)
            .ok_or_else(|| AppError::internal(format!("无法解析系统代理绕行域名：{value}")))?,
        None => Vec::new(),
    };
    for required in REQUIRED_IGNORE_HOSTS {
        if !hosts.iter().any(|host| host == required) {
            hosts.push(required.to_string());
        }
    }
    Ok(hosts)
}

pub(super) fn validate_settings(settings: &JsonValue) -> bool {
    let Some(values) = settings.as_object() else {
        return false;
    };
    GNOME_KEYS.iter().all(|(group, key)| {
        values
            .get(&format!("{group}.{key}"))
            .is_some_and(|value| value.is_string())
    })
}

pub(super) async fn capture() -> AppResult<JsonValue> {
    let mut map = Map::new();
    for (group, key) in GNOME_KEYS {
        let value = run_command("gsettings", &["get", &schema(group), key]).await?;
        map.insert(format!("{group}.{key}"), JsonValue::String(value));
    }
    Ok(JsonValue::Object(map))
}

pub(super) async fn enable(
    port: u16,
    socks_port: Option<u16>,
    snapshot: &JsonValue,
) -> AppResult<()> {
    let port_text = port.to_string();
    let ignore_hosts = merged_ignore_hosts(
        snapshot
            .get(".ignore-hosts")
            .and_then(|value| value.as_str()),
    )?;
    let ignore_hosts_value = format_ignore_hosts(&ignore_hosts);
    let mut groups: Vec<(&str, String)> = vec![("http", port_text.clone()), ("https", port_text)];
    if let Some(socks_port) = socks_port {
        groups.push(("socks", socks_port.to_string()));
    }
    for (group, port_text) in groups {
        let schema_name = schema(group);
        run_command("gsettings", &["set", &schema_name, "host", "127.0.0.1"]).await?;
        run_command("gsettings", &["set", &schema_name, "port", &port_text]).await?;
    }
    if socks_port.is_none() {
        let schema_name = schema("socks");
        run_command("gsettings", &["set", &schema_name, "host", "''"]).await?;
        run_command("gsettings", &["set", &schema_name, "port", "0"]).await?;
    }
    run_command(
        "gsettings",
        &["set", &schema(""), "ignore-hosts", &ignore_hosts_value],
    )
    .await?;
    run_command("gsettings", &["set", &schema(""), "mode", "'manual'"]).await?;
    Ok(())
}

pub(super) async fn restore(snapshot: &JsonValue) -> AppResult<()> {
    let mut failures = Vec::new();
    for (group, key) in GNOME_KEYS {
        let Some(value) = snapshot
            .get(format!("{group}.{key}"))
            .and_then(|item| item.as_str())
        else {
            continue;
        };
        if let Err(error) = run_command("gsettings", &["set", &schema(group), key, value]).await {
            failures.push(format!("{group}.{key}: {}", error.message));
        }
    }
    finish_restore(failures)
}

fn finish_restore(failures: Vec<String>) -> AppResult<()> {
    if failures.is_empty() {
        Ok(())
    } else {
        Err(AppError::internal(format!(
            "还原 GNOME 系统代理设置失败：{}",
            failures.join("；")
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_require_all_gnome_keys_with_string_values() {
        let mut settings = Map::new();
        for (group, key) in GNOME_KEYS {
            settings.insert(
                format!("{group}.{key}"),
                JsonValue::String("value".to_string()),
            );
        }
        assert!(validate_settings(&JsonValue::Object(settings.clone())));

        settings.remove("http.port");
        assert!(!validate_settings(&JsonValue::Object(settings.clone())));
        settings.insert("http.port".to_string(), JsonValue::Number(7890.into()));
        assert!(!validate_settings(&JsonValue::Object(settings)));
        assert!(!validate_settings(&JsonValue::Null));
    }

    #[test]
    fn restore_aggregates_key_failures() {
        let error = finish_restore(vec![
            "http.host: denied".to_string(),
            "https.port: timed out".to_string(),
        ])
        .expect_err("存在失败时必须返回错误");
        assert!(error.message.contains("http.host"), "{}", error.message);
        assert!(error.message.contains("https.port"), "{}", error.message);
        assert!(finish_restore(Vec::new()).is_ok());
    }

    #[test]
    fn merges_required_hosts_without_losing_previous_entries() {
        let hosts = merged_ignore_hosts(Some(
            "['corp.example', 'localhost', '10.0.0.0/8', 'localhost']",
        ))
        .expect("解析绕行域名");
        assert_eq!(
            hosts,
            vec![
                "corp.example",
                "localhost",
                "10.0.0.0/8",
                "localhost",
                "127.0.0.0/8",
                "::1",
                "<local>",
            ]
        );
    }

    #[test]
    fn parses_empty_and_escaped_ignore_hosts() {
        assert!(parse_ignore_hosts("@as []").expect("解析空数组").is_empty());
        assert!(parse_ignore_hosts("[]").expect("解析空数组").is_empty());
        assert_eq!(
            parse_ignore_hosts(r#"['corp\'example', 'back\\slash']"#).expect("解析转义字符串"),
            vec!["corp'example", "back\\slash"]
        );
        assert!(parse_ignore_hosts("not-an-array").is_none());
        assert!(parse_ignore_hosts("['unterminated]").is_none());
    }

    #[test]
    fn formatted_ignore_hosts_round_trip() {
        let hosts = merged_ignore_hosts(Some("['corp.example']")).expect("解析绕行域名");
        let formatted = format_ignore_hosts(&hosts);
        assert_eq!(
            parse_ignore_hosts(&formatted).expect("解析格式化数组"),
            hosts
        );
    }
}
