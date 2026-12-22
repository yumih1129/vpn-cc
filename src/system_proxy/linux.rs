use serde_json::{Map, Value as JsonValue};

use crate::error::AppResult;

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
    _snapshot: &JsonValue,
) -> AppResult<()> {
    let port_text = port.to_string();
    let mut groups: Vec<(&str, String)> =
        vec![("http", port_text.clone()), ("https", port_text)];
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
        &[
            "set",
            &schema(""),
            "ignore-hosts",
            "['localhost', '127.0.0.0/8', '::1']",
        ],
    )
    .await?;
    run_command("gsettings", &["set", &schema(""), "mode", "'manual'"]).await?;
    Ok(())
}

pub(super) async fn restore(snapshot: &JsonValue) -> AppResult<()> {
    for (group, key) in GNOME_KEYS {
        let Some(value) = snapshot
            .get(format!("{group}.{key}"))
            .and_then(|item| item.as_str())
        else {
            continue;
        };
        run_command("gsettings", &["set", &schema(group), key, value]).await?;
    }
    Ok(())
}
