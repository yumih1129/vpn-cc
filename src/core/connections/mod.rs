use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use crate::config::NodeTags;
use crate::core::logs::logparse;
use crate::core::model::types::ConnectionRow;
use crate::core::runtime::UNKNOWN_PROCESS;

pub(crate) fn via_proxy(chains: &[String]) -> bool {
    !chains.is_empty()
        && !chains.iter().any(|name| {
            matches!(
                name.as_str(),
                "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
            )
        })
}

pub(crate) fn item_chains_via_proxy(item: &serde_json::Value) -> bool {
    let Some(chains) = item.get("chains").and_then(|value| value.as_array()) else {
        return false;
    };
    let mut any = false;
    for value in chains {
        let Some(name) = value.as_str() else {
            continue;
        };
        any = true;
        if matches!(
            name,
            "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
        ) {
            return false;
        }
    }
    any
}

pub(crate) fn sort_connections(rows: &mut [ConnectionRow]) {
    rows.sort_by(|left, right| right.start.cmp(&left.start));
}

pub(crate) fn node_name_from_runtime(tags: &NodeTags, runtime: &str) -> String {
    tags.original(runtime).unwrap_or(runtime).to_string()
}

pub(crate) fn display_chain_name(tags: Option<&NodeTags>, name: &str) -> String {
    tags.and_then(|tags| tags.original(name))
        .unwrap_or(name)
        .to_string()
}

pub(crate) fn canonical_builtin_chain(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_uppercase().as_str() {
        "DIRECT" | "PASS" | "COMPATIBLE" => Some("DIRECT"),
        "REJECT" | "REJECT-DROP" | "REJECT-TINYGIF" => Some("REJECT"),
        _ => None,
    }
}

pub(crate) fn known_chain_node(tags: Option<&NodeTags>, names: &[&str]) -> Option<String> {
    let tags = tags?;
    names.iter().find_map(|name| {
        let resolved = tags.resolve(name)?;
        let display = tags.original(&resolved).unwrap_or(resolved.as_str());
        Some(display.to_string())
    })
}

pub(crate) fn normalize_connection_row(row: &mut ConnectionRow, tags: Option<&NodeTags>) {
    let source = if row.raw_chains.is_empty() {
        row.chains.clone()
    } else {
        row.raw_chains.clone()
    };
    row.raw_chains = source
        .iter()
        .map(|name| display_chain_name(tags, name))
        .collect();
    let names: Vec<&str> = source
        .iter()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .collect();
    let Some(first) = names.first().copied() else {
        row.chains.clear();
        return;
    };
    if let Some(builtin) = names
        .iter()
        .find_map(|name| canonical_builtin_chain(name))
    {
        row.chains = vec![builtin.to_string()];
        return;
    }
    if let Some(node) = known_chain_node(tags, &names) {
        row.chains = vec![node];
        return;
    }
    row.chains = vec![display_chain_name(tags, first)];
}

pub(crate) fn sanitize_rule_field(raw: &str) -> String {
    raw.replace(['\n', '\r', '\t'], " ").trim().to_string()
}

pub(crate) fn normalize_rule_kind(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let mut normalized = String::new();
    for (index, ch) in chars.iter().copied().enumerate() {
        if ch.is_whitespace() || ch == '_' || ch == '-' {
            if !normalized.is_empty() && !normalized.ends_with('-') {
                normalized.push('-');
            }
            continue;
        }
        if ch.is_ascii_uppercase() {
            let previous = index
                .checked_sub(1)
                .and_then(|value| chars.get(value))
                .copied();
            let next = chars.get(index + 1).copied();
            let previous_lower = previous.is_some_and(|value| value.is_ascii_lowercase());
            let acronym_boundary = previous.is_some_and(|value| value.is_ascii_uppercase())
                && next.is_some_and(|value| value.is_ascii_lowercase());
            if !normalized.is_empty()
                && !normalized.ends_with('-')
                && (previous_lower || acronym_boundary)
            {
                normalized.push('-');
            }
        }
        normalized.push(ch.to_ascii_uppercase());
    }
    let normalized = normalized.trim_matches('-');
    normalized
        .replace("SRC-GEO-IP", "SRC-GEOIP")
        .replace("GEO-IP", "GEOIP")
        .replace("GEO-SITE", "GEOSITE")
        .replace("IPCIDR6", "IP-CIDR6")
        .replace("IPCIDR", "IP-CIDR")
}

pub(crate) fn format_singbox_rule(raw: &str, target: Option<&str>) -> Option<String> {
    let (matcher, action) = raw.split_once("=>")?;
    let matcher = matcher.trim();
    let action = action.trim();
    let fallback_target = target.map(sanitize_rule_field).unwrap_or_default();
    let target = if action.is_empty() {
        fallback_target
    } else {
        sanitize_rule_field(action)
    };
    if target.is_empty() {
        return None;
    }
    let (kind, payload) = if matcher.eq_ignore_ascii_case("final") {
        ("MATCH".to_string(), None)
    } else if let Some((field, payload)) = matcher.split_once(':') {
        (normalize_rule_kind(field), Some(payload))
    } else {
        (normalize_rule_kind(matcher), None)
    };
    if kind.is_empty() {
        return None;
    }
    let mut parts = vec![kind];
    if let Some(payload) = payload.map(sanitize_rule_field).filter(|value| !value.is_empty()) {
        parts.push(payload);
    }
    parts.push(sanitize_rule_field(&target));
    Some(parts.join(","))
}

pub(crate) fn connection_rule(item: &serde_json::Value, chains: &[String]) -> Option<String> {
    let raw = item
        .get("rule")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    let target = chains
        .iter()
        .rev()
        .map(|value| value.trim())
        .find(|value| !value.is_empty());
    if raw.contains("=>") {
        return format_singbox_rule(raw, target);
    }
    let kind = normalize_rule_kind(raw);
    if kind.is_empty() {
        return None;
    }
    if kind == "FINAL" {
        let target = sanitize_rule_field(target?);
        return (!target.is_empty()).then(|| format!("MATCH,{target}"));
    }
    let mut parts = vec![kind];
    if let Some(payload) = item
        .get("rulePayload")
        .and_then(serde_json::Value::as_str)
        .map(sanitize_rule_field)
        .filter(|value| !value.is_empty())
    {
        parts.push(payload);
    }
    if let Some(target) = target
        .map(sanitize_rule_field)
        .filter(|value| !value.is_empty())
    {
        parts.push(target);
    }
    Some(parts.join(","))
}

pub(crate) fn xray_access_row(
    seq: u64,
    access: logparse::XrayAccess,
    timestamp: &str,
) -> Option<ConnectionRow> {
    let outbound = access.outbound.trim();
    let raw_chains = match logparse::classify_outbound(outbound) {
        None => return None,
        Some("DIRECT") => vec!["DIRECT".to_string()],
        Some(_) => vec![outbound.to_string()],
    };
    Some(ConnectionRow {
        id: format!("xray-{seq}"),
        network: access.network,
        host: access.host,
        port: access.port,
        process: UNKNOWN_PROCESS.to_string(),
        chains: raw_chains.clone(),
        raw_chains,
        rule: None,
        upload: 0,
        download: 0,
        start: timestamp.to_string(),
        active: false,
    })
}

fn strip_process_owner_suffix(raw: &str) -> &str {
    let trimmed = raw.trim();
    let Some(open) = trimmed.rfind(" (") else {
        return trimmed;
    };
    if !trimmed.ends_with(')') {
        return trimmed;
    }
    let suffix = &trimmed[open + 2..trimmed.len() - 1];
    if suffix.is_empty() {
        return trimmed;
    }
    let numeric = suffix.chars().all(|ch| ch.is_ascii_digit());
    let user = suffix == "root"
        || ["USER", "LOGNAME", "USERNAME"]
            .iter()
            .filter_map(|key| std::env::var(key).ok())
            .any(|value| !value.is_empty() && value == suffix);
    if numeric || user {
        trimmed[..open].trim_end()
    } else {
        trimmed
    }
}

fn process_name_from_path(raw: &str) -> Option<String> {
    let cleaned = strip_process_owner_suffix(raw);
    let name = cleaned.rsplit(['/', '\\']).next()?.trim();
    if name.is_empty() || name.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    Some(name.to_string())
}

pub(crate) fn connection_row(item: &serde_json::Value) -> (ConnectionRow, Option<u16>) {
    let metadata = item.get("metadata");
    let text = |key: &str| {
        metadata
            .and_then(|value| value.get(key))
            .and_then(|value| value.as_str())
            .map(|value| value.to_string())
    };
    let network = text("network")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "TCP".to_string());
    let host = text("host")
        .filter(|value| !value.is_empty())
        .or_else(|| text("destinationIP").filter(|value| !value.is_empty()))
        .unwrap_or_else(|| "未知目标".to_string());
    let port = metadata
        .and_then(|value| value.get("destinationPort"))
        .map(|value| match value {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Number(number) => number.to_string(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let (process, unresolved) = {
        let process = text("process")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        if let Some(process) = process {
            (process, false)
        } else {
            let process_path = text("processPath").unwrap_or_default();
            match process_name_from_path(&process_path) {
                Some(name) => (name, false),
                None => (UNKNOWN_PROCESS.to_string(), true),
            }
        }
    };
    let source_port = if unresolved {
        metadata
            .and_then(|value| value.get("sourcePort"))
            .and_then(|value| match value {
                serde_json::Value::Number(number) => number.as_u64(),
                serde_json::Value::String(text) => text.parse::<u64>().ok(),
                _ => None,
            })
            .and_then(|port| u16::try_from(port).ok())
    } else {
        None
    };
    let chains: Vec<String> = item
        .get("chains")
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|value| value.as_str().map(|text| text.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let rule = connection_rule(item, &chains);
    (
        ConnectionRow {
            id: item
                .get("id")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string(),
            network,
            host,
            port,
            process,
            raw_chains: chains.clone(),
            chains,
            rule,
            upload: item
                .get("upload")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            download: item
                .get("download")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            start: item
                .get("start")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string(),
            active: true,
        },
        source_port,
    )
}

pub(crate) async fn query_xray_stats(
    executable: &Path,
    port: u16,
    proxy_tags: &HashSet<String>,
) -> Option<(u64, u64)> {
    let mut command = tokio::process::Command::new(executable);
    command
        .kill_on_drop(true)
        .args([
            "api",
            "statsquery",
            &format!("--server=127.0.0.1:{port}"),
            "-pattern",
            "outbound>>>",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = tokio::time::timeout(Duration::from_secs(4), command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_xray_stats_output_for(&String::from_utf8_lossy(&output.stdout), proxy_tags)
}

pub(crate) fn parse_xray_stats_output_for(output: &str, proxy_tags: &HashSet<String>) -> Option<(u64, u64)> {
    let value: serde_json::Value = serde_json::from_str(output.trim()).ok()?;
    let items = value.get("stat")?.as_array()?;
    let mut up = 0u64;
    let mut down = 0u64;
    let mut found = false;
    for item in items {
        let Some(name) = item.get("name").and_then(|name| name.as_str()) else {
            continue;
        };
        let Some(tag) = name.strip_prefix("outbound>>>") else {
            continue;
        };
        let Some((tag, _)) = tag.split_once(">>>traffic>>>") else {
            continue;
        };
        if !proxy_tags.contains(tag) {
            continue;
        }
        let amount = match item.get("value") {
            Some(serde_json::Value::String(text)) => text.trim().parse::<u64>().unwrap_or(0),
            Some(serde_json::Value::Number(number)) => number.as_u64().unwrap_or(0),
            _ => 0,
        };
        if name.ends_with(">>>uplink") {
            up = up.saturating_add(amount);
            found = true;
        } else if name.ends_with(">>>downlink") {
            down = down.saturating_add(amount);
            found = true;
        }
    }
    found.then_some((up, down))
}

