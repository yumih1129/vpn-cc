use std::collections::HashSet;

use serde_yaml::Value;

use crate::config::{default_rules, ensure_fallback, is_match_rule, split_rule_fields};
use crate::core::kind::CoreKind;
use crate::error::{AppError, AppResult};

pub const MAX_PROFILE_RULES: usize = 4096;
const MAX_PROFILE_RULE_CHARS: usize = 512;

fn profile_mapping(yaml: &str) -> Option<serde_yaml::Mapping> {
    serde_yaml::from_str::<Value>(yaml)
        .ok()
        .and_then(|value| value.as_mapping().cloned())
}

pub fn extract_rules(yaml: &str) -> Vec<String> {
    let Some(mapping) = profile_mapping(yaml) else {
        return Vec::new();
    };
    let Some(items) = mapping
        .get(Value::String("rules".to_string()))
        .and_then(Value::as_sequence)
    else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|rule| !rule.is_empty() && !rule.starts_with('#'))
        .map(str::to_string)
        .collect()
}

pub fn group_names(yaml: &str) -> HashSet<String> {
    let Some(mapping) = profile_mapping(yaml) else {
        return HashSet::new();
    };
    let Some(items) = mapping
        .get(Value::String("proxy-groups".to_string()))
        .and_then(Value::as_sequence)
    else {
        return HashSet::new();
    };
    items
        .iter()
        .filter_map(|item| item.as_mapping())
        .filter_map(|group| {
            group
                .get(Value::String("name".to_string()))
                .and_then(Value::as_str)
        })
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

pub fn normalize_rules(raw: &[String]) -> AppResult<Vec<String>> {
    let mut rules = Vec::new();
    for item in raw {
        let rule = item.trim();
        if rule.is_empty() || rule.starts_with('#') {
            continue;
        }
        if rules.len() >= MAX_PROFILE_RULES {
            return Err(AppError::bad_request(format!(
                "订阅规则数量超过上限（{MAX_PROFILE_RULES} 条）"
            )));
        }
        if rule.chars().count() > MAX_PROFILE_RULE_CHARS {
            return Err(AppError::bad_request("订阅规则单条过长（上限 512 字符）"));
        }
        if !rule.contains(',') {
            return Err(AppError::bad_request(format!("订阅规则格式无效：{rule}")));
        }
        rules.push(rule.to_string());
    }
    Ok(ensure_fallback(rules))
}

fn is_no_resolve(part: &str) -> bool {
    part.eq_ignore_ascii_case("no-resolve")
}

pub fn raw_proxy_names(yaml: &str) -> Vec<String> {
    let Some(mapping) = profile_mapping(yaml) else {
        return Vec::new();
    };
    raw_node_names(&mapping)
}

fn raw_node_names(mapping: &serde_yaml::Mapping) -> Vec<String> {
    mapping
        .get(Value::String("proxies".to_string()))
        .and_then(Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_mapping())
                .filter_map(|proxy| {
                    proxy
                        .get(Value::String("name".to_string()))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn normalize_yaml_with_map(
    yaml: &str,
    renames: &std::collections::HashMap<String, String>,
) -> String {
    if renames.is_empty() {
        return yaml.to_string();
    }
    let Ok(value) = serde_yaml::from_str::<Value>(yaml) else {
        return yaml.to_string();
    };
    let Some(mut mapping) = value.as_mapping().cloned() else {
        return yaml.to_string();
    };
    if let Some(Value::Sequence(proxies)) = mapping.get_mut(Value::String("proxies".to_string())) {
        for proxy in proxies.iter_mut() {
            if let Some(proxy) = proxy.as_mapping_mut() {
                if let Some(Value::String(name)) =
                    proxy.get_mut(Value::String("name".to_string()))
                {
                    if let Some(new_name) = renames.get(name.as_str()) {
                        *name = new_name.clone();
                    }
                }
            }
        }
    }
    if let Some(Value::Sequence(groups)) =
        mapping.get_mut(Value::String("proxy-groups".to_string()))
    {
        for group in groups.iter_mut() {
            if let Some(group) = group.as_mapping_mut() {
                if let Some(Value::Sequence(members)) =
                    group.get_mut(Value::String("proxies".to_string()))
                {
                    for member in members.iter_mut() {
                        if let Some(name) = member.as_str() {
                            if let Some(new_name) = renames.get(name) {
                                *member = Value::String(new_name.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(Value::Sequence(rules)) = mapping.get_mut(Value::String("rules".to_string())) {
        rename_rule_values(rules, renames);
    }
    if let Some(Value::Mapping(sub_rules)) =
        mapping.get_mut(Value::String("sub-rules".to_string()))
    {
        for rules in sub_rules.values_mut() {
            if let Some(rules) = rules.as_sequence_mut() {
                rename_rule_values(rules, renames);
            }
        }
    }
    serde_yaml::to_string(&Value::Mapping(mapping)).unwrap_or_else(|_| yaml.to_string())
}

fn rename_rule_values(
    rules: &mut [Value],
    renames: &std::collections::HashMap<String, String>,
) {
    for rule in rules.iter_mut() {
        let Some(rule_text) = rule.as_str() else {
            continue;
        };
        let mut parts = split_rule_fields(rule_text);
        for part in parts.iter_mut() {
            if let Some(new_name) = renames.get(part.as_str()) {
                *part = new_name.clone();
            }
        }
        *rule = Value::String(parts.join(","));
    }
}

fn push_rule_target(rule: &str, targets: &mut Vec<String>) {
    let parts = split_rule_fields(rule);
    let Some(last) = parts.len().checked_sub(1) else {
        return;
    };
    let target = if is_no_resolve(&parts[last]) {
        last.checked_sub(1).and_then(|index| parts.get(index))
    } else {
        parts.get(last)
    };
    if let Some(target) = target {
        targets.push(target.trim().to_string());
    }
}

pub fn rule_targets(yaml: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for rule in extract_rules(yaml) {
        push_rule_target(&rule, &mut targets);
    }
    if let Some(mapping) = profile_mapping(yaml) {
        if let Some(Value::Mapping(sub_rules)) =
            mapping.get(Value::String("sub-rules".to_string()))
        {
            for rules in sub_rules.values() {
                if let Some(rules) = rules.as_sequence() {
                    for rule in rules.iter().filter_map(Value::as_str) {
                        push_rule_target(rule, &mut targets);
                    }
                }
            }
        }
    }
    targets
}

struct ProfileGroup {
    kind: String,
    members: Vec<String>,
}

fn profile_groups(mapping: &serde_yaml::Mapping) -> std::collections::HashMap<String, ProfileGroup> {
    let mut groups = std::collections::HashMap::new();
    let Some(items) = mapping
        .get(Value::String("proxy-groups".to_string()))
        .and_then(Value::as_sequence)
    else {
        return groups;
    };
    for item in items {
        let Some(group) = item.as_mapping() else {
            continue;
        };
        let Some(name) = group
            .get(Value::String("name".to_string()))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let kind = group
            .get(Value::String("type".to_string()))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let members = group
            .get(Value::String("proxies".to_string()))
            .and_then(Value::as_sequence)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        groups.insert(
            name.to_string(),
            ProfileGroup { kind, members },
        );
    }
    groups
}

fn select_path(
    group: &str,
    node: &str,
    groups: &std::collections::HashMap<String, ProfileGroup>,
    lower_groups: &std::collections::HashMap<String, String>,
    visiting: &mut HashSet<String>,
    out: &mut Vec<(String, String)>,
) -> bool {
    if !visiting.insert(group.to_string()) {
        return false;
    }
    let Some(def) = groups.get(group) else {
        visiting.remove(group);
        return false;
    };
    if def.kind.eq_ignore_ascii_case("select")
        && def
            .members
            .iter()
            .any(|member| member == node || member.eq_ignore_ascii_case(node))
    {
        let actual_node = def
            .members
            .iter()
            .find(|member| member == &node)
            .cloned()
            .unwrap_or_else(|| node.to_string());
        out.push((group.to_string(), actual_node));
        visiting.remove(group);
        return true;
    }
    for member in &def.members {
        let Some(child) = groups
            .get_key_value(member)
            .map(|(name, _)| name.clone())
            .or_else(|| lower_groups.get(&member.to_ascii_lowercase()).cloned())
        else {
            continue;
        };
        let before = out.len();
        if select_path(&child, node, groups, lower_groups, visiting, out) {
            if def.kind.eq_ignore_ascii_case("select") {
                let actual_member = def
                    .members
                    .iter()
                    .find(|candidate| candidate.eq_ignore_ascii_case(&child))
                    .cloned()
                    .unwrap_or(child);
                out.push((group.to_string(), actual_member));
            }
            visiting.remove(group);
            return true;
        }
        out.truncate(before);
    }
    visiting.remove(group);
    false
}

pub fn group_selections_for_node(yaml: &str, node: &str) -> Vec<(String, String)> {
    let Some(mapping) = profile_mapping(yaml) else {
        return Vec::new();
    };
    let groups = profile_groups(&mapping);
    if groups.is_empty() {
        return Vec::new();
    }
    let lower_groups: std::collections::HashMap<String, String> = groups
        .keys()
        .map(|name| (name.to_ascii_lowercase(), name.clone()))
        .collect();
    let mut selections: Vec<(String, String)> = Vec::new();
    let targets = rule_targets(yaml);
    let mut visited_targets = HashSet::new();
    for target in targets {
        let Some(group) = groups
            .get_key_value(&target)
            .map(|(name, _)| name.clone())
            .or_else(|| lower_groups.get(&target.to_ascii_lowercase()).cloned())
        else {
            continue;
        };
        if !visited_targets.insert(group.clone()) {
            continue;
        }
        let mut path = Vec::new();
        let mut visiting = HashSet::new();
        if select_path(
            &group,
            node,
            &groups,
            &lower_groups,
            &mut visiting,
            &mut path,
        ) {
            for (group, value) in path {
                if !selections.iter().any(|(existing, _)| existing == &group) {
                    selections.push((group, value));
                }
            }
        }
    }
    selections
}

pub fn adapt_rules_for_core(core: CoreKind, raw: &[String], profile_yaml: &str) -> Vec<String> {
    adapt_rules_for_core_with_nodes(core, raw, profile_yaml, &[])
}

pub fn adapt_rules_for_core_with_nodes(
    core: CoreKind,
    raw: &[String],
    profile_yaml: &str,
    node_names: &[String],
) -> Vec<String> {
    adapt_rules_with_sources_for_core_with_nodes(core, raw, profile_yaml, node_names)
        .into_iter()
        .map(|(_, rule)| rule)
        .collect()
}

pub fn adapt_rules_with_sources_for_core_with_nodes(
    core: CoreKind,
    raw: &[String],
    profile_yaml: &str,
    node_names: &[String],
) -> Vec<(Option<usize>, String)> {
    let mut redirect_targets = group_names(profile_yaml);
    for name in raw_proxy_names(profile_yaml)
        .into_iter()
        .chain(node_names.iter().cloned())
    {
        let lower = name.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            redirect_targets.insert(lower);
        }
    }
    let mut rules = Vec::new();
    for (source_index, item) in raw.iter().enumerate() {
        let rule = item.trim();
        if rule.is_empty() || rule.starts_with('#') {
            continue;
        }
        if !crate::config::check_rules(core, &[rule.to_string()]).is_empty() {
            continue;
        }
        let mut parts = split_rule_fields(rule);
        if parts.len() < 2 {
            continue;
        }
        let target_index = parts
            .len()
            .checked_sub(1)
            .and_then(|last| {
                if is_no_resolve(&parts[last]) {
                    last.checked_sub(1)
                } else {
                    Some(last)
                }
            });
        if let Some(index) = target_index {
            let target = parts[index].trim().to_string();
            let upper = target.to_ascii_uppercase();
            if matches!(upper.as_str(), "REJECT-DROP" | "REJECT-TINYGIF") {
                parts[index] = "REJECT".to_string();
            } else if upper == "PASS" {
                parts[index] = "DIRECT".to_string();
            } else if !matches!(upper.as_str(), "DIRECT" | "REJECT" | "PROXY")
                && redirect_targets.contains(&target.to_ascii_lowercase())
            {
                parts[index] = "PROXY".to_string();
            }
        }
        rules.push((Some(source_index), parts.join(",")));
    }
    if rules.is_empty() {
        return default_rules().into_iter().map(|rule| (None, rule)).collect();
    }
    if !rules.iter().any(|(_, rule)| is_match_rule(rule)) {
        rules.push((None, "MATCH,PROXY".to_string()));
    }
    rules
}
