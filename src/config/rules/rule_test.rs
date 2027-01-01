use std::net::IpAddr;
use std::path::{Path, PathBuf};

use regex::RegexBuilder;

use crate::config::geo_ruleset::{GeoStore, SiteRule};
use crate::config::{
    split_rule_fields, split_top_level_groups, strip_wrapped_parens, valid_dial_ip,
    valid_domain_name,
};
use crate::core::kind::CoreKind;
use crate::error::{AppError, AppResult};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MatchResult {
    Matched,
    Unmatched,
    Unknown,
    Unsupported,
}

#[derive(Clone, Debug)]
struct TestTarget {
    domain: Option<String>,
    ip: Option<IpAddr>,
    port: Option<u16>,
    network: &'static str,
}

struct EvalContext {
    target: TestTarget,
    runtime_dir: PathBuf,
    geo: Option<GeoStore>,
    core_kind: Option<CoreKind>,
}

impl EvalContext {
    fn geo(&mut self) -> &GeoStore {
        if self.geo.is_none() {
            self.geo = Some(GeoStore::load(&self.runtime_dir));
        }
        self.geo.as_ref().expect("GeoStore 已加载")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    pub index: usize,
    pub outbound: String,
}

pub fn test_rule_match(
    rules: &[String],
    target: &str,
    runtime_dir: &Path,
) -> AppResult<Option<RuleMatch>> {
    test_rule_match_for_core(rules, target, runtime_dir, None)
}

pub fn test_rule_match_for_core(
    rules: &[String],
    target: &str,
    runtime_dir: &Path,
    core_kind: Option<CoreKind>,
) -> AppResult<Option<RuleMatch>> {
    let target = parse_target(target)?;
    let mut context = EvalContext {
        target,
        runtime_dir: runtime_dir.to_path_buf(),
        geo: None,
        core_kind,
    };
    for (index, rule) in rules.iter().enumerate() {
        let rule = rule.trim();
        if rule.is_empty() || rule.starts_with('#') {
            continue;
        }
        let fields = split_rule_fields(rule);
        if fields.is_empty() {
            continue;
        }
        match rule_fields_match(&fields, &mut context, 16) {
            MatchResult::Matched => {
                return Ok(Some(RuleMatch {
                    index,
                    outbound: rule_outbound(&fields).unwrap_or_default().to_string(),
                }));
            }
            MatchResult::Unsupported => {
                return Err(AppError::bad_request(format!(
                    "当前规则暂不支持本地分流测试：{rule}"
                )));
            }
            MatchResult::Unmatched | MatchResult::Unknown => {}
        }
    }
    Ok(None)
}

pub fn test_rule(rules: &[String], target: &str, runtime_dir: &Path) -> AppResult<Option<String>> {
    Ok(test_rule_match(rules, target, runtime_dir)?
        .and_then(|outcome| rules.get(outcome.index).cloned()))
}

fn rule_outbound(fields: &[String]) -> Option<&str> {
    let mut index = fields.len().checked_sub(1)?;
    if fields
        .get(index)
        .is_some_and(|field| field.eq_ignore_ascii_case("no-resolve"))
    {
        index = index.checked_sub(1)?;
    }
    fields.get(index).map(String::as_str)
}

fn parse_target(raw: &str) -> AppResult<TestTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::bad_request("请输入测试地址"));
    }
    if trimmed.chars().count() > 2048
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(AppError::bad_request("测试地址无效或过长"));
    }
    let (host, port, network) = if trimmed.contains("://") {
        let parsed = url::Url::parse(trimmed)
            .map_err(|_| AppError::bad_request("测试地址格式无效"))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        let network = match scheme.as_str() {
            "http" | "https" | "socks" | "socks5" | "tcp" => "tcp",
            "udp" => "udp",
            _ => {
                return Err(AppError::bad_request(
                    "测试地址仅支持域名 / IP，或 http / https / socks / tcp / udp 地址",
                ))
            }
        };
        let host = parsed
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| AppError::bad_request("测试地址缺少有效主机"))?;
        (host.to_string(), parsed.port_or_known_default(), network)
    } else {
        parse_host_port(trimmed)?
    };
    let normalized = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(AppError::bad_request("请输入有效的域名或 IP 地址"));
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        if !valid_dial_ip(ip) {
            return Err(AppError::bad_request("请输入有效的域名或 IP 地址"));
        }
        return Ok(TestTarget {
            domain: None,
            ip: Some(ip),
            port,
            network,
        });
    }
    if !valid_domain_name(&normalized) {
        return Err(AppError::bad_request("请输入有效的域名或 IP 地址"));
    }
    Ok(TestTarget {
        domain: Some(normalized),
        ip: None,
        port,
        network,
    })
}

fn parse_host_port(input: &str) -> AppResult<(String, Option<u16>, &'static str)> {
    if let Some(rest) = input.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| AppError::bad_request("IPv6 测试地址格式无效"))?;
        if host.is_empty() {
            return Err(AppError::bad_request("请输入有效的域名或 IP 地址"));
        }
        if after.is_empty() {
            return Ok((host.to_string(), None, "tcp"));
        }
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| AppError::bad_request("测试地址端口格式无效"))?;
        return Ok((host.to_string(), Some(parse_port(port)?), "tcp"));
    }
    match input.matches(':').count() {
        0 => Ok((input.to_string(), None, "tcp")),
        1 => {
            let (host, port) = input.split_once(':').unwrap_or((input, ""));
            if host.is_empty() {
                return Err(AppError::bad_request("请输入有效的域名或 IP 地址"));
            }
            Ok((host.to_string(), Some(parse_port(port)?), "tcp"))
        }
        _ => Ok((input.to_string(), None, "tcp")),
    }
}

fn parse_port(raw: &str) -> AppResult<u16> {
    let port = raw
        .trim()
        .parse::<u16>()
        .map_err(|_| AppError::bad_request("测试地址端口无效"))?;
    if port == 0 {
        return Err(AppError::bad_request("测试地址端口无效"));
    }
    Ok(port)
}

fn rule_fields_match(
    fields: &[String],
    context: &mut EvalContext,
    depth: usize,
) -> MatchResult {
    let Some(kind) = fields.first() else {
        return MatchResult::Unknown;
    };
    let kind = kind.to_ascii_uppercase();
    if kind == "MATCH" {
        return MatchResult::Matched;
    }
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        return fields
            .get(1)
            .map(|expression| eval_logical(&kind, expression, context, depth))
            .unwrap_or(MatchResult::Unmatched);
    }
    let end = if fields
        .last()
        .is_some_and(|part| part.eq_ignore_ascii_case("no-resolve"))
    {
        fields.len().saturating_sub(1)
    } else {
        fields.len()
    };
    if end <= 2 {
        return MatchResult::Unmatched;
    }
    condition_match(&kind, &fields[1..end - 1], context)
}

fn condition_from_fields(
    fields: &[String],
    context: &mut EvalContext,
    depth: usize,
) -> MatchResult {
    let Some(kind) = fields.first() else {
        return MatchResult::Unknown;
    };
    let kind = kind.to_ascii_uppercase();
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        return fields
            .get(1)
            .map(|expression| eval_logical(&kind, expression, context, depth))
            .unwrap_or(MatchResult::Unmatched);
    }
    condition_match(&kind, &fields[1..], context)
}

fn eval_logical(
    kind: &str,
    expression: &str,
    context: &mut EvalContext,
    depth: usize,
) -> MatchResult {
    if depth == 0 {
        return MatchResult::Unknown;
    }
    let Some(inner) = strip_wrapped_parens(expression) else {
        return MatchResult::Unmatched;
    };
    let Some(groups) = split_top_level_groups(&inner) else {
        return MatchResult::Unmatched;
    };
    let mut results = Vec::with_capacity(groups.len());
    for group in groups {
        let Some(content) = strip_wrapped_parens(&group) else {
            return MatchResult::Unmatched;
        };
        let fields = split_rule_fields(&content);
        if fields.is_empty() {
            return MatchResult::Unmatched;
        }
        results.push(condition_from_fields(&fields, context, depth - 1));
    }
    match kind {
        "AND" => {
            if results.contains(&MatchResult::Unmatched) {
                MatchResult::Unmatched
            } else if results.contains(&MatchResult::Unsupported) {
                MatchResult::Unsupported
            } else if results.contains(&MatchResult::Unknown) {
                MatchResult::Unknown
            } else {
                MatchResult::Matched
            }
        }
        "OR" => {
            if results.contains(&MatchResult::Matched) {
                MatchResult::Matched
            } else if results.contains(&MatchResult::Unsupported) {
                MatchResult::Unsupported
            } else if results.contains(&MatchResult::Unknown) {
                MatchResult::Unknown
            } else {
                MatchResult::Unmatched
            }
        }
        "NOT" => match results.first().copied().unwrap_or(MatchResult::Unmatched) {
            MatchResult::Matched => MatchResult::Unmatched,
            MatchResult::Unmatched => MatchResult::Matched,
            MatchResult::Unknown => MatchResult::Unknown,
            MatchResult::Unsupported => MatchResult::Unsupported,
        },
        _ => MatchResult::Unmatched,
    }
}

fn condition_match(kind: &str, payloads: &[String], context: &mut EvalContext) -> MatchResult {
    let Some(payload) = payloads.first().map(String::as_str) else {
        return MatchResult::Unmatched;
    };
    let matched = match kind {
        "DOMAIN" => context
            .target
            .domain
            .as_deref()
            .is_some_and(|domain| domain.eq_ignore_ascii_case(payload)),
        "DOMAIN-SUFFIX" => context
            .target
            .domain
            .as_deref()
            .is_some_and(|domain| domain_suffix_matches(domain, payload)),
        "DOMAIN-KEYWORD" => context.target.domain.as_deref().is_some_and(|domain| {
            domain.contains(&payload.to_ascii_lowercase().trim_start_matches('.'))
        }),
        "DOMAIN-WILDCARD" => context
            .target
            .domain
            .as_deref()
            .is_some_and(|domain| wildcard_matches(payload, domain)),
        "DOMAIN-REGEX" => context
            .target
            .domain
            .as_deref()
            .is_some_and(|domain| regex_matches(payload, domain)),
        "GEOSITE" => {
            let Some(domain) = context.target.domain.clone() else {
                return MatchResult::Unmatched;
            };
            let matched = {
                let geo = context.geo();
                geo.site(payload)
                    .is_some_and(|site| site_matches(site, &domain))
            };
            matched
        }
        "GEOIP" => {
            let Some(ip) = context.target.ip else {
                return MatchResult::Unmatched;
            };
            let lower = payload.trim().to_ascii_lowercase();
            let code = lower.strip_prefix("geoip:").unwrap_or(&lower).trim();
            let matched = if matches!(code, "private" | "lan")
                && context.core_kind == Some(CoreKind::SingBox)
            {
                ip_is_private(ip)
            } else {
                let core_kind = context.core_kind;
                let geo = context.geo();
                let mmdb_match = if core_kind == Some(CoreKind::Mihomo) {
                    geo.country_matches(payload, ip)
                } else {
                    None
                };
                mmdb_match.unwrap_or_else(|| {
                    geo.ip(payload)
                        .is_some_and(|cidrs| cidrs.iter().any(|cidr| ip_in_cidr(ip, cidr)))
                })
            };
            matched
        }
        "IP-ASN" => {
            let Some(ip) = context.target.ip else {
                return MatchResult::Unmatched;
            };
            if !matches!(context.core_kind, None | Some(CoreKind::Mihomo)) {
                return MatchResult::Unknown;
            }
            let geo = context.geo();
            return match geo.asn_matches(payload, ip) {
                Some(true) => MatchResult::Matched,
                Some(false) => MatchResult::Unmatched,
                None => MatchResult::Unknown,
            };
        }
        "IP-CIDR" | "IP-CIDR6" => context
            .target
            .ip
            .is_some_and(|ip| ip_in_cidr(ip, payload)),
        "IP-SUFFIX" => context
            .target
            .ip
            .is_some_and(|ip| ip_suffix_matches(ip, payload)),
        "DST-PORT" => context.target.port.is_some_and(|port| {
            payloads
                .iter()
                .any(|range| port_range_matches(range, port))
        }),
        "NETWORK" => payload.eq_ignore_ascii_case(context.target.network),
        "RULE-SET" | "SUB-RULE" => return MatchResult::Unsupported,
        "SRC-IP-CIDR" | "SRC-GEOIP" | "SRC-PORT" | "PROCESS-NAME" | "PROCESS-PATH" => {
            return MatchResult::Unknown
        }
        _ => return MatchResult::Unknown,
    };
    if matched {
        MatchResult::Matched
    } else {
        MatchResult::Unmatched
    }
}

fn domain_suffix_matches(domain: &str, suffix: &str) -> bool {
    let suffix = suffix
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if suffix.is_empty() {
        return false;
    }
    domain == suffix || domain.ends_with(&format!(".{suffix}"))
}

fn wildcard_matches(pattern: &str, value: &str) -> bool {
    let mut expression = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => expression.push_str(".*"),
            '?' => expression.push('.'),
            other => expression.push_str(&regex::escape(&other.to_string())),
        }
    }
    expression.push('$');
    RegexBuilder::new(&expression)
        .case_insensitive(true)
        .build()
        .is_ok_and(|regex| regex.is_match(value))
}

fn regex_matches(pattern: &str, value: &str) -> bool {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .is_ok_and(|regex| regex.is_match(value))
}

fn site_matches(site: &SiteRule, domain: &str) -> bool {
    site.domain
        .iter()
        .any(|item| domain.eq_ignore_ascii_case(item))
        || site
            .domain_suffix
            .iter()
            .any(|suffix| domain_suffix_matches(domain, suffix))
        || site.domain_keyword.iter().any(|keyword| {
            domain.contains(&keyword.to_ascii_lowercase().trim_start_matches('.'))
        })
        || site
            .domain_regex
            .iter()
            .any(|pattern| regex_matches(pattern, domain))
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        other => other,
    }
}

fn ip_is_private(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            ip.is_unique_local()
                || ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
        }
    }
}

fn ip_suffix_matches(ip: IpAddr, payload: &str) -> bool {
    if payload.contains('/') {
        ip_in_cidr(ip, payload)
    } else {
        payload
            .parse::<IpAddr>()
            .is_ok_and(|expected| normalize_ip(ip) == normalize_ip(expected))
    }
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((network, prefix)) = cidr.split_once('/') else {
        return cidr.parse::<IpAddr>().is_ok_and(|expected| {
            normalize_ip(ip) == normalize_ip(expected)
        });
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    let Ok(network) = network.parse::<IpAddr>() else {
        return false;
    };
    match (normalize_ip(ip), normalize_ip(network)) {
        (IpAddr::V4(ip), IpAddr::V4(network)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(ip) & mask) == (u32::from(network) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(network)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(ip) & mask) == (u128::from(network) & mask)
        }
        _ => false,
    }
}

fn port_range_matches(raw: &str, port: u16) -> bool {
    let (start, end) = raw
        .split_once(|ch: char| ch == '-' || ch == ':')
        .unwrap_or((raw, raw));
    match (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
        (Ok(start), Ok(end)) => start > 0 && end > 0 && start <= port && port <= end,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_list(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn matches_domain_port_and_network_rules_in_order() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-rule-test-{}", std::process::id()));
        let rules = rule_list(&[
            "DOMAIN-SUFFIX,example.com,DIRECT",
            "DST-PORT,443,PROXY",
            "NETWORK,udp,REJECT",
            "MATCH,PROXY",
        ]);
        assert_eq!(
            test_rule(&rules, "api.example.com:443", &dir).unwrap().as_deref(),
            Some("DOMAIN-SUFFIX,example.com,DIRECT")
        );
        assert_eq!(
            test_rule(&rules, "https://api.example.com/path", &dir)
                .unwrap()
                .as_deref(),
            Some("DOMAIN-SUFFIX,example.com,DIRECT")
        );
        assert_eq!(
            test_rule(&rules, "udp://api.example.com:53", &dir)
                .unwrap()
                .as_deref(),
            Some("DOMAIN-SUFFIX,example.com,DIRECT")
        );
    }

    #[test]
    fn matches_cidr_ports_wildcards_and_logical_rules() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-rule-test-{}", std::process::id()));
        let rules = rule_list(&[
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "DOMAIN-WILDCARD,*.internal.example,PROXY",
            "AND,((DOMAIN-KEYWORD,api),(DST-PORT,8443)),PROXY",
            "NOT,((DOMAIN-SUFFIX,blocked.example)),DIRECT",
            "MATCH,PROXY",
        ]);
        assert_eq!(
            test_rule(&rules, "10.1.2.3", &dir).unwrap().as_deref(),
            Some("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
        );
        assert_eq!(
            test_rule(&rules, "a.internal.example", &dir).unwrap().as_deref(),
            Some("DOMAIN-WILDCARD,*.internal.example,PROXY")
        );
        assert_eq!(
            test_rule(&rules, "my-api.example:8443", &dir)
                .unwrap()
                .as_deref(),
            Some("AND,((DOMAIN-KEYWORD,api),(DST-PORT,8443)),PROXY")
        );
        assert_eq!(
            test_rule(&rules, "ok.example", &dir).unwrap().as_deref(),
            Some("NOT,((DOMAIN-SUFFIX,blocked.example)),DIRECT")
        );
    }

    #[test]
    fn rejects_invalid_targets_and_keeps_unknown_conditions_unknown() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-rule-test-{}", std::process::id()));
        let rules = rule_list(&[
            "NOT,((PROCESS-NAME,chrome)),DIRECT",
            "MATCH,PROXY",
        ]);
        assert_eq!(
            test_rule(&rules, "example.com", &dir).unwrap().as_deref(),
            Some("MATCH,PROXY")
        );
        assert!(test_rule(&rules, "", &dir).is_err());
        assert!(test_rule(&rules, "bad host", &dir).is_err());
        assert!(test_rule(&rules, "example.com:0", &dir).is_err());
    }

    #[test]
    fn matches_singbox_private_geoip_and_rejects_unsupported_rules() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-rule-test-private-{}",
            std::process::id()
        ));
        let rules = rule_list(&["GEOIP,private,DIRECT", "MATCH,PROXY"]);
        assert_eq!(
            test_rule_match_for_core(&rules, "10.1.2.3", &dir, Some(CoreKind::SingBox))
                .expect("sing-box private 测试")
                .map(|outcome| outcome.index),
            Some(0)
        );
        assert_eq!(
            test_rule_match_for_core(&rules, "10.1.2.3", &dir, Some(CoreKind::Xray))
                .expect("xray private 测试")
                .map(|outcome| outcome.index),
            Some(1)
        );
        let unsupported = rule_list(&["RULE-SET,remote,DIRECT", "MATCH,PROXY"]);
        assert!(test_rule_match(&unsupported, "example.com", &dir).is_err());
    }
}
