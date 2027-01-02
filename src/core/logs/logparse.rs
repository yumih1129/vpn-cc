use crate::store::now_iso;

pub struct ParsedLog {
    pub timestamp: String,
    pub level: String,
    pub message: String,
    pub chain: Option<&'static str>,
    pub session: Option<String>,
}

pub fn parse_line(line: &str, stream_level: &str) -> ParsedLog {
    let cleaned = strip_ansi(line);
    let trimmed = cleaned.trim();
    if let Some(parsed) = parse_json_log(trimmed, stream_level) {
        return parsed;
    }
    if let Some(parsed) = parse_logfmt(trimmed, stream_level) {
        return parsed;
    }
    if let Some(parsed) = parse_xray(trimmed, stream_level) {
        return parsed;
    }
    if let Some(parsed) = parse_singbox(trimmed, stream_level) {
        return parsed;
    }
    ParsedLog {
        timestamp: now_iso(),
        level: stream_level.to_string(),
        message: trimmed.to_string(),
        chain: None,
        session: None,
    }
}

fn parse_json_log(line: &str, stream_level: &str) -> Option<ParsedLog> {
    if !line.starts_with('{') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let raw_message = value
        .get("msg")
        .or_else(|| value.get("message"))
        .or_else(|| value.get("log"))
        .and_then(|item| item.as_str())?;
    let message = sanitize(raw_message);
    if message.is_empty() {
        return None;
    }
    let level = value
        .get("level")
        .or_else(|| value.get("lvl"))
        .and_then(|item| item.as_str())
        .and_then(normalize_level)
        .unwrap_or_else(|| stream_level.to_string());
    let timestamp = value
        .get("time")
        .or_else(|| value.get("timestamp"))
        .or_else(|| value.get("ts"))
        .and_then(|item| item.as_str())
        .map(
            |raw| match chrono::DateTime::parse_from_rfc3339(raw.trim()) {
                Ok(parsed) => parsed.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
                Err(_) => raw.trim().to_string(),
            },
        )
        .filter(|text| !text.is_empty())
        .unwrap_or_else(now_iso);
    let chain = detect_chain_from_message(&message);
    Some(ParsedLog {
        timestamp,
        level,
        message,
        chain,
        session: None,
    })
}

fn local_offset_for(date: &str, time: &str) -> String {
    use chrono::{Local, NaiveDateTime, TimeZone};
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<Option<(String, String, String)>>> = OnceLock::new();
    if let Ok(guard) = CACHE.get_or_init(|| Mutex::new(None)).lock() {
        if let Some((cached_date, cached_time, offset)) = guard.as_ref() {
            if cached_date == date && cached_time == time {
                return offset.clone();
            }
        }
    }
    let offset = NaiveDateTime::parse_from_str(&format!("{date} {time}"), "%Y-%m-%d %H:%M:%S")
        .ok()
        .and_then(|naive| Local.from_local_datetime(&naive).earliest())
        .map(|datetime| datetime.format("%:z").to_string())
        .unwrap_or_else(|| Local::now().format("%:z").to_string());
    if let Ok(mut guard) = CACHE.get_or_init(|| Mutex::new(None)).lock() {
        *guard = Some((date.to_string(), time.to_string(), offset.clone()));
    }
    offset
}

fn strip_ansi(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == 0x1b {
            index += 1;
            if index < bytes.len() && bytes[index] == b'[' {
                index += 1;
                while index < bytes.len() {
                    let byte = bytes[index];
                    index += 1;
                    if (0x40..=0x7e).contains(&byte) {
                        break;
                    }
                }
            } else if index < bytes.len() && bytes[index] == b']' {
                index += 1;
                while index < bytes.len() {
                    if bytes[index] == 0x07 {
                        index += 1;
                        break;
                    }
                    if bytes[index] == 0x1b && index + 1 < bytes.len() && bytes[index + 1] == b'\\'
                    {
                        index += 2;
                        break;
                    }
                    index += 1;
                }
            }
            continue;
        }
        let Some(ch) = text[index..].chars().next() else {
            break;
        };
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn detect_chain(message: &str) -> Option<&'static str> {
    let index = message.rfind(" using ")?;
    let target = message[index + " using ".len()..].trim();
    match target {
        "" => None,
        "DIRECT" => Some("DIRECT"),
        _ if target.starts_with("REJECT") || target == "PASS" || target == "COMPATIBLE" => None,
        _ => Some("PROXY"),
    }
}

pub(crate) fn classify_outbound(raw: &str) -> Option<&'static str> {
    let token = raw
        .trim()
        .trim_matches(|ch| ch == '[' || ch == ']')
        .to_ascii_lowercase();
    if token.is_empty() {
        return None;
    }
    if token == "direct" || token == "freedom" {
        return Some("DIRECT");
    }
    match token.as_str() {
        "api" | "block" | "blackhole" | "reject" | "reject-drop" | "dns" | "pass"
        | "compatible" => None,
        _ => Some("PROXY"),
    }
}

fn detect_xray_chain(message: &str) -> Option<&'static str> {
    let end = message.rfind(']')?;
    let start = message[..end].rfind('[')?;
    let inner = message[start + 1..end].replace(">>", "->");
    let (_, target) = inner.rsplit_once("->")?;
    classify_outbound(target)
}

pub struct XrayAccess {
    pub network: String,
    pub host: String,
    pub port: String,
    pub source_port: Option<u16>,
    pub outbound: String,
}

pub fn parse_xray_access(message: &str) -> Option<XrayAccess> {
    let rest = message.strip_prefix("from ")?;
    let (source, rest) = rest.split_once(" accepted ")?;
    let (target, bracket) = rest.rsplit_once(" [")?;
    let bracket = bracket.strip_suffix(']')?.replace(">>", "->");
    let (_, outbound) = bracket.rsplit_once("->")?;
    let source_port = source
        .rsplit_once(':')
        .and_then(|(_, port)| port.trim().parse::<u16>().ok());
    let (network, host, port) = parse_access_target(target.trim())?;
    Some(XrayAccess {
        network,
        host,
        port,
        source_port,
        outbound: outbound.trim().to_string(),
    })
}

pub(crate) struct XrayTunProcessing {
    pub network: String,
    pub source_port: Option<u16>,
    pub host: String,
    pub port: String,
}

pub(crate) fn parse_xray_tun_processing(message: &str) -> Option<XrayTunProcessing> {
    let rest = message.strip_prefix("proxy/tun: processing from ")?;
    let (source, destination) = rest.split_once(" to ")?;
    let (network, _, source_port) = parse_access_target(source.trim())?;
    let (_, host, port) = parse_access_target(destination.trim())?;
    let source_port = source_port.parse::<u16>().ok().filter(|port| *port != 0);
    Some(XrayTunProcessing {
        network,
        source_port,
        host,
        port,
    })
}

pub(crate) fn parse_xray_sniffed_domain(message: &str) -> Option<String> {
    let domain = message
        .strip_prefix("app/dispatcher: sniffed domain: ")?
        .trim();
    if domain.is_empty() {
        None
    } else {
        Some(domain.to_string())
    }
}

fn parse_access_target(target: &str) -> Option<(String, String, String)> {
    if let Some(after) = target.strip_prefix("http://") {
        return split_host_port(after.split('/').next().unwrap_or(after), "80", "tcp");
    }
    if let Some(after) = target.strip_prefix("https://") {
        return split_host_port(after.split('/').next().unwrap_or(after), "443", "tcp");
    }
    if let Some(after) = target.strip_prefix("//") {
        let host_port = after.split('/').next().unwrap_or(after);
        return split_host_port(host_port, "443", "tcp");
    }
    if let Some(after) = target.strip_prefix("tcp:") {
        return split_host_port(after, "0", "tcp");
    }
    if let Some(after) = target.strip_prefix("udp:") {
        return split_host_port(after, "0", "udp");
    }
    split_host_port(target, "0", "tcp")
}

fn split_host_port(
    raw: &str,
    default_port: &str,
    network: &str,
) -> Option<(String, String, String)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(stripped) = raw.strip_prefix('[') {
        let (host, rest) = stripped.split_once(']')?;
        let port = rest
            .strip_prefix(':')
            .filter(|port| !port.is_empty())
            .unwrap_or(default_port);
        return Some((network.to_string(), host.to_string(), port.to_string()));
    }
    match raw.rsplit_once(':') {
        Some((host, port))
            if !host.is_empty()
                && !port.is_empty()
                && port.chars().all(|ch| ch.is_ascii_digit()) =>
        {
            Some((network.to_string(), host.to_string(), port.to_string()))
        }
        _ => Some((
            network.to_string(),
            raw.to_string(),
            default_port.to_string(),
        )),
    }
}

fn detect_singbox_chain(message: &str) -> Option<&'static str> {
    let index = message.find("outbound/")?;
    let rest = &message[index + "outbound/".len()..];
    let end = rest.find(['[', ']', ':', ' ']).unwrap_or(rest.len());
    classify_outbound(&rest[..end])
}

pub(crate) fn detect_chain_from_message(message: &str) -> Option<&'static str> {
    detect_chain(message)
        .or_else(|| detect_xray_chain(message))
        .or_else(|| detect_singbox_chain(message))
}

fn sanitize(message: &str) -> String {
    message.replace(['\n', '\r', '\t'], " ").trim().to_string()
}

fn normalize_level(raw: &str) -> Option<String> {
    let lower = raw
        .trim()
        .trim_matches(|ch| ch == '[' || ch == ']')
        .to_ascii_lowercase();
    let level = match lower.as_str() {
        "info" => "info",
        "warning" | "warn" => "warn",
        "error" | "err" | "fatal" | "panic" | "dpanic" => "error",
        "debug" | "trace" => "debug",
        _ => return None,
    };
    Some(level.to_string())
}

fn normalize_time(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Some(dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string());
    }
    for pattern in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(raw, pattern) {
            let date = naive.format("%Y-%m-%d").to_string();
            let time = naive.format("%H:%M:%S").to_string();
            return Some(format!(
                "{date}T{time}.000{}",
                local_offset_for(&date, &time)
            ));
        }
    }
    None
}

fn parse_logfmt(line: &str, stream_level: &str) -> Option<ParsedLog> {
    let mut rest = line;
    let mut time: Option<String> = None;
    let mut level: Option<String> = None;
    let mut message: Option<String> = None;
    while !rest.trim_start().is_empty() {
        rest = rest.trim_start();
        let eq = rest.find('=')?;
        let key = &rest[..eq];
        if key.is_empty() || key.contains(' ') || key.contains('"') {
            return None;
        }
        rest = &rest[eq + 1..];
        let value;
        if let Some(stripped) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut consumed = None;
            let mut chars = stripped.char_indices();
            while let Some((idx, ch)) = chars.next() {
                match ch {
                    '\\' => {
                        if let Some((_, escaped)) = chars.next() {
                            match escaped {
                                'n' => out.push('\n'),
                                't' => out.push('\t'),
                                'r' => out.push('\r'),
                                '"' => out.push('"'),
                                '\\' => out.push('\\'),
                                other => {
                                    out.push('\\');
                                    out.push(other);
                                }
                            }
                        }
                    }
                    '"' => {
                        consumed = Some(idx + 1);
                        break;
                    }
                    _ => out.push(ch),
                }
            }
            let end = consumed?;
            rest = &stripped[end..];
            value = out;
        } else {
            let end = rest.find(' ').unwrap_or(rest.len());
            value = rest[..end].to_string();
            rest = &rest[end..];
        }
        match key {
            "time" => time = Some(value),
            "level" => level = Some(value),
            "msg" | "message" => message = Some(value),
            _ => {}
        }
    }
    let message = sanitize(&message?);
    if message.is_empty() {
        return None;
    }
    let chain = detect_chain(&message);
    Some(ParsedLog {
        timestamp: time
            .as_deref()
            .and_then(normalize_time)
            .unwrap_or_else(now_iso),
        level: level
            .as_deref()
            .and_then(normalize_level)
            .unwrap_or_else(|| stream_level.to_string()),
        message,
        chain,
        session: None,
    })
}

fn date_bytes(bytes: &[u8], sep: u8) -> bool {
    bytes.len() == 10
        && bytes[..4].iter().all(|b| b.is_ascii_digit())
        && bytes[4] == sep
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[7] == sep
        && bytes[8..10].iter().all(|b| b.is_ascii_digit())
}

fn time_bytes(bytes: &[u8]) -> bool {
    bytes.len() == 8
        && bytes[..2].iter().all(|b| b.is_ascii_digit())
        && bytes[2] == b':'
        && bytes[3..5].iter().all(|b| b.is_ascii_digit())
        && bytes[5] == b':'
        && bytes[6..8].iter().all(|b| b.is_ascii_digit())
}

fn fractional_skip(rest: &str) -> &str {
    if !rest.starts_with('.') {
        return rest;
    }
    let bytes = rest.as_bytes();
    let mut end = 1;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end > 1 {
        &rest[end..]
    } else {
        rest
    }
}

fn parse_xray(line: &str, stream_level: &str) -> Option<ParsedLog> {
    let bytes = line.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if !date_bytes(&bytes[..10], b'/') || bytes[10] != b' ' || !time_bytes(&bytes[11..19]) {
        return None;
    }
    let date = line[..10].replace('/', "-");
    let time = &line[11..19];
    let mut rest = fractional_skip(&line[19..]).trim_start();
    let mut level = stream_level.to_string();
    if let Some(after) = rest.strip_prefix('[') {
        if let Some(close) = after.find(']') {
            if let Some(parsed_level) = normalize_level(&after[..close]) {
                level = parsed_level;
                rest = after[close + 1..].trim_start();
            }
        }
    }
    let mut session = None;
    if let Some(after) = rest.strip_prefix('[') {
        if let Some(close) = after.find(']') {
            if !after[..close].is_empty() && after[..close].bytes().all(|b| b.is_ascii_digit()) {
                session = Some(after[..close].to_string());
                rest = after[close + 1..].trim_start();
            }
        }
    }
    let message = rest.trim();
    if message.is_empty() {
        return None;
    }
    Some(ParsedLog {
        timestamp: format!("{date}T{time}.000{}", local_offset_for(&date, time)),
        level,
        message: message.to_string(),
        chain: detect_xray_chain(message),
        session,
    })
}

fn split_timezone_prefix(text: &str) -> Option<(String, &str)> {
    let bytes = text.as_bytes();
    if bytes.len() < 6 {
        return None;
    }
    let sign = bytes[0];
    if sign != b'+' && sign != b'-' {
        return None;
    }
    if !bytes[1..5].iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if !bytes[5].is_ascii_whitespace() {
        return None;
    }
    let offset = format!("{}{}:{}", sign as char, &text[1..3], &text[3..5]);
    Some((offset, &text[6..]))
}

fn take_fraction_ms(rest: &mut &str) -> u32 {
    let text = *rest;
    let Some(after) = text.strip_prefix('.') else {
        return 0;
    };
    let digits = after
        .bytes()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits == 0 {
        return 0;
    }
    let mut millis = 0u32;
    for byte in after.bytes().take(digits.min(3)) {
        millis = millis * 10 + u32::from(byte - b'0');
    }
    for _ in digits.min(3)..3 {
        millis *= 10;
    }
    *rest = &after[digits..];
    millis
}

fn parse_singbox(line: &str, stream_level: &str) -> Option<ParsedLog> {
    let (timezone, rest) = match split_timezone_prefix(line) {
        Some((offset, rest)) => (Some(offset), rest),
        None => (None, line),
    };
    let bytes = rest.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    if !date_bytes(&bytes[..10], b'-') || bytes[10] != b' ' || !time_bytes(&bytes[11..19]) {
        return None;
    }
    let date = &rest[..10];
    let time = &rest[11..19];
    let mut tail = &rest[19..];
    let millis = take_fraction_ms(&mut tail);
    tail = tail.trim_start();
    let mut level = stream_level.to_string();
    let token_end = tail.find([' ', '[']).unwrap_or(tail.len());
    if token_end > 0 {
        if let Some(parsed_level) = normalize_level(&tail[..token_end]) {
            level = parsed_level;
            tail = tail[token_end..].trim_start();
        }
    }
    if let Some(after) = tail.strip_prefix('[') {
        if let Some(close) = after.find(']') {
            tail = after[close + 1..].trim_start();
        }
    }
    let message = tail.trim();
    if message.is_empty() {
        return None;
    }
    let timestamp = match timezone {
        Some(offset) => format!("{date}T{time}.{millis:03}{offset}"),
        None => format!("{date}T{time}.{millis:03}{}", local_offset_for(date, time)),
    };
    Some(ParsedLog {
        timestamp,
        level,
        message: message.to_string(),
        chain: detect_singbox_chain(message),
        session: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mihomo_logfmt() {
        let line = r#"time="2026-12-18T17:58:29.853164600+08:00" level=warning msg="vision: not a valid supported TLS connection: *xhttp.Conn""#;
        let parsed = parse_line(line, "warn");
        assert_eq!(parsed.timestamp, "2026-12-18T17:58:29.853+08:00");
        assert_eq!(parsed.level, "warn");
        assert_eq!(
            parsed.message,
            "vision: not a valid supported TLS connection: *xhttp.Conn"
        );
    }

    #[test]
    fn parses_mihomo_escaped_quotes() {
        let line = r#"time="2026-12-18T17:32:31.711197000+08:00" level=info msg="[TCP] 127.0.0.1:6339 --> ipv6.msftncsi.com:80 match \"Match\" using direct""#;
        let parsed = parse_line(line, "info");
        assert_eq!(parsed.timestamp, "2026-12-18T17:32:31.711+08:00");
        assert_eq!(parsed.level, "info");
        assert_eq!(
            parsed.message,
            r#"[TCP] 127.0.0.1:6339 --> ipv6.msftncsi.com:80 match "Match" using direct"#
        );
    }

    #[test]
    fn parses_xray_access_and_error() {
        let access =
            "2026/12/18 17:58:29.123456 from 127.0.0.1:1234 accepted //example.com:443 [http -> proxy]";
        let parsed = parse_line(access, "info");
        assert_eq!(
            parsed.timestamp,
            format!(
                "2026-12-18T17:58:29.000{}",
                local_offset_for("2026-12-18", "17:58:29")
            )
        );
        assert_eq!(parsed.level, "info");
        assert_eq!(
            parsed.message,
            "from 127.0.0.1:1234 accepted //example.com:443 [http -> proxy]"
        );
        let error = "2026/12/18 17:58:29 [Warning] failed to dial outbound";
        let parsed = parse_line(error, "info");
        assert_eq!(parsed.level, "warn");
        assert_eq!(parsed.message, "failed to dial outbound");
    }

    #[test]
    fn parses_xray_tun_session_and_sniffed_domain() {
        let line = "2026/09/17 22:03:42.461468 [Info] [2107740610] proxy/tun: processing from tcp:172.19.0.1:52051 to tcp:188.40.167.81:443";
        let parsed = parse_line(line, "info");
        assert_eq!(parsed.session.as_deref(), Some("2107740610"));
        assert_eq!(
            parsed.message,
            "proxy/tun: processing from tcp:172.19.0.1:52051 to tcp:188.40.167.81:443"
        );
        let processing = parse_xray_tun_processing(&parsed.message).expect("解析 TUN 连接");
        assert_eq!(processing.network, "tcp");
        assert_eq!(processing.source_port, Some(52051));
        assert_eq!(processing.host, "188.40.167.81");
        assert_eq!(processing.port, "443");
        let sniffed = parse_line(
            "2026/09/17 22:03:42.463101 [Info] [2107740610] app/dispatcher: sniffed domain: example.com",
            "info",
        );
        assert_eq!(sniffed.session.as_deref(), Some("2107740610"));
        assert_eq!(
            parse_xray_sniffed_domain(&sniffed.message).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn parses_singbox_lines() {
        let line = "2026-12-18 17:58:29 INFO[0000] router: updated default interface eth0";
        let parsed = parse_line(line, "info");
        assert_eq!(
            parsed.timestamp,
            format!(
                "2026-12-18T17:58:29.000{}",
                local_offset_for("2026-12-18", "17:58:29")
            )
        );
        assert_eq!(parsed.level, "info");
        assert_eq!(parsed.message, "router: updated default interface eth0");
        let warning = "2026-12-18 17:58:29.518 WARN dns: lookup failed";
        let parsed = parse_line(warning, "info");
        assert_eq!(parsed.level, "warn");
        assert_eq!(parsed.message, "dns: lookup failed");
    }

    #[test]
    fn parses_singbox_colored_timezone_lines() {
        let access = "+0800 2026-12-21 10:29:58 \u{1b}[36mINFO\u{1b}[0m [\u{1b}[38;5;194m3109706789\u{1b}[0m 0ms] outbound/direct[DIRECT]: outbound connection to opencode.ai:443";
        let parsed = parse_line(access, "warn");
        assert_eq!(parsed.timestamp, "2026-12-21T10:29:58.000+08:00");
        assert_eq!(parsed.level, "info");
        assert_eq!(
            parsed.message,
            "outbound/direct[DIRECT]: outbound connection to opencode.ai:443"
        );
        assert_eq!(parsed.chain, Some("DIRECT"));

        let proxy = "+0800 2026-12-21 09:41:29 \u{1b}[36mINFO\u{1b}[0m [\u{1b}[38;5;87m3211198288\u{1b}[0m 368ms] outbound/vless[L1|日本03|直连|流媒体|2x]: outbound connection to www.google.com:443";
        let parsed = parse_line(proxy, "warn");
        assert_eq!(parsed.level, "info");
        assert_eq!(parsed.chain, Some("PROXY"));
        assert_eq!(
            parsed.message,
            "outbound/vless[L1|日本03|直连|流媒体|2x]: outbound connection to www.google.com:443"
        );

        let plain = "+0800 2026-12-21 10:21:55 INFO router: updated rule-set geosite-cn";
        let parsed = parse_line(plain, "warn");
        assert_eq!(parsed.timestamp, "2026-12-21T10:21:55.000+08:00");
        assert_eq!(parsed.level, "info");
        assert_eq!(parsed.message, "router: updated rule-set geosite-cn");
        assert_eq!(parsed.chain, None);

        let warning =
            "-0500 2026-12-21 10:21:55.5 \u{1b}[33mWARN\u{1b}[0m [123 1.10s] dns: lookup failed";
        let parsed = parse_line(warning, "info");
        assert_eq!(parsed.timestamp, "2026-12-21T10:21:55.500-05:00");
        assert_eq!(parsed.level, "warn");
        assert_eq!(parsed.message, "dns: lookup failed");
    }

    #[test]
    fn detects_proxy_chain() {
        let direct = r#"time="2026-12-18T17:32:31.711197000+08:00" level=info msg="[TCP] 127.0.0.1:6339 --> ipv6.msftncsi.com:80 match Match using DIRECT""#;
        assert_eq!(parse_line(direct, "info").chain, Some("DIRECT"));
        let proxy = r#"time="2026-12-18T17:32:31.711197000+08:00" level=info msg="[TCP] 127.0.0.1:6339 --> www.google.com:443 match Match using 香港 01""#;
        assert_eq!(parse_line(proxy, "info").chain, Some("PROXY"));
        let reject = r#"time="2026-12-18T17:32:31.711197000+08:00" level=info msg="[TCP] 127.0.0.1:6339 --> ads.example.com:443 match Reject using REJECT""#;
        assert_eq!(parse_line(reject, "info").chain, None);
        let other = r#"time="2026-12-18T17:32:31.711197000+08:00" level=info msg="Start initial configuration in progress""#;
        assert_eq!(parse_line(other, "info").chain, None);
    }

    #[test]
    fn detects_xray_chain() {
        let direct = "2026/12/18 18:25:47.123456 from 127.0.0.1:1234 accepted //www.baidu.com:443 [http -> direct]";
        assert_eq!(parse_line(direct, "info").chain, Some("DIRECT"));
        let freedom = "2026/12/18 18:25:47.123456 from 127.0.0.1:1234 accepted //example.com:80 [socks >> freedom]";
        assert_eq!(parse_line(freedom, "info").chain, Some("DIRECT"));
        let proxy = "2026/12/18 18:25:47.123456 from 127.0.0.1:1234 accepted //www.google.com:443 [http -> proxy]";
        assert_eq!(parse_line(proxy, "info").chain, Some("PROXY"));
        let block = "2026/12/18 18:25:47.123456 from 127.0.0.1:1234 accepted //ads.example.com:443 [http -> block]";
        assert_eq!(parse_line(block, "info").chain, None);
        let api =
            "2026/12/18 18:25:47.123456 from 127.0.0.1:1234 accepted //127.0.0.1:9090 [api -> api]";
        assert_eq!(parse_line(api, "info").chain, None);
        let error = "2026/12/18 18:25:47 [Warning] failed to dial outbound";
        assert_eq!(parse_line(error, "info").chain, None);
    }

    #[test]
    fn detects_singbox_chain() {
        let direct = "2026-12-18 18:25:47.518 INFO[0000] outbound/direct[direct]: outbound connection to example.com:80";
        assert_eq!(parse_line(direct, "info").chain, Some("DIRECT"));
        let proxy = "2026-12-18 18:25:47.518 INFO[0000] outbound/vless[香港 01]: outbound connection to www.google.com:443";
        assert_eq!(parse_line(proxy, "info").chain, Some("PROXY"));
        let inbound = "2026-12-18 18:25:47.518 INFO[0000] inbound/socks[socks-in]: inbound connection to example.com:80";
        assert_eq!(parse_line(inbound, "info").chain, None);
        let block = "2026-12-18 18:25:47.518 INFO[0000] outbound/block[block]: outbound connection to ads.example.com:443";
        assert_eq!(parse_line(block, "info").chain, None);
    }

    #[test]
    fn parses_json_log_lines() {
        let line = r#"{"time":"2026-12-18T17:58:29.853+08:00","level":"warning","msg":"[TCP] 1.2.3.4 --> example.com:443 match Match using DIRECT"}"#;
        let parsed = parse_line(line, "info");
        assert_eq!(parsed.timestamp, "2026-12-18T17:58:29.853+08:00");
        assert_eq!(parsed.level, "warn");
        assert_eq!(parsed.chain, Some("DIRECT"));
        assert!(parsed.message.contains("example.com:443"));
    }

    #[test]
    fn falls_back_to_plain_message() {
        let parsed = parse_line("some plain output a=b", "warn");
        assert_eq!(parsed.level, "warn");
        assert_eq!(parsed.message, "some plain output a=b");
        let parsed = parse_line("普通输出", "info");
        assert_eq!(parsed.message, "普通输出");
    }

    #[test]
    fn parses_xray_access_lines() {
        let http = parse_xray_access(
            "from 127.0.0.1:63916 accepted http://www.baidu.com/ [http-in -> DIRECT]",
        )
        .expect("HTTP 访问日志");
        assert_eq!(http.network, "tcp");
        assert_eq!(http.host, "www.baidu.com");
        assert_eq!(http.port, "80");
        assert_eq!(http.source_port, Some(63916));
        assert_eq!(http.outbound, "DIRECT");

        let connect = parse_xray_access(
            "from 127.0.0.1:63929 accepted //www.baidu.com:443 [http-in -> NODE]",
        )
        .expect("CONNECT 访问日志");
        assert_eq!(connect.host, "www.baidu.com");
        assert_eq!(connect.port, "443");
        assert_eq!(connect.outbound, "NODE");

        let ip = parse_xray_access(
            "from 127.0.0.1:63935 accepted http://114.114.114.114/ [http-in -> DIRECT]",
        )
        .expect("IP 目标访问日志");
        assert_eq!(ip.host, "114.114.114.114");
        assert_eq!(ip.port, "80");

        let socks =
            parse_xray_access("from 127.0.0.1:63940 accepted udp:8.8.8.8:53 [socks-in >> DIRECT]")
                .expect("UDP 访问日志");
        assert_eq!(socks.network, "udp");
        assert_eq!(socks.host, "8.8.8.8");
        assert_eq!(socks.port, "53");
        assert_eq!(socks.outbound, "DIRECT");

        assert!(parse_xray_access("2026/12/19 03:24:01 [Warning] core: started").is_none());
    }
}
