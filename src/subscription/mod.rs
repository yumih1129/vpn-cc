pub mod links;
pub mod yaml;

use std::time::Duration;

use base64::Engine;

use crate::config::{Proxy, SkippedNode};
use crate::error::{AppError, AppResult};
use crate::redact::redact;

pub const MAX_SUBSCRIPTION_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_NODES: usize = 2000;
const RESERVED_NAMES: [&str; 6] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PROXY",
    "GLOBAL",
    "COMPATIBLE",
];
const FETCH_TIMEOUT_SECONDS: u64 = 15;
const SUBSCRIPTION_USER_AGENT: &str = "clash-verge/v2.0.0";

#[derive(Clone, Debug)]
pub struct SubResult {
    pub proxies: Vec<Proxy>,
    pub skipped: Vec<SkippedNode>,
    pub source_type: String,
}

pub fn decode_base64(value: &str) -> Option<String> {
    let normalized: String = value
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .map(|ch| match ch {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if normalized.is_empty()
        || !normalized
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '+' || ch == '/' || ch == '=')
    {
        return None;
    }
    let trimmed = normalized.trim_end_matches('=');
    let padding = (4 - trimmed.len() % 4) % 4;
    let mut padded = String::with_capacity(trimmed.len() + padding);
    padded.push_str(trimmed);
    for _ in 0..padding {
        padded.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

pub fn decode_percent(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                output.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(output).unwrap_or_else(|_| value.to_string())
}

pub fn unique_names(proxies: &mut [Proxy]) {
    let mut used: std::collections::HashSet<String> =
        RESERVED_NAMES.iter().map(|name| name.to_string()).collect();
    for proxy in proxies.iter_mut() {
        let base = proxy.name.clone();
        let mut candidate = base.clone();
        let mut suffix = 2usize;
        while used.contains(&candidate) {
            candidate = format!("{base} ({suffix})");
            suffix += 1;
        }
        proxy.name = candidate.clone();
        used.insert(candidate);
    }
}

fn truncate_nodes(proxies: &mut Vec<Proxy>, skipped: &mut Vec<SkippedNode>) {
    if proxies.len() <= MAX_NODES {
        return;
    }
    let dropped = proxies.len() - MAX_NODES;
    proxies.truncate(MAX_NODES);
    skipped.push(SkippedNode {
        index: MAX_NODES + 1,
        reason: format!("节点数量超过 {MAX_NODES} 上限，其余 {dropped} 个已忽略"),
    });
}

pub fn parse_subscription(content: &str) -> AppResult<SubResult> {
    let text = content.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err(AppError::unprocessable("订阅内容为空"));
    }
    let mut skipped: Vec<SkippedNode> = Vec::new();

    if let Some(mut proxies) = yaml::parse_yaml_subscription(text, &mut skipped)? {
        truncate_nodes(&mut proxies, &mut skipped);
        unique_names(&mut proxies);
        if proxies.is_empty() {
            return Err(AppError::unprocessable("订阅中没有可用节点"));
        }
        return Ok(SubResult {
            proxies,
            skipped,
            source_type: "yaml".to_string(),
        });
    }

    let decoded = if text.contains("://") {
        text.to_string()
    } else {
        decode_base64(text).unwrap_or_default()
    };
    let mut proxies: Vec<Proxy> = Vec::new();
    for (index, line) in decoded
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .enumerate()
    {
        match links::parse_share_link(line) {
            Ok(proxy) => proxies.push(proxy),
            Err(error) => skipped.push(SkippedNode {
                index: index + 1,
                reason: error.message,
            }),
        }
    }
    if proxies.is_empty() {
        let message = match skipped.first() {
            Some(first) => format!("没有可导入的节点：{}", first.reason),
            None => "无法识别订阅格式".to_string(),
        };
        return Err(AppError::unprocessable(message));
    }
    truncate_nodes(&mut proxies, &mut skipped);
    unique_names(&mut proxies);
    Ok(SubResult {
        proxies,
        skipped,
        source_type: "links".to_string(),
    })
}

fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| is_blocked_ip(std::net::IpAddr::V4(mapped)))
        }
    }
}

fn is_blocked_host(parsed: &url::Url) -> bool {
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() else {
        return false;
    };
    is_blocked_ip(ip)
}

async fn ensure_public_subscription_host(parsed: &url::Url) -> AppResult<()> {
    if cfg!(test) {
        return Ok(());
    }
    if is_blocked_host(parsed) {
        return Err(AppError::bad_request("订阅地址不能指向本机或内网地址"));
    }
    let Some(host) = parsed.host_str() else {
        return Ok(());
    };
    if host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let Some(port) = parsed.port_or_known_default() else {
        return Ok(());
    };
    let lookup = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await;
    if let Ok(Ok(addrs)) = lookup {
        if addrs.into_iter().any(|addr| is_blocked_ip(addr.ip())) {
            return Err(AppError::bad_request("订阅地址解析到本机或内网地址"));
        }
    }
    Ok(())
}

fn subscription_client(proxy_port: Option<u16>) -> AppResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(FETCH_TIMEOUT_SECONDS));
    if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(|error| {
            AppError::internal(redact(&format!(
                "无法创建订阅代理：{}",
                error.without_url()
            )))
        })?;
        builder = builder.proxy(proxy);
    }
    builder.build().map_err(|error| {
        AppError::internal(redact(&format!(
            "无法创建订阅请求：{}",
            error.without_url()
        )))
    })
}

async fn fetch_with_client(client: reqwest::Client, mut parsed: url::Url) -> AppResult<SubResult> {
    let mut hops = 0usize;
    let response = loop {
        let response = client
            .get(parsed.clone())
            .header(
                "Accept",
                "text/yaml, application/yaml, text/plain, application/octet-stream",
            )
            .header("User-Agent", SUBSCRIPTION_USER_AGENT)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    AppError::gateway_timeout("请求超时，请检查网络或订阅地址")
                } else {
                    AppError::bad_gateway(redact(&format!("订阅请求失败：{}", error.without_url())))
                }
            })?;
        if response.status().is_redirection() {
            if hops >= 3 {
                return Err(AppError::bad_gateway("订阅地址重定向次数过多"));
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| AppError::bad_gateway("订阅地址重定向缺少目标地址"))?;
            let next = parsed
                .join(location)
                .map_err(|_| AppError::bad_gateway("订阅地址重定向目标无效"))?;
            if !matches!(next.scheme(), "http" | "https") {
                return Err(AppError::bad_gateway("订阅地址重定向仅支持 HTTP / HTTPS"));
            }
            ensure_public_subscription_host(&next).await?;
            parsed = next;
            hops += 1;
            continue;
        }
        if !response.status().is_success() {
            return Err(AppError::bad_gateway(format!(
                "订阅服务器返回 HTTP {}",
                response.status().as_u16()
            )));
        }
        break response;
    };
    if let Some(length) = response.content_length() {
        if length as usize > MAX_SUBSCRIPTION_BYTES {
            return Err(AppError::new("订阅文件超过 5 MB 限制", 413));
        }
    }
    let mut response = response;
    let mut bytes: Vec<u8> = Vec::new();
    loop {
        let chunk = response.chunk().await.map_err(|error| {
            AppError::bad_gateway(redact(&format!(
                "读取订阅内容失败：{}",
                error.without_url()
            )))
        })?;
        let Some(chunk) = chunk else {
            break;
        };
        if bytes.len() + chunk.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(AppError::new("订阅文件超过 5 MB 限制", 413));
        }
        bytes.extend_from_slice(&chunk);
    }
    let content = String::from_utf8_lossy(&bytes).to_string();
    parse_subscription(&content)
}

pub async fn fetch_subscription(url: &str, proxy_port: Option<u16>) -> AppResult<SubResult> {
    let parsed = url::Url::parse(url.trim()).map_err(|_| AppError::bad_request("订阅地址无效"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::bad_request("订阅地址仅支持：HTTP / HTTPS"));
    }
    ensure_public_subscription_host(&parsed).await?;
    let direct_error = match fetch_with_client(subscription_client(None)?, parsed.clone()).await {
        Ok(result) => return Ok(result),
        Err(error) => error,
    };
    let Some(port) = proxy_port else {
        return Err(direct_error);
    };
    if !matches!(direct_error.code, 502 | 504) {
        return Err(direct_error);
    }
    match fetch_with_client(subscription_client(Some(port))?, parsed).await {
        Ok(result) => Ok(result),
        Err(proxy_error) => {
            let message = if direct_error.message == proxy_error.message {
                format!("直连与经本地代理重试均失败：{}", proxy_error.message)
            } else {
                format!(
                    "{}；经本地代理重试失败：{}",
                    direct_error.message, proxy_error.message
                )
            };
            Err(AppError::new(message, proxy_error.code))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(name: &str) -> Proxy {
        Proxy {
            name: name.to_string(),
            kind: "vless".to_string(),
            server: "example.com".to_string(),
            port: 443,
            options: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn unique_names_avoids_reserved_targets() {
        let mut proxies = vec![
            proxy("DIRECT"),
            proxy("PROXY"),
            proxy("节点"),
            proxy("节点"),
        ];
        unique_names(&mut proxies);
        let names: Vec<&str> = proxies.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, vec!["DIRECT (2)", "PROXY (2)", "节点", "节点 (2)"]);
    }

    #[test]
    fn truncates_nodes_beyond_limit() {
        let mut proxies: Vec<Proxy> = (0..MAX_NODES + 3)
            .map(|index| proxy(&format!("node-{index}")))
            .collect();
        let mut skipped = Vec::new();
        truncate_nodes(&mut proxies, &mut skipped);
        assert_eq!(proxies.len(), MAX_NODES);
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].reason.contains("上限"));
    }

    #[tokio::test]
    async fn falls_back_to_local_proxy_when_direct_fails() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let direct_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定直连端口");
        let direct_port = direct_listener.local_addr().expect("直连地址").port();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = direct_listener.accept().await {
                let _ = stream.shutdown().await;
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定代理端口");
        let proxy_port = proxy_listener.local_addr().expect("代理地址").port();
        let body = "trojan://pass@tr.example.com:443#NodeA";
        tokio::spawn(async move {
            let (mut stream, _) = proxy_listener.accept().await.expect("接受代理连接");
            let mut buffer = [0u8; 2048];
            let _ = stream.read(&mut buffer).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });

        let url = format!("http://127.0.0.1:{direct_port}/sub");
        let result = fetch_subscription(&url, Some(proxy_port))
            .await
            .expect("经本地代理拉取订阅");
        assert_eq!(result.proxies.len(), 1);
    }
}
