use std::sync::LazyLock;

use regex::Regex;

static SHARE_LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:ss|ssr|vmess|vless|trojan|hysteria2|hy2|hysteria|tuic|anytls|socks|socks5|snell|juicity|wireguard|wg|naive|brook|mieru)://[^\s"]+"#)
        .expect("分享链接规则")
});

static QUERY_SECRET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"([?&][^=&\s"]+=)[^&\s"]+"#).expect("查询参数字段规则"));

static URL_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s"?#]+@"#).expect("URL 用户信息规则")
});

static AUTH_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(\b(?:proxy-)?authorization\s*:\s*)[^\r\n]+").expect("认证头规则")
});

static BEARER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=!#$%&'*^|`-]+").expect("令牌规则")
});

static BASIC_AUTH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(Basic\s+)([A-Za-z0-9+/=]{8,})").expect("Basic 认证规则"));

static QUOTED_DOUBLE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(^|[^A-Za-z0-9_-])([A-Za-z0-9_.%-]+)(\s*[:=]\s*)"(?:\\.|[^"\\])*""#)
        .expect("双引号键值规则")
});

static QUOTED_SINGLE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(^|[^A-Za-z0-9_-])([A-Za-z0-9_.%-]+)(\s*[:=]\s*)'(?:\\.|[^'\\])*'"#)
        .expect("单引号键值规则")
});

static KEY_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(^|[^A-Za-z0-9_-])([A-Za-z0-9_.%-]+)(["'\s:=]+)([^,\s"]+)"#)
        .expect("键值字段规则")
});

static JSON_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)("?(?:password|passwd|uuid|private-key|private_key|public-key|public_key|short-id|token|secret|api-key|api_key|obfs-password|obfs_password|auth|pass)"?\s*:\s*)(?:"(?:\\.|[^"\\])*"|[^,\s{}\]\[]+)"#)
        .expect("JSON 敏感字段规则")
});

fn decode_percent_key(key: &str) -> String {
    let bytes = key.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = |byte: u8| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            };
            if let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                decoded.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn is_secret_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    let compact = lower.replace(['-', '_'], "");
    matches!(
        compact.as_str(),
        "password"
            | "passwd"
            | "uuid"
            | "privatekey"
            | "publickey"
            | "shortid"
            | "token"
            | "secret"
            | "apikey"
            | "accesstoken"
            | "accesskey"
            | "accesskeyid"
            | "sign"
            | "signature"
            | "cookie"
            | "obfspassword"
            | "secretkey"
            | "signingkey"
            | "authorization"
            | "proxyauthorization"
            | "auth"
            | "pass"
    ) || compact.ends_with("token")
        || compact.ends_with("secret")
        || compact.ends_with("password")
        || compact.ends_with("apikey")
        || compact.ends_with("accesskey")
        || compact.ends_with("accesskeyid")
        || compact.ends_with("signature")
        || compact.ends_with("secretkey")
        || compact.ends_with("signingkey")
        || compact.ends_with("cookie")
}

fn is_secret_query_key(key: &str) -> bool {
    let decoded = decode_percent_key(key);
    if is_secret_key(&decoded) {
        return true;
    }
    let compact = decoded.trim().to_ascii_lowercase().replace(['-', '_'], "");
    let base = [
        "access",
        "refresh",
        "subscribe",
        "sub",
        "api",
        "auth",
        "session",
        "client",
    ]
    .into_iter()
    .find_map(|prefix| compact.strip_prefix(prefix))
    .unwrap_or(&compact);
    matches!(base, "key" | "uuid" | "auth" | "sign")
}

fn redact_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                if is_secret_key(key) {
                    *item = serde_json::Value::String("[已隐藏]".to_string());
                } else {
                    redact_json_value(item);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        serde_json::Value::String(text) => {
            *text = redact_text(text);
        }
        _ => {}
    }
}

fn redact_text(text: &str) -> String {
    let hidden_link = SHARE_LINK.replace_all(text, "[代理链接已隐藏]");
    let hidden_userinfo = URL_USERINFO.replace_all(&hidden_link, "${1}[已隐藏]@");
    let hidden_query = QUERY_SECRET.replace_all(&hidden_userinfo, |caps: &regex::Captures<'_>| {
        let key = &caps[1][1..caps[1].len() - 1];
        if is_secret_query_key(key) {
            format!("{}[已隐藏]", &caps[1])
        } else {
            caps[0].to_string()
        }
    });
    let hidden_auth = AUTH_HEADER.replace_all(&hidden_query, "${1}[已隐藏]");
    let hidden_bearer = BEARER.replace_all(&hidden_auth, "${1}[已隐藏]");
    let hidden_basic = BASIC_AUTH.replace_all(&hidden_bearer, |caps: &regex::Captures<'_>| {
        let token = &caps[2];
        let mixed_case = token.chars().any(|ch| ch.is_ascii_uppercase())
            && token.chars().any(|ch| ch.is_ascii_lowercase());
        if mixed_case
            || token
                .chars()
                .any(|ch| ch.is_ascii_digit() || matches!(ch, '+' | '/' | '='))
        {
            format!("{}[已隐藏]", &caps[1])
        } else {
            caps[0].to_string()
        }
    });
    let hidden_json = JSON_SECRET.replace_all(&hidden_basic, "${1}\"[已隐藏]\"");
    let hidden_double =
        QUOTED_DOUBLE_VALUE.replace_all(&hidden_json, |caps: &regex::Captures<'_>| {
            if is_secret_query_key(&caps[2]) {
                format!("{}{}{}\"[已隐藏]\"", &caps[1], &caps[2], &caps[3])
            } else {
                caps[0].to_string()
            }
        });
    let hidden_single =
        QUOTED_SINGLE_VALUE.replace_all(&hidden_double, |caps: &regex::Captures<'_>| {
            if is_secret_query_key(&caps[2]) {
                format!("{}{}{}'[已隐藏]'", &caps[1], &caps[2], &caps[3])
            } else {
                caps[0].to_string()
            }
        });
    KEY_VALUE
        .replace_all(&hidden_single, |caps: &regex::Captures<'_>| {
            if is_secret_query_key(&caps[2]) {
                let value = &caps[4];
                let quoted = caps[3].contains(['\'', '"']);
                let trailing = if quoted && value.ends_with('\'') {
                    "'"
                } else {
                    ""
                };
                format!("{}{}{}[已隐藏]{}", &caps[1], &caps[2], &caps[3], trailing)
            } else {
                caps[0].to_string()
            }
        })
        .into_owned()
}

pub fn redact(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(trimmed) {
            redact_json_value(&mut value);
            if let Ok(serialized) = serde_json::to_string(&value) {
                return serialized;
            }
        }
    }
    redact_text(text)
}

pub fn truncate_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_json_valid_for_urls_and_escaped_quotes() {
        let json = r#"{"url":"https://x/?token=abc","password":"abc\"def","secret":{"k":"v"}}"#;
        let hidden = redact(json);
        let parsed: serde_json::Value =
            serde_json::from_str(&hidden).expect("脱敏后 JSON 应保持合法");
        assert_eq!(parsed["url"], "https://x/?token=[已隐藏]");
        assert_eq!(parsed["password"], "[已隐藏]");
        assert_eq!(parsed["secret"], "[已隐藏]");
        assert!(!hidden.contains("abc"));
        assert_eq!(redact("bypass=true"), "bypass=true");
    }

    #[test]
    fn hides_json_and_key_value_secrets() {
        let json = r#"{"password":"p@ss","uuid":"11111111-2222-3333","public-key":"PUBKEY"}"#;
        let hidden = redact(json);
        assert!(!hidden.contains("p@ss"), "{hidden}");
        assert!(!hidden.contains("11111111-2222-3333"), "{hidden}");
        assert!(!hidden.contains("PUBKEY"), "{hidden}");
        let text = "password=secret123 obfs-password:abc";
        let hidden = redact(text);
        assert!(!hidden.contains("secret123"), "{hidden}");
        assert!(!hidden.contains("abc"), "{hidden}");
    }

    #[test]
    fn keeps_plain_text_untouched() {
        assert_eq!(
            redact("核心已启动，监听 7890 端口"),
            "核心已启动，监听 7890 端口"
        );
    }

    #[test]
    fn keeps_json_valid_and_hides_more_secret_shapes() {
        let json = r#"{"password":"p@ss","secret":"s3cr3t","token":"tokvalue"}"#;
        let hidden = redact(json);
        assert!(!hidden.contains("p@ss"), "{hidden}");
        assert!(!hidden.contains("s3cr3t"), "{hidden}");
        assert!(!hidden.contains("tokvalue"), "{hidden}");
        let parsed: serde_json::Value =
            serde_json::from_str(&hidden).expect("脱敏后 JSON 应保持合法");
        assert_eq!(parsed["secret"], "[已隐藏]");

        let plain = redact("secret=topsecret password=abc");
        assert!(!plain.contains("topsecret"), "{plain}");
        assert!(!plain.contains("abc"), "{plain}");

        let url = redact("https://sub.example.com/link?access_token=TOKEN&subscribe_token=T2");
        assert!(!url.contains("TOKEN"), "{url}");
        assert!(!url.contains("T2"), "{url}");

        let link = redact("tuic://uuid:pass@host:443?token=x");
        assert_eq!(link, "[代理链接已隐藏]");
    }

    #[test]
    fn hides_camel_case_and_percent_encoded_query_keys() {
        for key in [
            "accessToken",
            "authToken",
            "refreshToken",
            "clientSecret",
            "apiKey",
            "%61ccessToken",
            "access%54oken",
            "%61uth%54oken",
            "%72efreshToken",
        ] {
            let url = format!("https://example.com/path?{key}=SECRET&keep=ok");
            let hidden = redact(&url);
            assert_eq!(
                hidden,
                format!("https://example.com/path?{key}=[已隐藏]&keep=ok"),
                "key={key}"
            );
            assert!(!hidden.contains("SECRET"), "{hidden}");
        }
        assert_eq!(redact("?sign=SIG"), "?sign=[已隐藏]");
    }

    #[test]
    fn hides_camel_case_and_percent_encoded_plain_key_values() {
        let hidden = redact("accessToken=TOKEN clientSecret=CSRF %61uthToken=AUTH keep=ok");
        assert_eq!(
            hidden,
            "accessToken=[已隐藏] clientSecret=[已隐藏] %61uthToken=[已隐藏] keep=ok"
        );
    }

    #[test]
    fn hides_url_userinfo_and_keeps_json_valid() {
        let text = "https://user:pass@example.com:8443/path?accessToken=TOKEN";
        assert_eq!(
            redact(text),
            "https://[已隐藏]@example.com:8443/path?accessToken=[已隐藏]"
        );
        let json = r#"{"url":"https://user:p%40ss@[::1]:443/path?authToken=TOKEN"}"#;
        let hidden = redact(json);
        let parsed: serde_json::Value =
            serde_json::from_str(&hidden).expect("脱敏后 JSON 应保持合法");
        assert_eq!(
            parsed["url"],
            "https://[已隐藏]@[::1]:443/path?authToken=[已隐藏]"
        );
        assert!(!hidden.contains("p%40ss"), "{hidden}");
        assert!(!hidden.contains("TOKEN"), "{hidden}");
    }

    #[test]
    fn hides_single_quotes_in_plain_key_values_without_eating_fields() {
        assert_eq!(
            redact("token=abc'def password=next'secret,keep=ok"),
            "token=[已隐藏] password=[已隐藏],keep=ok"
        );
        assert_eq!(
            redact("token='abc'def' password=next"),
            "token='[已隐藏]' password=[已隐藏]"
        );
        assert_eq!(redact("token=abc'"), "token=[已隐藏]");
    }

    #[test]
    fn hides_sensitive_json_keys_and_single_quotes_inside_urls() {
        let json = r#"{"sign":"SIGN_SECRET","signature":"SIGNATURE_SECRET","cookie":"COOKIE_SECRET","accessKey":"ACCESS_SECRET","accessKeyId":"ACCESS_ID_SECRET","url":"https://user:pa'ss@example.com/path?accessKeyId=key'secret&sign=sig'nature&keep=ok"}"#;
        let hidden = redact(json);
        let parsed: serde_json::Value =
            serde_json::from_str(&hidden).expect("脱敏后 JSON 应保持合法");
        for key in ["sign", "signature", "cookie", "accessKey", "accessKeyId"] {
            assert_eq!(parsed[key], "[已隐藏]");
        }
        assert_eq!(
            parsed["url"],
            "https://[已隐藏]@example.com/path?accessKeyId=[已隐藏]&sign=[已隐藏]&keep=ok"
        );
        for secret in [
            "SIGN_SECRET",
            "SIGNATURE_SECRET",
            "COOKIE_SECRET",
            "ACCESS_SECRET",
            "ACCESS_ID_SECRET",
            "pa'ss",
            "key'secret",
            "sig'nature",
        ] {
            assert!(!hidden.contains(secret), "{hidden}");
        }
    }

    #[test]
    fn keeps_bearer_and_share_link_behavior() {
        assert_eq!(
            redact("Authorization: Bearer abc.DEF"),
            "Authorization: [已隐藏]"
        );
        assert_eq!(
            redact("Authorization: Basic dXNlcjpwYXNz"),
            "Authorization: [已隐藏]"
        );
        assert_eq!(
            redact("Proxy-Authorization: Digest abc123"),
            "Proxy-Authorization: [已隐藏]"
        );
        assert_eq!(redact("Basic dXNlcjpwYXNz"), "Basic [已隐藏]");
        assert_eq!(
            redact("Basic authentication guide"),
            "Basic authentication guide"
        );
        assert_eq!(
            redact("secretKey=SECRET secret_key=KEY"),
            "secretKey=[已隐藏] secret_key=[已隐藏]"
        );
        assert_eq!(
            redact("token=[SECRET] password={p@ss}"),
            "token=[已隐藏] password=[已隐藏]"
        );
        assert_eq!(
            redact(r#"password="my secret" token='abc def'"#),
            r#"password="[已隐藏]" token='[已隐藏]'"#
        );
        assert_eq!(
            redact("secret_key = \"with space\" keep=ok"),
            "secret_key = \"[已隐藏]\" keep=ok"
        );
        assert_eq!(
            redact("vmess://user:pass@host:443?token=x"),
            "[代理链接已隐藏]"
        );
    }
}
