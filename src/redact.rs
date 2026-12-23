use std::sync::LazyLock;

use regex::Regex;

static SHARE_LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:ss|ssr|vmess|vless|trojan|hysteria2|hy2|hysteria|tuic|anytls|socks|socks5|snell|juicity|wireguard|wg|naive|brook|mieru)://[^\s"']+"#)
        .expect("分享链接规则")
});

static QUERY_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([?&](?:(?:access|refresh|subscribe|sub|api|auth|session|client)[_-])?(?:token|secret|password|passwd|key|uuid|auth|sign)=)[^&\s]+")
        .expect("查询参数字段规则")
});

static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+").expect("令牌规则"));

static KEY_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(password|passwd|uuid|private-key|private_key|public-key|public_key|short-id|token|secret|api-key|api_key|apikey|access-token|access_token|obfs-password|obfs_password|auth|pass)([\"'\s:=]+)([^,\s}\"']+)"#)
        .expect("键值字段规则")
});

static JSON_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)("?(?:password|passwd|uuid|private-key|private_key|public-key|public_key|short-id|token|secret|api-key|api_key|obfs-password|obfs_password|auth|pass)"?\s*:\s*)(?:"[^"]*"|[^,\s}\]]+)"#)
        .expect("JSON 敏感字段规则")
});

pub fn redact(text: &str) -> String {
    let hidden_link = SHARE_LINK.replace_all(text, "[代理链接已隐藏]");
    let hidden_query = QUERY_SECRET.replace_all(&hidden_link, "${1}[已隐藏]");
    let hidden_bearer = BEARER.replace_all(&hidden_query, "${1}[已隐藏]");
    let hidden_json = JSON_SECRET.replace_all(&hidden_bearer, "${1}\"[已隐藏]\"");
    KEY_VALUE
        .replace_all(&hidden_json, "${1}${2}[已隐藏]")
        .into_owned()
}

pub fn truncate_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
