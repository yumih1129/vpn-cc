use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use futures_util::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::mihomo::{restrict_dir, restrict_file};
use crate::core::asset;
use crate::core::CoreKind;
use crate::error::{AppError, AppResult};
use crate::paths;

const MIHOMO_VERSION: &str = "v1.19.35";
const XRAY_VERSION: &str = "v26.12.22";
const SINGBOX_VERSION: &str = "v1.14.10";
pub(crate) const XRAY_WINTUN_DLL: &str = "wintun.dll";
const RELEASE_API: &str = "https://api.github.com/repos";
const USER_AGENT: &str = "vpn-cc-core-installer";
const MIRROR_ENV: &str = "CORE_MIRROR";
const MIRROR_MODE_ENV: &str = "CORE_MIRROR_MODE";
const PROGRESS_ENV: &str = "VPN_CC_PROGRESS";
const PROBE_RANGE: &str = "bytes=0-1023";
const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const PROBE_GRACE: Duration = Duration::from_millis(800);
const STALL_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MIRROR_PREFIXES: [&str; 5] = [
    "https://gh-proxy.com/",
    "https://ghfast.top/",
    "https://hub.gitmirror.com/",
    "https://gh-proxy.net/",
    "https://ghfile.geekertao.top/",
];
const LEGACY_MIRROR_PREFIXES: [&str; 3] = [
    "https://gh-proxy.com/",
    "https://gh-proxy.net/",
    "https://ghfile.geekertao.top/",
];
const PRIOR_MIRROR_PREFIXES: [&str; 3] = [
    "https://gh-proxy.com/",
    "https://ghfast.top/",
    "https://hub.gitmirror.com/",
];
const PROGRESS_WIDTH: usize = 20;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(120);
const SPEED_SAMPLE_INTERVAL: Duration = Duration::from_millis(400);
const MAX_ASSET_BYTES: usize = 100 * 1024 * 1024;
const MIN_CORE_BYTES: u64 = 1024 * 1024;
const MAX_DLL_BYTES: u64 = 16 * 1024 * 1024;
const UPLOAD_PREFIX_BYTES: usize = 512 * 1024;

static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
const BAR_FILLED: &str = "#";
#[cfg(windows)]
const BAR_EMPTY: &str = "-";
#[cfg(not(windows))]
const BAR_FILLED: &str = "█";
#[cfg(not(windows))]
const BAR_EMPTY: &str = "░";

fn platform_name() -> AppResult<&'static str> {
    match std::env::consts::OS {
        "windows" => Ok("windows"),
        "macos" => Ok("darwin"),
        "linux" => Ok("linux"),
        _ => Err(AppError::internal(
            "当前平台无法自动安装；请从官方发布页下载核心并放入核心目录",
        )),
    }
}

fn arch_name() -> AppResult<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("amd64"),
        "aarch64" => Ok("arm64"),
        _ => Err(AppError::internal(
            "当前架构无法自动安装；请从官方发布页下载核心并放入核心目录",
        )),
    }
}

fn release_repo(kind: CoreKind) -> &'static str {
    match kind {
        CoreKind::Mihomo => "MetaCubeX/mihomo",
        CoreKind::Xray => "XTLS/Xray-core",
        CoreKind::SingBox => "SagerNet/sing-box",
    }
}

fn fallback_version(kind: CoreKind) -> &'static str {
    match kind {
        CoreKind::Mihomo => MIHOMO_VERSION,
        CoreKind::Xray => XRAY_VERSION,
        CoreKind::SingBox => SINGBOX_VERSION,
    }
}

fn normalize_release_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let version = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if version.is_empty()
        || !version.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
        || version_parts(version).is_none()
    {
        return None;
    }
    Some(format!("v{version}"))
}

fn release_tag(release: &serde_json::Value) -> Option<String> {
    release
        .get("tag_name")
        .and_then(|value| value.as_str())
        .and_then(normalize_release_tag)
}

fn latest_version_cache() -> &'static Mutex<HashMap<CoreKind, String>> {
    static CACHE: OnceLock<Mutex<HashMap<CoreKind, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn remember_latest_version(kind: CoreKind, tag: &str) {
    if let Ok(mut cache) = latest_version_cache().lock() {
        cache.insert(kind, tag.to_string());
    }
}

fn forget_latest_version(kind: CoreKind) {
    if let Ok(mut cache) = latest_version_cache().lock() {
        cache.remove(&kind);
    }
}

fn asset_file_name(
    kind: CoreKind,
    platform: &str,
    arch: &str,
    version: &str,
) -> AppResult<String> {
    match kind {
        CoreKind::Mihomo => {
            let compatible = if arch == "amd64" { "-compatible" } else { "" };
            let extension = if platform == "windows" { "zip" } else { "gz" };
            Ok(format!(
                "mihomo-{platform}-{arch}{compatible}-{version}.{extension}"
            ))
        }
        CoreKind::Xray => {
            let suffix = match (platform, arch) {
                ("windows", "amd64") => "windows-64",
                ("windows", "arm64") => "windows-arm64-v8a",
                ("darwin", "amd64") => "macos-64",
                ("darwin", "arm64") => "macos-arm64-v8a",
                ("linux", "amd64") => "linux-64",
                ("linux", "arm64") => "linux-arm64-v8a",
                _ => {
                    return Err(AppError::internal(format!(
                        "当前平台（{platform}/{arch}）没有可用的 Xray 安装包；请从官方发布页下载核心并放入核心目录"
                    )));
                }
            };
            Ok(format!("Xray-{suffix}.zip"))
        }
        CoreKind::SingBox => {
            let version = version.trim_start_matches(['v', 'V']);
            let extension = if platform == "windows" {
                "zip"
            } else {
                "tar.gz"
            };
            Ok(format!("sing-box-{version}-{platform}-{arch}.{extension}"))
        }
    }
}

pub const MAX_MIRRORS: usize = 8;

pub fn cached_latest_version(kind: CoreKind) -> Option<String> {
    latest_version_cache()
        .lock()
        .ok()
        .and_then(|cache| cache.get(&kind).cloned())
}

pub fn latest_version(kind: CoreKind) -> String {
    cached_latest_version(kind).unwrap_or_else(|| fallback_version(kind).to_string())
}

pub fn version_parts(raw: &str) -> Option<(u32, u32, u32)> {
    let text = raw
        .trim()
        .trim_start_matches(|ch: char| !(ch.is_ascii_digit() || ch == '.'));
    let mut numbers: Vec<u32> = Vec::new();
    for piece in text.split('.') {
        let digits: String = piece.chars().take_while(|ch| ch.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        numbers.push(digits.parse().ok()?);
        if numbers.len() == 3 {
            break;
        }
    }
    if numbers.is_empty() {
        return None;
    }
    while numbers.len() < 3 {
        numbers.push(0);
    }
    Some((numbers[0], numbers[1], numbers[2]))
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    match (version_parts(latest), version_parts(current)) {
        (Some(latest), Some(current)) => latest > current,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MirrorMode {
    #[default]
    Mixed,
    Direct,
    Mirror,
}

impl MirrorMode {
    pub const ALL: [MirrorMode; 3] = [MirrorMode::Mixed, MirrorMode::Direct, MirrorMode::Mirror];

    pub fn label(self) -> &'static str {
        match self {
            Self::Mixed => "混合探索",
            Self::Direct => "直链优先",
            Self::Mirror => "镜像优先",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::Direct => "direct",
            Self::Mirror => "mirror",
        }
    }

    pub fn from_code(raw: &str) -> Option<Self> {
        let value = raw.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|mode| mode.code() == value)
    }

    pub fn next(self) -> Self {
        let index = Self::ALL.iter().position(|mode| *mode == self).unwrap_or(0);
        Self::ALL[(index + 1) % Self::ALL.len()]
    }

    pub fn previous(self) -> Self {
        let index = Self::ALL.iter().position(|mode| *mode == self).unwrap_or(0);
        Self::ALL[(index + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

fn stored_mirrors() -> Option<(Vec<String>, MirrorMode)> {
    let root = crate::paths::project_root();
    let data = crate::paths::data_directory();
    let store = crate::store::Store::load(Some(&root), Some(&data)).ok()?;
    let settings = store.settings();
    Some((settings.mirrors.clone(), settings.mirror_mode))
}

pub(crate) fn mirror_mode() -> MirrorMode {
    std::env::var(MIRROR_MODE_ENV)
        .ok()
        .and_then(|raw| MirrorMode::from_code(&raw))
        .or_else(|| stored_mirrors().map(|(_, mode)| mode))
        .unwrap_or_default()
}

pub fn default_mirrors() -> Vec<String> {
    DEFAULT_MIRROR_PREFIXES
        .iter()
        .map(|prefix| prefix.to_string())
        .collect()
}

pub fn normalize_mirror_prefix(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    let value = raw
        .strip_suffix("{url}")
        .or_else(|| raw.strip_suffix("{URL}"))
        .unwrap_or(raw)
        .trim();
    if value.is_empty() {
        return Err("镜像地址不能为空".to_string());
    }
    if !value.starts_with("https://") {
        return Err("镜像地址需以 https:// 开头".to_string());
    }
    if value.chars().any(char::is_whitespace) {
        return Err("镜像地址不能包含空白字符".to_string());
    }
    let without_scheme = value
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or_default();
    if without_scheme.is_empty() || without_scheme.starts_with('/') {
        return Err("镜像地址缺少主机名".to_string());
    }
    if value.ends_with('/') {
        Ok(value.to_string())
    } else {
        Ok(format!("{value}/"))
    }
}

pub fn legacy_mirrors() -> Vec<String> {
    LEGACY_MIRROR_PREFIXES
        .iter()
        .map(|prefix| prefix.to_string())
        .collect()
}

pub fn is_prior_default_mirrors(mirrors: &[String]) -> bool {
    let legacy: Vec<String> = LEGACY_MIRROR_PREFIXES
        .iter()
        .map(|prefix| prefix.to_string())
        .collect();
    let prior: Vec<String> = PRIOR_MIRROR_PREFIXES
        .iter()
        .map(|prefix| prefix.to_string())
        .collect();
    mirrors == legacy.as_slice() || mirrors == prior.as_slice()
}

pub fn mirror_env_value(mirrors: &[String]) -> String {
    if mirrors.is_empty() {
        return DEFAULT_MIRROR_PREFIXES.join(",");
    }
    mirrors.join(",")
}

pub(crate) fn mirror_direct() -> bool {
    std::env::var(MIRROR_ENV)
        .map(|raw| raw.trim().eq_ignore_ascii_case("direct"))
        .unwrap_or(false)
}

fn is_https_prefix(value: &str) -> bool {
    value.len() > 8 && value.as_bytes()[..8].eq_ignore_ascii_case(b"https://")
}

pub(crate) fn mirror_prefixes() -> Vec<String> {
    let raw = std::env::var(MIRROR_ENV)
        .unwrap_or_default()
        .trim()
        .to_string();
    if raw.eq_ignore_ascii_case("direct") {
        return Vec::new();
    }
    if raw.is_empty() {
        if let Some((mirrors, _)) = stored_mirrors() {
            let secure: Vec<String> = mirrors
                .into_iter()
                .filter(|value| is_https_prefix(value))
                .collect();
            if !secure.is_empty() {
                return secure;
            }
        }
        return DEFAULT_MIRROR_PREFIXES
            .iter()
            .map(|prefix| prefix.to_string())
            .collect();
    }
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("direct"))
        .filter(|value| is_https_prefix(value))
        .map(|value| {
            if value.ends_with('/') {
                value.to_string()
            } else {
                format!("{value}/")
            }
        })
        .collect()
}

fn download_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            attempt.error("重定向次数过多")
        } else if attempt.url().scheme() != "https" {
            attempt.error("仅允许 HTTPS 重定向")
        } else {
            attempt.follow()
        }
    })
}

pub(crate) fn mirror_label(prefix: &str) -> String {
    let host = prefix
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    host.split('/').next().unwrap_or(host).to_string()
}

struct ProbeOutcome {
    label: String,
    url: String,
    elapsed: Duration,
    error: Option<String>,
}

fn looks_like_html(body: &[u8]) -> bool {
    let rest = match body.iter().position(|byte| !byte.is_ascii_whitespace()) {
        Some(index) => &body[index..],
        None => return false,
    };
    matches!(rest.first(), Some(b'<'))
}

async fn probe_candidate(client: &reqwest::Client, label: String, url: String) -> ProbeOutcome {
    let started = Instant::now();
    let probe = tokio::time::timeout(PROBE_TIMEOUT, async {
        let mut response = client
            .get(url.as_str())
            .header("User-Agent", USER_AGENT)
            .header("Range", PROBE_RANGE)
            .send()
            .await
            .map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        if status != 200 && status != 206 {
            return Err(format!("HTTP {status}"));
        }
        let mut head: Vec<u8> = Vec::with_capacity(1024);
        while head.len() < 1024 {
            let chunk = response.chunk().await.map_err(|error| error.to_string())?;
            let Some(chunk) = chunk else {
                break;
            };
            head.extend_from_slice(&chunk);
        }
        if head.is_empty() {
            return Err("空响应".to_string());
        }
        if looks_like_html(&head) {
            return Err("返回 HTML 页面".to_string());
        }
        Ok::<(), String>(())
    })
    .await;
    let elapsed = started.elapsed();
    let error = match probe {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error),
        Err(_) => Some(format!("超时 {}s", PROBE_TIMEOUT.as_secs())),
    };
    ProbeOutcome {
        label,
        url,
        elapsed,
        error,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineOrder {
    Fastest,
    Given,
}

fn candidate_groups(
    mode: MirrorMode,
    direct: (String, String),
    mirrors: Vec<(String, String)>,
) -> Vec<Vec<(String, String)>> {
    match mode {
        MirrorMode::Mixed => {
            let mut all = vec![direct];
            all.extend(mirrors);
            vec![all]
        }
        MirrorMode::Direct => {
            let mut groups = vec![vec![direct]];
            if !mirrors.is_empty() {
                groups.push(mirrors);
            }
            groups
        }
        MirrorMode::Mirror => {
            let mut groups = Vec::new();
            if !mirrors.is_empty() {
                groups.push(mirrors);
            }
            groups.push(vec![direct]);
            groups
        }
    }
}

fn line_order(mode: MirrorMode) -> LineOrder {
    match mode {
        MirrorMode::Mixed => LineOrder::Fastest,
        MirrorMode::Direct | MirrorMode::Mirror => LineOrder::Given,
    }
}

pub(crate) async fn usable_lines(
    client: &reqwest::Client,
    label: &str,
    candidates: Vec<(String, String)>,
    manual_hint: &str,
    quiet: bool,
    order: LineOrder,
) -> AppResult<Vec<(String, String)>> {
    let report = |line: String| {
        if !quiet {
            println!("{line}");
        }
    };
    let total = candidates.len();
    let mut pending = FuturesUnordered::new();
    for (name, url) in candidates {
        pending.push(probe_candidate(client, name, url));
    }
    let mut usable: Vec<(String, String, Duration)> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    loop {
        let wait = if usable.is_empty() {
            PROBE_TIMEOUT + Duration::from_secs(1)
        } else {
            PROBE_GRACE
        };
        match tokio::time::timeout(wait, pending.next()).await {
            Err(_) => break,
            Ok(None) => break,
            Ok(Some(outcome)) => match outcome.error {
                None => usable.push((outcome.label, outcome.url, outcome.elapsed)),
                Some(error) => failures.push(format!("线路 {} 不可用：{error}", outcome.label)),
            },
        }
    }
    if usable.is_empty() {
        report(format!("[{label}] 线路不可用：{}", failures.join("｜")));
        report(format!("[{label}] 线路探测失败：{total} 条线路均不可用"));
        report(format!(
            "[{label}] 提示：检查网络后重试；或设置 {MIRROR_ENV}=<镜像前缀> 指定线路（{MIRROR_ENV}=direct 表示直连）"
        ));
        report(format!("[{label}] {manual_hint}"));
        return Err(AppError::bad_gateway(format!(
            "下载线路均不可用（{total} 条线路探测全部失败）"
        )));
    }
    if order == LineOrder::Fastest {
        usable.sort_by_key(|(_, _, elapsed)| *elapsed);
    }
    if !failures.is_empty() {
        report(format!("[{label}] 线路不可用：{}", failures.join("｜")));
    }
    report(format!(
        "[{label}] 选用线路：{}（{:.2}s），可用线路 {} 条",
        usable[0].0,
        usable[0].2.as_secs_f64(),
        usable.len()
    ));
    Ok(usable
        .into_iter()
        .map(|(name, url, _)| (name, url))
        .collect())
}

async fn resolve_download_url(
    client: &reqwest::Client,
    kind: CoreKind,
    asset_url: &str,
    asset_file: &str,
) -> AppResult<Vec<(String, String)>> {
    let mode = mirror_mode();
    let direct = ("GitHub 直连".to_string(), asset_url.to_string());
    let mirrors: Vec<(String, String)> = mirror_prefixes()
        .into_iter()
        .map(|prefix| (mirror_label(&prefix), format!("{prefix}{asset_url}")))
        .collect();
    let manual = format!("也可手动下载 {asset_file} 并放入核心目录后重试");
    let groups = candidate_groups(mode, direct, mirrors);
    let mut last_error: Option<AppError> = None;
    for (index, group) in groups.into_iter().enumerate() {
        if index > 0 {
            println!(
                "[{}] 按 CDN 模式（{}）切换下一组线路重试",
                kind.label(),
                mode.label()
            );
        }
        match usable_lines(
            client,
            kind.label(),
            group,
            &manual,
            false,
            line_order(mode),
        )
        .await
        {
            Ok(lines) => return Ok(lines),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| AppError::bad_gateway("下载线路均不可用".to_string())))
}

fn metadata_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(download_redirect_policy())
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|error| AppError::internal(format!("无法创建版本探测客户端：{error}")))
}

async fn fetch_release_at(
    client: &reqwest::Client,
    url: &str,
) -> AppResult<serde_json::Value> {
    let response = client
        .get(url)
        .header("User-Agent", USER_AGENT)
        .header("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|error| AppError::bad_gateway(format!("无法读取核心发布信息：{error}")))?;
    if !response.status().is_success() {
        return Err(AppError::bad_gateway(format!(
            "无法读取核心发布信息：HTTP {}",
            response.status().as_u16()
        )));
    }
    let value: serde_json::Value = response
        .json()
        .await
        .map_err(|error| AppError::bad_gateway(format!("发布信息解析失败：{error}")))?;
    if release_tag(&value).is_none() {
        return Err(AppError::bad_gateway("发布信息缺少有效版本号"));
    }
    Ok(value)
}

async fn fetch_release_json(
    client: &reqwest::Client,
    kind: CoreKind,
    suffix: &str,
) -> AppResult<serde_json::Value> {
    let repo = release_repo(kind);
    let direct_url = format!("{RELEASE_API}/{repo}/{suffix}");
    let mode = mirror_mode();
    let direct = ("GitHub 直连".to_string(), direct_url.clone());
    let mirrors: Vec<(String, String)> = mirror_prefixes()
        .into_iter()
        .map(|prefix| {
            (
                mirror_label(&prefix),
                format!("{prefix}{direct_url}"),
            )
        })
        .collect();
    let groups = candidate_groups(mode, direct, mirrors);
    let mut last_error: Option<AppError> = None;
    for group in groups {
        let mut pending = FuturesUnordered::new();
        for (name, url) in group {
            let client = client.clone();
            pending.push(async move {
                let result = fetch_release_at(&client, &url).await;
                (name, result)
            });
        }
        while let Some((_name, result)) = pending.next().await {
            match result {
                Ok(value) => return Ok(value),
                Err(error) => last_error = Some(error),
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| AppError::bad_gateway(format!("无法读取 {repo} 发布信息"))))
}

fn release_has_asset(release: &serde_json::Value, asset_file: &str) -> bool {
    release
        .get("assets")
        .and_then(|assets| assets.as_array())
        .is_some_and(|assets| {
            assets.iter().any(|asset| {
                asset.get("name").and_then(|name| name.as_str()) == Some(asset_file)
            })
        })
}

async fn resolve_install_release(
    client: &reqwest::Client,
    kind: CoreKind,
    platform: &str,
    arch: &str,
) -> AppResult<(String, serde_json::Value, String)> {
    let fallback = fallback_version(kind);
    match fetch_release_json(client, kind, "releases/latest").await {
        Ok(release) => {
            if let Some(tag) = release_tag(&release) {
                let asset_file = asset_file_name(kind, platform, arch, &tag)?;
                if release_has_asset(&release, &asset_file) {
                    remember_latest_version(kind, &tag);
                    return Ok((tag, release, asset_file));
                }
                println!(
                    "[{}] 最新版本 {} 缺少当前平台资产 {}，回退内置版本 {}",
                    kind.label(),
                    tag,
                    asset_file,
                    fallback
                );
            } else {
                println!(
                    "[{}] 最新版本信息缺少有效版本号，回退内置版本 {}",
                    kind.label(),
                    fallback
                );
            }
        }
        Err(error) => println!(
            "[{}] 探测最新版本失败，回退内置版本 {}：{}",
            kind.label(),
            fallback,
            error.message
        ),
    }
    forget_latest_version(kind);
    let fallback_release =
        fetch_release_json(client, kind, &format!("releases/tags/{fallback}")).await?;
    let asset_file = asset_file_name(kind, platform, arch, fallback)?;
    Ok((fallback.to_string(), fallback_release, asset_file))
}

pub async fn refresh_latest_version_result(kind: CoreKind) -> Result<String, String> {
    let client = metadata_client().map_err(|error| error.message)?;
    match fetch_release_json(&client, kind, "releases/latest").await {
        Ok(release) => match release_tag(&release) {
            Some(tag) => {
                remember_latest_version(kind, &tag);
                Ok(tag)
            }
            None => {
                forget_latest_version(kind);
                Err("发布信息缺少有效版本号".to_string())
            }
        },
        Err(error) => {
            forget_latest_version(kind);
            Err(error.message)
        }
    }
}

pub async fn refresh_latest_version(kind: CoreKind) -> String {
    match refresh_latest_version_result(kind).await {
        Ok(tag) => tag,
        Err(_) => fallback_version(kind).to_string(),
    }
}

pub async fn refresh_latest_versions_detailed() -> Vec<(CoreKind, Result<String, String>)> {
    futures_util::future::join_all(
        CoreKind::ALL
            .into_iter()
            .map(|kind| async move { (kind, refresh_latest_version_result(kind).await) }),
    )
    .await
}

pub async fn refresh_latest_versions() -> Vec<(CoreKind, String)> {
    refresh_latest_versions_detailed()
        .await
        .into_iter()
        .map(|(kind, result)| {
            (
                kind,
                result.unwrap_or_else(|_| fallback_version(kind).to_string()),
            )
        })
        .collect()
}

pub fn check_updates_message(
    updates: &[String],
    failed_local: &[String],
    failed_latest: &[String],
) -> String {
    let mut failure_parts: Vec<String> = Vec::new();
    if !failed_local.is_empty() {
        failure_parts.push(format!("部分核心检查失败：{}", failed_local.join("、")));
    }
    if !failed_latest.is_empty() {
        failure_parts.push(format!("最新版本探测失败：{}", failed_latest.join("、")));
    }
    let failure = (!failure_parts.is_empty()).then(|| failure_parts.join("；"));
    match (updates.is_empty(), failure) {
        (false, None) => format!("发现新版本：{}", updates.join("、")),
        (false, Some(failure)) => format!("发现新版本：{}；{failure}", updates.join("、")),
        (true, Some(failure)) => failure,
        (true, None) => "未发现可用更新".to_string(),
    }
}

fn human_bytes(value: u64) -> String {
    if value < 1024 {
        return format!("{value} B");
    }
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    let mut size = value as f64 / 1024.0;
    let mut index = 0usize;
    while size >= 1024.0 && index < UNITS.len() - 1 {
        size /= 1024.0;
        index += 1;
    }
    format!("{size:.1} {}", UNITS[index])
}

fn term_width(text: &str) -> usize {
    text.chars()
        .map(|ch| {
            if ch.is_ascii() || ch == '█' || ch == '░' {
                1
            } else {
                2
            }
        })
        .sum()
}

fn format_eta(seconds: f64) -> String {
    let total = seconds.max(0.0).round() as u64;
    format!("{}:{:02}", total / 60, total % 60)
}

pub(crate) struct DownloadProgress {
    label: String,
    asset: String,
    total: Option<u64>,
    started: Instant,
    last_draw: Instant,
    last_bytes: u64,
    last_sample: Instant,
    last_width: usize,
    speed: f64,
    done: u64,
    interactive: bool,
    emit_piped: bool,
}

impl DownloadProgress {
    pub(crate) fn new(label: &str, asset: &str, total: Option<u64>) -> Self {
        let now = Instant::now();
        let interactive = std::io::stderr().is_terminal();
        Self {
            label: label.to_string(),
            asset: asset.to_string(),
            total,
            started: now,
            last_draw: now,
            last_bytes: 0,
            last_sample: now,
            last_width: 0,
            speed: 0.0,
            done: 0,
            interactive,
            emit_piped: !interactive && std::env::var_os(PROGRESS_ENV).is_some(),
        }
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    pub(crate) fn set_total(&mut self, total: Option<u64>) {
        if self.total.is_none() {
            self.total = total;
        }
    }

    pub(crate) fn update(&mut self, done: u64) {
        self.done = done;
        let now = Instant::now();
        let sample = now.duration_since(self.last_sample);
        if sample >= SPEED_SAMPLE_INTERVAL {
            let delta = done.saturating_sub(self.last_bytes) as f64 / sample.as_secs_f64();
            self.speed = if self.speed <= 0.0 {
                delta
            } else {
                self.speed * 0.6 + delta * 0.4
            };
            self.last_sample = now;
            self.last_bytes = done;
        }
        if (self.interactive || self.emit_piped)
            && now.duration_since(self.last_draw) >= PROGRESS_INTERVAL
        {
            self.last_draw = now;
            self.draw(done, false);
        }
    }

    pub(crate) fn finish(&mut self, done: u64) {
        if self.interactive || self.emit_piped {
            self.draw(done, true);
        }
    }

    pub(crate) fn abort(&mut self) {
        if self.interactive || self.emit_piped {
            self.draw(self.done, true);
        }
    }

    fn draw(&mut self, done: u64, final_line: bool) {
        let mut line = format!("[{}] {} ", self.label, self.asset);
        match self.total {
            Some(total) if total > 0 => {
                let ratio = (done.min(total) as f64 / total as f64).clamp(0.0, 1.0);
                let filled = ((ratio * PROGRESS_WIDTH as f64).round() as usize).min(PROGRESS_WIDTH);
                line.push_str(&format!(
                    "{}{} {:>3.0}% {} / {}",
                    BAR_FILLED.repeat(filled),
                    BAR_EMPTY.repeat(PROGRESS_WIDTH - filled),
                    ratio * 100.0,
                    human_bytes(done),
                    human_bytes(total)
                ));
                if self.speed > 1.0 {
                    let remain = total.saturating_sub(done) as f64 / self.speed;
                    line.push_str(&format!(
                        "  {}/s  剩余 {}",
                        human_bytes(self.speed as u64),
                        format_eta(remain)
                    ));
                }
            }
            _ => {
                line.push_str(&format!(
                    "{}  {}/s",
                    human_bytes(done),
                    human_bytes(self.speed as u64)
                ));
            }
        }
        if self.interactive {
            let width = term_width(&line);
            let padding = self.last_width.saturating_sub(width);
            let mut stderr = std::io::stderr();
            let _ = if final_line {
                writeln!(stderr, "\r{line}{}", " ".repeat(padding))
            } else {
                write!(stderr, "\r{line}{}", " ".repeat(padding))
            };
            let _ = stderr.flush();
            self.last_width = width;
        } else if self.emit_piped {
            let mut stderr = std::io::stderr();
            let _ = if final_line {
                writeln!(stderr, "\r{line}")
            } else {
                write!(stderr, "\r{line}")
            };
            let _ = stderr.flush();
        }
    }
}

async fn download_asset(
    client: &reqwest::Client,
    kind: CoreKind,
    asset_file: &str,
    url: &str,
    expected_size: Option<u64>,
) -> AppResult<Vec<u8>> {
    let mut response = client
        .get(url)
        .header("User-Agent", USER_AGENT)
        .send()
        .await
        .map_err(|error| AppError::bad_gateway(format!("下载失败：{error}")))?;
    if !response.status().is_success() {
        return Err(AppError::bad_gateway(format!(
            "下载失败：HTTP {}",
            response.status().as_u16()
        )));
    }
    let total = response.content_length().or(expected_size);
    let capacity = total.unwrap_or(0).min(MAX_ASSET_BYTES as u64) as usize;
    let mut buffer: Vec<u8> = Vec::with_capacity(capacity);
    let mut progress = DownloadProgress::new(kind.label(), asset_file, total);
    let streamed: AppResult<()> = async {
        loop {
            let chunk = tokio::time::timeout(STALL_TIMEOUT, response.chunk())
                .await
                .map_err(|_| {
                    AppError::bad_gateway(format!(
                        "读取安装包停滞：{} 秒无新数据",
                        STALL_TIMEOUT.as_secs()
                    ))
                })?
                .map_err(|error| AppError::bad_gateway(format!("读取安装包失败：{error}")))?;
            let Some(chunk) = chunk else {
                break;
            };
            buffer.extend_from_slice(&chunk);
            if buffer.len() > MAX_ASSET_BYTES {
                return Err(AppError::bad_gateway("安装包超过 100 MB 上限，已中止下载"));
            }
            progress.update(buffer.len() as u64);
        }
        Ok(())
    }
    .await;
    if let Err(error) = streamed {
        progress.abort();
        return Err(error);
    }
    progress.finish(buffer.len() as u64);
    let elapsed = progress.elapsed();
    let average = if elapsed.as_secs_f64() > 0.0 {
        buffer.len() as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    println!(
        "[{}] 下载完成：{}，用时 {:.1}s，平均速率 {}/s",
        kind.label(),
        human_bytes(buffer.len() as u64),
        elapsed.as_secs_f64(),
        human_bytes(average as u64)
    );
    Ok(buffer)
}

pub fn target_path(kind: CoreKind) -> PathBuf {
    paths::core_dir().join(kind.file_name())
}

pub(crate) fn xray_wintun_path(target: &Path) -> PathBuf {
    target.with_file_name(XRAY_WINTUN_DLL)
}

fn core_runtime_deps_ready(kind: CoreKind, target: &Path) -> bool {
    if kind != CoreKind::Xray || !cfg!(windows) {
        return true;
    }
    xray_wintun_path(target).is_file()
}

fn cleanup_staging(core_dir: &Path) {
    let Ok(entries) = fs::read_dir(core_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.') && name.ends_with(".tmp") {
            let old = entry
                .metadata()
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|time| time.elapsed().ok())
                .is_some_and(|elapsed| elapsed > Duration::from_secs(300));
            if old {
                let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
                if is_dir {
                    let _ = fs::remove_dir_all(entry.path());
                } else {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct InstallLockOwner {
    pid: u32,
    #[serde(rename = "processStart")]
    process_start: Option<String>,
}

enum InstallLockHolder {
    Json(InstallLockOwner),
    LegacyPid(u32),
    Invalid,
}

pub struct InstallLock {
    path: PathBuf,
    owner: InstallLockOwner,
}

impl Drop for InstallLock {
    fn drop(&mut self) {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return;
        };
        if matches!(parse_install_lock_holder(&raw), InstallLockHolder::Json(owner) if owner == self.owner)
        {
            let tombstone = format!("retired:{}:{}", std::process::id(), crate::store::now_iso());
            if crate::store::replace_lock_if_matches(&self.path, &raw, tombstone.as_bytes()) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

pub const INSTALL_LOCK_HELD_ENV: &str = "VPN_CC_INSTALL_LOCK_HELD";
pub const INSTALL_LOCK_OWNER_PID_ENV: &str = "VPN_CC_INSTALL_LOCK_OWNER_PID";
pub const INSTALL_LOCK_OWNER_START_ENV: &str = "VPN_CC_INSTALL_LOCK_OWNER_START";

impl InstallLock {
    pub fn child_env(&self) -> [(&'static str, String); 3] {
        [
            (INSTALL_LOCK_HELD_ENV, "1".to_string()),
            (INSTALL_LOCK_OWNER_PID_ENV, self.owner.pid.to_string()),
            (
                INSTALL_LOCK_OWNER_START_ENV,
                self.owner.process_start.clone().unwrap_or_default(),
            ),
        ]
    }
}

pub fn install_lock_held_by_parent() -> bool {
    std::env::var(INSTALL_LOCK_HELD_ENV).as_deref() == Ok("1")
}

pub struct CoreInstallLocks {
    _locks: Vec<InstallLock>,
}

pub fn core_install_lock_path(kind: CoreKind) -> PathBuf {
    paths::runtime_dir().join(format!("install-{}.lock", kind.label()))
}

fn parse_install_lock_holder(raw: &str) -> InstallLockHolder {
    let text = raw.trim();
    if text.starts_with('{') {
        match serde_json::from_str::<InstallLockOwner>(text) {
            Ok(owner) if owner.pid > 0 => InstallLockHolder::Json(owner),
            _ => InstallLockHolder::Invalid,
        }
    } else {
        match text.parse::<u32>() {
            Ok(pid) if pid > 0 => InstallLockHolder::LegacyPid(pid),
            _ => InstallLockHolder::Invalid,
        }
    }
}

fn install_lock_age(path: &Path) -> Duration {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.elapsed().ok())
        .unwrap_or(Duration::ZERO)
}

fn install_lock_holder_active(holder: &InstallLockHolder, age: Duration) -> bool {
    const LEGACY_GRACE: Duration = Duration::from_secs(30);
    const LEGACY_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
    match holder {
        InstallLockHolder::Json(owner) => match owner.process_start.as_deref() {
            Some(expected) if !expected.is_empty() => {
                crate::daemon::process_start_key(owner.pid).as_deref() == Some(expected)
                    && crate::system_proxy::process_is_running(owner.pid)
                    && crate::daemon::is_managed_process(owner.pid)
            }
            _ => {
                age <= LEGACY_MAX_AGE
                    && crate::system_proxy::process_is_running(owner.pid)
                    && crate::daemon::is_managed_process(owner.pid)
            }
        },
        InstallLockHolder::LegacyPid(pid) if *pid == std::process::id() => age <= LEGACY_GRACE,
        InstallLockHolder::LegacyPid(pid) => {
            age <= LEGACY_MAX_AGE
                && crate::system_proxy::process_is_running(*pid)
                && crate::daemon::is_managed_process(*pid)
        }
        InstallLockHolder::Invalid => age <= LEGACY_GRACE,
    }
}

pub fn acquire_core_install_lock(kind: CoreKind) -> AppResult<InstallLock> {
    acquire_install_lock_at(&core_install_lock_path(kind))
}

pub fn acquire_all_core_install_locks() -> AppResult<CoreInstallLocks> {
    let mut locks = Vec::with_capacity(CoreKind::ALL.len());
    for kind in CoreKind::ALL {
        locks.push(acquire_core_install_lock(kind)?);
    }
    Ok(CoreInstallLocks { _locks: locks })
}

fn acquire_install_lock_at(path: &Path) -> AppResult<InstallLock> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    for _ in 0..2 {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(mut file) => {
                let owner = InstallLockOwner {
                    pid: std::process::id(),
                    process_start: crate::daemon::process_start_key(std::process::id()),
                };
                let content = serde_json::to_vec(&owner).map_err(|error| {
                    AppError::internal(format!("核心安装锁序列化失败：{error}"))
                })?;
                if let Err(error) = file.write_all(&content).and_then(|_| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(path);
                    return Err(error.into());
                }
                return Ok(InstallLock {
                    path: path.to_path_buf(),
                    owner,
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let raw = fs::read_to_string(path).unwrap_or_default();
                let holder = parse_install_lock_holder(&raw);
                if install_lock_holder_active(&holder, install_lock_age(path)) {
                    return Err(AppError::conflict(
                        "核心正在安装或更新，请等待当前安装任务完成",
                    ));
                }
                crate::store::retire_stale_lock(path, &raw);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(AppError::conflict("无法获取核心安装锁，请稍后重试"))
}

fn parent_lock_owner_from_env() -> AppResult<InstallLockOwner> {
    let pid = std::env::var(INSTALL_LOCK_OWNER_PID_ENV)
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok())
        .filter(|pid| *pid > 0)
        .ok_or_else(|| AppError::conflict("核心安装锁已失效，请等待当前安装任务完成"))?;
    let process_start = std::env::var(INSTALL_LOCK_OWNER_START_ENV)
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|value| !value.is_empty());
    Ok(InstallLockOwner { pid, process_start })
}

pub fn adopt_core_install_lock_from_parent(kind: CoreKind) -> AppResult<InstallLock> {
    let parent = parent_lock_owner_from_env()?;
    adopt_install_lock_at(&core_install_lock_path(kind), &parent)
}

fn adopt_install_lock_at(path: &Path, parent: &InstallLockOwner) -> AppResult<InstallLock> {
    let raw = fs::read_to_string(path)
        .map_err(|_| AppError::conflict("核心安装锁已失效，请等待当前安装任务完成"))?;
    match parse_install_lock_holder(&raw) {
        InstallLockHolder::Json(owner) if owner == *parent => {}
        _ => {
            return Err(AppError::conflict(
                "核心安装锁已变更，请等待当前安装任务完成",
            ));
        }
    }
    let owner = InstallLockOwner {
        pid: std::process::id(),
        process_start: crate::daemon::process_start_key(std::process::id()),
    };
    let content = serde_json::to_vec(&owner)
        .map_err(|error| AppError::internal(format!("核心安装锁序列化失败：{error}")))?;
    if !crate::store::replace_lock_if_matches(path, &raw, &content) {
        return Err(AppError::conflict(
            "核心安装锁已变更，请等待当前安装任务完成",
        ));
    }
    Ok(InstallLock {
        path: path.to_path_buf(),
        owner,
    })
}

pub fn core_install_in_progress() -> bool {
    CoreKind::ALL.into_iter().any(|kind| {
        let path = core_install_lock_path(kind);
        let Ok(raw) = fs::read_to_string(&path) else {
            return false;
        };
        install_lock_holder_active(&parse_install_lock_holder(&raw), install_lock_age(&path))
    })
}

pub async fn install_core(kind: CoreKind, force: bool) -> AppResult<PathBuf> {
    let _lock = acquire_core_install_lock(kind)?;
    install_core_locked(kind, force).await
}

pub(crate) async fn install_core_locked(kind: CoreKind, force: bool) -> AppResult<PathBuf> {
    let target = target_path(kind);
    if !force && asset::core_file(&target).is_ready() && core_runtime_deps_ready(kind, &target) {
        if load_core_recorded_digest(kind).is_none() {
            if let Ok((_, digest)) = file_sha256(&target) {
                let _ = record_core_digest(kind, &target, &digest, None, "existing");
            }
        }
        println!(
            "[{}] 已就绪：{}（跳过下载，如需重装请使用 --force）",
            kind.label(),
            target.display()
        );
        return Ok(target);
    }
    cleanup_staging(&paths::core_dir());
    if kind == CoreKind::Mihomo && !force && paths::is_dev_build_exe() {
        let legacy = paths::manifest_dir()
            .join("bak")
            .join("bin")
            .join(kind.file_name());
        if legacy.is_file() && legacy != target {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
                restrict_dir(parent);
            }
            fs::copy(&legacy, &target)?;
            restrict_file(&target);
            make_executable(&target);
            if let Ok((_, installed_digest)) = file_sha256(&target) {
                let _ = record_core_digest(kind, &target, &installed_digest, None, "local");
            }
            println!("[{}] 已复用本地核心：{}", kind.label(), target.display());
            return Ok(target);
        }
    }
    let _download_marker = asset::mark_downloading(&asset::core_download_marker(&target)).ok();

    let platform = platform_name()?;
    let arch = arch_name()?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(download_redirect_policy())
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|error| AppError::internal(format!("无法创建下载客户端：{error}")))?;
    let (tag, release, asset_file) =
        resolve_install_release(&client, kind, platform, arch).await?;
    let asset = release
        .get("assets")
        .and_then(|assets| assets.as_array())
        .and_then(|assets| {
            assets.iter().find(|asset| {
                asset.get("name").and_then(|name| name.as_str()) == Some(asset_file.as_str())
            })
        })
        .ok_or_else(|| {
            AppError::internal(format!("官方发布中没有当前平台所需资产：{asset_file}"))
        })?;
    let digest = asset
        .get("digest")
        .and_then(|digest| digest.as_str())
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .ok_or_else(|| AppError::internal("官方发布资产缺少 SHA-256，已停止安装"))?;
    let download_url = asset
        .get("browser_download_url")
        .and_then(|url| url.as_str())
        .ok_or_else(|| AppError::internal("官方发布资产缺少下载地址"))?;
    let lines = resolve_download_url(&client, kind, download_url, &asset_file).await?;
    println!(
        "[{}] 正在下载 {} {}（{platform}/{arch}）：{asset_file}",
        kind.label(),
        kind.display_name(),
        tag
    );
    let expected_size = asset.get("size").and_then(|size| size.as_u64());
    let mut downloaded: Option<(Vec<u8>, String)> = None;
    let mut last_error: Option<AppError> = None;
    for (name, url) in &lines {
        let data = match download_asset(&client, kind, &asset_file, url, expected_size).await {
            Ok(data) => data,
            Err(error) => {
                println!("[{}] 线路 {name} 下载失败：{}", kind.label(), error.message);
                last_error = Some(error);
                continue;
            }
        };
        if data.len() < 1024 * 1024 || data.len() > 100 * 1024 * 1024 {
            println!(
                "[{}] 线路 {name} 文件大小异常：{} 字节",
                kind.label(),
                data.len()
            );
            last_error = Some(AppError::internal("下载文件大小异常"));
            continue;
        }
        let hash = hex_digest(&data);
        if !hash.eq_ignore_ascii_case(digest) {
            println!("[{}] 线路 {name} SHA-256 校验失败：{hash}", kind.label());
            last_error = Some(AppError::internal(format!("SHA-256 校验失败：{hash}")));
            continue;
        }
        downloaded = Some((data, hash));
        break;
    }
    let (bytes, hash) = match downloaded {
        Some(pair) => pair,
        None => {
            return Err(last_error
                .unwrap_or_else(|| AppError::bad_gateway(format!("下载失败：{asset_file}"))))
        }
    };
    let core_dir = paths::core_dir();
    fs::create_dir_all(&core_dir)?;
    restrict_dir(&core_dir);
    let staging = core_dir.join(format!(".{}.{}.tmp", kind.file_name(), std::process::id()));
    if let Err(error) = extract_core(kind, platform, bytes.as_ref(), &staging) {
        let _ = fs::remove_file(&staging);
        return Err(error);
    }
    restrict_file(&staging);
    make_executable(&staging);
    if let Err(error) = crate::store::replace_file(&staging, &target) {
        let _ = fs::remove_file(&staging);
        return Err(AppError::internal(format!(
            "写入核心文件失败：{}",
            error.message
        )));
    }
    if let Ok((_, installed_digest)) = file_sha256(&target) {
        if let Err(error) =
            record_core_digest(kind, &target, &installed_digest, Some(hash.as_str()), "download")
        {
            eprintln!(
                "[{}] 记录核心 SHA-256 失败：{}",
                kind.label(),
                error.message
            );
        }
    }
    println!("[{}] 安装完成：{}", kind.label(), target.display());
    println!("[{}] SHA-256 校验值：{hash}", kind.label());
    println!("[{}] 版本：{tag}", kind.label());
    Ok(target)
}

fn extract_core(kind: CoreKind, platform: &str, bytes: &[u8], target: &Path) -> AppResult<()> {
    if platform == "windows" {
        extract_zip_binary(bytes, target, Some(kind.file_name()), kind.label())?;
        if kind == CoreKind::Xray {
            let dll_target = xray_wintun_path(target);
            let dll_staging = dll_target.with_file_name(format!(
                ".{XRAY_WINTUN_DLL}.{}.tmp",
                std::process::id()
            ));
            if let Err(error) =
                extract_zip_named(bytes, &dll_staging, XRAY_WINTUN_DLL, XRAY_WINTUN_DLL)
            {
                let _ = fs::remove_file(&dll_staging);
                return Err(error);
            }
            restrict_file(&dll_staging);
            if let Err(error) = crate::store::replace_file(&dll_staging, &dll_target) {
                let _ = fs::remove_file(&dll_staging);
                return Err(AppError::internal(format!(
                    "写入 {XRAY_WINTUN_DLL} 失败：{}",
                    error.message
                )));
            }
        }
        return Ok(());
    }
    match kind {
        CoreKind::Mihomo => extract_gzip(bytes, target),
        CoreKind::Xray => extract_zip_binary(bytes, target, Some(kind.file_name()), kind.label()),
        CoreKind::SingBox => extract_tar_gz_binary(bytes, target, kind.file_name(), kind.label()),
    }
}

fn zip_entry_basename(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

fn extract_zip_binary(
    bytes: &[u8],
    target: &Path,
    expected_name: Option<&str>,
    label: &str,
) -> AppResult<()> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| AppError::internal(format!("无法解析 zip 安装包：{error}")))?;
    let windows_target = expected_name
        .map(|name| name.to_ascii_lowercase().ends_with(".exe"))
        .unwrap_or(false)
        || target
            .file_name()
            .and_then(|name| name.to_str())
            .map(|name| name.to_ascii_lowercase().ends_with(".exe"))
            .unwrap_or(false);
    let mut fallback: Option<usize> = None;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|error| AppError::internal(format!("无法读取压缩包条目：{error}")))?;
        if !entry.is_file() {
            continue;
        }
        let base = zip_entry_basename(entry.name());
        if let Some(name) = expected_name {
            if base.eq_ignore_ascii_case(name) {
                drop(entry);
                return extract_zip_entry(&mut archive, index, target, label);
            }
        }
        if fallback.is_none() && windows_target && base.to_ascii_lowercase().ends_with(".exe") {
            fallback = Some(index);
        }
    }
    if let Some(index) = fallback {
        return extract_zip_entry(&mut archive, index, target, label);
    }
    Err(AppError::internal(format!(
        "压缩包中未找到 {label} 可执行文件"
    )))
}

fn extract_zip_named(
    bytes: &[u8],
    target: &Path,
    expected_name: &str,
    label: &str,
) -> AppResult<()> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| AppError::internal(format!("无法解析 zip 安装包：{error}")))?;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|error| AppError::internal(format!("无法读取压缩包条目：{error}")))?;
        if !entry.is_file() {
            continue;
        }
        if zip_entry_basename(entry.name()).eq_ignore_ascii_case(expected_name) {
            drop(entry);
            return extract_zip_entry(&mut archive, index, target, label);
        }
    }
    Err(AppError::internal(format!("压缩包中未找到 {label}")))
}

fn extract_zip_entry(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    index: usize,
    target: &Path,
    label: &str,
) -> AppResult<()> {
    let entry = archive
        .by_index(index)
        .map_err(|error| AppError::internal(format!("无法读取压缩包条目：{error}")))?;
    let mut limited = entry.take(MAX_ASSET_BYTES as u64 + 1);
    let mut output = fs::File::create(target)
        .map_err(|error| AppError::internal(format!("无法写入 {label}：{error}")))?;
    let copied = std::io::copy(&mut limited, &mut output)
        .map_err(|error| AppError::internal(format!("解压 {label} 失败：{error}")))?;
    if copied > MAX_ASSET_BYTES as u64 {
        drop(output);
        let _ = fs::remove_file(target);
        return Err(AppError::internal(
            "解压后的核心文件超过 100 MB 上限，已中止",
        ));
    }
    output.flush()?;
    Ok(())
}

fn extract_gzip(bytes: &[u8], target: &Path) -> AppResult<()> {
    let mut decoder =
        flate2::read::GzDecoder::new(Cursor::new(bytes)).take(MAX_ASSET_BYTES as u64 + 1);
    let mut buffer = Vec::new();
    decoder
        .read_to_end(&mut buffer)
        .map_err(|error| AppError::internal(format!("无法解压安装包：{error}")))?;
    if buffer.len() > MAX_ASSET_BYTES {
        return Err(AppError::internal(
            "解压后的核心文件超过 100 MB 上限，已中止",
        ));
    }
    let mut output = fs::File::create(target)?;
    output.write_all(&buffer)?;
    output.flush()?;
    Ok(())
}

fn extract_tar_gz_binary(
    bytes: &[u8],
    target: &Path,
    expected_name: &str,
    label: &str,
) -> AppResult<()> {
    let mut decoder =
        flate2::read::GzDecoder::new(Cursor::new(bytes)).take(MAX_ASSET_BYTES as u64 + 1);
    let mut archive = Vec::new();
    decoder
        .read_to_end(&mut archive)
        .map_err(|error| AppError::internal(format!("无法解压安装包：{error}")))?;
    if archive.len() > MAX_ASSET_BYTES {
        return Err(AppError::internal("解压后的安装包超过 100 MB 上限，已中止"));
    }
    let mut offset = 0usize;
    while offset + 512 <= archive.len() {
        let header = &archive[offset..offset + 512];
        if header.iter().all(|&byte| byte == 0) {
            break;
        }
        let name = tar_text(&header[0..100]);
        let prefix = tar_text(&header[345..500]);
        let size = tar_size(&header[124..136])?;
        let typeflag = header[156];
        let data_start = offset + 512;
        let data_end = data_start
            .checked_add(size)
            .filter(|end| *end <= archive.len())
            .ok_or_else(|| AppError::internal("tar 安装包数据不完整"))?;
        let full_name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let basename = full_name.rsplit('/').next().unwrap_or(full_name.as_str());
        if (typeflag == b'0' || typeflag == 0) && basename == expected_name {
            let mut output = fs::File::create(target)?;
            output.write_all(&archive[data_start..data_end])?;
            output.flush()?;
            return Ok(());
        }
        let padded = size.div_ceil(512) * 512;
        offset = data_start
            .checked_add(padded)
            .filter(|next| *next <= archive.len())
            .ok_or_else(|| AppError::internal("tar 安装包数据不完整"))?;
    }
    Err(AppError::internal(format!(
        "安装包中未找到 {label} 可执行文件"
    )))
}

fn tar_text(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn tar_size(bytes: &[u8]) -> AppResult<usize> {
    let text = tar_text(bytes);
    if text.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(&text, 8).map_err(|_| AppError::internal("无法解析 tar 安装包条目大小"))
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub struct MirrorProbe {
    pub prefix: String,
    pub ok: bool,
    pub millis: Option<u64>,
    pub error: String,
}

fn probe_url(prefix: &str) -> Option<String> {
    let platform = platform_name().ok()?;
    let arch = arch_name().ok()?;
    let version = fallback_version(CoreKind::Mihomo);
    let asset = asset_file_name(CoreKind::Mihomo, platform, arch, version).ok()?;
    Some(format!(
        "{prefix}https://github.com/MetaCubeX/mihomo/releases/download/{version}/{asset}"
    ))
}

pub async fn probe_mirrors(prefixes: Vec<String>, include_direct: bool) -> Vec<MirrorProbe> {
    let client = match reqwest::Client::builder()
        .no_proxy()
        .redirect(download_redirect_policy())
        .timeout(PROBE_TIMEOUT + Duration::from_secs(5))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            let message = format!("无法创建探测客户端：{error}");
            return prefixes
                .into_iter()
                .map(|prefix| MirrorProbe {
                    prefix,
                    ok: false,
                    millis: None,
                    error: message.clone(),
                })
                .collect();
        }
    };
    let mut targets: Vec<String> = prefixes;
    if include_direct {
        targets.push(String::new());
    }
    let mut pending = FuturesUnordered::new();
    for prefix in targets {
        let client = client.clone();
        pending.push(async move {
            let Some(url) = probe_url(&prefix) else {
                return MirrorProbe {
                    prefix,
                    ok: false,
                    millis: None,
                    error: "当前平台没有可用的探测文件".to_string(),
                };
            };
            let outcome = probe_candidate(&client, prefix.clone(), url).await;
            MirrorProbe {
                prefix,
                ok: outcome.error.is_none(),
                millis: Some(outcome.elapsed.as_millis() as u64),
                error: outcome.error.unwrap_or_default(),
            }
        });
    }
    let mut results = Vec::new();
    while let Some(result) = pending.next().await {
        results.push(result);
    }
    results.sort_by(|left, right| left.prefix.cmp(&right.prefix));
    results
}

#[derive(Clone, Debug)]
pub struct UploadFile {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Clone, Debug)]
pub struct CoreImportResult {
    pub version: String,
    pub bytes: u64,
    pub digest: String,
}

struct StagingDirGuard {
    path: PathBuf,
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CoreArchiveKind {
    Zip,
    Gzip,
}

pub(crate) fn upload_basename(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

fn read_upload_magic(path: &Path) -> AppResult<[u8; 4]> {
    let mut magic = [0u8; 4];
    let mut file = fs::File::open(path)?;
    let mut filled = 0usize;
    while filled < magic.len() {
        let read = file.read(&mut magic[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(magic)
}

fn detect_upload_archive(path: &Path) -> AppResult<Option<CoreArchiveKind>> {
    let magic = read_upload_magic(path)?;
    let magic = magic.as_slice();
    if magic.starts_with(&[0x50, 0x4b, 0x03, 0x04]) || magic.starts_with(&[0x50, 0x4b, 0x05, 0x06])
    {
        return Ok(Some(CoreArchiveKind::Zip));
    }
    if magic.starts_with(&[0x1f, 0x8b]) {
        return Ok(Some(CoreArchiveKind::Gzip));
    }
    Ok(None)
}

fn looks_like_archive_name(name: &str) -> bool {
    let lower = upload_basename(name).to_ascii_lowercase();
    lower.ends_with(".zip")
        || lower.ends_with(".gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar")
}

fn core_upload_names(kind: CoreKind) -> Vec<String> {
    let mut names = vec![
        kind.file_name().to_ascii_lowercase(),
        kind.label().to_ascii_lowercase(),
    ];
    if std::env::consts::OS == "windows" {
        names.push(format!("{}.exe", kind.label()));
    }
    names.sort();
    names.dedup();
    names
}

fn read_file_prefix(path: &Path, max: usize) -> AppResult<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut buffer = Vec::new();
    let mut limited = file.take(max as u64);
    limited.read_to_end(&mut buffer)?;
    Ok(buffer)
}

fn file_sha256(path: &Path) -> AppResult<(u64, String)> {
    use sha2::{Digest, Sha256};
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        hasher.update(&buffer[..read]);
    }
    let digest = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok((total, digest))
}

fn u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u32_be(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn validate_pe(head: &[u8], arch: &str) -> Result<(), String> {
    if head.len() < 64 || !head.starts_with(b"MZ") {
        return Err("不是有效的 Windows 可执行文件（缺少 MZ 头）".to_string());
    }
    let pe_offset = u32_le(head, 0x3c).ok_or_else(|| "Windows 可执行文件头不完整".to_string())? as usize;
    if head.get(pe_offset..pe_offset + 4) != Some(&b"PE\0\0"[..]) {
        return Err("不是有效的 Windows PE 可执行文件".to_string());
    }
    let machine = u16_le(head, pe_offset + 4)
        .ok_or_else(|| "Windows 可执行文件机器类型缺失".to_string())?;
    let expected = match arch {
        "x86_64" => 0x8664u16,
        "aarch64" => 0xaa64u16,
        _ => return Err("当前系统架构不支持导入核心文件".to_string()),
    };
    if machine != expected {
        return Err(format!(
            "Windows 可执行文件架构与当前系统不匹配（machine=0x{machine:04x}）"
        ));
    }
    Ok(())
}

fn validate_macho(head: &[u8], arch: &str) -> Result<(), String> {
    let expected = match arch {
        "x86_64" => 0x0100_0007u32,
        "aarch64" => 0x0100_000cu32,
        _ => return Err("当前系统架构不支持导入核心文件".to_string()),
    };
    if head.len() < 8 {
        return Err("macOS 可执行文件头不完整".to_string());
    }
    if head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) {
        let cpu = u32_le(head, 4).ok_or_else(|| "macOS 可执行文件 CPU 类型缺失".to_string())?;
        return (cpu == expected)
            .then_some(())
            .ok_or_else(|| "macOS 可执行文件架构与当前系统不匹配".to_string());
    }
    if head.starts_with(&[0xfe, 0xed, 0xfa, 0xcf]) {
        let cpu = u32_be(head, 4).ok_or_else(|| "macOS 可执行文件 CPU 类型缺失".to_string())?;
        return (cpu == expected)
            .then_some(())
            .ok_or_else(|| "macOS 可执行文件架构与当前系统不匹配".to_string());
    }
    let fat_entry_size = if head.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        20usize
    } else if head.starts_with(&[0xca, 0xfe, 0xba, 0xbf]) {
        32usize
    } else {
        return Err("不是有效的 macOS 可执行文件".to_string());
    };
    let count = u32_be(head, 4).ok_or_else(|| "macOS 通用二进制头不完整".to_string())? as usize;
    if count == 0 || count > 64 {
        return Err("macOS 通用二进制架构数量异常".to_string());
    }
    for index in 0..count {
        let offset = 8 + index * fat_entry_size;
        let cpu = u32_be(head, offset).ok_or_else(|| "macOS 通用二进制架构信息不完整".to_string())?;
        if cpu == expected {
            return Ok(());
        }
    }
    Err("macOS 可执行文件架构与当前系统不匹配".to_string())
}

fn validate_elf(head: &[u8], arch: &str) -> Result<(), String> {
    if head.len() < 20 || !head.starts_with(b"\x7fELF") {
        return Err("不是有效的 Linux ELF 可执行文件".to_string());
    }
    if head.get(4) != Some(&2u8) {
        return Err("仅支持 64 位 Linux 可执行文件".to_string());
    }
    let machine = u16_le(head, 18).ok_or_else(|| "Linux ELF 架构信息缺失".to_string())?;
    let expected = match arch {
        "x86_64" => 0x003eu16,
        "aarch64" => 0x00b7u16,
        _ => return Err("当前系统架构不支持导入核心文件".to_string()),
    };
    if machine != expected {
        return Err(format!(
            "Linux ELF 可执行文件架构与当前系统不匹配（machine=0x{machine:04x}）"
        ));
    }
    Ok(())
}

fn validate_executable_format(path: &Path) -> AppResult<()> {
    let head = read_file_prefix(path, UPLOAD_PREFIX_BYTES)?;
    let arch = std::env::consts::ARCH;
    let result = match std::env::consts::OS {
        "windows" => validate_pe(&head, arch),
        "macos" => validate_macho(&head, arch),
        "linux" => validate_elf(&head, arch),
        _ => Err("当前平台不支持自动校验核心文件".to_string()),
    };
    result.map_err(|message| AppError::unprocessable(format!("核心校验失败：{message}")))
}

#[derive(Serialize, Deserialize)]
struct CoreDigestRecord {
    sha256: String,
    #[serde(default)]
    archive_sha256: Option<String>,
    path: String,
    source: String,
    updated_at: String,
}

fn core_digest_record_path(kind: CoreKind) -> PathBuf {
    paths::runtime_dir().join(format!("core-{}.sha256.json", kind.label()))
}

fn record_core_digest(
    kind: CoreKind,
    path: &Path,
    digest: &str,
    archive_digest: Option<&str>,
    source: &str,
) -> AppResult<()> {
    let record = CoreDigestRecord {
        sha256: digest.to_ascii_lowercase(),
        archive_sha256: archive_digest.map(|value| value.to_ascii_lowercase()),
        path: path.display().to_string(),
        source: source.to_string(),
        updated_at: crate::store::now_iso(),
    };
    crate::store::atomic_write_json(&core_digest_record_path(kind), &record)
}

fn load_core_record(kind: CoreKind) -> Option<CoreDigestRecord> {
    let raw = fs::read_to_string(core_digest_record_path(kind)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn valid_sha256(value: &str) -> Option<String> {
    let digest = value.trim().to_ascii_lowercase();
    (digest.len() == 64 && digest.chars().all(|ch| ch.is_ascii_hexdigit())).then_some(digest)
}

fn load_core_recorded_digest(kind: CoreKind) -> Option<String> {
    let record = load_core_record(kind)?;
    valid_sha256(&record.sha256)
}

fn core_record_matches_installed(kind: CoreKind, target: &Path) -> bool {
    let Some(record) = load_core_record(kind) else {
        return false;
    };
    let Some(recorded) = valid_sha256(&record.sha256) else {
        return false;
    };
    target.is_file()
        && file_sha256(target)
            .ok()
            .is_some_and(|(_, digest)| digest.eq_ignore_ascii_case(&recorded))
}

async fn probe_latest_core_archive_digest(kind: CoreKind) -> Option<String> {
    let platform = platform_name().ok()?;
    let arch = arch_name().ok()?;
    let client = metadata_client().ok()?;
    let url = format!("{RELEASE_API}/{}/releases/latest", release_repo(kind));
    let release = match tokio::time::timeout(
        Duration::from_secs(10),
        fetch_release_at(&client, &url),
    )
    .await
    {
        Ok(Ok(value)) => value,
        _ => return None,
    };
    let tag = release_tag(&release)?;
    let asset_file = asset_file_name(kind, platform, arch, &tag).ok()?;
    let asset = release
        .get("assets")?
        .as_array()?
        .iter()
        .find(|asset| {
            asset.get("name").and_then(|name| name.as_str()) == Some(asset_file.as_str())
        })?;
    let raw = asset.get("digest")?.as_str()?;
    let digest = raw
        .strip_prefix("sha256:")
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    (digest.len() == 64 && digest.chars().all(|ch| ch.is_ascii_hexdigit())).then_some(digest)
}

fn clear_staged_core(staging_bin: &Path, staging_dll: &Path) {
    let _ = fs::remove_file(staging_bin);
    let _ = fs::remove_file(staging_dll);
}

fn extract_core_archive_candidate(
    kind: CoreKind,
    archive_kind: CoreArchiveKind,
    bytes: &[u8],
    staging_bin: &Path,
    staging_dll: &Path,
) -> AppResult<bool> {
    match archive_kind {
        CoreArchiveKind::Zip => {
            extract_zip_binary(bytes, staging_bin, Some(kind.file_name()), kind.label())
                .map_err(|error| {
                    AppError::unprocessable(format!("核心校验失败：{}", error.message))
                })?;
            if std::env::consts::OS == "windows" && kind == CoreKind::Xray {
                match extract_zip_named(bytes, staging_dll, XRAY_WINTUN_DLL, XRAY_WINTUN_DLL) {
                    Ok(()) => return Ok(true),
                    Err(_) => {
                        let _ = fs::remove_file(staging_dll);
                    }
                }
            }
            Ok(false)
        }
        CoreArchiveKind::Gzip => {
            if kind == CoreKind::SingBox {
                if extract_tar_gz_binary(bytes, staging_bin, kind.file_name(), kind.label())
                    .is_err()
                {
                    let _ = fs::remove_file(staging_bin);
                    extract_gzip(bytes, staging_bin).map_err(|error| {
                        AppError::unprocessable(format!("核心校验失败：{}", error.message))
                    })?;
                }
            } else {
                extract_gzip(bytes, staging_bin).map_err(|error| {
                    AppError::unprocessable(format!("核心校验失败：{}", error.message))
                })?;
            }
            Ok(false)
        }
    }
}

async fn validate_staged_core(
    kind: CoreKind,
    staging_bin: &Path,
    staging_dll: &Path,
    windows_xray: bool,
    dll_staged: bool,
    existing_dll_ready: bool,
) -> AppResult<(String, u64, String)> {
    if !staging_bin.is_file() {
        return Err(AppError::unprocessable(
            "核心校验失败：未找到对应的核心可执行文件",
        ));
    }
    let bin_size = fs::metadata(staging_bin)?.len();
    if bin_size < MIN_CORE_BYTES || bin_size > MAX_ASSET_BYTES as u64 {
        return Err(AppError::unprocessable(format!(
            "核心校验失败：核心文件大小异常（{bin_size} 字节，需在 1 MB – 100 MB 之间）"
        )));
    }
    validate_executable_format(staging_bin)?;
    restrict_file(staging_bin);
    make_executable(staging_bin);
    let version = crate::core::probe_version(kind, staging_bin)
        .await
        .ok_or_else(|| {
            AppError::unprocessable(format!(
                "核心校验失败：{} 无法在当前平台运行或版本识别失败，请确认平台/架构匹配",
                kind.label()
            ))
        })?;
    let (bytes, digest) = file_sha256(staging_bin)?;
    if windows_xray {
        if dll_staged {
            let dll_size = fs::metadata(staging_dll)?.len();
            if dll_size == 0 || dll_size > MAX_DLL_BYTES {
                return Err(AppError::unprocessable(
                    "核心校验失败：wintun.dll 大小异常",
                ));
            }
            validate_executable_format(staging_dll)?;
            restrict_file(staging_dll);
        } else if !existing_dll_ready {
            return Err(AppError::unprocessable(
                "核心校验失败：Windows 版 xray 还需要 wintun.dll，请一并上传或使用官方压缩包",
            ));
        }
    }
    Ok((version, bytes, digest))
}

pub async fn import_core_files(kind: CoreKind, files: &[UploadFile]) -> AppResult<CoreImportResult> {
    let _lock = acquire_core_install_lock(kind).map_err(|error| {
        if error.code == 409 {
            AppError::conflict("核心正在安装或更新，请等待下载任务完成后再上传替换")
        } else {
            error
        }
    })?;
    import_core_files_locked(kind, files).await
}

async fn import_core_files_locked(
    kind: CoreKind,
    files: &[UploadFile],
) -> AppResult<CoreImportResult> {
    if files.is_empty() {
        return Err(AppError::bad_request("请选择要上传的核心文件或压缩包"));
    }
    let core_dir = paths::core_dir();
    fs::create_dir_all(&core_dir)?;
    restrict_dir(&core_dir);
    cleanup_staging(&core_dir);
    let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_dir = core_dir.join(format!(
        ".{}.{}.{seq}.upload.tmp",
        kind.label(),
        std::process::id()
    ));
    fs::create_dir(&staging_dir)?;
    restrict_dir(&staging_dir);
    let _guard = StagingDirGuard {
        path: staging_dir.clone(),
    };
    let target = target_path(kind);
    let staging_bin = staging_dir.join(kind.file_name());
    let staging_dll = staging_dir.join(XRAY_WINTUN_DLL);
    let windows_xray = std::env::consts::OS == "windows" && kind == CoreKind::Xray;
    let existing_dll_ready = xray_wintun_path(&target).is_file();

    let existing_record = load_core_record(kind);
    let existing_archive_digest = existing_record
        .as_ref()
        .and_then(|record| record.archive_sha256.as_deref())
        .and_then(valid_sha256);
    let expected_names = core_upload_names(kind);
    let dll_upload = if windows_xray {
        files.iter().find(|file| {
            upload_basename(&file.name).eq_ignore_ascii_case(XRAY_WINTUN_DLL)
        })
    } else {
        None
    };
    let mut raw_candidates: Vec<&UploadFile> = Vec::new();
    let mut archive_candidates: Vec<(&UploadFile, CoreArchiveKind)> = Vec::new();
    let mut invalid_archive_name: Option<&str> = None;
    for file in files {
        if dll_upload.is_some_and(|dll| dll.path == file.path) {
            continue;
        }
        if let Some(archive_kind) = detect_upload_archive(&file.path)? {
            archive_candidates.push((file, archive_kind));
        } else if looks_like_archive_name(&file.name) {
            if invalid_archive_name.is_none() {
                invalid_archive_name = Some(file.name.as_str());
            }
        } else {
            raw_candidates.push(file);
        }
    }
    raw_candidates.sort_by_key(|file| {
        let base = upload_basename(&file.name).to_ascii_lowercase();
        usize::from(!expected_names.iter().any(|name| name == &base))
    });

    let mut chosen_version: Option<String> = None;
    let mut chosen_bytes = 0u64;
    let mut chosen_digest = String::new();
    let mut chosen_archive_digest: Option<String> = None;
    let mut chosen_dll_staged = false;
    let mut last_error: Option<AppError> = None;
    let mut github_mismatch_error: Option<AppError> = None;

    for raw in &raw_candidates {
        clear_staged_core(&staging_bin, &staging_dll);
        fs::copy(&raw.path, &staging_bin)?;
        let mut dll_staged = false;
        if let Some(dll) = dll_upload {
            fs::copy(&dll.path, &staging_dll)?;
            dll_staged = true;
        }
        match validate_staged_core(
            kind,
            &staging_bin,
            &staging_dll,
            windows_xray,
            dll_staged,
            existing_dll_ready,
        )
        .await
        {
            Ok((version, bytes, digest)) => {
                chosen_version = Some(version);
                chosen_bytes = bytes;
                chosen_digest = digest;
                chosen_dll_staged = dll_staged;
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }

    if chosen_version.is_none() && !archive_candidates.is_empty() {
        let latest_archive_digest = probe_latest_core_archive_digest(kind).await;
        for (archive_file, archive_kind) in &archive_candidates {
            clear_staged_core(&staging_bin, &staging_dll);
            let archive_size = fs::metadata(&archive_file.path)?.len();
            if archive_size == 0 || archive_size > MAX_ASSET_BYTES as u64 {
                last_error = Some(AppError::unprocessable(
                    "核心校验失败：压缩包大小异常（需在 100 MB 以内）",
                ));
                continue;
            }
            let bytes = fs::read(&archive_file.path)?;
            let archive_digest = hex_digest(&bytes);
            let mut dll_staged = match extract_core_archive_candidate(
                kind,
                *archive_kind,
                &bytes,
                &staging_bin,
                &staging_dll,
            ) {
                Ok(value) => value,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            if windows_xray && !dll_staged {
                if let Some(dll) = dll_upload {
                    fs::copy(&dll.path, &staging_dll)?;
                    dll_staged = true;
                }
            }
            match validate_staged_core(
                kind,
                &staging_bin,
                &staging_dll,
                windows_xray,
                dll_staged,
                existing_dll_ready,
            )
            .await
            {
                Ok((version, bytes, digest)) => {
                    if let Some(latest) = latest_archive_digest.as_ref() {
                        if !archive_digest.eq_ignore_ascii_case(latest) {
                            let existing_is_latest = existing_archive_digest
                                .as_deref()
                                .is_some_and(|current| current.eq_ignore_ascii_case(latest))
                                && core_record_matches_installed(kind, &target);
                            let message = if existing_is_latest {
                                format!(
                                    "核心校验失败：上传压缩包 SHA-256 与 GitHub 最新不一致，且当前 {} 已是 GitHub 最新版本，未替换",
                                    kind.label()
                                )
                            } else {
                                "核心校验失败：上传压缩包 SHA-256 与 GitHub 最新不一致，未替换"
                                    .to_string()
                            };
                            let error = AppError::unprocessable(message);
                            github_mismatch_error = Some(error.clone());
                            last_error = Some(error);
                            continue;
                        }
                    }
                    chosen_version = Some(version);
                    chosen_bytes = bytes;
                    chosen_digest = digest;
                    chosen_archive_digest = Some(archive_digest);
                    chosen_dll_staged = dll_staged;
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
    }

    let Some(version) = chosen_version else {
        if let Some(error) = github_mismatch_error {
            return Err(error);
        }
        if let Some(error) = last_error {
            return Err(error);
        }
        if let Some(name) = invalid_archive_name {
            return Err(AppError::unprocessable(format!(
                "核心校验失败：{name} 不是有效的压缩包文件"
            )));
        }
        return Err(AppError::unprocessable(format!(
            "核心校验失败：未找到可在当前平台通过校验的 {} 核心文件或压缩包",
            kind.label()
        )));
    };
    let bytes = chosen_bytes;
    let digest = chosen_digest;
    let mut chosen_archive_digest = chosen_archive_digest;
    let dll_staged = chosen_dll_staged;

    if chosen_archive_digest.is_none() {
        if let Some(record) = existing_record.as_ref() {
            let recorded_binary = valid_sha256(&record.sha256);
            let recorded_archive = record
                .archive_sha256
                .as_deref()
                .and_then(valid_sha256);
            match (recorded_binary, recorded_archive) {
                (Some(recorded_binary), Some(recorded_archive)) => {
                    let upload_matches_record = digest.eq_ignore_ascii_case(&recorded_binary);
                    if let Some(latest) = probe_latest_core_archive_digest(kind).await {
                        let recorded_is_latest = recorded_archive.eq_ignore_ascii_case(&latest);
                        if recorded_is_latest {
                            if !upload_matches_record {
                                let installed_is_latest =
                                    core_record_matches_installed(kind, &target);
                                let message = if installed_is_latest {
                                    format!(
                                        "核心校验失败：上传核心文件 SHA-256 与历史下载记录（GitHub 最新版本）不一致，且当前 {} 已是 GitHub 最新版本，未替换",
                                        kind.label()
                                    )
                                } else {
                                    format!(
                                        "核心校验失败：上传核心文件 SHA-256 与历史下载记录（GitHub 最新版本）不一致，未替换"
                                    )
                                };
                                return Err(AppError::unprocessable(message));
                            }
                            chosen_archive_digest = Some(latest);
                        } else if upload_matches_record {
                            return Err(AppError::unprocessable(format!(
                                "核心校验失败：上传核心文件与历史下载记录一致，但该记录不是 GitHub 最新版本，未替换"
                            )));
                        }
                    } else if upload_matches_record {
                        chosen_archive_digest = Some(recorded_archive);
                    }
                }
                (Some(recorded_binary), None) => {
                    if digest.eq_ignore_ascii_case(&recorded_binary) {
                        chosen_archive_digest = record
                            .archive_sha256
                            .as_deref()
                            .and_then(valid_sha256);
                    }
                }
                _ => {}
            }
        }
    }

    let dll_target = xray_wintun_path(&target);
    let mut dll_backup: Option<PathBuf> = None;
    let mut dll_installed = false;
    if dll_staged {
        if dll_target.is_file() {
            let backup = staging_dir.join("wintun.old.bak");
            fs::rename(&dll_target, &backup)?;
            dll_backup = Some(backup);
        }
        if let Err(error) = crate::store::replace_file(&staging_dll, &dll_target) {
            if let Some(backup) = dll_backup.take() {
                let _ = fs::rename(backup, &dll_target);
            }
            return Err(error);
        }
        dll_installed = true;
    }
    if let Err(error) = crate::store::replace_file(&staging_bin, &target) {
        if dll_installed {
            let _ = fs::remove_file(&dll_target);
        }
        if let Some(backup) = dll_backup.take() {
            let _ = fs::rename(backup, &dll_target);
        }
        return Err(error);
    }
    if let Some(backup) = dll_backup.take() {
        let _ = fs::remove_file(backup);
    }
    let _ = fs::remove_dir_all(&staging_dir);
    if let Err(error) = record_core_digest(
        kind,
        &target,
        &digest,
        chosen_archive_digest.as_deref(),
        "upload",
    ) {
        eprintln!(
            "[{}] 记录核心 SHA-256 失败：{}",
            kind.label(),
            error.message
        );
    }
    Ok(CoreImportResult {
        version,
        bytes,
        digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buffer);
            let options = zip::write::SimpleFileOptions::default();
            for (name, data) in entries {
                writer.start_file(*name, options).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        buffer.into_inner()
    }

    #[test]
    fn install_lock_identity_rejects_reused_pid_and_expires_legacy_locks() {
        let current = std::process::id();
        let start = crate::daemon::process_start_key(current).expect("当前进程启动标识");
        assert!(install_lock_holder_active(
            &InstallLockHolder::Json(InstallLockOwner {
                pid: current,
                process_start: Some(start),
            }),
            Duration::from_secs(24 * 60 * 60),
        ));
        assert!(!install_lock_holder_active(
            &InstallLockHolder::Json(InstallLockOwner {
                pid: current,
                process_start: Some("stale".to_string()),
            }),
            Duration::ZERO,
        ));
        assert!(install_lock_holder_active(
            &InstallLockHolder::LegacyPid(current),
            Duration::from_secs(1),
        ));
        assert!(!install_lock_holder_active(
            &InstallLockHolder::LegacyPid(current),
            Duration::from_secs(31),
        ));
        assert!(!install_lock_holder_active(
            &InstallLockHolder::Invalid,
            Duration::from_secs(31),
        ));
    }

    fn temp_lock_path(tag: &str) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-install-lock-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("install.lock");
        (dir, path)
    }

    #[test]
    fn child_adopts_parent_install_lock_and_keeps_lock_after_parent_drop() {
        let (dir, path) = temp_lock_path("adopt");
        let parent = InstallLockOwner {
            pid: 4_000_001,
            process_start: Some("parent-start".to_string()),
        };
        fs::write(&path, serde_json::to_vec(&parent).unwrap()).unwrap();
        let child = adopt_install_lock_at(&path, &parent).unwrap();
        drop(InstallLock {
            path: path.clone(),
            owner: parent,
        });
        assert!(path.is_file());
        let current_start = crate::daemon::process_start_key(std::process::id());
        assert!(matches!(
            parse_install_lock_holder(&fs::read_to_string(&path).unwrap()),
            InstallLockHolder::Json(owner)
                if owner.pid == std::process::id() && owner.process_start == current_start
        ));
        drop(child);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_rejects_install_lock_owned_by_someone_else() {
        let (dir, path) = temp_lock_path("reject");
        let parent = InstallLockOwner {
            pid: 4_000_001,
            process_start: Some("parent-start".to_string()),
        };
        let other = InstallLockOwner {
            pid: 4_000_002,
            process_start: Some("other-start".to_string()),
        };
        fs::write(&path, serde_json::to_vec(&other).unwrap()).unwrap();
        match adopt_install_lock_at(&path, &parent) {
            Err(error) => assert_eq!(error.code, 409),
            Ok(_) => panic!("锁 owner 已变化时不应接管"),
        }
        assert!(matches!(
            parse_install_lock_holder(&fs::read_to_string(&path).unwrap()),
            InstallLockHolder::Json(owner) if owner == other
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn independent_lock_acquire_blocks_duplicate_and_releases_on_drop() {
        let (dir, path) = temp_lock_path("acquire");
        let guard = acquire_install_lock_at(&path).unwrap();
        match acquire_install_lock_at(&path) {
            Err(error) => assert_eq!(error.code, 409),
            Ok(_) => panic!("活动安装锁不应被重复获取"),
        }
        drop(guard);
        assert!(!path.exists());
        let again = acquire_install_lock_at(&path).unwrap();
        drop(again);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_lock_child_env_carries_parent_identity() {
        let lock = InstallLock {
            path: PathBuf::from("install.lock"),
            owner: InstallLockOwner {
                pid: 4321,
                process_start: Some("start-key".to_string()),
            },
        };
        let env = lock.child_env();
        assert!(env.contains(&(INSTALL_LOCK_HELD_ENV, "1".to_string())));
        assert!(env.contains(&(INSTALL_LOCK_OWNER_PID_ENV, "4321".to_string())));
        assert!(env.contains(&(INSTALL_LOCK_OWNER_START_ENV, "start-key".to_string())));
    }

    #[test]
    fn normalizes_mirror_prefix() {
        assert_eq!(
            normalize_mirror_prefix("  https://gh-proxy.com ").as_deref(),
            Ok("https://gh-proxy.com/")
        );
        assert!(normalize_mirror_prefix("http://mirror.example.com/gh/").is_err());
        assert!(normalize_mirror_prefix("").is_err());
        assert!(normalize_mirror_prefix("ftp://mirror.example.com").is_err());
        assert!(normalize_mirror_prefix("https://").is_err());
        assert!(normalize_mirror_prefix("https://a b.com/").is_err());
    }

    #[test]
    fn defaults_use_new_mirror_hosts_and_templates() {
        let defaults = default_mirrors();
        assert_eq!(
            defaults,
            vec![
                "https://gh-proxy.com/".to_string(),
                "https://ghfast.top/".to_string(),
                "https://hub.gitmirror.com/".to_string(),
                "https://gh-proxy.net/".to_string(),
                "https://ghfile.geekertao.top/".to_string(),
            ]
        );
        assert!(is_prior_default_mirrors(&legacy_mirrors()));
        assert!(is_prior_default_mirrors(&[
            "https://gh-proxy.com/".to_string(),
            "https://ghfast.top/".to_string(),
            "https://hub.gitmirror.com/".to_string(),
        ]));
        assert!(!is_prior_default_mirrors(&defaults));
        assert!(!is_prior_default_mirrors(&[
            "https://a.example/".to_string()
        ]));
        assert_eq!(
            normalize_mirror_prefix("https://ghfast.top/{url}").as_deref(),
            Ok("https://ghfast.top/")
        );
        assert_eq!(
            normalize_mirror_prefix("https://hub.gitmirror.com/{url}").as_deref(),
            Ok("https://hub.gitmirror.com/")
        );
        assert_ne!(default_mirrors(), legacy_mirrors());
        assert_eq!(legacy_mirrors()[1], "https://gh-proxy.net/");
    }

    #[test]
    fn builds_mirror_env_value() {
        let mirrors = vec![
            "https://a.example/".to_string(),
            "https://b.example/".to_string(),
        ];
        assert_eq!(
            mirror_env_value(&mirrors),
            "https://a.example/,https://b.example/"
        );
        assert_eq!(mirror_env_value(&[]), DEFAULT_MIRROR_PREFIXES.join(","));
        assert_eq!(default_mirrors().len(), DEFAULT_MIRROR_PREFIXES.len());
    }

    #[test]
    fn extracts_windows_zip_by_exact_name_or_exe_fallback() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-zip-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mihomo_zip = build_zip(&[
            ("mihomo-windows-amd64-compatible.exe", b"MZ-mihomo"),
            ("README.md", b"doc"),
        ]);
        let target = dir.join("mihomo.exe");
        extract_zip_binary(&mihomo_zip, &target, Some("mihomo.exe"), "mihomo").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"MZ-mihomo");

        let xray_zip = build_zip(&[
            ("geosite.dat", b"dat"),
            ("xray_no_window.cmd", b"cmd"),
            ("xray.exe", b"MZ-xray"),
        ]);
        let target = dir.join("xray.exe");
        extract_zip_binary(&xray_zip, &target, Some("xray.exe"), "xray").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"MZ-xray");

        let target = dir.join("sing-box");
        assert!(
            extract_zip_binary(&xray_zip, &target, Some("sing-box"), "sing-box").is_err(),
            "非 .exe 目标不应回退匹配任意 .exe"
        );
        let staging = dir.join(".mihomo.exe.1234.tmp");
        extract_zip_binary(&mihomo_zip, &staging, Some("mihomo.exe"), "mihomo").unwrap();
        assert_eq!(
            fs::read(&staging).unwrap(),
            b"MZ-mihomo",
            "暂存路径（.tmp）也要按 expected_name 的 .exe 回退匹配"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extracts_windows_xray_with_wintun_dependency() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-xray-zip-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let xray_zip = build_zip(&[
            ("xray.exe", b"MZ-xray"),
            ("wintun.dll", b"MZ-wintun"),
            ("geosite.dat", b"dat"),
        ]);
        let staging = dir.join(".xray.exe.1234.tmp");
        extract_core(CoreKind::Xray, "windows", &xray_zip, &staging).unwrap();
        assert_eq!(fs::read(&staging).unwrap(), b"MZ-xray");
        assert_eq!(fs::read(dir.join("wintun.dll")).unwrap(), b"MZ-wintun");

        let target = dir.join("xray.exe");
        if cfg!(windows) {
            assert!(core_runtime_deps_ready(CoreKind::Xray, &target));
            let missing_dir = dir.join("missing");
            fs::create_dir_all(&missing_dir).unwrap();
            assert!(!core_runtime_deps_ready(
                CoreKind::Xray,
                &missing_dir.join("xray.exe")
            ));
        }

        let broken_zip = build_zip(&[("xray.exe", b"MZ-xray-new")]);
        let broken_staging = dir.join(".xray.exe.5678.tmp");
        assert!(
            extract_core(CoreKind::Xray, "windows", &broken_zip, &broken_staging).is_err()
        );
        assert_eq!(fs::read(dir.join("wintun.dll")).unwrap(), b"MZ-wintun");

        let mihomo_zip = build_zip(&[("mihomo.exe", b"MZ-mihomo")]);
        let mihomo_target = dir.join("mihomo.exe");
        extract_core(CoreKind::Mihomo, "windows", &mihomo_zip, &mihomo_target).unwrap();
        assert_eq!(fs::read(&mihomo_target).unwrap(), b"MZ-mihomo");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compares_version_numbers() {
        assert_eq!(
            version_parts("Mihomo Meta v1.19.35 darwin arm64"),
            Some((1, 19, 35))
        );
        assert_eq!(version_parts("v26.11.9"), Some((26, 11, 9)));
        assert_eq!(version_parts("sing-box version 1.14.10"), Some((1, 14, 10)));
        assert_eq!(version_parts("1.19"), Some((1, 19, 0)));
        assert_eq!(version_parts("no digits"), None);
        assert!(is_newer_version("v1.19.35", "1.19.34"));
        assert!(is_newer_version("v26.11.9", "26.11.8"));
        assert!(!is_newer_version("v1.19.35", "1.19.35"));
        assert!(!is_newer_version("v1.19.35", "1.20.0"));
        assert!(!is_newer_version("v1.19.35", "unknown"));
        assert_eq!(
            latest_version(CoreKind::Mihomo).as_str(),
            MIHOMO_VERSION
        );
        assert_eq!(latest_version(CoreKind::Xray).as_str(), XRAY_VERSION);
        assert_eq!(
            latest_version(CoreKind::SingBox).as_str(),
            SINGBOX_VERSION
        );
    }

    #[test]
    fn release_tags_and_assets_use_detected_version() {
        assert_eq!(normalize_release_tag("v1.2.3").as_deref(), Some("v1.2.3"));
        assert_eq!(
            normalize_release_tag("26.12.22").as_deref(),
            Some("v26.12.22")
        );
        assert_eq!(normalize_release_tag("release-latest"), None);
        assert_eq!(normalize_release_tag("v1.2.3-beta"), None);
        let release = serde_json::json!({ "tag_name": "v1.20.0" });
        assert_eq!(release_tag(&release).as_deref(), Some("v1.20.0"));
        assert_eq!(
            asset_file_name(CoreKind::Mihomo, "windows", "amd64", "v1.20.0").unwrap(),
            "mihomo-windows-amd64-compatible-v1.20.0.zip"
        );
        assert_eq!(
            asset_file_name(CoreKind::Xray, "windows", "amd64", "v26.12.22").unwrap(),
            "Xray-windows-64.zip"
        );
        assert_eq!(
            asset_file_name(CoreKind::SingBox, "windows", "amd64", "v1.15.0").unwrap(),
            "sing-box-1.15.0-windows-amd64.zip"
        );
    }

    #[test]
    fn cycles_mirror_modes_and_codes() {
        assert_eq!(MirrorMode::default(), MirrorMode::Mixed);
        assert_eq!(MirrorMode::Mixed.label(), "混合探索");
        assert_eq!(MirrorMode::Direct.label(), "直链优先");
        assert_eq!(MirrorMode::Mirror.label(), "镜像优先");
        assert_eq!(MirrorMode::Mixed.next(), MirrorMode::Direct);
        assert_eq!(MirrorMode::Direct.next(), MirrorMode::Mirror);
        assert_eq!(MirrorMode::Mirror.next(), MirrorMode::Mixed);
        for mode in MirrorMode::ALL {
            assert_eq!(MirrorMode::from_code(mode.code()), Some(mode));
        }
    }

    #[test]
    fn plans_candidate_groups_by_mode() {
        let direct = ("GitHub 直连".to_string(), "direct-url".to_string());
        let mirrors = vec![
            ("gh-proxy.com".to_string(), "mirror-url".to_string()),
            ("ghfast.top".to_string(), "mirror2-url".to_string()),
        ];
        let mixed = candidate_groups(MirrorMode::Mixed, direct.clone(), mirrors.clone());
        assert_eq!(mixed.len(), 1);
        assert_eq!(mixed[0].len(), 3);
        assert_eq!(mixed[0][0].0, "GitHub 直连");
        assert_eq!(line_order(MirrorMode::Mixed), LineOrder::Fastest);

        let direct_first = candidate_groups(MirrorMode::Direct, direct.clone(), mirrors.clone());
        assert_eq!(direct_first.len(), 2);
        assert_eq!(direct_first[0], vec![direct.clone()]);
        assert_eq!(direct_first[1].len(), 2);
        assert_eq!(line_order(MirrorMode::Direct), LineOrder::Given);

        let mirror_first = candidate_groups(MirrorMode::Mirror, direct.clone(), mirrors);
        assert_eq!(mirror_first.len(), 2);
        assert_eq!(mirror_first[0][0].0, "gh-proxy.com");
        assert_eq!(mirror_first[1], vec![direct.clone()]);
        assert_eq!(line_order(MirrorMode::Mirror), LineOrder::Given);

        let no_mirrors = candidate_groups(MirrorMode::Mirror, direct.clone(), Vec::new());
        assert_eq!(no_mirrors.len(), 1);
        assert_eq!(no_mirrors[0], vec![direct]);
    }

    #[test]
    fn hashes_and_extracts_singbox_tar_gz() {
        assert_eq!(
            hex_digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let payload = b"sing-box-binary";
        let mut tar = vec![0u8; 512];
        let name = b"sing-box/sing-box";
        tar[..name.len()].copy_from_slice(name);
        let size = format!("{:011o}\0", payload.len());
        tar[124..136].copy_from_slice(size.as_bytes());
        tar[156] = b'0';
        tar.extend_from_slice(payload);
        let padding = 512 - payload.len() % 512;
        tar.extend(std::iter::repeat(0u8).take(padding));
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar).expect("压缩 tar");
        let archive = encoder.finish().expect("完成压缩");

        let dir = std::env::temp_dir().join(format!("vpn-cc-targz-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建临时目录");
        let target = dir.join("sing-box");
        extract_tar_gz_binary(&archive, &target, "sing-box", "sing-box").expect("解压 tar.gz");
        assert_eq!(fs::read(&target).expect("读取解压结果"), payload);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_html_error_pages_in_probe_body() {
        assert!(looks_like_html(b"<!DOCTYPE html><html></html>"));
        assert!(looks_like_html(
            b" \r\n\t<html><head><title>Loading...</title>"
        ));
        assert!(!looks_like_html(&[0x1f, 0x8b, 0x08, 0x00]));
        assert!(!looks_like_html(b"PK\x03\x04"));
        assert!(!looks_like_html(b"   "));
    }

    async fn serve_once(body: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定本地端口");
        let addr = listener.local_addr().expect("读取本地地址");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = socket.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
            }
        });
        format!("http://{addr}/asset")
    }

    #[tokio::test]
    async fn probe_rejects_html_loading_page_mirror() {
        let url = serve_once(b"<html><head><title>Loading...</title></head></html>".to_vec()).await;
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("客户端");
        let outcome = probe_candidate(&client, "gh-proxy".to_string(), url).await;
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|reason| reason.contains("HTML")),
            "返回 HTML 加载页的镜像应判定不可用：{:?}",
            outcome.error
        );
    }

    #[tokio::test]
    async fn probe_accepts_binary_asset_response() {
        let url = serve_once(vec![0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02, 0x03]).await;
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("客户端");
        let outcome = probe_candidate(&client, "GitHub 直连".to_string(), url).await;
        assert!(
            outcome.error.is_none(),
            "二进制响应应判定可用：{:?}",
            outcome.error
        );
    }
}
