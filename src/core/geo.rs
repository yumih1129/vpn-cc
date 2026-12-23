use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use crate::config::ProxyMode;
use crate::error::{AppError, AppResult};
use crate::install::{mirror_label, mirror_prefixes, usable_lines, DownloadProgress};
use crate::store::lock_store;

use super::{CoreState, MihomoCore};

pub const GEOSITE_FILE: &str = "GeoSite.dat";
pub const MMDB_FILE: &str = "Country.mmdb";
pub const GEOIP_FILE: &str = "geoip.dat";
pub const XRAY_ASSET_DIR: &str = "xray-assets";
const READY_SUFFIX: &str = ".ready";
const LOG_INTERVAL: Duration = Duration::from_secs(10);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(1800);
const STALL_TIMEOUT: Duration = Duration::from_secs(30);
const GEO_CDN_PATH: &str = "gh/MetaCubeX/meta-rules-dat@release";
const GEO_CDN_HOSTS: [&str; 5] = [
    "fastly.jsdelivr.net",
    "jsd.onmicrosoft.cn",
    "jsdelivr.b-cdn.net",
    "gcore.jsdelivr.net",
    "testingcf.jsdelivr.net",
];
const GEO_RELEASE_BASE: &str =
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest";
const MIN_GEO_BYTES: u64 = 1024 * 1024;
const MAX_GEO_BYTES: u64 = 100 * 1024 * 1024;
const MMDB_TAIL_SCAN: u64 = 512 * 1024;
const MMDB_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

static PREPARE_LOCK: Mutex<()> = Mutex::const_new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct GeoStatus {
    pub geosite: bool,
    pub mmdb: bool,
}

impl GeoStatus {
    pub fn ready(&self) -> bool {
        self.geosite && self.mmdb
    }

    pub fn missing(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !self.geosite {
            missing.push(GEOSITE_FILE);
        }
        if !self.mmdb {
            missing.push(MMDB_FILE);
        }
        missing
    }
}

pub const FILES: [&str; 2] = [GEOSITE_FILE, MMDB_FILE];

fn file_path(runtime_dir: &Path, file: &str) -> PathBuf {
    runtime_dir.join(file)
}

fn ready_path(runtime_dir: &Path, file: &str) -> PathBuf {
    runtime_dir.join(format!("{file}{READY_SUFFIX}"))
}

fn temp_path(runtime_dir: &Path, file: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    runtime_dir.join(format!("{file}.{}.{seq}.download", std::process::id()))
}

fn file_ready(runtime_dir: &Path, file: &str) -> bool {
    let path = file_path(runtime_dir, file);
    let Ok(meta) = fs::metadata(&path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    if let Ok(marker) = fs::read_to_string(ready_path(runtime_dir, file)) {
        if marker
            .lines()
            .find_map(|line| line.strip_prefix("bytes="))
            .and_then(|value| value.trim().parse::<u64>().ok())
            == Some(meta.len())
        {
            return true;
        }
    }
    if meta.len() < MIN_GEO_BYTES {
        return false;
    }
    validate_geo(file, &path).is_ok()
}

pub fn status(runtime_dir: &Path) -> GeoStatus {
    GeoStatus {
        geosite: file_ready(runtime_dir, GEOSITE_FILE),
        mmdb: file_ready(runtime_dir, MMDB_FILE),
    }
}

pub fn is_ready(runtime_dir: &Path) -> bool {
    status(runtime_dir).ready()
}

pub fn install_hint(runtime_dir: &Path) -> Option<String> {
    let missing = status(runtime_dir).missing();
    if missing.is_empty() {
        return None;
    }
    Some(format!(
        "Geo 数据未就绪（缺 {}）；GEOSITE / GEOIP 规则将被忽略，执行 vpn-cc geo install 后重启核心可恢复",
        missing.join(" 与 ")
    ))
}

fn candidates(file: &str) -> Vec<(String, String)> {
    let remote = file.to_ascii_lowercase();
    let direct = (
        "GitHub 直连".to_string(),
        format!("{GEO_RELEASE_BASE}/{remote}"),
    );
    let mirrors: Vec<(String, String)> = mirror_prefixes()
        .into_iter()
        .map(|prefix| {
            (
                mirror_label(&prefix),
                format!("{prefix}{GEO_RELEASE_BASE}/{remote}"),
            )
        })
        .collect();
    let direct_only = crate::install::mirror_direct();
    let cdn: Vec<(String, String)> = if direct_only {
        Vec::new()
    } else {
        GEO_CDN_HOSTS
            .iter()
            .map(|host| {
                (
                    host.to_string(),
                    format!("https://{host}/{GEO_CDN_PATH}/{remote}"),
                )
            })
            .collect()
    };
    let ordered: Vec<(String, String)> = if direct_only {
        vec![direct]
    } else {
        match crate::install::mirror_mode() {
            crate::install::MirrorMode::Mixed => [cdn, vec![direct], mirrors].concat(),
            crate::install::MirrorMode::Direct => [vec![direct], mirrors, cdn].concat(),
            crate::install::MirrorMode::Mirror => [mirrors, cdn, vec![direct]].concat(),
        }
    };
    let mut list: Vec<(String, String)> = Vec::new();
    for (label, url) in ordered {
        if !list.iter().any(|(_, existing)| existing == &url) {
            list.push((label, url));
        }
    }
    list
}

fn build_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(15))
        .timeout(DOWNLOAD_TIMEOUT)
        .build()
        .map_err(|error| AppError::internal(format!("无法创建下载客户端：{error}")))
}

async fn fetch_to_temp<F: FnMut(u64, Option<u64>)>(
    client: &reqwest::Client,
    url: &str,
    temp: &Path,
    mut on_tick: F,
) -> AppResult<u64> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|error| AppError::bad_gateway(format!("Geo 数据下载失败：{error}")))?;
    if !response.status().is_success() {
        return Err(AppError::bad_gateway(format!(
            "Geo 数据下载失败：HTTP {}",
            response.status().as_u16()
        )));
    }
    let total = response.content_length();
    if total.is_some_and(|total| total > MAX_GEO_BYTES) {
        return Err(AppError::bad_gateway(format!(
            "Geo 数据超过 {} MB 上限，已中止下载",
            MAX_GEO_BYTES / 1048576
        )));
    }
    if let Some(parent) = temp.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut output = fs::File::create(temp)?;
    let mut written: u64 = 0;
    loop {
        let chunk = tokio::time::timeout(STALL_TIMEOUT, response.chunk())
            .await
            .map_err(|_| {
                AppError::bad_gateway(format!(
                    "Geo 数据下载停滞：{} 秒无新数据",
                    STALL_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|error| AppError::bad_gateway(format!("Geo 数据读取失败：{error}")))?;
        let Some(chunk) = chunk else {
            break;
        };
        if written.saturating_add(chunk.len() as u64) > MAX_GEO_BYTES {
            drop(output);
            let _ = fs::remove_file(temp);
            return Err(AppError::bad_gateway(format!(
                "Geo 数据超过 {} MB 上限，已中止下载",
                MAX_GEO_BYTES / 1048576
            )));
        }
        output.write_all(&chunk)?;
        written += chunk.len() as u64;
        on_tick(written, total);
    }
    output.flush()?;
    drop(output);
    if let Some(total) = total {
        if total > 0 && written != total {
            let _ = fs::remove_file(temp);
            return Err(AppError::bad_gateway(format!(
                "Geo 数据不完整：{written}/{total} 字节"
            )));
        }
    }
    Ok(written)
}

fn validate_geo(file: &str, path: &Path) -> AppResult<()> {
    let size = fs::metadata(path)?.len();
    if size < MIN_GEO_BYTES {
        return Err(AppError::bad_gateway(format!(
            "Geo 数据校验失败：{file} 文件过小（{size} 字节）"
        )));
    }
    if file.ends_with(".dat") {
        let mut head = [0u8; 1];
        fs::File::open(path)?.read_exact(&mut head)?;
        if head[0] != 0x0A {
            return Err(AppError::bad_gateway(format!(
                "Geo 数据校验失败：{file} 文件头不是规则数据"
            )));
        }
    } else if file.ends_with(".mmdb") || file.ends_with(".metadb") {
        let mut handle = fs::File::open(path)?;
        let scan = size.min(MMDB_TAIL_SCAN);
        handle.seek(SeekFrom::End(-(scan as i64)))?;
        let mut tail = vec![0u8; scan as usize];
        handle.read_exact(&mut tail)?;
        if !tail
            .windows(MMDB_MARKER.len())
            .any(|part| part == MMDB_MARKER)
        {
            return Err(AppError::bad_gateway(format!(
                "Geo 数据校验失败：{file} 不是有效的 MMDB 数据"
            )));
        }
    }
    Ok(())
}

fn finish_file(runtime_dir: &Path, file: &str, temp: &Path, bytes: u64) -> AppResult<()> {
    crate::store::replace_file(temp, &file_path(runtime_dir, file))?;
    crate::store::atomic_write_text(
        &ready_path(runtime_dir, file),
        &format!("bytes={bytes}\n"),
        true,
    )?;
    Ok(())
}

async fn download_to_runtime(
    client: &reqwest::Client,
    file: &str,
    runtime_dir: &Path,
    quiet: bool,
    mut on_tick: impl FnMut(u64, Option<u64>),
) -> AppResult<u64> {
    let temp = temp_path(runtime_dir, file);
    let manual = format!(
        "也可手动下载 {} 放入 {} 并重命名为 {file} 后重试",
        file.to_ascii_lowercase(),
        runtime_dir.display()
    );
    let order = match crate::install::mirror_mode() {
        crate::install::MirrorMode::Mixed => crate::install::LineOrder::Fastest,
        _ => crate::install::LineOrder::Given,
    };
    let lines = usable_lines(client, "geo", candidates(file), &manual, quiet, order).await?;
    let mut last_error: Option<AppError> = None;
    let mut bytes: Option<u64> = None;
    for (name, url) in &lines {
        match fetch_to_temp(client, url, &temp, &mut on_tick).await {
            Ok(size) => match validate_geo(file, &temp) {
                Ok(()) => {
                    bytes = Some(size);
                    break;
                }
                Err(error) => {
                    if !quiet {
                        println!("[geo] 线路 {name} 校验失败：{}", error.message);
                    }
                    let _ = fs::remove_file(&temp);
                    last_error = Some(error);
                }
            },
            Err(error) => {
                if !quiet {
                    println!("[geo] 线路 {name} 下载失败：{}", error.message);
                }
                let _ = fs::remove_file(&temp);
                last_error = Some(error);
            }
        }
    }
    let bytes = match bytes {
        Some(bytes) => bytes,
        None => {
            return Err(last_error.unwrap_or_else(|| {
                AppError::bad_gateway(format!("Geo 数据下载失败：{file} 没有可用的下载地址"))
            }))
        }
    };
    finish_file(runtime_dir, file, &temp, bytes)?;
    Ok(bytes)
}

async fn download_background(
    client: &reqwest::Client,
    file: &str,
    runtime_dir: &Path,
    core: &MihomoCore,
) -> AppResult<u64> {
    core.add_log(&format!("开始下载 Geo 数据：{file}"), "info");
    let started = Instant::now();
    let mut last_log = Instant::now();
    let bytes = download_to_runtime(client, file, runtime_dir, true, |written, total| {
        if last_log.elapsed() < LOG_INTERVAL {
            return;
        }
        last_log = Instant::now();
        let speed = written as f64 / started.elapsed().as_secs_f64().max(0.001) / 1024.0;
        let progress = match total {
            Some(total) if total > 0 => format!("{:.0}%", written as f64 / total as f64 * 100.0),
            _ => "进度未知".to_string(),
        };
        let size = match total {
            Some(total) if total > 0 => format!(
                "{:.1} MB / {:.1} MB",
                written as f64 / 1048576.0,
                total as f64 / 1048576.0
            ),
            _ => format!("{:.1} MB", written as f64 / 1048576.0),
        };
        core.add_log(
            &format!("Geo 数据下载中：{file} {progress}（{size}，{speed:.0} KB/s）"),
            "info",
        );
    })
    .await?;
    core.add_log(
        &format!(
            "Geo 数据下载完成：{file}（{:.1} MB，校验通过）",
            bytes as f64 / 1048576.0
        ),
        "info",
    );
    Ok(bytes)
}

pub async fn ensure_downloaded(runtime_dir: &Path, core: Arc<MihomoCore>) -> AppResult<bool> {
    if is_ready(runtime_dir) {
        return Ok(false);
    }
    let _guard = PREPARE_LOCK.lock().await;
    if is_ready(runtime_dir) {
        return Ok(false);
    }
    prepare(runtime_dir, &core).await?;
    Ok(true)
}

pub fn spawn_prepare(runtime_dir: &Path, core: Arc<MihomoCore>) {
    if is_ready(runtime_dir) {
        return;
    }
    let dir = runtime_dir.to_path_buf();
    tokio::spawn(async move {
        match ensure_downloaded(&dir, core.clone()).await {
            Ok(true) => {
                let rule = {
                    let store = core.store();
                    let guard = lock_store(&store);
                    guard.settings().proxy_mode == ProxyMode::Rule
                };
                if rule && core.status().state == CoreState::Running {
                    match core.restart().await {
                        Ok(()) => core.add_log(
                            "Geo 数据已就绪（GeoSite.dat / Country.mmdb），核心已重启，GEOSITE / GEOIP 规则生效",
                            "info",
                        ),
                        Err(error) => core.add_log(
                            &format!("Geo 数据已就绪，重启核心失败：{}", error.message),
                            "warn",
                        ),
                    }
                } else {
                    core.add_log(
                        "Geo 数据已就绪（GeoSite.dat / Country.mmdb），规则代理下 GEOSITE / GEOIP 规则已生效",
                        "info",
                    );
                }
            }
            Ok(false) => {}
            Err(error) => core.add_log(&format!("Geo 数据下载失败：{}", error.message), "warn"),
        }
    });
}

async fn prepare(runtime_dir: &Path, core: &MihomoCore) -> AppResult<()> {
    let client = build_client()?;
    for file in FILES {
        if file_ready(runtime_dir, file) {
            continue;
        }
        download_background(&client, file, runtime_dir, core).await?;
    }
    Ok(())
}

pub async fn install(
    runtime_dir: &Path,
    files: &[&'static str],
    force: bool,
) -> AppResult<Vec<(&'static str, u64)>> {
    let _guard = match PREPARE_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            println!("[geo] 其他 Geo 下载任务正在进行，等待其完成…");
            PREPARE_LOCK.lock().await
        }
    };
    let client = build_client()?;
    let mut installed: Vec<(&'static str, u64)> = Vec::new();
    for file in files {
        if file_ready(runtime_dir, file) && !force {
            println!(
                "[geo] Geo 数据已就绪：{}；如需重装请使用 --force",
                file_path(runtime_dir, file).display()
            );
            continue;
        }
        println!("[geo] 正在下载 Geo 数据：{file}");
        let started = Instant::now();
        let mut progress = DownloadProgress::new("geo", file, None);
        let downloaded =
            download_to_runtime(&client, file, runtime_dir, false, |written, total| {
                progress.set_total(total);
                progress.update(written);
            })
            .await;
        let bytes = match downloaded {
            Ok(bytes) => bytes,
            Err(error) => {
                progress.abort();
                return Err(error);
            }
        };
        progress.finish(bytes);
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        println!(
            "[geo] 下载完成：{file}，{:.2} MB，用时 {elapsed:.1}s，平均速率 {:.0} KB/s，校验通过",
            bytes as f64 / 1048576.0,
            bytes as f64 / elapsed / 1024.0
        );
        println!(
            "[geo] 已安装：{}（{:.1} MB）",
            file_path(runtime_dir, file).display(),
            bytes as f64 / 1048576.0
        );
        installed.push((file, bytes));
    }
    Ok(installed)
}

pub fn xray_assets_dir(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(XRAY_ASSET_DIR)
}

pub fn xray_assets_ready(runtime_dir: &Path) -> bool {
    file_ready(runtime_dir, GEOSITE_FILE) && file_ready(runtime_dir, GEOIP_FILE)
}

pub async fn prepare_xray_assets(runtime_dir: &Path, core: &MihomoCore) -> AppResult<PathBuf> {
    let dir = xray_assets_dir(runtime_dir);
    fs::create_dir_all(&dir)?;
    let _guard = PREPARE_LOCK.lock().await;
    let client = build_client()?;
    if !file_ready(runtime_dir, GEOSITE_FILE) {
        download_background(&client, GEOSITE_FILE, runtime_dir, core).await?;
    }
    copy_asset(
        &file_path(runtime_dir, GEOSITE_FILE),
        &dir.join("geosite.dat"),
    )?;
    if !file_ready(runtime_dir, GEOIP_FILE) {
        download_background(&client, GEOIP_FILE, runtime_dir, core).await?;
    }
    copy_asset(&file_path(runtime_dir, GEOIP_FILE), &dir.join("geoip.dat"))?;
    Ok(dir)
}

fn copy_asset(source: &Path, target: &Path) -> AppResult<()> {
    let source_len = fs::metadata(source)?.len();
    let target_len = fs::metadata(target).map(|meta| meta.len()).unwrap_or(0);
    if source_len != target_len {
        fs::copy(source, target)?;
    }
    Ok(())
}
