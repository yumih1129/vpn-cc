use std::fs;
use std::path::{Path, PathBuf};

use crate::config::mihomo::{restrict_dir, restrict_file};
use crate::error::AppResult;
use crate::paths;
use crate::store::{atomic_write_json, now_iso, Settings};

pub const MARKER_FILE: &str = ".initialized";

const CONFIG_TEMPLATE: &str = "# vpn-cc 本地配置（环境变量）\n\
# 可选：mihomo 核心可执行文件路径（对 mihomo 生效）\n\
MIHOMO_PATH=\n\
# 可选：核心目录（相对 exe 目录或绝对路径，默认 exe 同级 core/）\n\
CORE_DIR=\n\
# 可选：覆盖数据目录（默认为 exe 同级 data/）\n\
RELAYSCOPE_DATA_DIR=\n\
# 可选：自定义 CDN 镜像前缀（逗号分隔）\n\
CORE_MIRROR=\n\
# 可选：CDN 模式（mixed / direct / mirror）\n\
CORE_MIRROR_MODE=\n";

#[derive(Clone, Debug)]
pub struct InitReport {
    pub initialized: bool,
    pub root: PathBuf,
    pub data_dir: PathBuf,
}

pub fn initialize_layout(root: &Path, data_dir: &Path) -> AppResult<InitReport> {
    let marker = data_dir.join(MARKER_FILE);
    let initialized = marker.is_file();
    let bin_dir = root.join("bin");
    let core_dir = root.join("core");
    let config_dir = root.join("config");
    let runtime_dir = data_dir.join("runtime");
    for dir in [&bin_dir, &core_dir, &config_dir, data_dir, &runtime_dir] {
        fs::create_dir_all(dir)?;
        restrict_dir(dir);
    }
    if initialized {
        return Ok(InitReport {
            initialized: false,
            root: root.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
        });
    }

    let config_file = config_dir.join(".env");
    if !config_file.is_file() {
        crate::store::atomic_write_text(&config_file, CONFIG_TEMPLATE, true)?;
        restrict_file(&config_file);
    }

    let settings_path = data_dir.join("settings.json");
    if !settings_path.is_file() {
        atomic_write_json(&settings_path, &Settings::default())?;
    }

    let marker_body = format!("version=1\ninitializedAt={}\n", now_iso());
    crate::store::atomic_write_text(&marker, &marker_body, true)?;
    restrict_file(&marker);

    Ok(InitReport {
        initialized: true,
        root: root.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
    })
}

pub fn ensure_initialized() -> AppResult<InitReport> {
    let report = initialize_layout(&paths::layout_root(), &paths::data_directory())?;
    let core_dir = paths::default_core_dir();
    if !core_dir.is_dir() {
        fs::create_dir_all(&core_dir)?;
        restrict_dir(&core_dir);
    }
    Ok(report)
}

pub fn initialized() -> bool {
    paths::data_directory().join(MARKER_FILE).is_file()
}
