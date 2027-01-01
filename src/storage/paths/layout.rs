use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::error::{AppError, AppResult};

use super::core::{
    env_value, exe_dir, normalize_core_dir, platform_data_directory, project_root, resolve_core_dir,
    simplify_path,
};
use super::env::{core_dir_override, mihomo_path_override};
use super::{
    CORE_DIR_KEY, DEFAULT_BIN_SUBDIR, DEFAULT_CONFIG_SUBDIR, DEFAULT_CORE_SUBDIR,
    DEFAULT_DATA_SUBDIR, STORAGE_CONFIG_FILE,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum StorageField {
    Bin,
    Config,
    Core,
    Data,
}

impl StorageField {
    pub const ALL: [StorageField; 4] = [
        StorageField::Bin,
        StorageField::Config,
        StorageField::Core,
        StorageField::Data,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Bin => "程序目录",
            Self::Config => "配置目录",
            Self::Core => "核心目录",
            Self::Data => "数据目录",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bin" | "bin-dir" | "bin_dir" => Some(Self::Bin),
            "core" | "core-dir" | "core_dir" => Some(Self::Core),
            "config" | "config-dir" | "config_dir" => Some(Self::Config),
            "data" | "data-dir" | "data_dir" => Some(Self::Data),
            _ => None,
        }
    }

    pub fn default_subdir(self) -> Option<&'static str> {
        match self {
            Self::Bin => Some(DEFAULT_BIN_SUBDIR),
            Self::Config => Some(DEFAULT_CONFIG_SUBDIR),
            Self::Core => Some(DEFAULT_CORE_SUBDIR),
            Self::Data => Some(DEFAULT_DATA_SUBDIR),
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StorageLayoutConfig {
    pub bin_dir: Option<String>,
    pub config_dir: Option<String>,
    pub core_dir: Option<String>,
    pub data_dir: Option<String>,
}

impl StorageLayoutConfig {
    pub fn value(&self, field: StorageField) -> Option<&str> {
        match field {
            StorageField::Bin => self.bin_dir.as_deref(),
            StorageField::Config => self.config_dir.as_deref(),
            StorageField::Core => self.core_dir.as_deref(),
            StorageField::Data => self.data_dir.as_deref(),
        }
    }

    pub fn set(&mut self, field: StorageField, value: Option<String>) {
        match field {
            StorageField::Bin => self.bin_dir = value,
            StorageField::Config => self.config_dir = value,
            StorageField::Core => self.core_dir = value,
            StorageField::Data => self.data_dir = value,
        }
    }

    fn normalized(mut self) -> Self {
        for field in StorageField::ALL {
            let default = field.default_subdir().unwrap_or("");
            let value = self
                .value(field)
                .map(|raw| normalize_relative_value(raw, default))
                .filter(|value| !value.is_empty() && value != default);
            self.set(field, value.map(|value| value.to_string()));
        }
        self
    }

    fn is_default(&self) -> bool {
        self.bin_dir.is_none()
            && self.config_dir.is_none()
            && self.core_dir.is_none()
            && self.data_dir.is_none()
    }
}

fn normalize_relative_value(raw: &str, default: &str) -> String {
    let value = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if value.is_empty() {
        return default.to_string();
    }
    let mut normalized = value.trim_end_matches(['/', '\\']);
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    if normalized.is_empty() {
        default.to_string()
    } else {
        normalized.to_string()
    }
}

pub fn normalize_storage_dir(raw: &str) -> String {
    let value = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if value.is_empty() {
        return String::new();
    }
    let expanded = normalize_core_dir(value);
    let mut normalized = expanded.as_str();
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    normalized.trim_end_matches(['/', '\\']).to_string()
}

pub fn normalize_storage_subdir(field: StorageField, raw: &str) -> AppResult<String> {
    let value = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if value.is_empty() {
        return Err(AppError::bad_request(format!(
            "{}不能为空",
            field.label()
        )));
    }
    if value.contains('\n') || value.contains('\r') {
        return Err(AppError::bad_request(format!(
            "{}不能包含换行符",
            field.label()
        )));
    }
    let default = field.default_subdir().unwrap_or("");
    let path = Path::new(value);
    if path.is_absolute() {
        let normalized = normalize_storage_dir(value);
        if normalized.is_empty() {
            return Err(AppError::bad_request(format!(
                "{}不能为空",
                field.label()
            )));
        }
        let root = layout_root();
        let resolved = simplify_path(PathBuf::from(&normalized));
        if resolved == root {
            return Err(AppError::bad_request(format!(
                "{}不能与可执行文件目录相同",
                field.label()
            )));
        }
        if let Ok(relative) = resolved.strip_prefix(&root) {
            let text = relative.to_string_lossy().trim_matches(['/', '\\']).to_string();
            if !text.is_empty() {
                return Ok(normalize_relative_value(&text, default));
            }
        }
        return Ok(normalized);
    }
    if value.starts_with('~') || value == "." || value == "./" {
        return Err(AppError::bad_request(format!(
            "{}必须是相对可执行文件目录的路径",
            field.label()
        )));
    }
    let path = Path::new(value);
    if path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(AppError::bad_request(format!(
            "{}必须是相对可执行文件目录的路径",
            field.label()
        )));
    }
    let normalized = normalize_relative_value(value, default);
    if normalized.is_empty() {
        return Err(AppError::bad_request(format!(
            "{}不能为空",
            field.label()
        )));
    }
    Ok(normalized)
}

pub fn storage_layout_config_path() -> PathBuf {
    storage_base_dir().join(STORAGE_CONFIG_FILE)
}

pub fn read_storage_layout_config() -> StorageLayoutConfig {
    let Ok(raw) = fs::read_to_string(storage_layout_config_path()) else {
        return StorageLayoutConfig::default();
    };
    serde_json::from_str::<StorageLayoutConfig>(&raw)
        .map(StorageLayoutConfig::normalized)
        .unwrap_or_default()
}

pub fn save_storage_layout_config(config: &StorageLayoutConfig) -> AppResult<()> {
    let config = config.clone().normalized();
    let path = storage_layout_config_path();
    if config.is_default() {
        match fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
    let mut body = serde_json::to_string_pretty(&config)
        .map_err(|error| AppError::internal(format!("序列化存储配置失败：{error}")))?;
    body.push('\n');
    crate::store::atomic_write_text(&path, &body, false)
}

pub fn storage_config_value(field: StorageField) -> String {
    let config = read_storage_layout_config();
    let value = config.value(field);
    match field {
        StorageField::Core => {
            if let Some(raw) = value {
                normalize_relative_value(raw, DEFAULT_CORE_SUBDIR)
            } else if let Some(raw) = core_dir_override().or_else(|| env_value(CORE_DIR_KEY)) {
                let normalized = normalize_core_dir(&raw);
                if normalized.is_empty() {
                    DEFAULT_CORE_SUBDIR.to_string()
                } else {
                    normalized
                }
            } else {
                DEFAULT_CORE_SUBDIR.to_string()
            }
        }
        StorageField::Data => {
            if let Some(raw) = value {
                normalize_relative_value(raw, DEFAULT_DATA_SUBDIR)
            } else if let Some(raw) = env_value("RELAYSCOPE_DATA_DIR") {
                simplify_path(PathBuf::from(raw)).display().to_string()
            } else {
                DEFAULT_DATA_SUBDIR.to_string()
            }
        }
        _ => {
            let default = field.default_subdir().unwrap_or("");
            normalize_relative_value(value.unwrap_or(default), default)
        }
    }
}

fn resolve_child_path(root: &Path, raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        simplify_path(path)
    } else {
        root.join(path)
    }
}

pub fn storage_base_dir() -> PathBuf {
    exe_dir().unwrap_or_else(project_root)
}

pub fn data_directory() -> PathBuf {
    let config = read_storage_layout_config();
    if let Some(raw) = config.data_dir.as_deref() {
        return resolve_child_path(&layout_root(), &normalize_relative_value(raw, DEFAULT_DATA_SUBDIR));
    }
    if let Some(explicit) = env_value("RELAYSCOPE_DATA_DIR") {
        return simplify_path(PathBuf::from(explicit));
    }
    match exe_dir() {
        Some(_) => layout_root().join(DEFAULT_DATA_SUBDIR),
        None => platform_data_directory(),
    }
}

pub fn layout_root() -> PathBuf {
    storage_base_dir()
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageInfo {
    pub bin_dir: String,
    pub config_dir: String,
    pub core_dir: String,
    pub data_dir: String,
}

pub fn storage_display_value(field: StorageField) -> String {
    match field {
        StorageField::Bin => bin_dir(),
        StorageField::Config => config_dir(),
        StorageField::Core => core_dir(),
        StorageField::Data => data_directory(),
    }
    .display()
    .to_string()
}

pub fn storage_info() -> StorageInfo {
    StorageInfo {
        bin_dir: storage_display_value(StorageField::Bin),
        config_dir: storage_display_value(StorageField::Config),
        core_dir: storage_display_value(StorageField::Core),
        data_dir: storage_display_value(StorageField::Data),
    }
}

pub fn bin_dir() -> PathBuf {
    resolve_child_path(&layout_root(), &storage_config_value(StorageField::Bin))
}

pub fn core_dir_raw() -> String {
    let config = read_storage_layout_config();
    if let Some(raw) = config.core_dir.as_deref() {
        return normalize_relative_value(raw, DEFAULT_CORE_SUBDIR);
    }
    core_dir_override()
        .or_else(|| env_value(CORE_DIR_KEY))
        .map(|value| normalize_core_dir(&value))
        .unwrap_or_else(|| DEFAULT_CORE_SUBDIR.to_string())
}

pub fn effective_core_dir_env() -> String {
    core_dir_raw()
}

pub fn effective_mihomo_path_env() -> Option<String> {
    match mihomo_path_override() {
        Some(value) => value,
        None => env_value("MIHOMO_PATH"),
    }
}

pub fn core_dir() -> PathBuf {
    resolve_core_dir(&layout_root(), Some(core_dir_raw().as_str()))
}

pub fn config_dir() -> PathBuf {
    resolve_child_path(&layout_root(), &storage_config_value(StorageField::Config))
}

pub fn config_file() -> PathBuf {
    config_dir().join(".env")
}

