use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Deserialize;
use serde::Serialize;

use crate::config::mihomo::restrict_dir;
use crate::daemon;
use crate::error::{AppError, AppResult};
use crate::paths::{self, StorageField};
use crate::system_proxy::process_is_running;

const LEGACY_ENTRIES: [&str; 5] = ["bin", "core", "config", "data", ".env"];

static RESTART_REQUIRED: AtomicBool = AtomicBool::new(false);

pub fn restart_required() -> bool {
    RESTART_REQUIRED.load(Ordering::SeqCst)
}

fn mark_restart_required() {
    RESTART_REQUIRED.store(true, Ordering::SeqCst);
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationReport {
    pub dry_run: bool,
    pub moved: Vec<String>,
    pub skipped: Vec<String>,
    pub conflicts: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOutcome {
    pub field: StorageField,
    pub field_label: &'static str,
    pub config: String,
    pub from: String,
    pub to: String,
    pub moved: bool,
    pub restart_required: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionProbe {
    #[serde(default)]
    pid: u32,
    #[serde(default)]
    process_start: Option<String>,
    #[serde(default)]
    owner_pid: u32,
    #[serde(default)]
    owner_process_start: Option<String>,
}

fn process_matches(pid: u32, process_start: Option<&str>) -> bool {
    if pid == 0 || !process_is_running(pid) {
        return false;
    }
    match process_start.filter(|value| !value.trim().is_empty()) {
        Some(expected) => daemon::process_start_key(pid).as_deref() == Some(expected),
        None => daemon::is_managed_process(pid),
    }
}

fn core_session_active(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(session) = serde_json::from_str::<SessionProbe>(&raw) else {
        return false;
    };
    process_matches(session.pid, session.process_start.as_deref())
        || process_matches(session.owner_pid, session.owner_process_start.as_deref())
}

fn ensure_storage_idle(include_web: bool) -> AppResult<()> {
    if include_web && crate::web::launch::live_info().is_some() {
        return Err(AppError::conflict(
            "Web 服务正在运行，请先停止 Web 服务后再修改目录配置",
        ));
    }
    if daemon::live_info(&paths::daemon_path()).is_some() {
        return Err(AppError::conflict(
            "后台守护进程正在运行，请先停止后再修改目录配置",
        ));
    }
    if core_session_active(&paths::session_path()) {
        return Err(AppError::conflict(
            "核心正在运行，请先停止核心后再修改目录配置",
        ));
    }
    if crate::install::core_install_in_progress() {
        return Err(AppError::conflict(
            "核心正在下载或安装，请等待任务完成后再修改目录配置",
        ));
    }
    Ok(())
}

fn copy_symlink(src: &Path, dst: &Path) -> AppResult<()> {
    let target = fs::read_link(src)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, dst)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        let is_dir = fs::metadata(src).map(|meta| meta.is_dir()).unwrap_or(false);
        if is_dir {
            std::os::windows::fs::symlink_dir(target, dst)?;
        } else {
            std::os::windows::fs::symlink_file(target, dst)?;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = target;
        Err(AppError::conflict(format!(
            "不支持迁移符号链接：{}",
            src.display()
        )))
    }
}

fn copy_tree(src: &Path, dst: &Path) -> AppResult<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return copy_symlink(src, dst);
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        let _ = fs::set_permissions(dst, meta.permissions());
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::copy(src, dst)?;
    let _ = fs::set_permissions(dst, meta.permissions());
    Ok(())
}

fn remove_path(path: &Path) -> AppResult<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn move_path(src: &Path, dst: &Path) -> AppResult<()> {
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    if let Err(error) = copy_tree(src, dst) {
        let _ = remove_path(dst);
        return Err(error);
    }
    remove_path(src)?;
    Ok(())
}

fn move_entry_checked(src: &Path, dst: &Path) -> AppResult<bool> {
    if !src.exists() {
        return Ok(false);
    }
    if src == dst {
        return Ok(false);
    }
    if dst.starts_with(src) || src.starts_with(dst) {
        return Err(AppError::conflict(format!(
            "目标路径不能包含或位于源路径内：{} → {}",
            src.display(),
            dst.display()
        )));
    }
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AppError::conflict(format!(
                "目标路径已存在且非空：{}",
                dst.display()
            )));
        }
        if fs::read_dir(dst)?.next().is_some() {
            return Err(AppError::conflict(format!(
                "目标路径已存在且非空：{}",
                dst.display()
            )));
        }
        fs::remove_dir(dst)?;
    }
    move_path(src, dst)?;
    Ok(true)
}

fn migrate_entry(
    src: &Path,
    dst: &Path,
    relative: &str,
    report: &mut MigrationReport,
) -> AppResult<()> {
    if !src.exists() || src == dst {
        return Ok(());
    }
    let src_meta = fs::symlink_metadata(src)?;
    let dst_meta = fs::symlink_metadata(dst).ok();
    match dst_meta {
        None => {
            report.moved.push(relative.to_string());
            if !report.dry_run {
                move_path(src, dst)?;
            }
            Ok(())
        }
        Some(meta) if src_meta.is_dir() && meta.is_dir() && !meta.file_type().is_symlink() => {
            for entry in fs::read_dir(src)? {
                let entry = entry?;
                let name = entry.file_name();
                let child_relative = format!("{relative}/{}", name.to_string_lossy());
                migrate_entry(&entry.path(), &dst.join(&name), &child_relative, report)?;
            }
            if !report.dry_run && fs::read_dir(src)?.next().is_none() {
                let _ = fs::remove_dir(src);
            }
            Ok(())
        }
        Some(_) => {
            report.conflicts.push(relative.to_string());
            Ok(())
        }
    }
}

fn rewrite_env_file(path: &Path, old_root: &Path, new_root: &Path) -> AppResult<()> {
    let Ok(content) = fs::read_to_string(path) else {
        return Ok(());
    };
    let mut changed = false;
    let mut lines = Vec::new();
    for line in content.lines() {
        if let Some((key, value)) = paths::parse_env_entry(line) {
            if matches!(key.as_str(), "CORE_DIR" | "MIHOMO_PATH" | "RELAYSCOPE_DATA_DIR") {
                let value_path = PathBuf::from(&value);
                if value_path.is_absolute() {
                    if let Ok(relative) = value_path.strip_prefix(old_root) {
                        let rewritten = new_root.join(relative).display().to_string();
                        lines.push(format!("{key}={}", paths::quote_env_value(&rewritten)));
                        changed = true;
                        continue;
                    }
                }
            }
        }
        lines.push(line.to_string());
    }
    if changed {
        let mut body = lines.join("\n");
        body.push('\n');
        crate::store::atomic_write_text(path, &body, true)?;
    }
    Ok(())
}

fn rewrite_storage_env_paths(root: &Path, old_root: &Path, new_root: &Path) {
    for path in [root.join(".env"), root.join("config").join(".env")] {
        let _ = rewrite_env_file(&path, old_root, new_root);
    }
}

fn child_path(root: &Path, field: StorageField) -> PathBuf {
    let value = paths::storage_config_value(field);
    let path = PathBuf::from(&value);
    if path.is_absolute() {
        path
    } else {
        root.join(path)
    }
}

pub fn migrate_legacy(dry_run: bool) -> AppResult<MigrationReport> {
    let mut report = MigrationReport {
        dry_run,
        ..MigrationReport::default()
    };
    let Some(base) = paths::exe_dir() else {
        return Ok(report);
    };
    let root = paths::layout_root();
    if !dry_run {
        fs::create_dir_all(&root)?;
        restrict_dir(&root);
    }
    if base != root {
        for name in LEGACY_ENTRIES {
            let src = base.join(name);
            if !src.exists() || src == root {
                continue;
            }
            let dst = match name {
                "bin" => child_path(&root, StorageField::Bin),
                "core" => child_path(&root, StorageField::Core),
                "config" => child_path(&root, StorageField::Config),
                "data" => child_path(&root, StorageField::Data),
                _ => root.join(name),
            };
            migrate_entry(&src, &dst, name, &mut report)?;
        }
    }
    let previous = base.join("vpn-cc-data");
    if previous.is_dir() && previous != root {
        for name in LEGACY_ENTRIES {
            let src = previous.join(name);
            if !src.exists() {
                continue;
            }
            let dst = if name == ".env" {
                root.join(".env")
            } else {
                match name {
                    "bin" => child_path(&root, StorageField::Bin),
                    "core" => child_path(&root, StorageField::Core),
                    "config" => child_path(&root, StorageField::Config),
                    "data" => child_path(&root, StorageField::Data),
                    _ => root.join(name),
                }
            };
            migrate_entry(&src, &dst, &format!("vpn-cc-data/{name}"), &mut report)?;
        }
        if !dry_run {
            if let Ok(mut entries) = fs::read_dir(&previous) {
                if entries.next().is_none() {
                    let _ = fs::remove_dir(&previous);
                }
            }
        }
    }
    if !dry_run && !report.moved.is_empty() {
        rewrite_storage_env_paths(&root, &base, &root);
    }
    Ok(report)
}

pub fn auto_migrate_legacy() {
    match migrate_legacy(false) {
        Ok(report) => {
            if !report.moved.is_empty() {
                eprintln!(
                    "[vpn-cc] 已迁移旧目录到当前目录配置：{}",
                    report.moved.join("、")
                );
            }
            if !report.conflicts.is_empty() {
                eprintln!(
                    "[vpn-cc] 以下旧路径与当前目录配置冲突，已保留原文件：{}",
                    report.conflicts.join("、")
                );
            }
        }
        Err(error) => {
            eprintln!("[vpn-cc] 旧目录迁移失败：{}", error.message);
        }
    }
}

fn resolve_config_path(root: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        root.join(path)
    }
}

fn update_subdir(
    field: StorageField,
    raw: &str,
    check_service: bool,
    check_idle: bool,
) -> AppResult<UpdateOutcome> {
    let new_relative = paths::normalize_storage_subdir(field, raw)?;
    let root = paths::layout_root();
    let old_relative = paths::storage_config_value(field);
    let old_path = resolve_config_path(&root, &old_relative);
    let new_path = resolve_config_path(&root, &new_relative);
    let default = field.default_subdir().unwrap_or("");
    let stored = (new_relative != default).then(|| new_relative.clone());
    if old_relative == new_relative {
        let mut config = paths::read_storage_layout_config();
        if config.value(field) != stored.as_deref() {
            config.set(field, stored);
            paths::save_storage_layout_config(&config)?;
            if field == StorageField::Core {
                paths::clear_legacy_core_dir_override();
            } else if field == StorageField::Data {
                paths::clear_legacy_data_dir_override();
            }
            if field != StorageField::Core {
                mark_restart_required();
            }
        }
        let required = restart_required();
        return Ok(UpdateOutcome {
            field,
            field_label: field.label(),
            config: paths::storage_display_value(field),
            from: old_path.display().to_string(),
            to: new_path.display().to_string(),
            moved: false,
            restart_required: required,
        });
    }
    if check_idle {
        ensure_storage_idle(check_service)?;
    }
    let mut moved = false;
    if old_path.exists() {
        moved = match move_entry_checked(&old_path, &new_path) {
            Ok(moved) => moved,
            Err(error) => return Err(error),
        };
    }
    let mut config = paths::read_storage_layout_config();
    config.set(field, stored);
    if let Err(error) = paths::save_storage_layout_config(&config) {
        if moved {
            let _ = move_path(&new_path, &old_path);
        }
        return Err(error);
    }
    if field == StorageField::Core {
        paths::clear_legacy_core_dir_override();
    } else if field == StorageField::Data {
        paths::clear_legacy_data_dir_override();
    }
    if field != StorageField::Core {
        mark_restart_required();
    }
    Ok(UpdateOutcome {
        field,
        field_label: field.label(),
        config: paths::storage_display_value(field),
        from: old_path.display().to_string(),
        to: new_path.display().to_string(),
        moved,
        restart_required: field != StorageField::Core || restart_required(),
    })
}

pub fn set_storage_field(
    field: StorageField,
    raw: &str,
    check_service: bool,
) -> AppResult<UpdateOutcome> {
    update_subdir(field, raw, check_service, true)
}

pub fn set_storage_field_unchecked(field: StorageField, raw: &str) -> AppResult<UpdateOutcome> {
    update_subdir(field, raw, false, false)
}

pub fn set_storage_dir(raw: &str) -> AppResult<UpdateOutcome> {
    set_storage_field(StorageField::Bin, raw, true)
}

pub fn repair_layout() -> AppResult<crate::bootstrap::InitReport> {
    crate::bootstrap::ensure_initialized()
}

pub fn open_storage_dir() -> AppResult<()> {
    let dir = paths::layout_root();
    fs::create_dir_all(&dir)?;
    #[cfg(windows)]
    let opened = std::process::Command::new("explorer")
        .arg(&dir)
        .spawn()
        .is_ok();
    #[cfg(target_os = "macos")]
    let opened = std::process::Command::new("open")
        .arg(&dir)
        .spawn()
        .is_ok();
    #[cfg(all(unix, not(target_os = "macos")))]
    let opened = ["xdg-open", "gio"].into_iter().any(|program| {
        if program == "gio" {
            std::process::Command::new(program)
                .args(["open"])
                .arg(&dir)
                .spawn()
                .is_ok()
        } else {
            std::process::Command::new(program).arg(&dir).spawn().is_ok()
        }
    });
    #[cfg(not(any(windows, unix)))]
    let opened = false;
    if opened {
        Ok(())
    } else {
        Err(AppError::internal("无法打开系统文件管理器"))
    }
}
