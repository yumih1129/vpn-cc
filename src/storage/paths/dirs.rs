use std::path::PathBuf;

use crate::core::kind::CoreKind;
use crate::error::AppError;

use super::layout::{core_dir, data_directory};

pub fn runtime_dir() -> PathBuf {
    data_directory().join("runtime")
}

pub fn session_path() -> PathBuf {
    runtime_dir().join("session.json")
}

pub fn backup_path() -> PathBuf {
    data_directory().join("system-proxy-backup.json")
}

pub fn daemon_path() -> PathBuf {
    runtime_dir().join("daemon.json")
}

pub fn daemon_lock_path() -> PathBuf {
    runtime_dir().join("daemon.lock")
}

pub fn log_dir() -> PathBuf {
    data_directory().join("logs")
}

pub fn daemon_log_path() -> PathBuf {
    log_dir().join("daemon.log")
}

pub fn default_web_port() -> u16 {
    7891
}

pub fn web_path() -> PathBuf {
    runtime_dir().join("web.json")
}

pub fn web_lock_path() -> PathBuf {
    runtime_dir().join("web.lock")
}

pub fn web_stop_request_path() -> PathBuf {
    runtime_dir().join("web.stop.request")
}

pub fn web_stop_result_path() -> PathBuf {
    runtime_dir().join("web.stop.result.json")
}

pub fn web_log_path() -> PathBuf {
    log_dir().join("web.log")
}

pub fn stop_request_path() -> PathBuf {
    runtime_dir().join("stop.request")
}

pub fn reload_request_path() -> PathBuf {
    runtime_dir().join("reload.request")
}

pub fn core_switch_dir() -> PathBuf {
    runtime_dir().join("core-switch")
}

pub fn tun_restore_request_path() -> PathBuf {
    runtime_dir().join("tun-restore.request")
}

pub fn tun_restore_result_path() -> PathBuf {
    runtime_dir().join("tun-restore.result.json")
}

pub fn default_mixed_port() -> u16 {
    7890
}

pub fn default_controller_port() -> u16 {
    9090
}

pub fn core_missing_message(kind: CoreKind) -> AppError {
    let expected = core_dir().join(kind.file_name());
    AppError::conflict(format!(
        "核心文件未就绪 {}，请自行下载后放入核心目录，或执行 vpn-cc core install {}",
        expected.display(),
        kind.label()
    ))
}

