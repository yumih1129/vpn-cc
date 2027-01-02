use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::geo::{self, GeoStatus};
use crate::core::CoreKind;
use crate::error::AppResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetStatus {
    NotReady,
    Downloading,
    Ready,
    Invalid,
}

impl AssetStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotReady => "未就绪",
            Self::Downloading => "下载中",
            Self::Ready => "已就绪",
            Self::Invalid => "校验失败",
        }
    }

    pub fn is_ready(self) -> bool {
        self == Self::Ready
    }
}

pub fn resolve(downloading: bool, ready: bool, exists: bool) -> AssetStatus {
    if downloading {
        AssetStatus::Downloading
    } else if ready {
        AssetStatus::Ready
    } else if exists {
        AssetStatus::Invalid
    } else {
        AssetStatus::NotReady
    }
}

pub struct DownloadMarker {
    path: PathBuf,
}

impl Drop for DownloadMarker {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct DownloadMarkerOwner {
    pub(crate) pid: u32,
    pub(crate) process_start: Option<String>,
}

pub fn core_download_marker(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "core".to_string());
    path.with_file_name(format!(".{name}.downloading"))
}

pub fn geo_download_marker(runtime_dir: &Path, file: &str) -> PathBuf {
    runtime_dir.join(format!(".{file}.downloading"))
}

pub(crate) fn download_marker_owner(path: &Path) -> Option<DownloadMarkerOwner> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<DownloadMarkerOwner>(&raw).ok()
}

pub(crate) fn cancel_download_marker(path: &Path) -> Option<DownloadMarkerOwner> {
    let owner = download_marker_owner(path);
    if let Some(owner) = owner.as_ref() {
        if owner.pid != 0 && owner.pid != std::process::id() {
            crate::system_proxy::terminate_process_tree_if_matches(
                owner.pid,
                owner.process_start.as_deref(),
            );
        }
    }
    let _ = std::fs::remove_file(path);
    owner
}

pub fn mark_downloading(path: &Path) -> AppResult<DownloadMarker> {
    let owner = DownloadMarkerOwner {
        pid: std::process::id(),
        process_start: crate::daemon::process_start_key(std::process::id()),
    };
    let body = serde_json::to_string(&owner)
        .map_err(|error| crate::error::AppError::internal(format!("写入下载状态失败：{error}")))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, body)?;
    Ok(DownloadMarker {
        path: path.to_path_buf(),
    })
}

fn marker_active(path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(owner) = serde_json::from_str::<DownloadMarkerOwner>(&raw) else {
        return false;
    };
    let actual_start = crate::daemon::process_start_key(owner.pid);
    let alive = if owner.pid == std::process::id() {
        match (owner.process_start.as_deref(), actual_start.as_deref()) {
            (Some(expected), Some(actual)) => expected == actual,
            _ => true,
        }
    } else {
        match (owner.process_start.as_deref(), actual_start.as_deref()) {
            (Some(expected), Some(actual)) => expected == actual,
            (Some(_), None) => false,
            (None, _) => crate::system_proxy::process_is_running(owner.pid),
        }
    };
    if !alive {
        let _ = std::fs::remove_file(path);
    }
    alive
}

pub fn core_file(path: &Path) -> AssetStatus {
    if marker_active(&core_download_marker(path)) {
        return AssetStatus::Downloading;
    }
    match std::fs::metadata(path) {
        Ok(meta) => {
            let ready = {
                let base = meta.is_file() && meta.len() > 0;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    base && meta.permissions().mode() & 0o111 != 0
                }
                #[cfg(not(unix))]
                {
                    base
                }
            };
            resolve(false, ready, true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => AssetStatus::NotReady,
        Err(_) => AssetStatus::Invalid,
    }
}

pub fn geo_file(runtime_dir: &Path, status: &GeoStatus, file: &str) -> AssetStatus {
    if marker_active(&geo_download_marker(runtime_dir, file)) {
        return AssetStatus::Downloading;
    }
    resolve(
        false,
        status.file_ready(file),
        runtime_dir.join(file).exists(),
    )
}

pub fn aggregate(statuses: impl IntoIterator<Item = AssetStatus>) -> AssetStatus {
    let mut result = AssetStatus::Ready;
    for status in statuses {
        match status {
            AssetStatus::Downloading => return AssetStatus::Downloading,
            AssetStatus::Invalid => result = AssetStatus::Invalid,
            AssetStatus::NotReady if result == AssetStatus::Ready => result = AssetStatus::NotReady,
            AssetStatus::NotReady | AssetStatus::Ready => {}
        }
    }
    result
}

pub fn geo_overall(runtime_dir: &Path, kind: CoreKind) -> AssetStatus {
    let status = geo::status(runtime_dir);
    aggregate(
        geo::readiness_files_for(runtime_dir, kind)
            .iter()
            .map(|file| geo_file(runtime_dir, &status, file)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_executable(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(path, perms).unwrap();
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
    }

    #[test]
    fn status_precedence_covers_aggregate_rules() {
        assert_eq!(
            resolve(false, true, true),
            AssetStatus::Ready
        );
        assert_eq!(resolve(false, false, true), AssetStatus::Invalid);
        assert_eq!(resolve(false, false, false), AssetStatus::NotReady);
        assert_eq!(resolve(true, true, true), AssetStatus::Downloading);
        assert_eq!(
            aggregate([
                AssetStatus::Ready,
                AssetStatus::NotReady,
                AssetStatus::Invalid,
            ]),
            AssetStatus::Invalid
        );
        assert_eq!(
            aggregate([AssetStatus::Invalid, AssetStatus::Downloading]),
            AssetStatus::Downloading
        );
        assert_eq!(
            aggregate([AssetStatus::Ready, AssetStatus::NotReady]),
            AssetStatus::NotReady
        );
        assert_eq!(aggregate([AssetStatus::Ready]), AssetStatus::Ready);
    }

    #[test]
    fn core_file_distinguishes_missing_empty_and_present() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-asset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mihomo");
        assert_eq!(core_file(&path), AssetStatus::NotReady);
        std::fs::write(&path, b"").unwrap();
        assert_eq!(core_file(&path), AssetStatus::Invalid);
        std::fs::write(&path, b"stub").unwrap();
        #[cfg(unix)]
        assert_eq!(core_file(&path), AssetStatus::Invalid);
        make_executable(&path);
        assert_eq!(core_file(&path), AssetStatus::Ready);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_markers_override_state_and_clear_on_drop() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let core = dir.join("mihomo");
        std::fs::write(&core, b"stub").unwrap();
        make_executable(&core);
        let core_marker = mark_downloading(&core_download_marker(&core)).unwrap();
        assert_eq!(core_file(&core), AssetStatus::Downloading);
        drop(core_marker);
        assert_eq!(core_file(&core), AssetStatus::Ready);

        let status = GeoStatus {
            geosite: false,
            mmdb: false,
            geoip: false,
            geoip_metadb: false,
            asn: false,
            mmdb_active: false,
            geoip_metadb_active: false,
            asn_active: false,
        };
        let geo_marker =
            mark_downloading(&geo_download_marker(&dir, "GeoSite.dat")).unwrap();
        assert_eq!(
            geo_file(&dir, &status, "GeoSite.dat"),
            AssetStatus::Downloading
        );
        assert_eq!(geo_file(&dir, &status, "Country.mmdb"), AssetStatus::NotReady);
        drop(geo_marker);
        assert_eq!(
            geo_file(&dir, &status, "GeoSite.dat"),
            AssetStatus::NotReady
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_download_marker_is_ignored_and_cleared() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-stale-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let core = dir.join("mihomo");
        std::fs::write(&core, b"stub").unwrap();
        make_executable(&core);
        let marker = core_download_marker(&core);
        std::fs::write(&marker, r#"{"pid":0,"process_start":null}"#).unwrap();
        assert_eq!(core_file(&core), AssetStatus::Ready);
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancel_download_marker_removes_marker_and_returns_owner() {
        let dir =
            std::env::temp_dir().join(format!("vpn-cc-cancel-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join(".xray.exe.downloading");
        let pid = std::process::id();
        let body = serde_json::to_string(&DownloadMarkerOwner {
            pid,
            process_start: crate::daemon::process_start_key(pid),
        })
        .unwrap();
        std::fs::write(&marker, body).unwrap();
        let owner = cancel_download_marker(&marker).expect("读取下载标记");
        assert_eq!(owner.pid, pid);
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn labels_are_fixed() {
        assert_eq!(AssetStatus::NotReady.label(), "未就绪");
        assert_eq!(AssetStatus::Downloading.label(), "下载中");
        assert_eq!(AssetStatus::Ready.label(), "已就绪");
        assert_eq!(AssetStatus::Invalid.label(), "校验失败");
    }
}
