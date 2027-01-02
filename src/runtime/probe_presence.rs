use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AppResult;

const PAGE_PRESENCE_TTL_SECS: i64 = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresenceSource {
    Web,
    Tui,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageHeartbeat {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node: Option<String>,
    expires_at: i64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PagePresenceState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web: Option<PageHeartbeat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tui: Option<PageHeartbeat>,
}

pub fn presence_path() -> PathBuf {
    crate::paths::runtime_dir().join("node-page-presence.json")
}

fn read_state(path: &Path) -> PagePresenceState {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn write_state(path: &Path, state: &PagePresenceState) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if state.web.is_none() && state.tui.is_none() {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        return Ok(());
    }
    crate::store::atomic_write_json_compact(path, state)
}

fn entry_mut(state: &mut PagePresenceState, source: PresenceSource) -> &mut Option<PageHeartbeat> {
    match source {
        PresenceSource::Web => &mut state.web,
        PresenceSource::Tui => &mut state.tui,
    }
}

fn source_entry(state: &PagePresenceState, source: PresenceSource) -> Option<&PageHeartbeat> {
    match source {
        PresenceSource::Web => state.web.as_ref(),
        PresenceSource::Tui => state.tui.as_ref(),
    }
}

fn acquire_presence_lock(runtime_dir: &Path) -> AppResult<crate::runtime_lock::RuntimeFileLockGuard> {
    crate::runtime_lock::acquire_runtime_file_lock(
        &runtime_dir.join("node-page-presence.lock"),
        "等待节点页驻留状态锁超时，请稍后重试",
    )
}

fn touch_at(
    runtime_dir: &Path,
    source: PresenceSource,
    node: Option<&str>,
    now: i64,
) -> AppResult<()> {
    let _guard = acquire_presence_lock(runtime_dir)?;
    let path = runtime_dir.join("node-page-presence.json");
    let mut state = read_state(&path);
    *entry_mut(&mut state, source) = Some(PageHeartbeat {
        node: node
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        expires_at: now.saturating_add(PAGE_PRESENCE_TTL_SECS),
    });
    write_state(&path, &state)
}

fn clear_at(runtime_dir: &Path, source: PresenceSource) -> AppResult<()> {
    let _guard = acquire_presence_lock(runtime_dir)?;
    let path = runtime_dir.join("node-page-presence.json");
    let mut state = read_state(&path);
    *entry_mut(&mut state, source) = None;
    write_state(&path, &state)
}

fn active_node_at(
    runtime_dir: &Path,
    source: PresenceSource,
    now: i64,
) -> Option<String> {
    let path = runtime_dir.join("node-page-presence.json");
    let state = read_state(&path);
    let heartbeat = source_entry(&state, source)?;
    if heartbeat.expires_at <= now {
        return None;
    }
    heartbeat.node.clone()
}

fn is_active_at(runtime_dir: &Path, now: i64) -> bool {
    let path = runtime_dir.join("node-page-presence.json");
    let state = read_state(&path);
    [state.web, state.tui]
        .iter()
        .flatten()
        .any(|heartbeat| heartbeat.expires_at > now)
}

pub fn touch(source: PresenceSource, node: Option<&str>) -> AppResult<()> {
    touch_at(
        &crate::paths::runtime_dir(),
        source,
        node,
        chrono::Local::now().timestamp(),
    )
}

pub fn clear(source: PresenceSource) {
    let _ = clear_at(&crate::paths::runtime_dir(), source);
}

pub fn active_node(source: PresenceSource) -> Option<String> {
    active_node_at(
        &crate::paths::runtime_dir(),
        source,
        chrono::Local::now().timestamp(),
    )
}

pub fn is_active() -> bool {
    is_active_at(&crate::paths::runtime_dir(), chrono::Local::now().timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-probe-presence-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        dir
    }

    #[test]
    fn tracks_sources_and_expires_heartbeats() {
        let dir = temp_dir("expire");
        touch_at(&dir, PresenceSource::Web, Some("A"), 100).expect("写入 Web 心跳");
        touch_at(&dir, PresenceSource::Tui, Some("B"), 100).expect("写入 TUI 心跳");
        assert_eq!(
            active_node_at(&dir, PresenceSource::Web, 105).as_deref(),
            Some("A")
        );
        assert_eq!(
            active_node_at(&dir, PresenceSource::Tui, 105).as_deref(),
            Some("B")
        );
        assert!(is_active_at(&dir, 105));
        assert!(!is_active_at(&dir, 120));
        assert!(active_node_at(&dir, PresenceSource::Web, 120).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clears_only_target_source() {
        let dir = temp_dir("clear");
        touch_at(&dir, PresenceSource::Web, Some("A"), 100).expect("写入 Web 心跳");
        touch_at(&dir, PresenceSource::Tui, None, 100).expect("写入 TUI 心跳");
        clear_at(&dir, PresenceSource::Web).expect("清理 Web 心跳");
        assert!(active_node_at(&dir, PresenceSource::Web, 105).is_none());
        assert!(is_active_at(&dir, 105));
        clear_at(&dir, PresenceSource::Tui).expect("清理 TUI 心跳");
        assert!(!is_active_at(&dir, 105));
        assert!(!dir.join("node-page-presence.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
