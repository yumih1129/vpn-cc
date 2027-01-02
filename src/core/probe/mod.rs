use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::Proxy;
use crate::core::model::types::{DelayHistoryPoint, DelayRange, TestResult};
use crate::core::runtime::MihomoCore;
use crate::error::{AppError, AppResult};
use crate::runtime_lock::{acquire_runtime_file_lock, RuntimeFileLockGuard};

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NodeQuality {
    pub(crate) loss_rate: Option<f64>,
    pub(crate) jitter: Option<u32>,
}

pub(crate) fn acquire_delay_state_lock(runtime_dir: &Path) -> AppResult<RuntimeFileLockGuard> {
    acquire_runtime_file_lock(
        &runtime_dir.join("node-delay-state.lock"),
        "等待节点延迟状态锁超时，请稍后重试",
    )
}

pub(crate) fn delay_state_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("node-delay-state.json")
}

const DELAY_HISTORY_RETENTION_SECS: i64 = 24 * 60 * 60;
pub(crate) const MAX_DELAY_HISTORY_POINTS_PER_NODE: usize = 18_000;
const DELAY_HISTORY_MAX_BYTES: usize = 4 * 1024 * 1024;
const DELAY_HISTORY_CLEANUP_INTERVAL_SECS: i64 = 5 * 60;

pub(crate) fn delay_history_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("node-delay-history.jsonl")
}

pub(crate) fn delay_history_state_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("node-delay-history-state.json")
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DelayHistoryMaintenance {
    #[serde(default)]
    last_cleanup_at: i64,
}

pub(crate) fn read_delay_history_maintenance(runtime_dir: &Path) -> DelayHistoryMaintenance {
    std::fs::read_to_string(delay_history_state_path(runtime_dir))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub(crate) fn write_delay_history_maintenance(
    runtime_dir: &Path,
    maintenance: &DelayHistoryMaintenance,
) -> AppResult<()> {
    crate::store::atomic_write_json_compact(
        &delay_history_state_path(runtime_dir),
        maintenance,
    )
}

pub(crate) fn delay_history_fingerprint(fingerprint: &str) -> &str {
    fingerprint.get(..16).unwrap_or(fingerprint)
}

pub(crate) fn acquire_delay_history_lock(runtime_dir: &Path) -> AppResult<RuntimeFileLockGuard> {
    acquire_runtime_file_lock(
        &runtime_dir.join("node-delay-history.lock"),
        "等待节点延迟历史锁超时，请稍后重试",
    )
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredDelayHistoryPoint {
    name: String,
    at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delay: Option<u32>,
    alive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trigger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    loss_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jitter: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DelayRecord {
    pub(crate) tested_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) success_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) probe_url_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) delay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) alive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) loss_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) jitter: Option<u32>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredDelayRecord {
    Legacy(i64),
    Record(DelayRecord),
}

impl From<StoredDelayRecord> for DelayRecord {
    fn from(value: StoredDelayRecord) -> Self {
        match value {
            StoredDelayRecord::Legacy(tested_at) => Self {
                tested_at,
                success_at: None,
                fingerprint: None,
                probe_url_fingerprint: None,
                delay: None,
                alive: None,
                loss_rate: None,
                jitter: None,
            },
            StoredDelayRecord::Record(record) => record,
        }
    }
}

pub(crate) fn parse_delay_state(text: &str) -> HashMap<String, DelayRecord> {
    serde_json::from_str::<HashMap<String, StoredDelayRecord>>(text)
        .map(|records| {
            records
                .into_iter()
                .map(|(name, record)| (name, record.into()))
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn read_delay_state(runtime_dir: &Path) -> HashMap<String, DelayRecord> {
    std::fs::read_to_string(delay_state_path(runtime_dir))
        .ok()
        .map(|text| parse_delay_state(&text))
        .unwrap_or_default()
}

pub(crate) fn proxy_fingerprint(proxy: &Proxy) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let mut hasher = Sha256::new();
    if let Ok(bytes) = serde_json::to_vec(proxy) {
        hasher.update(bytes);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn probe_url_fingerprint(url: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let digest = Sha256::digest(url.as_bytes());
    let mut out = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn merge_delay_record(
    entries: &mut HashMap<String, DelayRecord>,
    name: String,
    record: DelayRecord,
) {
    match entries.get_mut(&name) {
        Some(existing) => {
            let newer_or_equal = record.tested_at >= existing.tested_at;
            if record.tested_at > existing.tested_at {
                existing.tested_at = record.tested_at;
            }
            if record.fingerprint.is_some() {
                existing.fingerprint = record.fingerprint;
            }
            if newer_or_equal && record.probe_url_fingerprint.is_some() {
                existing.probe_url_fingerprint = record.probe_url_fingerprint;
            }
            if record.success_at.is_some()
                && record.success_at > existing.success_at.or(Some(i64::MIN))
            {
                existing.success_at = record.success_at;
            }
            if newer_or_equal && (record.delay.is_some() || record.alive.is_some()) {
                existing.delay = record.delay;
                existing.alive = record.alive;
            }
            if newer_or_equal && record.loss_rate.is_some() {
                existing.loss_rate = record.loss_rate;
            }
            if newer_or_equal && record.jitter.is_some() {
                existing.jitter = record.jitter;
            }
        }
        None => {
            entries.insert(name, record);
        }
    }
}

pub(crate) fn prune_mismatched_probe_url_entries(
    entries: &mut HashMap<String, DelayRecord>,
    probe_url_fingerprint: &str,
) -> bool {
    let before = entries.len();
    entries.retain(|_, record| {
        record
            .probe_url_fingerprint
            .as_deref()
            .is_none_or(|existing| existing == probe_url_fingerprint)
    });
    entries.len() != before
}

pub(crate) fn record_has_result(record: &DelayRecord) -> bool {
    record.delay.is_some() || record.alive.is_some()
}

pub(crate) fn record_success_at(record: &DelayRecord) -> Option<i64> {
    if record.alive == Some(false) {
        record.success_at
    } else {
        record.success_at.or(Some(record.tested_at))
    }
}

pub(crate) fn apply_delay_record(
    delays: &mut HashMap<String, (Option<u32>, bool)>,
    quality: &mut HashMap<String, NodeQuality>,
    name: &str,
    record: &DelayRecord,
) {
    if let Some(alive) = record.alive {
        delays.insert(
            name.to_string(),
            (record.delay.filter(|delay| *delay > 0), alive),
        );
    } else if let Some(delay) = record.delay {
        delays.insert(name.to_string(), (Some(delay), true));
    }
    if record.loss_rate.is_some() || record.jitter.is_some() {
        let entry = quality.entry(name.to_string()).or_default();
        if record.loss_rate.is_some() {
            entry.loss_rate = record.loss_rate;
        }
        if record.jitter.is_some() {
            entry.jitter = record.jitter;
        }
    }
}

pub(crate) fn append_delay_history(
    runtime_dir: &Path,
    current: &HashMap<String, String>,
    results: &[TestResult],
    tested_at: i64,
    trigger: &str,
) -> AppResult<()> {
    let observations: Vec<(String, i64, Option<u32>, bool, Option<f64>, Option<u32>)> = results
        .iter()
        .map(|result| {
            (
                result.name.clone(),
                tested_at,
                result.delay,
                result.alive,
                result.loss_rate,
                result.jitter,
            )
        })
        .collect();
    append_delay_history_observations(runtime_dir, current, &observations, trigger)
}

pub(crate) fn append_delay_history_observations(
    runtime_dir: &Path,
    current: &HashMap<String, String>,
    observations: &[(String, i64, Option<u32>, bool, Option<f64>, Option<u32>)],
    trigger: &str,
) -> AppResult<()> {
    let mut payload = String::new();
    let mut newest_at = i64::MIN;
    for (name, at, delay, alive, loss_rate, jitter) in observations {
        let Some(fingerprint) = current.get(name) else {
            continue;
        };
        newest_at = newest_at.max(*at);
        let point = StoredDelayHistoryPoint {
            name: name.clone(),
            at: *at,
            delay: *delay,
            alive: *alive,
            trigger: Some(trigger.to_string()),
            fingerprint: Some(delay_history_fingerprint(fingerprint).to_string()),
            loss_rate: *loss_rate,
            jitter: *jitter,
        };
        let line = serde_json::to_string(&point).map_err(|error| {
            AppError::internal(format!("节点延迟历史序列化失败：{error}"))
        })?;
        payload.push_str(&line);
        payload.push('\n');
    }
    if payload.is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(runtime_dir)?;
    let _guard = acquire_delay_history_lock(runtime_dir)?;
    let path = delay_history_path(runtime_dir);
    let mut maintenance = read_delay_history_maintenance(runtime_dir);
    let file_size = std::fs::metadata(&path)
        .map(|meta| meta.len() as usize)
        .unwrap_or(0);
    let should_compact = file_size > DELAY_HISTORY_MAX_BYTES
        || maintenance.last_cleanup_at == 0
        || newest_at.saturating_sub(maintenance.last_cleanup_at)
            >= DELAY_HISTORY_CLEANUP_INTERVAL_SECS;
    if should_compact {
        compact_delay_history_locked(
            &path,
            current,
            newest_at.saturating_sub(DELAY_HISTORY_RETENTION_SECS),
        )?;
        maintenance.last_cleanup_at = newest_at;
        write_delay_history_maintenance(runtime_dir, &maintenance)?;
    }
    append_delay_history_payload(&path, &payload)
}

fn open_delay_history_append(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            let _ = crate::config::mihomo::restrict_dir(parent);
        }
    }
    crate::paths::apply_helper_owner(path);
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    let _ = crate::config::mihomo::restrict_file(path);
    Ok(file)
}

fn append_delay_history_payload(path: &Path, payload: &str) -> AppResult<()> {
    use std::io::Write as _;
    match open_delay_history_append(path) {
        Ok(mut file) => {
            file.write_all(payload.as_bytes())?;
            file.flush()?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            let existing = match std::fs::read_to_string(path) {
                Ok(text) => text,
                Err(read_error)
                    if matches!(
                        read_error.kind(),
                        std::io::ErrorKind::NotFound
                            | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    String::new()
                }
                Err(read_error) => return Err(read_error.into()),
            };
            let mut merged = existing;
            if !merged.is_empty() && !merged.ends_with('\n') {
                merged.push('\n');
            }
            merged.push_str(payload);
            crate::store::atomic_write_text(path, &merged, true)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(crate) fn compact_delay_history_locked(
    path: &Path,
    current: &HashMap<String, String>,
    cutoff: i64,
) -> AppResult<()> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut by_name: HashMap<String, BTreeMap<i64, StoredDelayHistoryPoint>> = HashMap::new();
    for line in text.lines() {
        let Ok(point) = serde_json::from_str::<StoredDelayHistoryPoint>(line) else {
            continue;
        };
        let Some(fingerprint) = current.get(&point.name) else {
            continue;
        };
        if point.fingerprint.as_deref() != Some(delay_history_fingerprint(fingerprint))
            || point.at < cutoff
        {
            continue;
        }
        by_name
            .entry(point.name.clone())
            .or_default()
            .insert(point.at, point);
    }
    let mut groups: Vec<Vec<(i64, String)>> = Vec::new();
    for (_, mut entries) in by_name {
        while entries.len() > MAX_DELAY_HISTORY_POINTS_PER_NODE {
            let Some(oldest) = entries.keys().next().copied() else {
                break;
            };
            entries.remove(&oldest);
        }
        let rows: Vec<(i64, String)> = entries
            .into_values()
            .filter_map(|point| {
                let at = point.at;
                serde_json::to_string(&point).ok().map(|line| (at, line))
            })
            .collect();
        if !rows.is_empty() {
            groups.push(rows);
        }
    }
    let line_bytes = |line: &str| line.len() + 1;
    let total_bytes = |groups: &[Vec<(i64, String)>]| -> usize {
        groups
            .iter()
            .flat_map(|group| group.iter())
            .map(|(_, line)| line_bytes(line))
            .sum()
    };
    if total_bytes(&groups) > DELAY_HISTORY_MAX_BYTES && !groups.is_empty() {
        let per_node_budget = (DELAY_HISTORY_MAX_BYTES / groups.len()).max(1);
        for group in groups.iter_mut() {
            let mut group_bytes: usize = group.iter().map(|(_, line)| line_bytes(line)).sum();
            while group_bytes > per_node_budget && group.len() > 1 {
                let (_, oldest) = group.remove(0);
                group_bytes = group_bytes.saturating_sub(line_bytes(&oldest));
            }
        }
        loop {
            let total = total_bytes(&groups);
            if total <= DELAY_HISTORY_MAX_BYTES {
                break;
            }
            let total_lines: usize = groups.iter().map(Vec::len).sum();
            if total_lines <= 1 {
                break;
            }
            let mut chosen: Option<(usize, i64)> = None;
            for (index, group) in groups.iter().enumerate() {
                if let Some((at, _)) = group.first() {
                    if chosen.is_none_or(|(_, oldest)| *at < oldest) {
                        chosen = Some((index, *at));
                    }
                }
            }
            let Some((index, _)) = chosen else {
                break;
            };
            groups[index].remove(0);
        }
    }
    let mut ordered: Vec<(i64, String)> = groups.into_iter().flatten().collect();
    ordered.sort_by_key(|(at, _)| *at);
    let lines: VecDeque<String> = ordered.into_iter().map(|(_, line)| line).collect();
    let total_bytes: usize = lines.iter().map(|line| line_bytes(line)).sum();
    let mut output = String::with_capacity(total_bytes);
    for line in lines {
        output.push_str(&line);
        output.push('\n');
    }
    if output.is_empty() {
        let _ = std::fs::remove_file(path);
    } else {
        crate::store::atomic_write_text(path, &output, true)?;
    }
    Ok(())
}

pub(crate) fn read_delay_history_points(
    runtime_dir: &Path,
    name: &str,
    fingerprint: &str,
    range: DelayRange,
) -> Vec<DelayHistoryPoint> {
    let Ok(text) = std::fs::read_to_string(delay_history_path(runtime_dir)) else {
        return Vec::new();
    };
    let cutoff = chrono::Local::now()
        .timestamp()
        .saturating_sub(range.seconds());
    let mut by_at: BTreeMap<i64, DelayHistoryPoint> = BTreeMap::new();
    for line in text.lines() {
        let Ok(point) = serde_json::from_str::<StoredDelayHistoryPoint>(line) else {
            continue;
        };
        if point.name != name
            || point.fingerprint.as_deref() != Some(delay_history_fingerprint(fingerprint))
            || point.at < cutoff
        {
            continue;
        }
        by_at.insert(
            point.at,
            DelayHistoryPoint {
                at: point.at,
                delay: point.delay.filter(|delay| *delay > 0),
                alive: point.alive,
                loss_rate: point.loss_rate,
                jitter: point.jitter,
            },
        );
    }
    let mut points: Vec<DelayHistoryPoint> = by_at.into_values().collect();
    if points.len() > MAX_DELAY_HISTORY_POINTS_PER_NODE {
        let keep_from = points.len() - MAX_DELAY_HISTORY_POINTS_PER_NODE;
        points = points.split_off(keep_from);
    }
    points
}

pub(crate) fn cached_delay_health(
    persisted: &HashMap<String, DelayRecord>,
    current: &HashMap<String, String>,
    name: &str,
    now: i64,
    period_secs: i64,
    probe_url_fingerprint: &str,
) -> Option<bool> {
    let record = persisted.get(name)?;
    let fingerprint = current.get(name)?;
    if record
        .fingerprint
        .as_deref()
        .is_some_and(|existing| existing != fingerprint)
    {
        return None;
    }
    if record.probe_url_fingerprint.as_deref() != Some(probe_url_fingerprint) {
        return None;
    }
    if record.tested_at > now.saturating_add(5)
        || now.saturating_sub(record.tested_at) > period_secs.saturating_add(30)
    {
        return None;
    }
    let alive = record.alive?;
    Some(alive && record.delay.is_some_and(|delay| delay > 0))
}

pub(crate) fn summarize_delay_history(
    points: &[DelayHistoryPoint],
) -> (Option<u32>, Option<u32>, Option<u32>, Option<f64>) {
    if points.is_empty() {
        return (None, None, None, None);
    }
    let current = points
        .last()
        .and_then(|point| if point.alive { point.delay } else { None });
    let success_count = points.iter().filter(|point| point.alive).count();
    let success_rate = Some(
        (success_count as f64 / points.len() as f64 * 1000.0).round() / 10.0,
    );
    let mut delays: Vec<u32> = points
        .iter()
        .filter(|point| point.alive)
        .filter_map(|point| point.delay)
        .collect();
    if delays.is_empty() {
        return (current, None, None, success_rate);
    }
    let sum: u64 = delays.iter().map(|delay| *delay as u64).sum();
    let average = Some((sum as f64 / delays.len() as f64).round() as u32);
    delays.sort_unstable();
    let index = ((95 * delays.len() + 99) / 100)
        .saturating_sub(1)
        .min(delays.len() - 1);
    let p95 = Some(delays[index]);
    (current, average, p95, success_rate)
}

pub(crate) struct DelayTestRound {
    started_ts: i64,
    progress: crate::delay_progress::DelayTestProgress,
    pending: Vec<TestResult>,
    last_flush: Instant,
}

impl DelayTestRound {
    pub(crate) fn start(core: &MihomoCore, trigger: &str, total: usize) -> Self {
        let started_at = crate::store::now_iso();
        let run_id = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0)
        );
        let progress = crate::delay_progress::DelayTestProgress {
            testing: true,
            run_id: Some(run_id),
            trigger: Some(trigger.to_string()),
            started_at: Some(started_at.clone()),
            finished_at: None,
            total: total.min(u32::MAX as usize) as u32,
            completed: 0,
            alive: 0,
            failed: 0,
            updated_at: Some(started_at),
        };
        core.start_delay_progress(&progress);
        Self {
            started_ts: chrono::Local::now().timestamp(),
            progress,
            pending: Vec::new(),
            last_flush: Instant::now(),
        }
    }

    pub(crate) fn record(&mut self, core: &MihomoCore, result: TestResult) {
        self.progress.completed = self.progress.completed.saturating_add(1);
        if result.alive {
            self.progress.alive = self.progress.alive.saturating_add(1);
        } else {
            self.progress.failed = self.progress.failed.saturating_add(1);
        }
        self.pending.push(result);
        let finished = self.progress.completed >= self.progress.total;
        self.flush(core, finished);
    }

    fn flush(&mut self, core: &MihomoCore, force: bool) {
        if self.pending.is_empty() && !force {
            return;
        }
        if !force && self.last_flush.elapsed() < Duration::from_millis(250) {
            return;
        }
        if !self.pending.is_empty() {
            let trigger = self
                .progress
                .trigger
                .clone()
                .unwrap_or_else(|| "schedule".to_string());
            core.persist_delay_results_at(&self.pending, self.started_ts, &trigger);
            self.pending.clear();
        }
        self.last_flush = Instant::now();
        self.progress.updated_at = Some(crate::store::now_iso());
        core.write_delay_progress(&self.progress);
        core.emit_nodes_throttled(force);
    }

    pub(crate) fn finish(mut self, core: &MihomoCore) {
        self.flush(core, true);
        self.progress.testing = false;
        self.progress.finished_at = Some(crate::store::now_iso());
        self.progress.updated_at = Some(crate::store::now_iso());
        core.write_delay_progress(&self.progress);
        core.emit_nodes_throttled(true);
    }
}

pub(crate) fn prune_delay_entries(
    entries: &mut HashMap<String, DelayRecord>,
    current: &HashMap<String, String>,
) -> bool {
    let mut changed = false;
    entries.retain(|name, record| {
        let Some(fingerprint) = current.get(name) else {
            changed = true;
            return false;
        };
        match record.fingerprint.as_deref() {
            None => {
                record.fingerprint = Some(fingerprint.clone());
                changed = true;
                true
            }
            Some(existing) if existing != fingerprint => {
                changed = true;
                false
            }
            Some(_) => true,
        }
    });
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_history_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-delay-history-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        dir
    }

    fn test_result() -> TestResult {
        TestResult {
            name: "A".to_string(),
            delay: Some(120),
            alive: true,
            loss_rate: Some(0.0),
            jitter: Some(0),
        }
    }

    #[cfg(unix)]
    #[test]
    fn delay_history_file_is_private_and_keeps_all_points() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_history_dir("private");
        let current = HashMap::from([("A".to_string(), "fp-a".to_string())]);
        let results = vec![test_result()];
        let now = chrono::Local::now().timestamp();
        for offset in [60, 30, 0] {
            append_delay_history(&dir, &current, &results, now - offset, "page")
                .expect("追加历史");
        }
        let path = delay_history_path(&dir);
        let mode = std::fs::metadata(&path)
            .expect("读取历史元数据")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let points = read_delay_history_points(&dir, "A", "fp-a", DelayRange::Hours3);
        assert_eq!(points.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn delay_history_append_recovers_from_permission_denied() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_history_dir("recover");
        let now = chrono::Local::now().timestamp();
        let path = delay_history_path(&dir);
        let existing = StoredDelayHistoryPoint {
            name: "A".to_string(),
            at: now - 60,
            delay: Some(120),
            alive: true,
            trigger: Some("schedule".to_string()),
            fingerprint: Some("fp-a".to_string()),
            loss_rate: Some(0.0),
            jitter: Some(0),
        };
        let incoming = StoredDelayHistoryPoint {
            name: "A".to_string(),
            at: now,
            delay: Some(120),
            alive: true,
            trigger: Some("page".to_string()),
            fingerprint: Some("fp-a".to_string()),
            loss_rate: Some(0.0),
            jitter: Some(0),
        };
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&existing).expect("序列化历史")),
        )
        .expect("写入历史");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400))
            .expect("设置只读权限");
        let payload = format!("{}\n", serde_json::to_string(&incoming).expect("序列化历史"));
        append_delay_history_payload(&path, &payload).expect("权限拒绝后回退追加");
        let points = read_delay_history_points(&dir, "A", "fp-a", DelayRange::Hours3);
        assert_eq!(points.len(), 2);
        let mode = std::fs::metadata(&path)
            .expect("读取历史元数据")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

