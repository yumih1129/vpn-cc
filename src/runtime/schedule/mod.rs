pub mod delay;
pub mod subscription;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Local, Utc};

use crate::core::MihomoCore;
use crate::error::{AppError, AppResult};
use crate::store::{lock_store, Store};

const SUBSCRIPTION_RETRY_DELAYS_SECS: [i64; 3] = [60, 300, 900];

pub fn record_subscription_refresh_completed(store: &Arc<Mutex<Store>>) {
    let result = {
        let mut guard = lock_store(store);
        guard.set_subscription_last_completed_at(Some(crate::store::now_iso()))
    };
    if let Err(error) = result {
        eprintln!("[vpn-cc] 保存订阅刷新完成时间失败：{}", error.message);
    }
}

pub struct SubscriptionRefreshLease {
    _guard: crate::runtime_lock::RuntimeFileLockGuard,
}

pub struct SubscriptionRefreshScheduler {
    running: bool,
    was_active: bool,
    last_hours: Option<u32>,
    due: Option<tokio::time::Instant>,
    schedule_stamp: Option<String>,
    retry_attempt: usize,
}

impl Default for SubscriptionRefreshScheduler {
    fn default() -> Self {
        Self {
            running: false,
            was_active: false,
            last_hours: None,
            due: None,
            schedule_stamp: None,
            retry_attempt: 0,
        }
    }
}

fn parse_deadline(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value.trim())
        .ok()
        .map(|value| value.with_timezone(&Utc))
}

fn format_deadline(value: DateTime<Utc>) -> String {
    value
        .with_timezone(&Local)
        .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
        .to_string()
}

fn due_instant_for_stamp(stamp: &str, now: tokio::time::Instant) -> tokio::time::Instant {
    match parse_deadline(stamp) {
        Some(deadline) => {
            let remaining = deadline - Utc::now();
            if remaining.num_milliseconds() > 0 {
                now + Duration::from_millis(remaining.num_milliseconds() as u64)
            } else {
                now
            }
        }
        None => now,
    }
}

impl SubscriptionRefreshScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn due(&mut self, store: &Arc<Mutex<Store>>, active: bool) -> bool {
        if !active {
            self.was_active = false;
            self.last_hours = None;
            self.due = None;
            self.schedule_stamp = None;
            self.running = false;
            return false;
        }
        let (hours, has_subscriptions, saved_next, latest_updated_at) = {
            let guard = lock_store(store);
            let settings = guard.settings();
            (
                settings.subscription_refresh_hours,
                !settings.subscriptions.is_empty(),
                guard.subscription_next_refresh_at(),
                settings
                    .subscriptions
                    .iter()
                    .filter_map(|entry| entry.updated_at.clone())
                    .max_by(|left, right| {
                        let left = chrono::DateTime::parse_from_rfc3339(left.trim())
                            .map(|value| value.timestamp_millis())
                            .unwrap_or(i64::MIN);
                        let right = chrono::DateTime::parse_from_rfc3339(right.trim())
                            .map(|value| value.timestamp_millis())
                            .unwrap_or(i64::MIN);
                        left.cmp(&right)
                    }),
            )
        };
        if hours == 0 || !has_subscriptions {
            self.was_active = true;
            self.running = false;
            self.last_hours = Some(hours);
            self.due = None;
            self.schedule_stamp = None;
            self.retry_attempt = 0;
            return false;
        }
        let now = tokio::time::Instant::now();
        let activated = !self.was_active;
        if activated {
            self.was_active = true;
            self.last_hours = Some(hours);
            self.due = None;
            self.schedule_stamp = None;
        }
        let mut saved_next = saved_next;
        if self.last_hours.is_some_and(|last| last != hours) {
            let next = crate::store::next_refresh_at_for_hours(hours)
                .unwrap_or_else(|| crate::store::iso_after_secs(i64::from(hours) * 3600));
            let stored = {
                let mut guard = lock_store(store);
                guard.set_subscription_next_refresh_at(Some(next.clone()))
            };
            if let Err(error) = stored {
                eprintln!("[vpn-cc] 保存下次刷新时间失败：{}", error.message);
            }
            self.schedule_stamp = Some(next.clone());
            self.due = Some(due_instant_for_stamp(&next, now));
            self.retry_attempt = 0;
            saved_next = Some(next);
        }
        self.last_hours = Some(hours);
        if saved_next.is_none() {
            let base = if hours == crate::store::SUBSCRIPTION_REFRESH_DAILY_AT {
                Local::now()
            } else {
                latest_updated_at
                    .as_deref()
                    .and_then(parse_deadline)
                    .map(|updated| updated.with_timezone(&Local))
                    .unwrap_or_else(Local::now)
            };
            let next = crate::store::next_refresh_at_for_hours_from(hours, base)
                .unwrap_or_else(|| format_deadline(Utc::now() + chrono::Duration::hours(i64::from(hours))));
            let stored = {
                let mut guard = lock_store(store);
                guard.set_subscription_next_refresh_at(Some(next.clone()))
            };
            if let Err(error) = stored {
                eprintln!("[vpn-cc] 保存下次刷新时间失败：{}", error.message);
            }
            self.schedule_stamp = Some(next.clone());
            self.due = Some(due_instant_for_stamp(&next, now));
            saved_next = Some(next);
        }
        if activated
            && hours == crate::store::SUBSCRIPTION_REFRESH_DAILY_AT
            && saved_next
                .as_deref()
                .and_then(parse_deadline)
                .is_some_and(|deadline| deadline <= Utc::now())
        {
            let next = crate::store::next_refresh_at_for_hours(hours)
                .unwrap_or_else(|| crate::store::iso_after_secs(24 * 3600));
            let stored = {
                let mut guard = lock_store(store);
                guard.set_subscription_next_refresh_at(Some(next.clone()))
            };
            if let Err(error) = stored {
                eprintln!("[vpn-cc] 保存下次刷新时间失败：{}", error.message);
            }
            self.schedule_stamp = Some(next.clone());
            self.due = Some(due_instant_for_stamp(&next, now));
            self.retry_attempt = 0;
            return false;
        }
        if saved_next != self.schedule_stamp {
            if let Some(stamp) = saved_next.as_deref() {
                self.due = Some(due_instant_for_stamp(stamp, now));
                self.schedule_stamp = Some(stamp.to_string());
                if !self.running {
                    self.retry_attempt = 0;
                }
            }
        }
        if self.running {
            return false;
        }
        self.due.is_some_and(|at| now >= at)
    }

    pub fn try_begin(
        &mut self,
        store: &Arc<Mutex<Store>>,
    ) -> Option<SubscriptionRefreshLease> {
        if self.running {
            return None;
        }
        let settings_path = lock_store(store).file_path().to_path_buf();
        let lock_path = crate::subscription::schedule::refresh_lock_path(&settings_path);
        let guard = match crate::runtime_lock::try_acquire_runtime_file_lock(&lock_path) {
            Ok(Some(guard)) => guard,
            Ok(None) => return None,
            Err(error) => {
                eprintln!("[vpn-cc] 获取订阅刷新锁失败：{}", error.message);
                return None;
            }
        };
        let hours = {
            let guard = lock_store(store);
            let settings = guard.settings();
            if settings.subscription_refresh_hours == 0 || settings.subscriptions.is_empty() {
                return None;
            }
            settings.subscription_refresh_hours
        };
        let next = crate::store::next_refresh_at_for_hours(hours)
            .unwrap_or_else(|| crate::store::iso_after_secs(i64::from(hours) * 3600));
        let due = due_instant_for_stamp(&next, tokio::time::Instant::now());
        let stored = {
            let mut guard = lock_store(store);
            guard.set_subscription_next_refresh_at(Some(next.clone()))
        };
        if let Err(error) = stored {
            eprintln!("[vpn-cc] 保存下次刷新时间失败：{}", error.message);
        }
        self.running = true;
        self.schedule_stamp = Some(next);
        self.due = Some(due);
        Some(SubscriptionRefreshLease { _guard: guard })
    }

    pub fn success(&mut self) {
        self.running = false;
        self.retry_attempt = 0;
    }

    pub fn failure(&mut self, store: &Arc<Mutex<Store>>) {
        self.running = false;
        let (hours, has_subscriptions) = {
            let guard = lock_store(store);
            let settings = guard.settings();
            (
                settings.subscription_refresh_hours,
                !settings.subscriptions.is_empty(),
            )
        };
        if hours == 0 || !has_subscriptions {
            let stored = {
                let mut guard = lock_store(store);
                guard.set_subscription_next_refresh_at(None)
            };
            if let Err(error) = stored {
                eprintln!("[vpn-cc] 清理下次刷新时间失败：{}", error.message);
            }
            self.due = None;
            self.schedule_stamp = None;
            self.retry_attempt = 0;
            return;
        }
        let (delay_secs, exhausted) =
            match SUBSCRIPTION_RETRY_DELAYS_SECS.get(self.retry_attempt).copied() {
                Some(delay) => {
                    self.retry_attempt += 1;
                    (delay, false)
                }
                None => {
                    self.retry_attempt = 0;
                    (0, true)
                }
            };
        let next = if exhausted {
            crate::store::next_refresh_at_for_hours(hours)
                .unwrap_or_else(|| crate::store::iso_after_secs(i64::from(hours) * 3600))
        } else {
            crate::store::iso_after_secs(delay_secs)
        };
        let due = due_instant_for_stamp(&next, tokio::time::Instant::now());
        let stored = {
            let mut guard = lock_store(store);
            guard.set_subscription_next_refresh_at(Some(next.clone()))
        };
        if let Err(error) = stored {
            eprintln!("[vpn-cc] 保存下次刷新时间失败：{}", error.message);
        }
        self.schedule_stamp = Some(next);
        self.due = Some(due);
        if exhausted {
            eprintln!("[vpn-cc] 订阅定时刷新连续失败，已顺延至下一周期");
        } else {
            eprintln!("[vpn-cc] 订阅定时刷新失败，{} 秒后重试", delay_secs);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayTestDue {
    None,
    Startup,
    Scheduled,
}

pub struct DelayTestScheduler {
    last_minutes: Option<u32>,
    due: Option<tokio::time::Instant>,
    was_running: bool,
    running_probe: bool,
    startup_pending: bool,
    page_active: bool,
}

impl Default for DelayTestScheduler {
    fn default() -> Self {
        Self {
            last_minutes: None,
            due: None,
            was_running: false,
            running_probe: false,
            startup_pending: false,
            page_active: false,
        }
    }
}

pub fn write_delay_schedule(store: &Arc<Mutex<Store>>, next_at: Option<String>) {
    let result = {
        let guard = lock_store(store);
        guard.set_delay_next_test_at(next_at)
    };
    if let Err(error) = result {
        eprintln!("[vpn-cc] 保存下次延迟检测时间失败：{}", error.message);
    }
}

fn restored_future_due(
    store: &Arc<Mutex<Store>>,
    now: tokio::time::Instant,
) -> Option<tokio::time::Instant> {
    let saved = {
        let guard = lock_store(store);
        guard.delay_next_test_at()
    };
    let remaining = saved
        .as_deref()
        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value.trim()).ok())
        .map(|deadline| deadline.with_timezone(&Utc) - Utc::now());
    match remaining {
        Some(delta) if delta.num_milliseconds() > 0 => {
            Some(now + Duration::from_millis(delta.num_milliseconds() as u64))
        }
        _ => None,
    }
}

impl DelayTestScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn due(
        &mut self,
        store: &Arc<Mutex<Store>>,
        running: bool,
        page_active: bool,
        minutes: u32,
    ) -> DelayTestDue {
        let minutes = minutes.max(1);
        let period = Duration::from_secs(u64::from(minutes) * 60);
        let now = tokio::time::Instant::now();
        if !running {
            self.was_running = false;
            self.running_probe = false;
            self.startup_pending = false;
            self.page_active = false;
            self.due = None;
            self.last_minutes = Some(minutes);
            return DelayTestDue::None;
        }
        if !self.was_running {
            self.was_running = true;
            self.last_minutes = Some(minutes);
            self.running_probe = false;
            self.startup_pending = false;
            self.page_active = page_active;
            match restored_future_due(store, now) {
                Some(at) => self.due = Some(at),
                None => {
                    self.due = Some(now);
                    self.startup_pending = true;
                }
            }
        } else {
            if self.last_minutes.is_some_and(|last| last != minutes) {
                self.last_minutes = Some(minutes);
                if !self.running_probe {
                    if self.startup_pending {
                        self.due = Some(now);
                    } else {
                        self.due = Some(now + period);
                        write_delay_schedule(
                            store,
                            Some(crate::store::iso_after_secs(i64::from(minutes) * 60)),
                        );
                    }
                }
            }
            let was_page_active = self.page_active;
            self.page_active = page_active;
            if was_page_active
                && !page_active
                && !self.running_probe
                && !self.startup_pending
                && self.due.is_some_and(|at| now >= at)
            {
                self.due = Some(now + period);
                write_delay_schedule(
                    store,
                    Some(crate::store::iso_after_secs(i64::from(minutes) * 60)),
                );
            }
        }
        if self.running_probe {
            return DelayTestDue::None;
        }
        if !self.due.is_some_and(|at| now >= at) {
            return DelayTestDue::None;
        }
        if self.startup_pending {
            return DelayTestDue::Startup;
        }
        if self.page_active {
            self.due = Some(now + period);
            write_delay_schedule(
                store,
                Some(crate::store::iso_after_secs(i64::from(minutes) * 60)),
            );
            return DelayTestDue::None;
        }
        DelayTestDue::Scheduled
    }

    pub fn mark_started(&mut self, _store: &Arc<Mutex<Store>>, minutes: u32) {
        self.last_minutes = Some(minutes.max(1));
        self.running_probe = true;
        self.startup_pending = false;
        self.due = None;
    }

    pub fn mark_finished(&mut self, store: &Arc<Mutex<Store>>, minutes: u32) {
        if !self.was_running || !self.running_probe {
            return;
        }
        let minutes = self.last_minutes.unwrap_or(minutes).max(1);
        self.running_probe = false;
        self.startup_pending = false;
        let period = Duration::from_secs(u64::from(minutes) * 60);
        self.due = Some(tokio::time::Instant::now() + period);
        write_delay_schedule(
            store,
            Some(crate::store::iso_after_secs(i64::from(minutes) * 60)),
        );
    }
}

async fn apply_current_subscription_result(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
    url: &str,
    result: crate::subscription::SubResult,
) -> AppResult<()> {
    if core.is_exiting() {
        return Err(AppError::conflict("vpn-cc 正在退出，已取消订阅刷新"));
    }
    let (applied, previous_config) = {
        let mut guard = lock_store(store);
        if guard.needs_reload() {
            guard.reload()?;
        }
        let previous_config = crate::store::subscription_config_fingerprint(guard.settings());
        let applied = guard.refresh_subscription_if_current(url, &result)?;
        (applied, previous_config)
    };
    if !applied {
        core.add_log("定时刷新已取消：当前订阅已变更", "info");
        return Ok(());
    }
    let config_unchanged = {
        let guard = lock_store(store);
        previous_config == crate::store::subscription_config_fingerprint(guard.settings())
    };
    if !config_unchanged {
        core.restart().await?;
    }
    let runtime_dir = crate::paths::runtime_dir();
    if !core.is_exiting() && crate::core::geo::needs_prepare_for(&runtime_dir, core.core_kind()) {
        let geo_core = core.clone();
        tokio::spawn(async move {
            match crate::core::geo::ensure_downloaded(&runtime_dir, geo_core.clone()).await {
                Ok(true) => {
                    if geo_core.status().proxy_mode == crate::config::ProxyMode::Rule
                        && geo_core.is_running()
                    {
                        match geo_core.restart().await {
                            Ok(()) => geo_core
                                .add_log("Geo 数据已就绪，核心已重启使规则生效", "info"),
                            Err(error) => eprintln!(
                                "[vpn-cc] Geo 数据已就绪，但重启核心失败：{}",
                                error.message
                            ),
                        }
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    geo_core.add_log(
                        &format!("Geo 数据下载失败：{}；请稍后重试或上传本地 Geo 数据", error.message),
                        "warn",
                    );
                    eprintln!(
                        "[vpn-cc] Geo 数据下载失败：{}；请稍后重试或上传本地 Geo 数据",
                        error.message
                    );
                }
            }
        });
    }
    core.add_log(
        &format!(
            "定时刷新完成：更新 {} 个节点，跳过 {} 个",
            result.proxies.len(),
            result.skipped.len()
        ),
        "info",
    );
    Ok(())
}

fn apply_subscription_metadata_result(
    store: &Arc<Mutex<Store>>,
    url: &str,
    result: crate::subscription::SubResult,
) -> AppResult<()> {
    let stamp = crate::store::now_iso();
    let mut guard = lock_store(store);
    if guard.needs_reload() {
        guard.reload()?;
    }
    if !guard
        .settings()
        .subscriptions
        .iter()
        .any(|entry| entry.url == url)
    {
        return Ok(());
    }
    guard.set_subscription_updated_at(url, &stamp, &result)
}

pub async fn refresh_all_subscriptions(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
) -> AppResult<(usize, usize)> {
    if core.is_exiting() {
        return Err(AppError::conflict("vpn-cc 正在退出，已取消订阅刷新"));
    }
    let (urls, current_url) = {
        let mut guard = lock_store(store);
        if guard.needs_reload() {
            guard.reload()?;
        }
        let settings = guard.settings();
        (
            settings
                .subscriptions
                .iter()
                .map(|entry| entry.url.clone())
                .collect::<Vec<_>>(),
            settings.subscription_url.trim().to_string(),
        )
    };
    if urls.is_empty() {
        return Err(AppError::conflict("订阅列表为空；请先添加订阅"));
    }
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut progress = crate::subscription_progress::RefreshProgressTracker::start(
        &crate::paths::runtime_dir(),
        urls.len(),
    );
    let fetched = crate::subscription::fetch_subscriptions_concurrently(
        core.clone(),
        store.clone(),
        urls,
    )
    .await;
    for (url, fetched_result) in fetched {
        let result = match fetched_result {
            Ok(result) => {
                if url == current_url {
                    apply_current_subscription_result(core, store, &url, result).await
                } else {
                    apply_subscription_metadata_result(store, &url, result)
                }
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(()) => {
                succeeded += 1;
                progress.record(true);
            }
            Err(error) => {
                failed += 1;
                progress.record(false);
                eprintln!("[vpn-cc] 定时刷新订阅失败：{}", error.message);
            }
        }
    }
    progress.finish();
    if failed == 0 {
        record_subscription_refresh_completed(store);
    }
    Ok((succeeded, failed))
}

pub fn spawn_subscription_refresh(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    scheduler: Arc<Mutex<SubscriptionRefreshScheduler>>,
) -> bool {
    let lease = {
        let mut state = scheduler.lock().unwrap_or_else(|error| error.into_inner());
        match state.try_begin(&store) {
            Some(lease) => lease,
            None => return false,
        }
    };
    tokio::spawn(async move {
        let _lease = lease;
        let result = refresh_all_subscriptions(&core, &store).await;
        let failed_round = match &result {
            Ok((_, failed)) => *failed > 0,
            Err(_) => true,
        };
        {
            let mut state = scheduler.lock().unwrap_or_else(|error| error.into_inner());
            if failed_round {
                state.failure(&store);
            } else {
                state.success();
            }
        }
        match result {
            Ok((succeeded, failed)) => {
                if failed > 0 {
                    eprintln!(
                        "[vpn-cc] 定时刷新完成：成功 {succeeded} 条，失败 {failed} 条"
                    );
                }
            }
            Err(error) => {
                let message = format!("定时刷新失败：{}", error.message);
                eprintln!("[vpn-cc] {message}");
            }
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use std::path::PathBuf;

    #[test]
    fn due_defers_until_begin_and_failure_retries_shortly() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-scheduler-trigger-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::load(None, Some(dir.as_path())).expect("加载设置")));
        let parsed = crate::subscription::parse_subscription(
            "trojan://pass@a.example.com:443#NodeA",
        )
        .expect("解析订阅");
        lock_store(&store)
            .set_subscription("https://example.com/sub", &parsed)
            .expect("保存订阅");
        lock_store(&store)
            .set_subscription_refresh_hours(6)
            .expect("开启定时刷新");
        let past = (chrono::Local::now() - chrono::Duration::seconds(5))
            .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
            .to_string();
        lock_store(&store)
            .set_subscription_next_refresh_at(Some(past.clone()))
            .expect("设置过期刷新时间");
        let mut scheduler = SubscriptionRefreshScheduler::new();
        assert!(scheduler.due(&store, true), "到期后应触发刷新");
        assert_eq!(
            lock_store(&store).subscription_next_refresh_at().as_deref(),
            Some(past.as_str()),
            "仅到期判断不应提前推进刷新时间"
        );
        let lease = scheduler.try_begin(&store).expect("应取得刷新执行权");
        let next = lock_store(&store)
            .subscription_next_refresh_at()
            .expect("开始刷新时应写入新的刷新时间");
        let deadline = chrono::DateTime::parse_from_rfc3339(&next).expect("有效时间");
        let delay = deadline.with_timezone(&Utc) - Utc::now();
        assert!(
            delay.num_minutes() >= 359 && delay.num_minutes() <= 360,
            "开始刷新时应写入当前时间 + 6 小时，实际剩余 {delay}"
        );
        drop(lease);
        scheduler.failure(&store);
        let retry_next = lock_store(&store)
            .subscription_next_refresh_at()
            .expect("失败后应写入重试时间");
        let retry_deadline =
            chrono::DateTime::parse_from_rfc3339(&retry_next).expect("有效重试时间");
        let retry_delay = retry_deadline.with_timezone(&Utc) - Utc::now();
        assert!(
            retry_delay.num_seconds() >= 50 && retry_delay.num_seconds() <= 60,
            "首次失败后应约 1 分钟重试，实际剩余 {retry_delay}"
        );
        for expected in [300i64, 900] {
            scheduler.due = Some(tokio::time::Instant::now());
            assert!(scheduler.due(&store, true), "重试到期应再次触发");
            let lease = scheduler.try_begin(&store).expect("重试应取得执行权");
            drop(lease);
            scheduler.failure(&store);
            let next = lock_store(&store)
                .subscription_next_refresh_at()
                .expect("应写入重试时间");
            let deadline = chrono::DateTime::parse_from_rfc3339(&next).expect("有效重试时间");
            let delay = (deadline.with_timezone(&Utc) - Utc::now()).num_seconds();
            assert!(
                delay >= expected - 10 && delay <= expected,
                "重试间隔应约为 {expected} 秒，实际 {delay}"
            );
        }
        scheduler.due = Some(tokio::time::Instant::now());
        assert!(scheduler.due(&store, true));
        let lease = scheduler.try_begin(&store).expect("重试次数用尽后仍可执行");
        drop(lease);
        scheduler.failure(&store);
        let next = lock_store(&store)
            .subscription_next_refresh_at()
            .expect("连续失败后应顺延下一周期");
        let deadline = chrono::DateTime::parse_from_rfc3339(&next).expect("有效时间");
        let delay = (deadline.with_timezone(&Utc) - Utc::now()).num_minutes();
        assert!(
            delay >= 359 && delay <= 360,
            "连续失败超过重试上限后应顺延 6 小时，实际剩余 {delay} 分钟"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missed_daily_schedule_advances_to_next_day_without_immediate_refresh() {
        use chrono::Timelike;
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-scheduler-daily-missed-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::load(None, Some(dir.as_path())).expect("加载设置")));
        let parsed = crate::subscription::parse_subscription(
            "trojan://pass@a.example.com:443#NodeA",
        )
        .expect("解析订阅");
        {
            let mut guard = lock_store(&store);
            guard
                .set_subscription("https://example.com/sub", &parsed)
                .expect("保存订阅");
            guard
                .set_subscription_refresh_hours(crate::store::SUBSCRIPTION_REFRESH_DAILY_AT)
                .expect("开启每日刷新");
        }
        let missed = crate::store::iso_after_secs(-3600);
        lock_store(&store)
            .set_subscription_next_refresh_at(Some(missed))
            .expect("设置已错过的每日刷新时间");
        let mut scheduler = SubscriptionRefreshScheduler::new();
        assert!(
            !scheduler.due(&store, true),
            "启动后遗留的每日 03:00 不应立即补刷"
        );
        let next = lock_store(&store)
            .subscription_next_refresh_at()
            .expect("应推进到下一次每日刷新时间");
        let deadline = chrono::DateTime::parse_from_rfc3339(&next).expect("有效时间");
        let local = deadline.with_timezone(&chrono::Local);
        assert_eq!(
            (chrono::Timelike::hour(&local), local.minute(), local.second()),
            (3, 0, 0)
        );
        assert!(local > chrono::Local::now());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restored_schedule_and_inactive_state_do_not_advance() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-scheduler-restore-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::load(None, Some(dir.as_path())).expect("加载设置")));
        let parsed = crate::subscription::parse_subscription(
            "trojan://pass@a.example.com:443#NodeA",
        )
        .expect("解析订阅");
        {
            let mut guard = lock_store(&store);
            guard
                .set_subscription("https://example.com/sub", &parsed)
                .expect("保存订阅");
            guard
                .set_subscription_refresh_hours(6)
                .expect("开启定时刷新");
        }
        let past = (chrono::Local::now() - chrono::Duration::seconds(5))
            .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
            .to_string();
        lock_store(&store)
            .set_subscription_next_refresh_at(Some(past.clone()))
            .expect("设置过期刷新时间");
        let mut scheduler = SubscriptionRefreshScheduler::new();
        assert!(!scheduler.due(&store, false), "非活跃状态不应触发刷新");
        assert_eq!(
            lock_store(&store).subscription_next_refresh_at().as_deref(),
            Some(past.as_str()),
            "非活跃状态不应推进或清除已保存计划"
        );
        assert!(scheduler.due(&store, true), "激活后应恢复过期的到期计划");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn running_schedule_sync_keeps_retry_attempt() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-scheduler-retry-sync-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::load(None, Some(dir.as_path())).expect("加载设置")));
        let parsed = crate::subscription::parse_subscription(
            "trojan://pass@a.example.com:443#NodeA",
        )
        .expect("解析订阅");
        {
            let mut guard = lock_store(&store);
            guard
                .set_subscription("https://example.com/sub", &parsed)
                .expect("保存订阅");
            guard
                .set_subscription_refresh_hours(6)
                .expect("开启定时刷新");
        }
        let past = (chrono::Local::now() - chrono::Duration::seconds(5))
            .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
            .to_string();
        lock_store(&store)
            .set_subscription_next_refresh_at(Some(past))
            .expect("设置过期刷新时间");
        let mut scheduler = SubscriptionRefreshScheduler::new();
        assert!(scheduler.due(&store, true));
        let lease = scheduler.try_begin(&store).expect("首次执行");
        drop(lease);
        scheduler.failure(&store);
        assert_eq!(scheduler.retry_attempt, 1);
        scheduler.due = Some(tokio::time::Instant::now());
        assert!(scheduler.due(&store, true));
        let lease = scheduler.try_begin(&store).expect("重试执行");
        let later = crate::store::iso_after_secs(6 * 3600 + 5);
        lock_store(&store)
            .set_subscription_next_refresh_at(Some(later))
            .expect("模拟当前订阅成功后更新计划");
        assert!(!scheduler.due(&store, true), "刷新进行中不应再次触发");
        assert_eq!(
            scheduler.retry_attempt, 1,
            "刷新期间计划同步不应重置重试次数"
        );
        drop(lease);
        scheduler.failure(&store);
        let next = lock_store(&store)
            .subscription_next_refresh_at()
            .expect("应写入第二次重试时间");
        let deadline = chrono::DateTime::parse_from_rfc3339(&next).expect("有效重试时间");
        let delay = (deadline.with_timezone(&Utc) - Utc::now()).num_seconds();
        assert!(
            delay >= 290 && delay <= 300,
            "第二次失败应进入 300 秒退避，实际 {delay}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_lock_prevents_duplicate_schedulers() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-scheduler-lock-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::load(None, Some(dir.as_path())).expect("加载设置")));
        let parsed = crate::subscription::parse_subscription(
            "trojan://pass@a.example.com:443#NodeA",
        )
        .expect("解析订阅");
        {
            let mut guard = lock_store(&store);
            guard
                .set_subscription("https://example.com/sub", &parsed)
                .expect("保存订阅");
            guard
                .set_subscription_refresh_hours(6)
                .expect("开启定时刷新");
        }
        let mut first = SubscriptionRefreshScheduler::new();
        let mut second = SubscriptionRefreshScheduler::new();
        let lease = first.try_begin(&store).expect("首个调度器应取得锁");
        assert!(
            second.try_begin(&store).is_none(),
            "第二个调度器不应重复取得刷新锁"
        );
        drop(lease);
        first.success();
        assert!(
            second.try_begin(&store).is_some(),
            "刷新锁释放后其它调度器可以继续"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn due_tracks_full_subscription_list_and_clears_only_when_empty() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-scheduler-list-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::load(None, Some(dir.as_path())).expect("加载设置")));
        let first = crate::subscription::parse_subscription(
            "trojan://pass@a.example.com:443#NodeA",
        )
        .expect("解析订阅A");
        let _second = crate::subscription::parse_subscription(
            "trojan://pass@b.example.com:443#NodeB",
        )
        .expect("解析订阅B");
        {
            let mut guard = lock_store(&store);
            guard
                .set_subscription("https://example.com/a", &first)
                .expect("保存订阅A");
            guard
                .add_subscription("https://example.com/b")
                .expect("添加订阅B");
            guard
                .set_subscription_refresh_hours(6)
                .expect("开启定时刷新");
        }
        let past = (chrono::Local::now() - chrono::Duration::seconds(5))
            .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
            .to_string();
        lock_store(&store)
            .set_subscription_next_refresh_at(Some(past.clone()))
            .expect("设置过期刷新时间");
        let mut scheduler = SubscriptionRefreshScheduler::new();
        assert!(scheduler.due(&store, true), "多订阅应正常触发");
        scheduler.success();
        {
            let mut guard = lock_store(&store);
            guard
                .remove_subscription_entry("https://example.com/a")
                .expect("删除当前订阅");
            assert_eq!(
                guard.settings().subscriptions.len(),
                1,
                "应保留剩余订阅"
            );
            assert!(guard.settings().subscription_url.is_empty());
            assert!(guard.subscription_next_refresh_at().is_some());
            guard
                .set_subscription_next_refresh_at(Some(past))
                .expect("再次设置过期刷新时间");
        }
        assert!(scheduler.due(&store, true), "列表非空即使无当前订阅也应触发");
        scheduler.success();
        {
            let mut guard = lock_store(&store);
            guard
                .remove_subscription_entry("https://example.com/b")
                .expect("删除最后一个订阅");
            assert!(guard.settings().subscriptions.is_empty());
            assert!(guard.subscription_next_refresh_at().is_none());
        }
        assert!(!scheduler.due(&store, true), "订阅列表为空时不应触发");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn delay_scheduler_store(label: &str) -> (PathBuf, Arc<Mutex<Store>>) {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-delay-scheduler-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::load(None, Some(dir.as_path())).expect("加载设置")));
        (dir, store)
    }

    #[test]
    fn delay_scheduler_runs_startup_once_and_starts_period_after_finish() {
        let (dir, store) = delay_scheduler_store("startup");
        let mut scheduler = DelayTestScheduler::new();
        assert_eq!(
            scheduler.due(&store, true, false, 1),
            DelayTestDue::Startup,
            "首次运行应执行启动探测"
        );
        scheduler.mark_started(&store, 1);
        assert_eq!(
            scheduler.due(&store, true, false, 1),
            DelayTestDue::None,
            "启动探测进行中不应再次触发"
        );
        assert!(
            lock_store(&store).delay_next_test_at().is_none(),
            "启动探测未结束时不应写入下一周期"
        );
        scheduler.mark_finished(&store, 1);
        let next = lock_store(&store)
            .delay_next_test_at()
            .expect("启动探测结束后应写入下一周期");
        let deadline = chrono::DateTime::parse_from_rfc3339(&next).expect("有效时间");
        let delay = (deadline.with_timezone(&Utc) - Utc::now()).num_seconds();
        assert!(
            delay >= 50 && delay <= 60,
            "启动探测结束后应重新开始完整周期，实际剩余 {delay} 秒"
        );
        assert_eq!(
            scheduler.due(&store, true, false, 1),
            DelayTestDue::None,
            "启动探测结束后不应立刻触发定时任务"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delay_scheduler_preserves_future_schedule_on_activation() {
        let (dir, store) = delay_scheduler_store("future");
        let future = crate::store::iso_after_secs(120);
        write_delay_schedule(&store, Some(future.clone()));
        let mut scheduler = DelayTestScheduler::new();
        assert_eq!(scheduler.due(&store, true, false, 1), DelayTestDue::None);
        assert_eq!(
            lock_store(&store).delay_next_test_at().as_deref(),
            Some(future.as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delay_scheduler_suppresses_scheduled_while_page_active_and_resumes_smoothly() {
        let (dir, store) = delay_scheduler_store("page");
        let mut scheduler = DelayTestScheduler::new();
        assert_eq!(
            scheduler.due(&store, true, true, 1),
            DelayTestDue::Startup,
            "节点页驻留时仍完成一次启动探测"
        );
        scheduler.mark_started(&store, 1);
        scheduler.mark_finished(&store, 1);
        scheduler.due = Some(tokio::time::Instant::now());
        assert_eq!(
            scheduler.due(&store, true, true, 1),
            DelayTestDue::None,
            "节点页驻留期间到期不应执行定时任务"
        );
        let next = lock_store(&store)
            .delay_next_test_at()
            .expect("页驻留到期应顺延下一周期");
        let deadline = chrono::DateTime::parse_from_rfc3339(&next).expect("有效时间");
        let delay = (deadline.with_timezone(&Utc) - Utc::now()).num_seconds();
        assert!(
            delay >= 50 && delay <= 60,
            "页驻留到期应顺延约一个周期，实际剩余 {delay} 秒"
        );
        scheduler.due = Some(tokio::time::Instant::now());
        assert_eq!(
            scheduler.due(&store, true, false, 1),
            DelayTestDue::None,
            "离开节点页时已到期计划不应立即补跑"
        );
        scheduler.due = Some(tokio::time::Instant::now());
        assert_eq!(
            scheduler.due(&store, true, false, 1),
            DelayTestDue::Scheduled,
            "离开节点页后新周期到期应正常执行定时任务"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
