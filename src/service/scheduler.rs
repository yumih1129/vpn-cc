use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Local, Utc};

use crate::core::MihomoCore;
use crate::error::{AppError, AppResult};
use crate::store::{lock_store, Store};

pub struct SubscriptionRefreshScheduler {
    retry_step: u32,
    expected_next: Option<String>,
    running: bool,
    running_url: Option<String>,
}

impl Default for SubscriptionRefreshScheduler {
    fn default() -> Self {
        Self {
            retry_step: 0,
            expected_next: None,
            running: false,
            running_url: None,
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

impl SubscriptionRefreshScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn due(&mut self, store: &Arc<Mutex<Store>>) -> bool {
        if self.running {
            return false;
        }
        let (hours, current_url, saved_next, current_updated_at) = {
            let guard = lock_store(store);
            let settings = guard.settings();
            let updated_at = settings
                .subscriptions
                .iter()
                .find(|entry| entry.url == settings.subscription_url)
                .and_then(|entry| entry.updated_at.clone());
            (
                settings.subscription_refresh_hours,
                settings.subscription_url.trim().to_string(),
                guard.subscription_next_refresh_at(),
                updated_at,
            )
        };
        if hours == 0 || current_url.is_empty() {
            self.retry_step = 0;
            self.expected_next = None;
            self.running_url = None;
            return false;
        }
        if saved_next != self.expected_next {
            self.retry_step = 0;
            self.expected_next = saved_next.clone();
        }
        let Some(deadline) = saved_next.as_deref().and_then(parse_deadline) else {
            let fallback = current_updated_at
                .as_deref()
                .and_then(parse_deadline)
                .map(|updated| updated + chrono::Duration::hours(i64::from(hours)))
                .unwrap_or_else(|| {
                    Utc::now() + chrono::Duration::hours(i64::from(hours))
                });
            let next = format_deadline(fallback);
            let stored = {
                let mut guard = lock_store(store);
                guard.set_subscription_next_refresh_at(Some(next.clone()))
            };
            if stored.is_ok() {
                self.expected_next = Some(next);
            }
            return false;
        };
        if Utc::now() < deadline {
            return false;
        }
        self.running = true;
        self.running_url = Some(current_url);
        true
    }

    pub fn success(&mut self) {
        self.retry_step = 0;
        self.expected_next = None;
        self.running = false;
        self.running_url = None;
    }

    pub fn failure(
        &mut self,
        store: &Arc<Mutex<Store>>,
        core_running: bool,
    ) -> Result<(), String> {
        self.running = false;
        let failed_url = self.running_url.take();
        if !core_running {
            self.retry_step = 0;
            self.expected_next = None;
            return Ok(());
        }
        let (hours, current_url) = {
            let guard = lock_store(store);
            let settings = guard.settings();
            (
                settings.subscription_refresh_hours,
                settings.subscription_url.trim().to_string(),
            )
        };
        let same_subscription = failed_url
            .as_deref()
            .is_none_or(|url| url == current_url.as_str());
        if hours == 0 || current_url.is_empty() || !same_subscription {
            self.retry_step = 0;
            self.expected_next = None;
            return Ok(());
        }
        let next_stamp = if self.retry_step < 3 {
            let delays = [30i64, 60, 120];
            let delay = delays[self.retry_step as usize];
            self.retry_step += 1;
            crate::store::iso_after_secs(delay)
        } else {
            self.retry_step = 0;
            crate::store::iso_after_secs(i64::from(hours) * 3600)
        };
        let mut guard = lock_store(store);
        guard
            .set_subscription_next_refresh_at(Some(next_stamp.clone()))
            .map_err(|error| error.message)?;
        self.expected_next = Some(next_stamp);
        Ok(())
    }
}

pub struct DelayTestScheduler {
    last_minutes: Option<u32>,
    due: Option<tokio::time::Instant>,
    was_running: bool,
}

impl Default for DelayTestScheduler {
    fn default() -> Self {
        Self {
            last_minutes: None,
            due: None,
            was_running: false,
        }
    }
}

impl DelayTestScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn due(&mut self, running: bool, minutes: u32) -> bool {
        let minutes = minutes.max(1);
        let now = tokio::time::Instant::now();
        if running && !self.was_running {
            self.due = Some(now);
        } else if !running {
            self.due = None;
        } else if self.last_minutes.is_some_and(|last| last != minutes) {
            self.due = Some(now + Duration::from_secs(u64::from(minutes) * 60));
        }
        self.last_minutes = Some(minutes);
        self.was_running = running;
        running && self.due.is_some_and(|at| now >= at)
    }

    pub fn mark_started(&mut self, minutes: u32) {
        let minutes = minutes.max(1);
        self.due = Some(
            tokio::time::Instant::now() + Duration::from_secs(u64::from(minutes) * 60),
        );
    }
}

pub async fn refresh_current_subscription(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
) -> AppResult<()> {
    let (url, previous_config) = {
        let mut guard = lock_store(store);
        if guard.needs_reload() {
            guard.reload()?;
        }
        let url = guard.settings().subscription_url.trim().to_string();
        if url.is_empty() {
            return Err(AppError::conflict("尚未配置当前订阅"));
        }
        (
            url,
            crate::store::subscription_config_fingerprint(guard.settings()),
        )
    };
    let proxy_port = core.is_running().then(|| core.status().mixed_port);
    let result = crate::subscription::fetch_subscription(&url, proxy_port).await?;
    let applied = {
        let mut guard = lock_store(store);
        if guard.needs_reload() {
            guard.reload()?;
        }
        guard.refresh_subscription_if_current(&url, &result)?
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
    if !crate::core::geo::is_ready_for(&runtime_dir, core.core_kind()) {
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
                        &format!(
                            "Geo 数据下载失败：{}；可执行 vpn-cc geo install 重试",
                            error.message
                        ),
                        "warn",
                    );
                    eprintln!(
                        "[vpn-cc] Geo 数据下载失败：{}；可执行 vpn-cc geo install 重试",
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

pub fn can_retry(core: &MihomoCore) -> bool {
    core.is_running() && core.owns_core_process()
}

pub fn spawn_subscription_refresh(
    core: Arc<MihomoCore>,
    store: Arc<Mutex<Store>>,
    scheduler: Arc<Mutex<SubscriptionRefreshScheduler>>,
) {
    tokio::spawn(async move {
        let result = refresh_current_subscription(&core, &store).await;
        let mut state = scheduler.lock().unwrap_or_else(|error| error.into_inner());
        match result {
            Ok(()) => state.success(),
            Err(error) => {
                let message = format!("定时刷新失败：{}", error.message);
                eprintln!("[vpn-cc] {message}");
                if let Err(persist_error) = state.failure(&store, can_retry(&core)) {
                    eprintln!("[vpn-cc] 保存下次刷新时间失败：{persist_error}");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    #[test]
    fn failure_skips_retry_schedule_when_core_stopped() {
        let dir = std::env::temp_dir().join(format!(
            "vpn-cc-scheduler-retry-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store = Arc::new(Mutex::new(Store::in_directory(&dir).expect("加载设置")));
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
        let before = lock_store(&store).subscription_next_refresh_at();
        let mut scheduler = SubscriptionRefreshScheduler::new();
        scheduler
            .failure(&store, false)
            .expect("核心停止不写重试计划");
        assert_eq!(
            lock_store(&store).subscription_next_refresh_at(),
            before
        );
        scheduler.running_url = Some("https://example.com/old".to_string());
        scheduler
            .failure(&store, true)
            .expect("订阅已切换不写重试计划");
        assert_eq!(
            lock_store(&store).subscription_next_refresh_at(),
            before
        );
        scheduler
            .failure(&store, true)
            .expect("核心运行写入重试计划");
        let next = lock_store(&store)
            .subscription_next_refresh_at()
            .expect("应写入重试时间");
        let deadline = chrono::DateTime::parse_from_rfc3339(&next).expect("有效时间");
        let delay = deadline.with_timezone(&Utc) - Utc::now();
        assert!((0..=35).contains(&delay.num_seconds()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
