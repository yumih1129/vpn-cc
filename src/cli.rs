use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::config::{CaptureMode, ProxyMode};
use crate::core::asset::{self, AssetStatus};
use crate::core::{geo, CoreEvent, CoreKind, CoreOptions, CoreState, MihomoCore};
use crate::daemon;
use crate::error::{AppError, AppResult};
use crate::install::MirrorMode;
use crate::paths;
use crate::service::scheduler::{
    self, DelayTestScheduler, SubscriptionRefreshScheduler,
};
use crate::store::{
    lock_store, refresh_period_label, resolve_subscription_index, subscription_refresh_hours_label,
    Store, SubscriptionEntry,
};
use crate::subscription::userinfo::{self, SubscriptionTraffic};
use crate::subscription::{
    fetch_subscription_userinfo_with_policy, fetch_subscription_with_policy,
    SubscriptionFetchPolicy,
};
use crate::ui;

#[derive(Parser, Debug)]
#[command(
    name = "vpn-cc",
    version,
    author,
    about = "多核心本地代理控制台（mihomo / xray / sing-box）",
    after_help = "无子命令时默认后台启动 Web 控制台（等价于 `vpn-cc web`）；使用 `vpn-cc tui` 打开终端界面。"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
    #[arg(long, global = true, help = "指定 Mihomo 核心可执行文件路径")]
    pub core_path: Option<PathBuf>,
    #[arg(long, global = true, help = "自定义数据目录")]
    pub data_dir: Option<PathBuf>,
    #[arg(long, global = true, help = "覆盖监听端口（写入设置文件）")]
    pub port: Option<u16>,
    #[arg(long, global = true, help = "以 JSON 格式输出结果")]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 启动 Web 控制台（默认后台服务，并打开系统默认浏览器）
    Web {
        #[command(subcommand)]
        cmd: Option<WebCommand>,
        /// Web 控制台监听端口
        #[arg(long)]
        web_port: Option<u16>,
        /// 启动后不自动打开浏览器
        #[arg(long)]
        no_open: bool,
    },
    /// 启动 TUI 界面
    Tui,
    /// 启动核心并常驻，Ctrl+C 停止并还原系统代理
    Start {
        /// 后台运行：分离出守护进程后立即返回，关闭终端不退出
        #[arg(long, short = 'd')]
        daemon: bool,
    },
    /// 内部：后台守护进程入口
    #[command(name = "__serve", hide = true)]
    Serve,
    /// 内部：后台 Web 服务入口
    #[command(name = "__web-serve", hide = true)]
    ServeWeb {
        /// Web 控制台监听端口
        #[arg(long)]
        web_port: Option<u16>,
        /// Web 启动来源：icon / cli
        #[arg(long, hide = true)]
        launch_source: Option<String>,
    },
    /// 停止核心并还原系统代理
    Stop,
    /// 查看运行状态总览
    Status,
    /// 查看活动连接
    #[command(visible_alias = "conn")]
    Connections,
    /// 查看或清理运行日志
    Logs {
        #[command(subcommand)]
        cmd: Option<LogsCommand>,
    },
    /// 配置管理
    Config {
        #[command(subcommand)]
        cmd: ConfigCommand,
    },
    /// CDN 镜像管理
    Mirror {
        #[command(subcommand)]
        cmd: MirrorCommand,
    },
    /// 订阅管理
    #[command(visible_alias = "sub")]
    Subscription {
        #[command(subcommand)]
        cmd: SubscriptionCommand,
    },
    /// 节点管理
    Node {
        #[command(subcommand)]
        cmd: NodeCommand,
    },
    /// 分流规则
    Rules {
        #[command(subcommand)]
        cmd: RulesCommand,
    },
    /// 核心管理（mihomo / xray / sing-box）
    Core {
        #[command(subcommand)]
        cmd: CoreCommand,
    },
    /// 存储位置管理
    Storage {
        #[command(subcommand)]
        cmd: StorageCommand,
    },
    /// 命令行入口（把 vpn-cc 注册到系统 PATH）
    #[command(name = "cli")]
    Cli {
        #[command(subcommand)]
        cmd: CliCommand,
    },
    /// Geo 数据（GeoSite.dat / Country.mmdb / geoip.dat）管理
    Geo {
        #[command(subcommand)]
        cmd: GeoCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum WebCommand {
    /// 查看 Web 后台服务状态
    Status,
    /// 停止 Web 后台服务
    Stop,
}

#[derive(Subcommand, Debug)]
pub enum LogsCommand {
    /// 清理当前运行日志内容
    Clear,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// 查看配置摘要（核心、端口、模式、延迟检测与定时刷新、CDN 模式与镜像）
    Show,
    /// 查看或设置代理模式：global / rule
    Mode {
        /// 代理模式；省略时为查看
        value: Option<String>,
    },
    /// 查看或设置流量接管：system-proxy / tun
    Capture {
        /// 流量接管（system-proxy / tun）；省略时为查看
        value: Option<String>,
    },
    /// 查看或设置监听端口：1–65535
    Port {
        /// 监听端口；省略时为查看
        value: Option<u16>,
    },
    /// 查看或设置延迟检测周期：5 / 15 / 30 / 60（分钟）
    #[command(
        name = "delay-test-minutes",
        visible_aliases = ["refresh-minutes", "refresh"]
    )]
    DelayTestMinutes {
        /// 分钟数；省略时为查看
        value: Option<u32>,
    },
    /// 查看或设置定时刷新周期：off / 0 / 6 / 12 / 24（小时） / daily（每天 03:00）
    #[command(
        name = "subscription-refresh-hours",
        visible_alias = "subscription-refresh"
    )]
    SubscriptionRefreshHours {
        /// 周期（off / 0 / 6 / 12 / 24 / daily）；省略时为查看
        value: Option<String>,
    },
    /// 查看或设置 Xray 连接保留时间：1–60（分钟）
    XrayConnMinutes {
        /// 分钟数；省略时为查看
        value: Option<u32>,
    },
    /// 查看或设置节点探测地址（仅支持 http / https）
    HealthCheckUrl {
        /// 探测地址；省略时为查看
        value: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum MirrorCommand {
    /// 列出 CDN 镜像与当前 CDN 模式
    List,
    /// 追加一条 CDN 镜像（支持 https://host/{url} 模板）
    Add {
        /// 镜像地址；支持 https://host/{url} 或 https://host/
        url: String,
    },
    /// 删除一条 CDN 镜像（序号从 1 开始，或地址 / 主机名）
    Remove {
        /// 镜像序号（从 1 开始）或镜像地址 / 主机名
        target: String,
    },
    /// 查看或设置 CDN 模式：mixed / direct / mirror
    Mode {
        /// CDN 模式；省略时为查看
        value: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum SubscriptionCommand {
    /// 列出订阅列表（* 为当前订阅）
    List,
    /// 添加订阅到列表（列表为空时自动设为当前并拉取）
    Add {
        /// 订阅地址
        url: String,
    },
    /// 切换当前订阅并拉取
    Use {
        /// 订阅序号（从 1 开始）、地址或主机名
        target: String,
    },
    /// 删除订阅（删除当前订阅时自动切换到剩余第一条）
    Remove {
        /// 订阅序号（从 1 开始）、地址或主机名
        target: String,
    },
    /// 修改订阅地址（修改当前订阅后重新拉取）
    Edit {
        /// 订阅序号（从 1 开始）、地址或主机名
        target: String,
        /// 新订阅地址
        url: String,
    },
    /// 刷新订阅（省略目标时为当前订阅）
    Refresh {
        /// 订阅序号（从 1 开始）、ID、地址或主机名
        target: Option<String>,
    },
    /// 查看订阅详情与流量信息；--refresh 时先更新流量与到期信息
    Info {
        /// 订阅序号（从 1 开始）、ID、地址或主机名；省略时为当前订阅
        target: Option<String>,
        /// 仅拉取订阅响应头更新流量与到期信息（不修改节点、不重启核心）
        #[arg(long)]
        refresh: bool,
    },
    /// 导入订阅地址（添加到列表并立即切换，兼容旧用法）
    Import {
        /// 订阅地址
        url: String,
    },
    /// 查看当前订阅摘要
    Show,
}

#[derive(Subcommand, Debug)]
pub enum NodeCommand {
    /// 列出节点
    List,
    /// 切换出口节点
    Use {
        /// 节点名称
        name: String,
    },
    /// 节点测速：默认单个节点，`--all` 为全部节点（4 并发）
    Test {
        /// 节点名称；与 --all 不可同时使用
        name: Option<String>,
        /// 测速全部节点
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum RulesCommand {
    /// 查看当前分流规则
    Show,
    /// 写入分流规则（文件路径；省略或 `-` 读标准输入）
    Set {
        /// 规则文件；省略或 `-` 为标准输入
        file: Option<String>,
    },
    /// 重置为默认分流规则
    Reset,
}

#[derive(Subcommand, Debug)]
pub enum CoreCommand {
    /// 下载并安装核心（缺省安装全部，已存在则跳过，--force 强制重装）
    Install {
        /// 核心类型：mihomo / xray / sing-box / all（缺省 all）
        #[arg(value_name = "KIND")]
        kinds: Vec<String>,
        /// 重新下载已就绪的核心
        #[arg(long)]
        force: bool,
    },
    /// 显示解析到的核心可执行文件路径
    Path,
    /// 显示核心版本（未运行时直接探测可执行文件）
    Version,
    /// 切换当前核心类型（mihomo / xray / sing-box，支持核心运行中切换）
    Use {
        /// 核心类型
        kind: String,
    },
    /// 查看或设置核心目录（相对可执行文件目录或绝对路径）
    Dir {
        /// 目录；省略时为查看
        value: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum StorageCommand {
    /// 查看程序目录 / 配置目录 / 核心目录 / 数据目录配置
    Show,
    /// 修改程序目录（bin）并迁移现有文件（支持相对路径和绝对路径）
    Set {
        /// 程序目录；相对路径基于可执行文件目录
        path: String,
    },
    /// 修改目录路径并迁移现有文件
    SetField {
        /// 字段：bin（程序目录） / config（配置目录） / core（核心目录） / data（数据目录）
        field: String,
        /// 相对可执行文件目录的路径或绝对路径
        path: String,
    },
    /// 将旧版 vpn-cc-data 目录迁移到当前目录配置
    Migrate {
        /// 只显示迁移计划，不实际移动
        #[arg(long)]
        dry_run: bool,
    },
    /// 初始化或修复目录结构
    Repair,
    /// 打开可执行文件所在目录
    Open,
}

#[derive(Subcommand, Debug)]
pub enum GeoCommand {
    /// 下载 Geo 数据（缺省全部，已就绪跳过，--force 强制重装）
    Install {
        /// 目标文件：geosite / mmdb / geoip / all（缺省 all）
        #[arg(value_name = "FILE")]
        files: Vec<String>,
        /// 重新下载已就绪的文件
        #[arg(long)]
        force: bool,
    },
    /// 查看 Geo 数据就绪状态与路径
    Status,
}

#[derive(Subcommand, Debug)]
pub enum CliCommand {
    /// 注册命令行入口（Unix 建符号链接，Windows 写入用户 PATH）
    Install,
    /// 取消注册（只移除自己写入的符号链接或 PATH 项）
    Remove,
    /// 查看注册状态
    Show,
}

fn print_json(value: &Value) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => println!("{text}"),
        Err(_) => println!("{{}}"),
    }
}

fn storage_command(cmd: &StorageCommand, json: bool) -> AppResult<()> {
    match cmd {
        StorageCommand::Show => {
            let info = paths::storage_info();
            if json {
                print_json(&json!({
                    "ok": true,
                    "binDir": info.bin_dir,
                    "configDir": info.config_dir,
                    "coreDir": info.core_dir,
                    "dataDir": info.data_dir,
                }));
            } else {
                println!("程序目录：{}", info.bin_dir);
                println!("配置目录：{}", info.config_dir);
                println!("核心目录：{}", info.core_dir);
                println!("数据目录：{}", info.data_dir);
            }
            Ok(())
        }
        StorageCommand::Set { path } => {
            let outcome = crate::storage::set_storage_dir(path)?;
            if json {
                print_json(&json!({
                    "ok": true,
                    "field": outcome.field,
                    "fieldLabel": outcome.field_label,
                    "config": outcome.config,
                    "from": outcome.from,
                    "to": outcome.to,
                    "moved": outcome.moved,
                    "restartRequired": outcome.restart_required,
                }));
            } else {
                if outcome.moved {
                    println!("已迁移{}：{} → {}", outcome.field_label, outcome.from, outcome.to);
                } else {
                    println!("{}未变化：{}", outcome.field_label, outcome.to);
                }
                println!("{}：{}", outcome.field_label, outcome.config);
                if outcome.restart_required {
                    println!("提示：路径已变化，若存在运行中的进程请重启 vpn-cc 后生效");
                }
            }
            Ok(())
        }
        StorageCommand::SetField { field, path } => {
            let parsed = paths::StorageField::parse(field).ok_or_else(|| {
                AppError::bad_request(
                    "字段仅支持：bin（程序目录） / config（配置目录） / core（核心目录） / data（数据目录）",
                )
            })?;
            let outcome = crate::storage::set_storage_field(parsed, path, true)?;
            if json {
                print_json(&json!({
                    "ok": true,
                    "field": outcome.field,
                    "fieldLabel": outcome.field_label,
                    "config": outcome.config,
                    "from": outcome.from,
                    "to": outcome.to,
                    "moved": outcome.moved,
                    "restartRequired": outcome.restart_required,
                }));
            } else {
                if outcome.moved {
                    println!(
                        "已迁移{}：{} → {}",
                        outcome.field_label, outcome.from, outcome.to
                    );
                } else {
                    println!("{}未变化：{}", outcome.field_label, outcome.to);
                }
                println!("{}：{}", outcome.field_label, outcome.config);
                if outcome.restart_required {
                    println!("提示：路径已变化，若存在运行中的进程请重启 vpn-cc 后生效");
                }
            }
            Ok(())
        }
        StorageCommand::Migrate { dry_run } => {
            let report = crate::storage::migrate_legacy(*dry_run)?;
            if json {
                print_json(&json!({
                    "ok": true,
                    "dryRun": report.dry_run,
                    "moved": &report.moved,
                    "skipped": &report.skipped,
                    "conflicts": &report.conflicts,
                }));
            } else {
                if report.dry_run {
                    println!("迁移计划（未执行）：");
                }
                if report.moved.is_empty() {
                    println!("没有需要迁移的旧目录");
                } else {
                    for item in &report.moved {
                        println!("{}：{}", if report.dry_run { "将移动" } else { "已移动" }, item);
                    }
                }
                if !report.conflicts.is_empty() {
                    println!("存在冲突（已保留原文件）：{}", report.conflicts.join("、"));
                }
            }
            if report.conflicts.is_empty() {
                Ok(())
            } else {
                Err(AppError::conflict(format!(
                    "部分旧目录存在冲突：{}",
                    report.conflicts.join("、")
                )))
            }
        }
        StorageCommand::Repair => {
            let report = crate::storage::repair_layout()?;
            if json {
                print_json(&json!({
                    "ok": true,
                    "initialized": report.initialized,
                    "root": report.root.display().to_string(),
                    "dataDir": report.data_dir.display().to_string(),
                }));
            } else {
                if report.initialized {
                    println!("目录结构已初始化：{}", report.root.display());
                } else {
                    println!("目录结构已就绪：{}", report.root.display());
                }
                println!("数据目录：{}", report.data_dir.display());
            }
            Ok(())
        }
        StorageCommand::Open => {
            let dir = paths::layout_root();
            crate::storage::open_storage_dir()?;
            if json {
                print_json(&json!({ "ok": true, "storageDir": dir.display().to_string() }));
            } else {
                println!("已打开可执行文件所在目录：{}", dir.display());
            }
            Ok(())
        }
    }
}

fn geo_files(values: &[String]) -> AppResult<Vec<&'static str>> {
    if values.is_empty() {
        return Ok(geo::FILES.to_vec());
    }
    let mut files: Vec<&'static str> = Vec::new();
    for value in values {
        let label = value.trim().to_ascii_lowercase();
        let selected: &[&'static str] = match label.as_str() {
            "all" => &geo::FILES,
            "geosite" | "geosite.dat" => &[geo::GEOSITE_FILE],
            "mmdb" | "country" | "country.mmdb" => &[geo::MMDB_FILE],
            "geoip" | "geoip.dat" => &[geo::GEOIP_FILE],
            _ => {
                return Err(AppError::conflict(
                    "Geo 文件仅支持：geosite / mmdb / geoip / all",
                ))
            }
        };
        for file in selected {
            if !files.contains(file) {
                files.push(file);
            }
        }
    }
    Ok(files)
}



async fn ensure_geo_after_start(
    core: &Arc<MihomoCore>,
    _store: &Arc<Mutex<Store>>,
) -> AppResult<()> {
    let runtime_dir = paths::runtime_dir();
    if geo::is_ready_for(&runtime_dir, core.core_kind()) {
        return Ok(());
    }
    println!("[geo] Geo 数据不可用，开始下载…");
    geo::ensure_downloaded(&runtime_dir, core.clone())
        .await
        .map_err(|error| {
            AppError::bad_gateway(format!(
                "Geo 数据下载失败：{}；可执行 vpn-cc geo install 重试",
                error.message
            ))
        })?;
    let rule = core.status().proxy_mode == ProxyMode::Rule;
    if rule && core.status().state == CoreState::Running {
        core.restart().await.map_err(|error| {
            AppError::bad_gateway(format!(
                "Geo 数据已就绪，但重启核心失败：{}；请重启核心使 GEOSITE / GEOIP 规则生效",
                error.message
            ))
        })?;
        println!("[geo] Geo 数据已就绪，核心已重启，GEOSITE / GEOIP 规则生效");
    } else {
        println!("[geo] Geo 数据已就绪");
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum CliSubscriptionAction {
    Import,
    Switch,
    Refresh,
    Edit,
}

impl CliSubscriptionAction {
    fn code(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Switch => "switch",
            Self::Refresh => "refresh",
            Self::Edit => "edit",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Import => "订阅已导入",
            Self::Switch => "订阅已切换",
            Self::Refresh => "订阅已刷新",
            Self::Edit => "订阅已更新",
        }
    }

    fn is_refresh(self) -> bool {
        matches!(self, Self::Refresh)
    }
}

async fn restart_after_subscription(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
) -> (Option<String>, Option<String>) {
    let restart_error = core.restart().await.err();
    let geo_error = match ensure_geo_after_start(core, store).await {
        Ok(()) => None,
        Err(error) => {
            let warning = error.message;
            eprintln!("[geo] {warning}");
            Some(warning)
        }
    };
    let restart_warning =
        restart_error.map(|error| format!("订阅已保存，但重启核心失败：{}", error.message));
    (restart_warning, geo_error)
}

async fn finish_subscription_apply(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
    previous_config: &Value,
) -> (bool, Option<String>, Option<String>) {
    let config_unchanged = {
        let guard = lock_store(store);
        *previous_config == crate::store::subscription_config_fingerprint(guard.settings())
    };
    let (restart_warning, geo_error) = if config_unchanged {
        let geo_error = match ensure_geo_after_start(core, store).await {
            Ok(()) => None,
            Err(error) => {
                let warning = error.message;
                eprintln!("[geo] {warning}");
                Some(warning)
            }
        };
        (None, geo_error)
    } else {
        restart_after_subscription(core, store).await
    };
    (config_unchanged, restart_warning, geo_error)
}

async fn save_cli_subscription(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
    url: &str,
    json: bool,
    action: CliSubscriptionAction,
    replacing: Option<&str>,
) -> AppResult<()> {
    let previous_config = {
        let guard = lock_store(store);
        crate::store::subscription_config_fingerprint(guard.settings())
    };
    let policy = SubscriptionFetchPolicy::for_core(core, store);
    let result = fetch_subscription_with_policy(url, &policy).await?;
    let applied = {
        let mut guard = lock_store(store);
        match replacing {
            Some(old) => {
                guard.replace_subscription(old, url, &result)?;
                true
            }
            None if action.is_refresh() => {
                guard.refresh_subscription_if_current(url, &result)?
            }
            None => {
                guard.set_subscription(url, &result)?;
                true
            }
        }
    };
    if !applied {
        let message = "当前订阅已变更，已取消本次刷新".to_string();
        if json {
            print_json(&json!({
                "ok": true,
                "saved": false,
                "cancelled": true,
                "url": url,
                "message": message,
            }));
        } else {
            println!("{message}：{url}");
        }
        return Ok(());
    }
    let (config_unchanged, restart_warning, geo_error) =
        finish_subscription_apply(core, store, &previous_config).await;
    let mut warnings: Vec<String> = restart_warning.iter().cloned().collect();
    warnings.extend(geo_error.iter().cloned());
    let failed = !warnings.is_empty();
    if action.is_refresh() && restart_warning.is_none() {
        scheduler::record_subscription_refresh_completed(store);
    }
    let (next_refresh_at, last_completed_at) = {
        let guard = lock_store(store);
        (
            guard.subscription_next_refresh_at(),
            guard.subscription_last_completed_at(),
        )
    };
    if json {
        print_json(&json!({
            "ok": !failed,
            "saved": true,
            "action": action.code(),
            "refreshed": action.is_refresh(),
            "url": url,
            "imported": result.proxies.len(),
            "skipped": result.skipped.len(),
            "sourceType": result.source_type,
            "configUnchanged": config_unchanged,
            "restartFailed": restart_warning.is_some(),
            "warning": warnings.first(),
            "warnings": warnings,
            "nextRefreshAt": next_refresh_at,
            "lastCompletedAt": last_completed_at,
            "subscriptions": subscription_entries_json(store),
        }));
    } else {
        if action.is_refresh() {
            println!(
                "订阅刷新完成：{} 个节点，跳过 {} 个",
                result.proxies.len(),
                result.skipped.len()
            );
        } else if matches!(action, CliSubscriptionAction::Import) {
            println!(
                "订阅已导入：新增 {} 个节点，跳过 {} 个（来源：{}）",
                result.proxies.len(),
                result.skipped.len(),
                result.source_type
            );
        } else {
            println!(
                "{}：{} 个节点，跳过 {} 个（来源：{}）",
                action.title(),
                result.proxies.len(),
                result.skipped.len(),
                result.source_type
            );
        }
        if config_unchanged {
            println!("配置未变化，无需重启核心");
        }
        for warning in &warnings {
            println!("警告：{warning}");
        }
    }
    if let Some(error) = subscription_failure(&warnings) {
        return Err(error);
    }
    Ok(())
}

fn format_cli_updated_at(value: Option<&str>) -> String {
    let Some(raw) = value else {
        return "—".to_string();
    };
    let text: String = raw.replace('T', " ").chars().take(16).collect();
    if text.trim().is_empty() {
        "—".to_string()
    } else {
        text
    }
}

fn format_cli_schedule_at(value: Option<&str>) -> String {
    let Some(raw) = value else {
        return "—".to_string();
    };
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .map(|value| {
            value
                .with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| raw.to_string())
}

fn resolve_subscription_url(
    store: &Arc<Mutex<Store>>,
    target: &str,
) -> AppResult<(String, bool)> {
    let guard = lock_store(store);
    let settings = guard.settings();
    let Some(index) = resolve_subscription_index(&settings.subscriptions, target) else {
        return Err(AppError::conflict(format!(
            "未找到订阅：{}；可执行 vpn-cc subscription list 查看序号",
            target.trim()
        )));
    };
    let url = settings.subscriptions[index].url.clone();
    let is_current = settings.subscription_url == url;
    Ok((url, is_current))
}

fn subscription_traffic_json(traffic: Option<&SubscriptionTraffic>) -> Value {
    let Some(traffic) = traffic else {
        return Value::Null;
    };
    json!({
        "upload": traffic.upload,
        "download": traffic.download,
        "used": traffic.used_bytes(),
        "total": traffic.total,
        "totalUnlimited": traffic.is_unlimited(),
        "remaining": traffic.remaining_bytes(),
        "usagePercent": traffic.usage_percent(),
        "expire": traffic.expire,
        "expireAt": traffic.expire_at_iso(),
        "expired": traffic.is_expired(),
        "daysLeft": traffic.days_left(),
        "fetchedAt": traffic.fetched_at.as_deref(),
    })
}

fn subscription_entry_json(entry: &SubscriptionEntry, current_url: &str) -> Value {
    json!({
        "id": entry.id,
        "url": entry.url,
        "updatedAt": entry.updated_at,
        "current": entry.url == current_url,
        "traffic": subscription_traffic_json(entry.traffic.as_ref()),
        "nodeCount": entry.proxies.len(),
    })
}

fn subscription_entries_json(store: &Arc<Mutex<Store>>) -> Vec<Value> {
    let guard = lock_store(store);
    let settings = guard.settings();
    settings
        .subscriptions
        .iter()
        .map(|entry| subscription_entry_json(entry, &settings.subscription_url))
        .collect()
}

fn subscription_failure(warnings: &[String]) -> Option<AppError> {
    warnings
        .first()
        .map(|warning| AppError::internal(warning.clone()))
}

fn stop_report(core: &MihomoCore, daemon_hosted: bool) -> (String, bool, Option<String>) {
    let status = core.status();
    stopped_report(
        &status.last_error,
        status.system_proxy.enabled,
        daemon_hosted,
    )
}

fn stopped_report(
    last_error: &str,
    proxy_enabled: bool,
    daemon_hosted: bool,
) -> (String, bool, Option<String>) {
    let proxy_failed = proxy_enabled
        || last_error.contains("系统代理还原失败")
        || last_error.contains("系统代理未能确认已还原");
    let warning = proxy_failed.then(|| {
        if last_error.is_empty() {
            "系统代理未能确认已还原，请手动检查系统代理设置".to_string()
        } else {
            last_error.to_string()
        }
    });
    let message = if let Some(warning) = &warning {
        format!("核心已停止，但系统代理还原失败：{warning}")
    } else if daemon_hosted {
        "后台服务已停止，系统代理已还原为原设置".to_string()
    } else {
        "核心已停止，系统代理已还原为原设置".to_string()
    };
    (message, !proxy_failed, warning)
}

pub(crate) fn requeue_control_request_if_empty(path: &std::path::Path, owner: u32) {
    let _ = daemon::write_request_if_absent(path, owner);
}

pub(crate) async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let terminate = signal(SignalKind::terminate());
        let hangup = signal(SignalKind::hangup());
        let interrupt = signal(SignalKind::interrupt());
        if let (Ok(mut terminate), Ok(mut hangup), Ok(mut interrupt)) =
            (terminate, hangup, interrupt)
        {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = hangup.recv() => {}
                _ = interrupt.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn reload_cli_store_from_disk(store: &Arc<Mutex<Store>>, prefix: &str) {
    let result = {
        let mut guard = lock_store(store);
        guard.reload_if_changed()
    };
    match result {
        Ok((true, Some(warning))) => eprintln!("{prefix} {warning}"),
        Ok(_) => {}
        Err(error) => eprintln!("{prefix} 重新读取设置失败：{}", error.message),
    }
}

async fn wait_foreground(core: &Arc<MihomoCore>, store: &Arc<Mutex<Store>>) -> AppResult<()> {
    let owner = std::process::id();
    let stop = shutdown_signal();
    tokio::pin!(stop);
    let geo = ensure_geo_after_start(core, store);
    tokio::pin!(geo);
    let mut geo_pending = true;
    let mut reload: Pin<Box<dyn Future<Output = AppResult<()>>>> = Box::pin(async { Ok(()) });
    let mut reload_pending = false;
    let mut reload_is_switch = false;
    let subscription_scheduler = Arc::new(Mutex::new(SubscriptionRefreshScheduler::new()));
    let mut delay_scheduler = DelayTestScheduler::new();
    let mut last_store_sync = tokio::time::Instant::now();
    loop {
        tokio::select! {
            _ = &mut stop => {
                if reload_pending {
                    let _ = reload.as_mut().await;
                }
                return Ok(());
            }
            result = &mut geo, if geo_pending => {
                geo_pending = false;
                if let Err(error) = result {
                    eprintln!("[geo] {}", error.message);
                }
            }
            result = &mut reload, if reload_pending => {
                reload_pending = false;
                let is_switch = reload_is_switch;
                reload_is_switch = false;
                if let Err(error) = result {
                    eprintln!("[core] 重载失败：{}", error.message);
                    if error.code == 409 && !is_switch {
                        requeue_control_request_if_empty(&paths::reload_request_path(), owner);
                    }
                }
            }
            _ = tokio::time::sleep(daemon::CONTROL_POLL) => {
                if daemon::take_request(&paths::stop_request_path(), owner).is_some() {
                    if reload_pending {
                        let _ = reload.as_mut().await;
                    }
                    return Ok(());
                }
                if !reload_pending {
                    if daemon::take_request(&paths::reload_request_path(), owner).is_some() {
                        reload_is_switch = false;
                        let reload_core = core.clone();
                        let reload_store = store.clone();
                        reload = Box::pin(async move {
                            crate::service::reload_and_restart(&reload_core, &reload_store).await
                        });
                        reload_pending = true;
                    } else if let Some(request) = daemon::take_switch_request(owner) {
                        reload_is_switch = true;
                        let switch_core = core.clone();
                        let switch_store = store.clone();
                        reload = Box::pin(async move {
                            crate::service::handle_switch_request(
                                &switch_core,
                                &switch_store,
                                &request,
                            )
                            .await
                        });
                        reload_pending = true;
                    }
                }
                if last_store_sync.elapsed() >= std::time::Duration::from_secs(1) {
                    last_store_sync = tokio::time::Instant::now();
                    reload_cli_store_from_disk(store, "[vpn-cc]");
                }
                let active = !reload_pending && core.is_running() && core.owns_core_process();
                let minutes = {
                    let guard = lock_store(store);
                    guard.settings().refresh_minutes.max(1)
                };
                if delay_scheduler.due(store, active, minutes) {
                    delay_scheduler.mark_started(store, minutes);
                    let core = core.clone();
                    let interval_secs = i64::from(minutes) * 60;
                    tokio::spawn(async move {
                        let _ = core
                            .test_due_all_triggered(interval_secs, "schedule")
                            .await;
                        let _ = core.list_nodes().await;
                    });
                }
                let due = {
                    let mut state = subscription_scheduler
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    state.due(store, active)
                };
                if due {
                    let _ = scheduler::spawn_subscription_refresh(
                        core.clone(),
                        store.clone(),
                        subscription_scheduler.clone(),
                    );
                }
            }
        }
    }
}

async fn serve_daemon(core: Arc<MihomoCore>, store: Arc<Mutex<Store>>) -> AppResult<()> {
    let lock = daemon::DaemonLock::acquire(&paths::daemon_lock_path())?;
    let owner = std::process::id();
    let info_path = paths::daemon_path();
    let base = daemon::DaemonInfo {
        pid: owner,
        started_at: crate::store::now_iso(),
        core_pid: None,
        log_path: paths::daemon_log_path().display().to_string(),
        process_start: crate::daemon::process_start_key(owner),
    };
    daemon::write_info(&info_path, &base)?;
    let outcome = async {
        core.set_host_mode(crate::core::HOST_MODE_DAEMON);
        let install_guard = acquire_core_install_guard(core.core_kind(), "启动核心")?;
        core.start().await?;
        drop(install_guard);
        let started = daemon::DaemonInfo {
            core_pid: core.status().pid,
            ..base.clone()
        };
        if let Err(error) = daemon::write_info(&info_path, &started) {
            if let Err(stop_error) = core.stop().await {
                let cleanup = match core.shutdown().await {
                    Ok(()) => "已重试清理".to_string(),
                    Err(shutdown_error) => format!("重试清理失败：{}", shutdown_error.message),
                };
                return Err(AppError::internal(format!(
                    "写入守护进程信息失败：{}；核心停止失败：{}；{}",
                    error.message, stop_error.message, cleanup
                )));
            }
            return Err(AppError::internal(format!(
                "写入守护进程信息失败：{}；核心已停止并还原系统代理",
                error.message
            )));
        }
        serve_control(core.clone(), store.clone(), owner).await;
        reload_cli_store_from_disk(&store, "[daemon]");
        core.stop().await
    }
    .await;
    paths::reclaim_helper_ownership(&paths::layout_root());
    daemon::clear_info(&info_path, owner);
    drop(lock);
    outcome
}

async fn serve_control(core: Arc<MihomoCore>, store: Arc<Mutex<Store>>, owner: u32) {
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let geo = ensure_geo_after_start(&core, &store);
    tokio::pin!(geo);
    let mut geo_pending = true;
    let mut core_events = core.subscribe();
    let mut last_core_pid = core.status().pid;
    let mut reload: Pin<Box<dyn Future<Output = AppResult<()>>>> = Box::pin(async { Ok(()) });
    let mut reload_pending = false;
    let mut reload_is_switch = false;
    let subscription_scheduler = Arc::new(Mutex::new(SubscriptionRefreshScheduler::new()));
    let mut delay_scheduler = DelayTestScheduler::new();
    let mut last_store_sync = tokio::time::Instant::now();
    daemon::sync_core_pid(&paths::daemon_path(), core.status().pid);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                if reload_pending {
                    let _ = reload.as_mut().await;
                }
                return;
            }
            event = core_events.recv() => {
                match event {
                    Ok(CoreEvent::Status(status)) => {
                        if status.pid != last_core_pid {
                            last_core_pid = status.pid;
                            daemon::sync_core_pid(&paths::daemon_path(), core.status().pid);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if core.status().pid != last_core_pid {
                            last_core_pid = core.status().pid;
                            daemon::sync_core_pid(&paths::daemon_path(), core.status().pid);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {}
                    Ok(_) => {}
                }
            }
            result = &mut geo, if geo_pending => {
                geo_pending = false;
                match result {
                    Ok(()) => {
                        let _ = daemon::sync_core_pid(&paths::daemon_path(), core.status().pid);
                    }
                    Err(error) => eprintln!("[daemon] Geo 数据准备失败：{}", error.message),
                }
            }
            result = &mut reload, if reload_pending => {
                reload_pending = false;
                let is_switch = reload_is_switch;
                reload_is_switch = false;
                match result {
                    Ok(()) => {
                        let _ = daemon::sync_core_pid(&paths::daemon_path(), core.status().pid);
                    }
                    Err(error) => {
                        eprintln!("[daemon] 重载失败：{}", error.message);
                        if error.code == 409 && !is_switch {
                            requeue_control_request_if_empty(&paths::reload_request_path(), owner);
                        }
                    }
                }
            }
            _ = tokio::time::sleep(daemon::CONTROL_POLL) => {
                if let Some(request) = daemon::take_request(&paths::tun_restore_request_path(), owner) {
                    let result = if core.is_running() || core.has_live_core_process() {
                        match core.stop().await {
                            Ok(()) => core.cleanup_tun_for_exit_strict().await,
                            Err(error) => {
                                if core.has_live_core_process() {
                                    Err(error)
                                } else {
                                    core.cleanup_tun_for_exit_strict().await
                                }
                            }
                        }
                    } else {
                        core.cleanup_tun_for_exit_strict().await
                    };
                    let body = match &result {
                        Ok(()) => serde_json::json!({
                            "ownerPid": request.owner_pid,
                            "ownerProcessStart": request.owner_process_start,
                            "token": request.token,
                            "ok": true,
                            "message": "隧道网络配置已还原",
                        }),
                        Err(error) => serde_json::json!({
                            "ownerPid": request.owner_pid,
                            "ownerProcessStart": request.owner_process_start,
                            "token": request.token,
                            "ok": false,
                            "message": error.message,
                        }),
                    };
                    if let Err(error) = crate::store::atomic_write_json(&paths::tun_restore_result_path(), &body) {
                        eprintln!("[daemon] 写入隧道网络配置还原结果失败：{}", error.message);
                    }
                }
                if daemon::take_request(&paths::stop_request_path(), owner).is_some() {
                    if reload_pending {
                        let _ = reload.as_mut().await;
                    }
                    return;
                }
                if !reload_pending {
                    if daemon::take_request(&paths::reload_request_path(), owner).is_some() {
                        reload_is_switch = false;
                        let reload_core = core.clone();
                        let reload_store = store.clone();
                        reload = Box::pin(async move {
                            crate::service::reload_and_restart(&reload_core, &reload_store).await
                        });
                        reload_pending = true;
                    } else if let Some(request) = daemon::take_switch_request(owner) {
                        reload_is_switch = true;
                        let switch_core = core.clone();
                        let switch_store = store.clone();
                        reload = Box::pin(async move {
                            crate::service::handle_switch_request(
                                &switch_core,
                                &switch_store,
                                &request,
                            )
                            .await
                        });
                        reload_pending = true;
                    }
                }
                if last_store_sync.elapsed() >= std::time::Duration::from_secs(1) {
                    last_store_sync = tokio::time::Instant::now();
                    reload_cli_store_from_disk(&store, "[daemon]");
                }
                let active = !reload_pending && core.is_running() && core.owns_core_process();
                let minutes = {
                    let guard = lock_store(&store);
                    guard.settings().refresh_minutes.max(1)
                };
                if delay_scheduler.due(&store, active, minutes) {
                    delay_scheduler.mark_started(&store, minutes);
                    let core = core.clone();
                    let interval_secs = i64::from(minutes) * 60;
                    tokio::spawn(async move {
                        let _ = core
                            .test_due_all_triggered(interval_secs, "schedule")
                            .await;
                        let _ = core.list_nodes().await;
                    });
                }
                let due = {
                    let mut state = subscription_scheduler
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    state.due(&store, active)
                };
                if due {
                    let _ = scheduler::spawn_subscription_refresh(
                        core.clone(),
                        store.clone(),
                        subscription_scheduler.clone(),
                    );
                }
            }
        }
    }
}

fn report_web_start(
    info: crate::web::launch::WebInfo,
    already_running: bool,
    no_open: bool,
    opened: bool,
    json: bool,
) -> AppResult<()> {
    let open_url = info.open_url();
    if json {
        print_json(&json!({
            "ok": true,
            "alreadyRunning": already_running,
            "pid": info.pid,
            "port": info.port,
            "url": open_url,
            "logPath": info.log_path,
            "browserOpened": opened,
        }));
        return Ok(());
    }
    if already_running {
        println!("Web 控制台已在后台运行（PID {}）", info.pid);
    } else {
        println!("Web 控制台已在后台启动（PID {}）", info.pid);
    }
    println!("访问地址：{open_url}");
    println!("日志文件：{}", info.log_path);
    if no_open {
        println!("已禁用自动打开浏览器，请手动访问上述地址");
    } else if opened {
        println!("已尝试打开系统默认浏览器");
    } else {
        println!("未能自动打开浏览器，请手动访问上述地址");
    }
    println!("停止服务：vpn-cc web stop");
    Ok(())
}

fn command_web_port(command: &Option<Command>) -> Option<u16> {
    match command {
        Some(Command::Web {
            cmd: None,
            web_port,
            ..
        })
        | Some(Command::ServeWeb { web_port, .. }) => {
            Some(web_port.unwrap_or_else(paths::default_web_port))
        }
        None => Some(paths::default_web_port()),
        _ => Some(
            crate::web::launch::live_info()
                .map(|info| info.port)
                .unwrap_or_else(paths::default_web_port),
        ),
    }
}

fn validate_web_port(store: &Arc<Mutex<Store>>, port: u16) -> AppResult<()> {
    crate::config::validate_port(port as u32, "Web 端口")?;
    let mixed_port = {
        let guard = lock_store(store);
        guard.settings().mixed_port
    };
    if port == mixed_port {
        return Err(AppError::conflict(format!(
            "Web 端口 {port} 与代理监听端口相同，请使用 --web-port 指定其他端口"
        )));
    }
    if port == paths::default_controller_port() {
        return Err(AppError::conflict(format!(
            "Web 端口 {port} 与核心控制端口相同，请使用 --web-port 指定其他端口"
        )));
    }
    Ok(())
}

async fn start_web_command(
    store: &Arc<Mutex<Store>>,
    web_port: Option<u16>,
    no_open: bool,
    core_path: &Option<PathBuf>,
    data_dir: &Option<PathBuf>,
    json: bool,
    launch_source: &str,
) -> AppResult<()> {
    if let Some(error) = crate::web::launch::permission_conflict() {
        return Err(error);
    }
    if let Some(info) = crate::web::launch::live_info() {
        if web_port.is_some_and(|requested| requested != info.port) {
            return Err(AppError::conflict(format!(
                "已有 Web 服务运行在端口 {}（请求端口 {}）；继续使用现有端口，或先执行 vpn-cc web stop",
                info.port,
                web_port.unwrap_or(info.port)
            )));
        }
        let open_url = info.open_url();
        let opened = if no_open {
            false
        } else {
            crate::web::launch::open_browser(&open_url).await
        };
        return report_web_start(info, true, no_open, opened, json);
    }
    let port = web_port.unwrap_or_else(paths::default_web_port);
    validate_web_port(store, port)?;
    let mut base_args: Vec<String> = Vec::new();
    if let Some(path) = core_path {
        base_args.push("--core-path".to_string());
        base_args.push(absolute_child_path(path).display().to_string());
    }
    if let Some(dir) = data_dir {
        base_args.push("--data-dir".to_string());
        base_args.push(absolute_child_path(dir).display().to_string());
    }
    let log_path = paths::web_log_path();
    let outcome =
        crate::web::launch::launch(port, &base_args, &log_path, launch_source).await?;
    let opened = if no_open {
        false
    } else {
        crate::web::launch::open_browser(&outcome.info.open_url()).await
    };
    report_web_start(outcome.info, outcome.already_running, no_open, opened, json)
}

fn web_status(json: bool) -> AppResult<()> {
    if let Some(error) = crate::web::launch::permission_conflict() {
        return Err(error);
    }
    match crate::web::launch::live_info() {
        Some(info) => {
            let url = info.open_url();
            if json {
                print_json(&json!({
                    "running": true,
                    "pid": info.pid,
                    "port": info.port,
                    "url": url,
                    "logPath": info.log_path,
                    "startedAt": info.started_at,
                }));
            } else {
                println!("Web 服务运行中（PID {}）", info.pid);
                println!("访问地址：{url}");
                println!("监听端口：{}", info.port);
                println!("日志文件：{}", info.log_path);
                println!("停止服务：vpn-cc web stop");
            }
        }
        None => {
            if json {
                print_json(&json!({ "running": false }));
            } else {
                println!("Web 服务未运行");
            }
        }
    }
    Ok(())
}

async fn web_stop(json: bool) -> AppResult<()> {
    match crate::web::launch::stop().await? {
        Some(pid) => {
            if json {
                print_json(&json!({ "ok": true, "stopped": true, "pid": pid }));
            } else {
                println!("Web 服务已停止（PID {pid}）");
            }
        }
        None => {
            if json {
                print_json(&json!({ "ok": true, "stopped": false }));
            } else {
                println!("Web 服务未运行");
            }
        }
    }
    Ok(())
}

async fn start_background(
    core: &Arc<MihomoCore>,
    _store: &Arc<Mutex<Store>>,
    core_path: &Option<PathBuf>,
    json: bool,
) -> AppResult<()> {
    if let Some(info) = daemon::live_info(&paths::daemon_path()) {
        if json {
            print_json(&json!({
                "ok": true,
                "alreadyRunning": true,
                "runMode": "daemon",
                "hostPid": info.pid,
                "corePid": info.core_pid,
                "logPath": info.log_path,
            }));
        } else {
            println!(
                "后台守护进程已运行（守护进程 PID {}，核心 PID {}）",
                info.pid,
                info.core_pid
                    .map(|pid| pid.to_string())
                    .unwrap_or_else(|| "—".to_string())
            );
            println!("日志文件：{}", info.log_path);
        }
        return Ok(());
    }
    if core.is_running() {
        let status = core.status();
        if json {
            print_json(&json!({
                "ok": true,
                "alreadyRunning": true,
                "runMode": "foreground",
                "corePid": status.pid,
            }));
        } else {
            println!(
                "核心已在其他 vpn-cc 进程中运行（PID {}）；如需后台运行，请先执行 vpn-cc stop",
                status
                    .pid
                    .map(|pid| pid.to_string())
                    .unwrap_or_else(|| "—".to_string())
            );
        }
        return Ok(());
    }
    let extra_args = daemon_extra_args(core_path);
    let log_path = paths::daemon_log_path();
    let log_offset = std::fs::metadata(&log_path)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let child = daemon::spawn_detached(&extra_args, &log_path)?;
    let child_identity = daemon::process_start_key(child);
    let ready = daemon::wait_ready(&paths::daemon_path(), child, daemon::START_TIMEOUT).await;
    let port = core.status().mixed_port;
    let address = format!("127.0.0.1:{port}");
    match ready {
        Some(info) => {
            if json {
                print_json(&json!({
                    "ok": true,
                    "runMode": "daemon",
                    "hostPid": info.pid,
                    "corePid": info.core_pid,
                    "proxyAddress": address,
                    "logPath": info.log_path,
                }));
            } else {
                println!(
                    "后台启动完成（守护进程 PID {}，核心 PID {}）",
                    info.pid,
                    info.core_pid
                        .map(|pid| pid.to_string())
                        .unwrap_or_else(|| "—".to_string())
                );
                println!("本地代理地址：{address}");
                println!("日志文件：{}", info.log_path);
                println!("停止命令：vpn-cc stop");
            }
            Ok(())
        }
        None => {
            let exited_early = !crate::system_proxy::process_is_running(child);
            let mut stopped = exited_early;
            if !stopped {
                if let Some(expected) = child_identity.as_deref() {
                    if daemon::process_start_key(child).as_deref() == Some(expected) {
                        crate::system_proxy::terminate_process_tree_if_matches(
                            child,
                            Some(expected),
                        );
                        stopped = daemon::wait_exit(child, std::time::Duration::from_secs(2)).await;
                    }
                }
            }
            if stopped {
                if let Some(info) = daemon::read_info(&paths::daemon_path()) {
                    let identity_ok = child_identity.as_deref().is_none_or(|expected| {
                        info.process_start.as_deref().is_none_or(str::is_empty)
                            || info.process_start.as_deref() == Some(expected)
                    });
                    if info.pid == child && identity_ok {
                        daemon::clear_info(&paths::daemon_path(), child);
                    }
                }
            }
            let log_error = daemon_log_error_since(&log_path, log_offset)
                .map(|detail| format!("：{detail}"))
                .unwrap_or_default();
            if !stopped {
                return Err(AppError::internal(format!(
                    "后台守护进程在 {} 秒内未就绪且未能确认停止（PID {child}）{log_error}，请查看日志：{}",
                    daemon::START_TIMEOUT.as_secs(),
                    log_path.display()
                )));
            }
            if exited_early {
                return Err(AppError::internal(format!(
                    "后台守护进程启动失败{log_error}，请查看日志：{}",
                    log_path.display()
                )));
            }
            Err(AppError::internal(format!(
                "后台守护进程在 {} 秒内未就绪{log_error}，请查看日志：{}",
                daemon::START_TIMEOUT.as_secs(),
                log_path.display()
            )))
        }
    }
}

fn daemon_log_error_since(log_path: &std::path::Path, offset: u64) -> Option<String> {
    let bytes = std::fs::read(log_path).ok()?;
    let start = usize::try_from(offset)
        .ok()
        .filter(|offset| *offset <= bytes.len())
        .unwrap_or(0);
    let text = String::from_utf8_lossy(&bytes[start..]);
    text.lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.strip_prefix("错误：").unwrap_or(line).to_string())
}

fn absolute_child_path(path: &std::path::Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::fs::canonicalize(path).unwrap_or_else(|_| {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    })
}

fn daemon_extra_args(core_path: &Option<PathBuf>) -> Vec<String> {
    let mut extra_args: Vec<String> = Vec::new();
    if let Some(path) = core_path {
        extra_args.push("--core-path".to_string());
        extra_args.push(absolute_child_path(path).display().to_string());
    }
    extra_args
}

fn command_install_lock(
    parent_held: bool,
    kind: CoreKind,
) -> AppResult<crate::install::InstallLock> {
    if parent_held {
        crate::install::adopt_core_install_lock_from_parent(kind)
    } else {
        crate::install::acquire_core_install_lock(kind)
    }
}

fn acquire_core_install_guard(
    kind: CoreKind,
    action: &str,
) -> AppResult<crate::install::InstallLock> {
    crate::install::acquire_core_install_lock(kind)
        .map_err(|error| core_install_lock_error(action, error))
}

fn acquire_all_core_install_guard(action: &str) -> AppResult<crate::install::CoreInstallLocks> {
    crate::install::acquire_all_core_install_locks()
        .map_err(|error| core_install_lock_error(action, error))
}

fn core_install_lock_error(action: &str, error: AppError) -> AppError {
    if error.code == 409 {
        core_install_busy_error(action)
    } else {
        error
    }
}

fn core_install_busy_error(action: &str) -> AppError {
    AppError::conflict(format!(
        "核心正在安装或更新，请等待下载任务完成后再{action}"
    ))
}

fn install_kinds(values: &[String]) -> AppResult<Vec<CoreKind>> {
    if values.is_empty() {
        return Ok(CoreKind::ALL.to_vec());
    }
    let mut kinds = Vec::new();
    for value in values {
        let label = value.trim().to_ascii_lowercase();
        if label == "all" {
            for kind in CoreKind::ALL {
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
            continue;
        }
        let kind = CoreKind::from_label(&label)
            .ok_or_else(|| AppError::conflict("核心类型仅支持：mihomo / xray / sing-box / all"))?;
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    Ok(kinds)
}

fn rule_mode_hint(store: &Arc<Mutex<Store>>) -> Option<String> {
    let kind = {
        let guard = lock_store(store);
        let settings = guard.settings();
        if settings.proxy_mode != ProxyMode::Rule {
            return None;
        }
        settings.core_type
    };
    geo::install_hint_for(&paths::runtime_dir(), kind)
}

fn config_summary(store: &Arc<Mutex<Store>>) -> Value {
    let delay_progress = crate::delay_progress::read(&paths::runtime_dir());
    let subscription_progress = crate::subscription_progress::read(&paths::runtime_dir());
    let guard = lock_store(store);
    let settings = guard.settings();
    let next_delay_test_at = guard.delay_next_test_at();
    let subscription_next_refresh_at = guard.subscription_next_refresh_at();
    let subscription_last_completed_at = guard.subscription_last_completed_at();
    json!({
        "core": {
            "kind": settings.core_type.label(),
            "dir": paths::core_dir().display().to_string(),
            "dirRaw": paths::core_dir_raw(),
        },
        "proxy": {
            "mode": settings.proxy_mode.as_str(),
            "modeLabel": settings.proxy_mode.label(),
            "captureMode": settings.capture_mode.as_str(),
            "captureModeLabel": settings.capture_mode.label(),
            "port": settings.mixed_port,
            "address": format!("127.0.0.1:{}", settings.mixed_port),
            "refreshMinutes": settings.refresh_minutes,
            "xrayConnMinutes": settings.xray_conn_minutes,
            "healthCheckUrl": settings.health_check_url,
        },
        "nextDelayTestAt": next_delay_test_at,
        "delayTestProgress": {
            "testing": delay_progress.testing,
            "completed": delay_progress.completed,
            "total": delay_progress.total,
            "alive": delay_progress.alive,
            "failed": delay_progress.failed,
            "finishedAt": delay_progress.finished_at,
        },
        "subscriptionRefreshHours": settings.subscription_refresh_hours,
        "subscriptionNextRefreshAt": subscription_next_refresh_at,
        "subscriptionLastCompletedAt": subscription_last_completed_at,
        "subscriptionRefreshProgress": {
            "refreshing": subscription_progress.refreshing,
            "completed": subscription_progress.completed,
            "total": subscription_progress.total,
            "succeeded": subscription_progress.succeeded,
            "failed": subscription_progress.failed,
            "finishedAt": subscription_progress.finished_at,
        },
        "cdn": {
            "mode": settings.mirror_mode.code(),
            "modeLabel": settings.mirror_mode.label(),
            "mirrors": settings.mirrors,
        },
        "subscription": {
            "currentUrl": (!settings.subscription_url.is_empty())
                .then_some(settings.subscription_url.clone()),
            "subscriptions": settings.subscriptions,
        },
    })
}

fn resolve_mirror_index(mirrors: &[String], target: &str) -> Option<usize> {
    if let Ok(number) = target.trim().parse::<usize>() {
        if number >= 1 && number <= mirrors.len() {
            return Some(number - 1);
        }
    }
    let needle = target.trim().trim_end_matches('/').to_ascii_lowercase();
    mirrors.iter().position(|prefix| {
        let host = crate::install::mirror_label(prefix).to_ascii_lowercase();
        prefix.trim_end_matches('/').to_ascii_lowercase() == needle || host == needle
    })
}

fn node_json(node: &crate::config::PublicNode) -> Value {
    json!({
        "name": node.name,
        "kind": node.kind,
        "server": node.server,
        "port": node.port,
        "network": node.network,
        "tls": node.tls,
        "delay": node.delay,
        "alive": node.alive,
        "selected": node.selected,
    })
}
fn core_target(core: &MihomoCore) -> (PathBuf, AssetStatus) {
    let kind = core.core_kind();
    let path = core.core_file_target(kind);
    let status = asset::core_file(&path);
    (path, status)
}

fn file_status_label(runtime: &std::path::Path, status: &geo::GeoStatus, file: &str) -> &'static str {
    asset::geo_file(runtime, status, file).label()
}

fn geo_status_json(
    runtime: &std::path::Path,
    kind: CoreKind,
    status: &geo::GeoStatus,
) -> Value {
    let files = geo::FILES
        .iter()
        .map(|file| {
            let file_status = asset::geo_file(runtime, status, file);
            let bytes = std::fs::metadata(runtime.join(file))
                .map(|meta| meta.len())
                .unwrap_or(0);
            (
                (*file).to_string(),
                json!({
                    "status": file_status,
                    "statusLabel": file_status.label(),
                    "bytes": bytes,
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let overall = asset::aggregate(
        geo::files_for(kind)
            .iter()
            .map(|file| asset::geo_file(runtime, status, file)),
    );
    json!({
        "dir": runtime.display().to_string(),
        "status": overall,
        "statusLabel": overall.label(),
        "files": files,
        "hint": geo::install_hint_for(runtime, kind),
    })
}

pub async fn run(cli: Cli) -> AppResult<()> {
    if let Some(Command::Storage { cmd }) = cli.command.as_ref() {
        return storage_command(cmd, cli.json);
    }
    let report = crate::bootstrap::ensure_initialized()?;
    if report.initialized {
        eprintln!(
            "[vpn-cc] 首次运行：已初始化目录 {}（bin/、core/、config/、data/），未预置订阅与核心",
            report.root.display()
        );
    }
    let root = paths::project_root();
    let store = Arc::new(Mutex::new(Store::load(
        Some(&root),
        Some(&paths::data_directory()),
    )?));
    if let Some(warning) = lock_store(&store).take_warning() {
        eprintln!("[vpn-cc] {warning}");
    }
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: cli.core_path.clone(),
            controller_port: paths::default_controller_port(),
        },
    );
    if let Some(port) = cli.port {
        crate::service::ControlService::validate_proxy_port(
            port,
            command_web_port(&cli.command),
            core.status().state,
        )?;
        lock_store(&store).set_mixed_port(port)?;
    }
    core.initialize().await;
    if report.initialized {
        core.add_log(
            &format!("首次运行：已初始化目录 {}", report.root.display()),
            "info",
        );
    }
    let json = cli.json;
    let command_web_port = command_web_port(&cli.command);
    let launch_source = if cli.command.is_none() { "icon" } else { "cli" };

    let default_command = Command::Web {
        cmd: None,
        web_port: None,
        no_open: false,
    };
    match cli.command.unwrap_or(default_command) {
        Command::Web {
            cmd,
            web_port,
            no_open,
        } => match cmd {
            Some(WebCommand::Status) => web_status(json),
            Some(WebCommand::Stop) => web_stop(json).await,
            None => {
                start_web_command(
                    &store,
                    web_port,
                    no_open,
                    &cli.core_path,
                    &cli.data_dir,
                    json,
                    launch_source,
                )
                .await
            }
        },
        Command::ServeWeb {
            web_port,
            launch_source,
        } => {
            let port = web_port.unwrap_or_else(paths::default_web_port);
            validate_web_port(&store, port)?;
            core.set_host_mode(crate::core::HOST_MODE_WEB);
            crate::web::run_web_server(
                core,
                store,
                port,
                launch_source.unwrap_or_else(|| "cli".to_string()),
            )
            .await
        }
        Command::Tui => ui::run_tui(core, store).await,
        Command::Start { daemon: background } => {
            if background {
                return start_background(&core, &store, &cli.core_path, json).await;
            }
            core.set_host_mode(crate::core::HOST_MODE_START);
            let install_guard = acquire_core_install_guard(core.core_kind(), "启动核心")?;
            core.start().await?;
            drop(install_guard);
            let status = core.status();
            let pid = status.pid;
            println!(
                "本地代理已启动：{}（PID {}）",
                status.proxy_address,
                pid.map(|pid| pid.to_string())
                    .unwrap_or_else(|| "—".to_string())
            );
            println!("按 Ctrl+C 停止核心并还原系统代理设置");
            if let Some(hint) = rule_mode_hint(&store) {
                println!("提示：{hint}");
            }
            wait_foreground(&core, &store).await?;
            if let Err(error) = core.stop().await {
                if core.status().state == CoreState::Stopped {
                    let (message, proxy_restored, _) = stop_report(&core, false);
                    let message = if proxy_restored {
                        format!("核心已停止，但停止过程失败：{}", error.message)
                    } else {
                        message
                    };
                    if json {
                        print_json(&json!({
                            "ok": false,
                            "state": "stopped",
                            "proxyAddress": status.proxy_address,
                            "pid": pid,
                            "proxyRestored": proxy_restored,
                            "warning": error.message,
                            "message": message,
                        }));
                    } else {
                        println!("{message}");
                    }
                }
                return Err(error);
            }
            let (message, proxy_restored, warning) = stop_report(&core, false);
            if json {
                print_json(&json!({
                    "ok": proxy_restored,
                    "state": "stopped",
                    "proxyAddress": status.proxy_address,
                    "pid": pid,
                    "proxyRestored": proxy_restored,
                    "warning": warning,
                    "message": message,
                }));
            } else {
                println!("{message}");
            }
            if !proxy_restored {
                return Err(AppError::internal(warning.unwrap_or(message)));
            }
            Ok(())
        }
        Command::Serve => serve_daemon(core, store).await,
        Command::Stop => {
            let daemon_hosted = core.hosted_by_daemon();
            if let Err(error) = core.stop().await {
                let status = core.status();
                if status.state == CoreState::Stopped {
                    let (message, proxy_restored, _) = stop_report(&core, daemon_hosted);
                    let message = if proxy_restored {
                        format!("核心已停止，但停止过程失败：{}", error.message)
                    } else {
                        message
                    };
                    if json {
                        print_json(&json!({
                            "ok": false,
                            "state": "stopped",
                            "proxyRestored": proxy_restored,
                            "warning": error.message,
                            "message": message,
                        }));
                    } else {
                        println!("{message}");
                    }
                }
                return Err(error);
            }
            let (message, proxy_restored, warning) = stop_report(&core, daemon_hosted);
            if json {
                print_json(&json!({
                    "ok": proxy_restored,
                    "state": "stopped",
                    "proxyRestored": proxy_restored,
                    "warning": warning,
                    "message": message,
                }));
            } else {
                println!("{message}");
            }
            if !proxy_restored {
                return Err(AppError::internal(warning.unwrap_or(message)));
            }
            Ok(())
        }
        Command::Status => {
            let status = core.status();
            let daemon =
                daemon::live_info(&paths::daemon_path()).filter(|_| core.hosted_by_daemon());
            let run_mode = if daemon.is_some() {
                "daemon"
            } else if status.running {
                "foreground"
            } else {
                "stopped"
            };
            let nodes = core.list_nodes().await;
            let summary = {
                let store = lock_store(&store);
                store.summary()
            };
            let kind = core.core_kind();
            let (expected, file_status) = core_target(&core);
            let version = if status.running && !status.version.is_empty() {
                status.version.clone()
            } else if file_status.is_ready() {
                crate::core::probe_version(kind, &expected)
                    .await
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let runtime = paths::runtime_dir();
            let geo_status = geo::status(&runtime);
            if json {
                print_json(&json!({
                    "core": {
                        "state": status.state.label(),
                        "running": status.state == CoreState::Running,
                        "pid": status.pid,
                        "kind": kind.label(),
                        "dir": paths::core_dir().display().to_string(),
                        "path": expected.display().to_string(),
                        "fileStatus": file_status,
                        "fileStatusLabel": file_status.label(),
                        "version": version,
                        "lastError": status.last_error,
                    },
                    "proxy": {
                        "address": status.proxy_address,
                        "mode": status.proxy_mode.as_str(),
                        "modeLabel": status.proxy_mode.label(),
                        "captureMode": status.capture_mode.as_str(),
                        "captureModeLabel": status.capture_mode.label(),
                    },
                    "geo": geo_status_json(&runtime, kind, &geo_status),
                    "systemProxy": { "enabled": status.system_proxy.enabled },
                    "runMode": run_mode,
                    "hostPid": daemon.as_ref().map(|info| info.pid),
                    "daemonLog": daemon.as_ref().map(|info| info.log_path.clone()),
                    "subscription": {
                        "origin": summary.origin,
                        "nodes": nodes.len(),
                        "selected": nodes
                            .iter()
                            .find(|node| node.selected)
                            .map(|node| node.name.clone()),
                    },
                    "dataDir": paths::data_directory().display().to_string(),
                    "storage": paths::storage_info(),
                }));
                return Ok(());
            }
            println!(
                "运行状态：{}（PID {}）",
                status.state.label(),
                status
                    .pid
                    .map(|pid| pid.to_string())
                    .unwrap_or_else(|| "—".to_string())
            );
            let run_mode_text = match run_mode {
                "daemon" => daemon.as_ref().map_or_else(
                    || "后台守护".to_string(),
                    |info| format!("后台守护（PID {}，日志文件 {}）", info.pid, info.log_path),
                ),
                "foreground" => "前台运行".to_string(),
                _ => "未运行".to_string(),
            };
            println!("运行方式：{run_mode_text}");
            println!("本地代理地址：{}", status.proxy_address);
            println!("可执行目录：{}", paths::layout_root().display());
            println!("数据目录：{}", paths::data_directory().display());
            println!("核心类型：{}", kind.label());
            println!("核心目录：{}", paths::core_dir().display());
            println!(
                "核心文件：{}（{}）",
                expected.display(),
                file_status.label()
            );
            println!("代理模式：{}", status.proxy_mode.label());
            println!("流量接管：{}", status.capture_mode.label());
            let geo_labels = [
                (geo::GEOSITE_FILE, "GeoSite.dat"),
                (geo::MMDB_FILE, "Country.mmdb"),
                (geo::GEOIP_FILE, "geoip.dat"),
            ]
            .map(|(file, name)| {
                format!("{name} {}", file_status_label(&runtime, &geo_status, file))
            })
            .join("，");
            println!("Geo 数据：{geo_labels}（{}）", runtime.display());
            if let Some(hint) = geo::install_hint_for(&runtime, kind) {
                println!("提示：{hint}");
            }
            println!(
                "核心版本：{}",
                if version.is_empty() {
                    "未知"
                } else {
                    version.as_str()
                }
            );
            println!(
                "系统代理：{}",
                if status.system_proxy.enabled {
                    "已接管"
                } else {
                    "未接管"
                }
            );
            println!(
                "订阅来源：{}（{} 个节点）",
                summary.origin.unwrap_or_else(|| "尚未配置".to_string()),
                nodes.len()
            );
            println!(
                "当前节点：{}",
                nodes
                    .iter()
                    .find(|node| node.selected)
                    .map(|node| node.name.as_str())
                    .unwrap_or("未选择")
            );
            if !status.last_error.is_empty() {
                println!("最近错误：{}", status.last_error);
            }
            Ok(())
        }
        Command::Connections => {
            let connections = core.get_connections().await;
            if json {
                print_json(&json!({
                    "active": connections.connections.len(),
                    "downloadTotal": connections.download_total,
                    "uploadTotal": connections.upload_total,
                    "bytesKnown": connections.bytes_known,
                    "connections": connections
                        .connections
                        .iter()
                        .map(|row| json!({
                            "host": row.host,
                            "port": row.port,
                            "process": row.process,
                            "network": row.network,
                            "chains": row.chains,
                            "download": row.download,
                            "upload": row.upload,
                            "start": row.start,
                        }))
                        .collect::<Vec<_>>(),
                }));
                return Ok(());
            }
            if connections.connections.is_empty() {
                println!("当前无活动连接（核心可能未运行）");
                return Ok(());
            }
            println!(
                "活动连接：{}  累计下载：{}  累计上传：{}",
                connections.connections.len(),
                ui_bytes(connections.download_total),
                ui_bytes(connections.upload_total)
            );
            for row in connections.connections {
                let (download, upload) = if connections.bytes_known {
                    (ui_bytes(row.download), ui_bytes(row.upload))
                } else {
                    ("—".to_string(), "—".to_string())
                };
                println!(
                    "{}:{}  {}  [{}]  ↓{} ↑{}",
                    row.host,
                    row.port,
                    row.process,
                    row.chains.join(" → "),
                    download,
                    upload
                );
            }
            Ok(())
        }
        Command::Logs { cmd } => match cmd {
            Some(LogsCommand::Clear) => {
                core.clear_logs()?;
                let message = "运行日志已清理";
                if json {
                    print_json(&json!({ "ok": true, "message": message }));
                } else {
                    println!("{message}");
                }
                Ok(())
            }
            None => {
                let mut logs = core.logs();
                if logs.is_empty() {
                    logs = core.tail_log_file(200);
                }
                if json {
                    print_json(&json!({
                        "logs": logs
                            .iter()
                            .map(|entry| json!({
                                "timestamp": entry.timestamp,
                                "level": entry.level,
                                "message": entry.message,
                            }))
                            .collect::<Vec<_>>(),
                    }));
                    return Ok(());
                }
                if logs.is_empty() {
                    println!("暂无日志（启动核心后将在运行目录生成 core.log）");
                    return Ok(());
                }
                for entry in logs {
                    println!("{} [{}] {}", entry.timestamp, entry.level, entry.message);
                }
                Ok(())
            }
        },
        Command::Config { cmd } => match cmd {
            ConfigCommand::Show => {
                if json {
                    print_json(&config_summary(&store));
                    return Ok(());
                }
                let summary = config_summary(&store);
                println!(
                    "核心类型：{}",
                    summary["core"]["kind"].as_str().unwrap_or("—")
                );
                println!(
                    "核心目录：{}",
                    summary["core"]["dir"].as_str().unwrap_or("—")
                );
                println!(
                    "监听端口：{}（{}）",
                    summary["proxy"]["port"],
                    summary["proxy"]["address"].as_str().unwrap_or("—")
                );
                println!(
                    "代理模式：{}（{}）",
                    summary["proxy"]["modeLabel"].as_str().unwrap_or("—"),
                    summary["proxy"]["mode"].as_str().unwrap_or("—")
                );
                println!(
                    "流量接管：{}（{}）",
                    summary["proxy"]["captureModeLabel"].as_str().unwrap_or("—"),
                    summary["proxy"]["captureMode"].as_str().unwrap_or("—")
                );
                let refresh_minutes =
                    summary["proxy"]["refreshMinutes"].as_u64().unwrap_or(0) as u32;
                println!("延迟检测周期：{}", refresh_period_label(refresh_minutes));
                println!(
                    "下次检测时间：{}",
                    format_cli_schedule_at(summary["nextDelayTestAt"].as_str())
                );
                let delay_progress = &summary["delayTestProgress"];
                if delay_progress["testing"].as_bool().unwrap_or(false) {
                    println!(
                        "正在检测：{}/{}（可用 {}，失败 {}）",
                        delay_progress["completed"].as_u64().unwrap_or(0),
                        delay_progress["total"].as_u64().unwrap_or(0),
                        delay_progress["alive"].as_u64().unwrap_or(0),
                        delay_progress["failed"].as_u64().unwrap_or(0),
                    );
                } else {
                    println!(
                        "延迟检测上次完成：{}",
                        format_cli_schedule_at(delay_progress["finishedAt"].as_str())
                    );
                }
                let subscription_refresh_hours = summary["subscriptionRefreshHours"]
                    .as_u64()
                    .unwrap_or(0) as u32;
                println!(
                    "定时刷新：{}",
                    subscription_refresh_hours_label(subscription_refresh_hours)
                );
                println!(
                    "下次刷新时间：{}",
                    format_cli_schedule_at(summary["subscriptionNextRefreshAt"].as_str())
                );
                let subscription_progress = &summary["subscriptionRefreshProgress"];
                if subscription_progress["refreshing"].as_bool().unwrap_or(false) {
                    println!(
                        "正在刷新：{}/{}（成功 {}，失败 {}）",
                        subscription_progress["completed"].as_u64().unwrap_or(0),
                        subscription_progress["total"].as_u64().unwrap_or(0),
                        subscription_progress["succeeded"].as_u64().unwrap_or(0),
                        subscription_progress["failed"].as_u64().unwrap_or(0),
                    );
                } else {
                    println!(
                        "定时刷新上次完成：{}",
                        format_cli_schedule_at(summary["subscriptionLastCompletedAt"].as_str())
                    );
                }
                let xray_conn_minutes =
                    summary["proxy"]["xrayConnMinutes"].as_u64().unwrap_or(0) as u32;
                println!("Xray 连接保留：{xray_conn_minutes} 分钟");
                println!(
                    "探测地址：{}",
                    summary["proxy"]["healthCheckUrl"].as_str().unwrap_or("—")
                );
                println!(
                    "CDN 模式：{}（{}）",
                    summary["cdn"]["modeLabel"].as_str().unwrap_or("—"),
                    summary["cdn"]["mode"].as_str().unwrap_or("—")
                );
                println!("CDN 镜像：");
                if let Some(mirrors) = summary["cdn"]["mirrors"].as_array() {
                    for (index, mirror) in mirrors.iter().enumerate() {
                        println!("  {}. {}", index + 1, mirror.as_str().unwrap_or_default());
                    }
                }
                Ok(())
            }
            ConfigCommand::Mode { value } => match value {
                None => {
                    let mode = {
                        let guard = lock_store(&store);
                        guard.settings().proxy_mode
                    };
                    if json {
                        print_json(&json!({
                            "mode": mode.as_str(),
                            "label": mode.label(),
                        }));
                    } else {
                        println!("代理模式：{}（{}）", mode.label(), mode.as_str());
                    }
                    Ok(())
                }
                Some(mode) => {
                    let parsed = ProxyMode::parse(&mode)?;
                    core.set_mode(parsed).await?;
                    if parsed == ProxyMode::Rule {
                        if let Some(hint) =
                            geo::install_hint_for(&paths::runtime_dir(), core.core_kind())
                        {
                            println!("提示：{hint}");
                        }
                    }
                    if json {
                        print_json(&json!({
                            "ok": true,
                            "mode": parsed.as_str(),
                            "label": parsed.label(),
                        }));
                    } else {
                        println!("代理模式已切换为 {}", parsed.label());
                    }
                    Ok(())
                }
            },
            ConfigCommand::Capture { value } => match value {
                None => {
                    let mode = {
                        let guard = lock_store(&store);
                        guard.settings().capture_mode
                    };
                    if json {
                        print_json(&json!({
                            "mode": mode.as_str(),
                            "label": mode.label(),
                        }));
                    } else {
                        println!("流量接管：{}（{}）", mode.label(), mode.as_str());
                    }
                    Ok(())
                }
                Some(mode) => {
                    let parsed = CaptureMode::parse(&mode)?;
                    core.set_capture_mode(parsed).await?;
                    if json {
                        print_json(&json!({
                            "ok": true,
                            "mode": parsed.as_str(),
                            "label": parsed.label(),
                        }));
                    } else {
                        println!("流量接管已切换为 {}", parsed.label());
                    }
                    Ok(())
                }
            },
            ConfigCommand::Port { value } => match value {
                None => {
                    let port = {
                        let guard = lock_store(&store);
                        guard.settings().mixed_port
                    };
                    if json {
                        print_json(&json!({
                            "port": port,
                            "address": format!("127.0.0.1:{port}"),
                        }));
                    } else {
                        println!("监听端口：{port}（127.0.0.1:{port}）");
                    }
                    Ok(())
                }
                Some(port) => {
                    crate::service::ControlService::validate_proxy_port(
                        port,
                        command_web_port,
                        core.status().state,
                    )?;
                    lock_store(&store).set_mixed_port(port)?;
                    if json {
                        print_json(&json!({
                            "ok": true,
                            "port": port,
                            "address": format!("127.0.0.1:{port}"),
                        }));
                    } else {
                        println!("监听端口已设置为 {port}（重启核心后生效）");
                    }
                    Ok(())
                }
            },
            ConfigCommand::DelayTestMinutes { value } => match value {
                None => {
                    let (minutes, next_test_at) = {
                        let guard = lock_store(&store);
                        (
                            guard.settings().refresh_minutes,
                            guard.delay_next_test_at(),
                        )
                    };
                    let progress = crate::delay_progress::read(&paths::runtime_dir());
                    if json {
                        print_json(&json!({
                            "refreshMinutes": minutes,
                            "nextDelayTestAt": next_test_at,
                            "delayTestProgress": {
                                "testing": progress.testing,
                                "completed": progress.completed,
                                "total": progress.total,
                                "alive": progress.alive,
                                "failed": progress.failed,
                                "finishedAt": progress.finished_at,
                            },
                        }));
                    } else {
                        println!("延迟检测周期：{}", refresh_period_label(minutes));
                        println!(
                            "下次检测时间：{}",
                            format_cli_schedule_at(next_test_at.as_deref())
                        );
                        if progress.testing {
                            println!(
                                "正在检测：{}/{}（可用 {}，失败 {}）",
                                progress.completed, progress.total, progress.alive, progress.failed
                            );
                        } else {
                            println!(
                                "上次完成：{}",
                                format_cli_schedule_at(progress.finished_at.as_deref())
                            );
                        }
                    }
                    Ok(())
                }
                Some(minutes) => {
                    lock_store(&store).set_refresh_minutes(minutes)?;
                    if json {
                        print_json(&json!({ "ok": true, "refreshMinutes": minutes }));
                    } else {
                        println!("延迟检测周期已设置为 {}", refresh_period_label(minutes));
                    }
                    Ok(())
                }
            },
            ConfigCommand::SubscriptionRefreshHours { value } => match value {
                None => {
                    let (hours, next_refresh_at, last_completed_at) = {
                        let guard = lock_store(&store);
                        (
                            guard.settings().subscription_refresh_hours,
                            guard.subscription_next_refresh_at(),
                            guard.subscription_last_completed_at(),
                        )
                    };
                    if json {
                        print_json(&json!({
                            "subscriptionRefreshHours": hours,
                            "subscriptionNextRefreshAt": next_refresh_at,
                            "subscriptionLastCompletedAt": last_completed_at,
                        }));
                    } else {
                        println!("定时刷新：{}", subscription_refresh_hours_label(hours));
                        println!(
                            "下次刷新时间：{}",
                            format_cli_schedule_at(next_refresh_at.as_deref())
                        );
                        println!(
                            "上次完成：{}",
                            format_cli_schedule_at(last_completed_at.as_deref())
                        );
                    }
                    Ok(())
                }
                Some(raw) => {
                    let normalized = raw.trim().to_ascii_lowercase();
                    let hours = match normalized.as_str() {
                        "off" | "0" | "关闭" => 0,
                        "6" => 6,
                        "12" => 12,
                        "24" => 24,
                        "3" | "03:00" | "3:00" | "3点" | "凌晨3点" | "每天3点"
                        | "每天凌晨3点" | "daily" | "每天" | "每天 03:00" => {
                            crate::store::SUBSCRIPTION_REFRESH_DAILY_AT
                        }
                        _ => {
                            return Err(AppError::conflict(
                                "定时刷新仅支持 off / 0 / 6 / 12 / 24 / daily（每天 03:00）"
                                    .to_string(),
                            ))
                        }
                    };
                    lock_store(&store).set_subscription_refresh_hours(hours)?;
                    if json {
                        print_json(&json!({
                            "ok": true,
                            "subscriptionRefreshHours": hours,
                        }));
                    } else if hours == 0 {
                        println!("定时刷新已关闭");
                    } else {
                        println!(
                            "定时刷新已设置为 {}",
                            subscription_refresh_hours_label(hours)
                        );
                    }
                    Ok(())
                }
            },
            ConfigCommand::XrayConnMinutes { value } => match value {
                None => {
                    let minutes = {
                        let guard = lock_store(&store);
                        guard.settings().xray_conn_minutes
                    };
                    if json {
                        print_json(&json!({ "xrayConnMinutes": minutes }));
                    } else {
                        println!("Xray 连接保留：{minutes} 分钟");
                    }
                    Ok(())
                }
                Some(minutes) => {
                    lock_store(&store).set_xray_conn_minutes(minutes)?;
                    if json {
                        print_json(&json!({ "ok": true, "xrayConnMinutes": minutes }));
                    } else {
                        println!("Xray 连接保留已设置为 {minutes} 分钟");
                    }
                    Ok(())
                }
            },
            ConfigCommand::HealthCheckUrl { value } => match value {
                None => {
                    let url = {
                        let guard = lock_store(&store);
                        guard.settings().health_check_url.clone()
                    };
                    if json {
                        print_json(&json!({ "healthCheckUrl": url }));
                    } else {
                        println!("探测地址：{url}");
                    }
                    Ok(())
                }
                Some(raw) => {
                    let normalized = lock_store(&store).set_health_check_url(&raw)?;
                    let (reloaded, warning) = match core.reload_mihomo_health_check_url().await {
                        Ok(reloaded) => (reloaded, None),
                        Err(error) => (
                            false,
                            Some(format!(
                                "核心配置重载失败，请重启核心后生效：{}",
                                error.message
                            )),
                        ),
                    };
                    if json {
                        print_json(&json!({
                            "ok": true,
                            "healthCheckUrl": normalized,
                            "reloaded": reloaded,
                            "warning": warning,
                        }));
                    } else if let Some(warning) = warning {
                        println!(
                            "探测地址已保存；{warning}"
                        );
                    } else if reloaded {
                        println!("探测地址已保存，核心配置已重载");
                    } else {
                        println!("探测地址已保存");
                    }
                    Ok(())
                }
            },
        },
        Command::Mirror { cmd } => match cmd {
            MirrorCommand::List => {
                let (mode, mirrors) = {
                    let guard = lock_store(&store);
                    let settings = guard.settings();
                    (settings.mirror_mode, settings.mirrors.clone())
                };
                if json {
                    print_json(&json!({
                        "mode": mode.code(),
                        "modeLabel": mode.label(),
                        "mirrors": mirrors,
                    }));
                    return Ok(());
                }
                println!("CDN 模式：{}（{}）", mode.label(), mode.code());
                if mirrors.is_empty() {
                    println!("CDN 镜像：无（使用内置镜像）");
                } else {
                    for (index, mirror) in mirrors.iter().enumerate() {
                        println!("  {}. {}", index + 1, mirror);
                    }
                }
                Ok(())
            }
            MirrorCommand::Add { url } => {
                let mut mirrors = {
                    let guard = lock_store(&store);
                    guard.settings().mirrors.clone()
                };
                mirrors.push(url);
                let saved = lock_store(&store).set_mirrors(&mirrors)?;
                if json {
                    print_json(&json!({ "ok": true, "mirrors": saved }));
                } else {
                    println!("已追加 CDN 镜像，当前共 {} 条：", saved.len());
                    for (index, mirror) in saved.iter().enumerate() {
                        println!("  {}. {}", index + 1, mirror);
                    }
                }
                Ok(())
            }
            MirrorCommand::Remove { target } => {
                let mut mirrors = {
                    let guard = lock_store(&store);
                    guard.settings().mirrors.clone()
                };
                let Some(index) = resolve_mirror_index(&mirrors, &target) else {
                    return Err(AppError::conflict(format!(
                        "未找到 CDN 镜像：{target}；可执行 vpn-cc mirror list 查看序号"
                    )));
                };
                let removed = mirrors.remove(index);
                let saved = lock_store(&store).set_mirrors(&mirrors)?;
                if json {
                    print_json(&json!({
                        "ok": true,
                        "removed": removed,
                        "mirrors": saved,
                    }));
                } else {
                    println!("已删除 CDN 镜像：{removed}");
                }
                Ok(())
            }
            MirrorCommand::Mode { value } => {
                let mode = {
                    let guard = lock_store(&store);
                    guard.settings().mirror_mode
                };
                match value {
                    None => {
                        if json {
                            print_json(&json!({
                                "mode": mode.code(),
                                "label": mode.label(),
                            }));
                        } else {
                            println!("CDN 模式：{}（{}）", mode.label(), mode.code());
                        }
                        Ok(())
                    }
                    Some(raw) => {
                        let parsed = MirrorMode::from_code(&raw).ok_or_else(|| {
                            AppError::conflict("CDN 模式仅支持：mixed / direct / mirror")
                        })?;
                        lock_store(&store).set_mirror_mode(parsed)?;
                        if json {
                            print_json(&json!({
                                "ok": true,
                                "mode": parsed.code(),
                                "label": parsed.label(),
                            }));
                        } else {
                            println!("CDN 模式已切换为 {}（{}）", parsed.label(), parsed.code());
                        }
                        Ok(())
                    }
                }
            }
        },
        Command::Subscription { cmd } => match cmd {
            SubscriptionCommand::List => {
                let (current, entries, refresh_hours, next_refresh_at, last_completed_at) = {
                    let guard = lock_store(&store);
                    let settings = guard.settings();
                    (
                        settings.subscription_url.clone(),
                        settings.subscriptions.clone(),
                        settings.subscription_refresh_hours,
                        guard.subscription_next_refresh_at(),
                        guard.subscription_last_completed_at(),
                    )
                };
                if json {
                    let subscriptions = subscription_entries_json(&store);
                    print_json(&json!({
                        "current": (!current.is_empty()).then_some(current.clone()),
                        "subscriptionRefreshHours": refresh_hours,
                        "nextRefreshAt": next_refresh_at,
                        "lastCompletedAt": last_completed_at,
                        "subscriptions": subscriptions,
                    }));
                    return Ok(());
                }
                if entries.is_empty() {
                    println!("暂无订阅，请执行 vpn-cc subscription add <url>");
                    return Ok(());
                }
                println!(
                    "当前订阅：{}",
                    if current.is_empty() {
                        "未设置"
                    } else {
                        current.as_str()
                    }
                );
                println!(
                    "定时刷新：{}",
                    subscription_refresh_hours_label(refresh_hours)
                );
                println!(
                    "下次刷新时间：{}",
                    format_cli_schedule_at(next_refresh_at.as_deref())
                );
                println!(
                    "上次完成：{}",
                    format_cli_schedule_at(last_completed_at.as_deref())
                );
                for (index, entry) in entries.iter().enumerate() {
                    let marker = if entry.url == current { "*" } else { " " };
                    println!(
                        "{marker} {}. {}  更新时间：{}  剩余流量：{}  到期时间：{}",
                        index + 1,
                        entry.url,
                        format_cli_updated_at(entry.updated_at.as_deref()),
                        userinfo::format_remaining(entry.traffic.as_ref()),
                        userinfo::format_expire(entry.traffic.as_ref()),
                    );
                }
                Ok(())
            }
            SubscriptionCommand::Add { url } => {
                let (entry, auto_apply) = {
                    let mut guard = lock_store(&store);
                    let auto_apply = guard.settings().subscription_url.trim().is_empty();
                    let entry = guard.add_subscription(&url)?;
                    (entry, auto_apply)
                };
                if auto_apply {
                    return save_cli_subscription(
                        &core,
                        &store,
                        &entry.url,
                        json,
                        CliSubscriptionAction::Switch,
                        None,
                    )
                    .await;
                }
                if json {
                    print_json(&json!({
                        "ok": true,
                        "added": entry.url,
                        "subscriptions": subscription_entries_json(&store),
                    }));
                } else {
                    println!("已添加订阅：{}", entry.url);
                }
                Ok(())
            }
            SubscriptionCommand::Use { target } => {
                let (url, _) = resolve_subscription_url(&store, &target)?;
                save_cli_subscription(
                    &core,
                    &store,
                    &url,
                    json,
                    CliSubscriptionAction::Switch,
                    None,
                )
                .await
            }
            SubscriptionCommand::Remove { target } => {
                let (url, is_current) = resolve_subscription_url(&store, &target)?;
                let remaining = {
                    let guard = lock_store(&store);
                    guard
                        .settings()
                        .subscriptions
                        .iter()
                        .filter(|entry| entry.url != url)
                        .map(|entry| entry.url.clone())
                        .collect::<Vec<_>>()
                };
                if !is_current {
                    let removed = {
                        let mut guard = lock_store(&store);
                        guard.remove_subscription_entry(&url)?
                    };
                    if json {
                        print_json(&json!({
                            "ok": true,
                            "removed": removed.url,
                            "subscriptions": subscription_entries_json(&store),
                        }));
                    } else {
                        println!("已删除订阅：{}", removed.url);
                    }
                    return Ok(());
                }
                if let Some(next) = remaining.first().cloned() {
                    let previous_config = {
                        let guard = lock_store(&store);
                        crate::store::subscription_config_fingerprint(guard.settings())
                    };
                    let policy = SubscriptionFetchPolicy::for_core(&core, &store);
                    let result = fetch_subscription_with_policy(&next, &policy).await?;
                    {
                        let mut guard = lock_store(&store);
                        guard.set_subscription(&next, &result)?;
                        guard.remove_subscription_entry(&url)?;
                    }
                    let (config_unchanged, restart_warning, geo_error) =
                        finish_subscription_apply(&core, &store, &previous_config).await;
                    let mut warnings: Vec<String> = restart_warning.iter().cloned().collect();
                    warnings.extend(geo_error.iter().cloned());
                    let failed = !warnings.is_empty();
                    if json {
                        print_json(&json!({
                            "ok": !failed,
                            "saved": true,
                            "removed": url,
                            "switchedTo": next,
                            "imported": result.proxies.len(),
                            "skipped": result.skipped.len(),
                            "sourceType": result.source_type,
                            "configUnchanged": config_unchanged,
                            "warnings": warnings,
                            "subscriptions": subscription_entries_json(&store),
                        }));
                    } else {
                        println!(
                            "已删除订阅并切换到：{next}（{} 个节点，跳过 {} 个）",
                            result.proxies.len(),
                            result.skipped.len()
                        );
                        if config_unchanged {
                            println!("配置未变化，无需重启核心");
                        }
                        for warning in &warnings {
                            println!("警告：{warning}");
                        }
                    }
                    if let Some(error) = subscription_failure(&warnings) {
                        return Err(error);
                    }
                    return Ok(());
                }
                {
                    let mut guard = lock_store(&store);
                    guard.clear_current_subscription(&url)?;
                }
                let restart_warning = core.restart().await.err().map(|error| {
                    format!("已清空订阅配置，但重启核心失败：{}", error.message)
                });
                let warnings: Vec<String> = restart_warning.into_iter().collect();
                let failed = !warnings.is_empty();
                if json {
                    print_json(&json!({
                        "ok": !failed,
                        "removed": url,
                        "message": "当前无订阅",
                        "warnings": warnings,
                        "subscriptions": [],
                    }));
                } else {
                    println!("已删除订阅：{url}；当前无订阅");
                    for warning in &warnings {
                        println!("警告：{warning}");
                    }
                }
                if let Some(error) = subscription_failure(&warnings) {
                    return Err(error);
                }
                Ok(())
            }
            SubscriptionCommand::Edit { target, url } => {
                let (old_url, is_current) = resolve_subscription_url(&store, &target)?;
                if is_current {
                    return save_cli_subscription(
                        &core,
                        &store,
                        &url,
                        json,
                        CliSubscriptionAction::Edit,
                        Some(&old_url),
                    )
                    .await;
                }
                let entry = {
                    let mut guard = lock_store(&store);
                    guard.edit_subscription_entry(&old_url, &url)?
                };
                if json {
                    print_json(&json!({
                        "ok": true,
                        "url": entry.url,
                        "subscriptions": subscription_entries_json(&store),
                    }));
                } else {
                    println!("已修改订阅地址：{}", entry.url);
                }
                Ok(())
            }
            SubscriptionCommand::Refresh { target } => {
                let (url, is_current) = match target.as_deref() {
                    Some(target) if !target.trim().is_empty() => {
                        resolve_subscription_url(&store, target)?
                    }
                    _ => {
                        let url = {
                            let guard = lock_store(&store);
                            guard.settings().subscription_url.clone()
                        };
                        if url.is_empty() {
                            return Err(AppError::conflict(
                                "未配置当前订阅，请先执行 vpn-cc subscription add <url>",
                            ));
                        }
                        (url, true)
                    }
                };
                if is_current {
                    return save_cli_subscription(
                        &core,
                        &store,
                        &url,
                        json,
                        CliSubscriptionAction::Refresh,
                        None,
                    )
                    .await;
                }
                let policy = SubscriptionFetchPolicy::for_core(&core, &store);
                let result = fetch_subscription_with_policy(&url, &policy).await?;
                let stamp = crate::store::now_iso();
                {
                    let mut guard = lock_store(&store);
                    guard.set_subscription_updated_at(&url, &stamp, &result)?;
                }
                scheduler::record_subscription_refresh_completed(&store);
                let (next_refresh_at, last_completed_at) = {
                    let guard = lock_store(&store);
                    (
                        guard.subscription_next_refresh_at(),
                        guard.subscription_last_completed_at(),
                    )
                };
                if json {
                    print_json(&json!({
                        "ok": true,
                        "url": url,
                        "refreshed": true,
                        "switched": false,
                        "imported": result.proxies.len(),
                        "skipped": result.skipped.len(),
                        "sourceType": result.source_type,
                        "nextRefreshAt": next_refresh_at,
                        "lastCompletedAt": last_completed_at,
                        "subscriptions": subscription_entries_json(&store),
                    }));
                } else {
                    println!(
                        "订阅已刷新：{url}（{} 个节点，跳过 {} 个；未切换当前订阅）",
                        result.proxies.len(),
                        result.skipped.len()
                    );
                }
                Ok(())
            }
            SubscriptionCommand::Info { target, refresh } => {
                let (mut entry, current) = {
                    let guard = lock_store(&store);
                    let settings = guard.settings();
                    let index = match target.as_deref().map(str::trim).filter(|value| !value.is_empty()) {
                        Some(target) => resolve_subscription_index(&settings.subscriptions, target)
                            .ok_or_else(|| {
                                AppError::conflict(format!(
                                    "未找到订阅：{target}；可执行 vpn-cc subscription list 查看序号"
                                ))
                            })?,
                        None => {
                            if settings.subscription_url.trim().is_empty() {
                                return Err(AppError::conflict(
                                    "未配置当前订阅，请先执行 vpn-cc subscription add <url>",
                                ));
                            }
                            settings
                                .subscriptions
                                .iter()
                                .position(|entry| entry.url == settings.subscription_url)
                                .ok_or_else(|| AppError::conflict("当前订阅不在订阅列表中"))?
                        }
                    };
                    let entry = settings.subscriptions[index].clone();
                    let current = entry.url == settings.subscription_url;
                    (entry, current)
                };
                let mut refreshed = false;
                let mut header_present: Option<bool> = None;
                if refresh {
                    let policy = SubscriptionFetchPolicy::for_core(&core, &store);
                    let traffic =
                        fetch_subscription_userinfo_with_policy(&entry.url, &policy).await?;
                    refreshed = true;
                    header_present = Some(traffic.is_some());
                    if let Some(traffic) = traffic {
                        let mut guard = lock_store(&store);
                        guard.set_subscription_traffic(&entry.url, &traffic)?;
                        if let Some(updated) = guard
                            .settings()
                            .subscriptions
                            .iter()
                            .find(|item| item.url == entry.url)
                        {
                            entry = updated.clone();
                        }
                    }
                }
                let node_count = if current {
                    let guard = lock_store(&store);
                    Some(guard.settings().proxies.len())
                } else {
                    Some(entry.proxies.len())
                };
                if json {
                    print_json(&json!({
                        "id": entry.id,
                        "url": entry.url,
                        "current": current,
                        "updatedAt": entry.updated_at,
                        "trafficAvailable": entry.traffic.is_some(),
                        "traffic": subscription_traffic_json(entry.traffic.as_ref()),
                        "nodeCount": node_count,
                        "refreshed": refreshed,
                        "headerPresent": header_present,
                    }));
                    return Ok(());
                }
                println!("订阅 ID：{}", entry.id);
                println!("订阅地址：{}", entry.url);
                println!("当前订阅：{}", if current { "是" } else { "否" });
                println!(
                    "订阅更新时间：{}",
                    format_cli_updated_at(entry.updated_at.as_deref())
                );
                if let Some(count) = node_count {
                    println!("节点数量：{count}");
                }
                match entry.traffic.as_ref() {
                    Some(traffic) => {
                        println!("流量信息：已获取");
                        println!(
                            "流量获取时间：{}",
                            format_cli_updated_at(traffic.fetched_at.as_deref())
                        );
                        println!(
                            "已用流量：{}（上传 {} / 下载 {}）",
                            userinfo::format_bytes(traffic.used_bytes()),
                            userinfo::format_bytes(traffic.upload),
                            userinfo::format_bytes(traffic.download),
                        );
                        println!(
                            "总流量：{}",
                            if traffic.is_unlimited() {
                                "不限".to_string()
                            } else {
                                userinfo::format_bytes(traffic.total)
                            }
                        );
                        println!("剩余流量：{}", userinfo::format_remaining(Some(traffic)));
                        println!(
                            "使用比例：{}",
                            traffic
                                .usage_percent()
                                .map(|percent| format!("{percent:.1}%"))
                                .unwrap_or_else(|| "—".to_string())
                        );
                        println!("到期时间：{}", userinfo::format_expire_detail(Some(traffic)));
                    }
                    None => {
                        println!("流量信息：未获取（服务端未下发 subscription-userinfo）");
                        println!("剩余流量：—");
                        println!("到期时间：—");
                    }
                }
                if refresh {
                    if header_present == Some(true) {
                        println!("刷新完成：已更新流量与到期信息");
                    } else {
                        println!("刷新完成：服务端未返回流量信息，保留原数据");
                    }
                }
                Ok(())
            }
            SubscriptionCommand::Import { url } => {
                save_cli_subscription(
                    &core,
                    &store,
                    &url,
                    json,
                    CliSubscriptionAction::Import,
                    None,
                )
                .await
            }
            SubscriptionCommand::Show => {
                let (
                    summary,
                    nodes,
                    current_url,
                    subscriptions,
                    current_traffic,
                    refresh_hours,
                    next_refresh_at,
                    last_completed_at,
                ) = {
                    let guard = lock_store(&store);
                    let summary = guard.summary();
                    let settings = guard.settings();
                    let nodes = settings.proxies.len();
                    let current_url = settings.subscription_url.clone();
                    let subscriptions = settings
                        .subscriptions
                        .iter()
                        .map(|entry| subscription_entry_json(entry, &settings.subscription_url))
                        .collect::<Vec<_>>();
                    let current_traffic = settings
                        .subscriptions
                        .iter()
                        .find(|entry| entry.url == current_url)
                        .and_then(|entry| entry.traffic.clone());
                    (
                        summary,
                        nodes,
                        current_url,
                        subscriptions,
                        current_traffic,
                        guard.settings().subscription_refresh_hours,
                        guard.subscription_next_refresh_at(),
                        guard.subscription_last_completed_at(),
                    )
                };
                if json {
                    print_json(&json!({
                        "currentUrl": (!current_url.is_empty()).then_some(current_url.clone()),
                        "origin": summary.origin,
                        "updatedAt": summary.updated_at,
                        "nodes": nodes,
                        "subscriptionRefreshHours": refresh_hours,
                        "nextRefreshAt": next_refresh_at,
                        "lastCompletedAt": last_completed_at,
                        "traffic": subscription_traffic_json(current_traffic.as_ref()),
                        "subscriptions": subscriptions,
                        "skipped": summary
                            .skipped
                            .iter()
                            .map(|item| json!({ "index": item.index, "reason": item.reason }))
                            .collect::<Vec<_>>(),
                    }));
                    return Ok(());
                }
                println!(
                    "当前订阅：{}",
                    if current_url.is_empty() {
                        "尚未配置"
                    } else {
                        current_url.as_str()
                    }
                );
                println!(
                    "订阅来源：{}",
                    summary.origin.unwrap_or_else(|| "尚未配置".to_string())
                );
                println!(
                    "更新时间：{}",
                    format_cli_updated_at(summary.updated_at.as_deref())
                );
                println!(
                    "定时刷新：{}",
                    subscription_refresh_hours_label(refresh_hours)
                );
                println!(
                    "下次刷新时间：{}",
                    format_cli_schedule_at(next_refresh_at.as_deref())
                );
                println!(
                    "上次完成：{}",
                    format_cli_schedule_at(last_completed_at.as_deref())
                );
                println!(
                    "剩余流量：{}",
                    userinfo::format_remaining(current_traffic.as_ref())
                );
                println!(
                    "到期时间：{}",
                    userinfo::format_expire(current_traffic.as_ref())
                );
                println!("节点总数：{nodes}");
                println!("跳过节点：{} 个", summary.skipped.len());
                for skipped in summary.skipped.iter().take(10) {
                    println!("  - 第 {} 条：{}", skipped.index, skipped.reason);
                }
                Ok(())
            }
        },
        Command::Node { cmd } => match cmd {
            NodeCommand::List => {
                let nodes = core.list_nodes().await;
                if json {
                    print_json(&json!({
                        "nodes": nodes.iter().map(node_json).collect::<Vec<_>>(),
                    }));
                    return Ok(());
                }
                if nodes.is_empty() {
                    println!("暂无节点，请先执行 vpn-cc subscription import <url>");
                    return Ok(());
                }
                for node in nodes {
                    let marker = if node.selected { "*" } else { " " };
                    let delay = match (node.delay, node.alive) {
                        (Some(delay), Some(true)) => format!("{delay} ms"),
                        (_, Some(false)) => "超时".to_string(),
                        _ => "—".to_string(),
                    };
                    let network = if node.tls {
                        format!("{}/TLS", node.network)
                    } else {
                        node.network.clone()
                    };
                    println!(
                        "{marker} {} {} {}:{}  {} {:>10}",
                        pad_display(&node.name, 28),
                        pad_display(&node.kind, 10),
                        node.server,
                        node.port,
                        pad_display(&network, 8),
                        delay
                    );
                }
                Ok(())
            }
            NodeCommand::Use { name } => {
                core.select_node(&name, true).await?;
                if json {
                    print_json(&json!({ "ok": true, "selected": name }));
                } else {
                    println!("已切换节点：{name}");
                }
                Ok(())
            }
            NodeCommand::Test { name, all } => {
                if all && name.is_some() {
                    return Err(AppError::bad_request("节点名称与 --all 不可同时使用"));
                }
                if all {
                    let mut ticker = tokio::time::interval(std::time::Duration::from_millis(250));
                    let mut testing = Box::pin(core.test_all());
                    let mut last_progress = String::new();
                    let results = loop {
                        tokio::select! {
                            result = &mut testing => break result?,
                            _ = ticker.tick() => {
                                if !json {
                                    let progress = core.delay_test_progress();
                                    if progress.testing {
                                        let line = format!(
                                            "正在检测：{}/{}（可用 {}，失败 {}）",
                                            progress.completed,
                                            progress.total,
                                            progress.alive,
                                            progress.failed
                                        );
                                        if line != last_progress {
                                            println!("{line}");
                                            last_progress = line;
                                        }
                                    }
                                }
                            }
                        }
                    };
                    let _ = core.list_nodes().await;
                    if json {
                        print_json(&json!({
                            "nodes": results
                                .iter()
                                .map(|result| json!({
                                    "name": result.name,
                                    "delay": result.delay,
                                    "alive": result.alive,
                                }))
                                .collect::<Vec<_>>(),
                        }));
                        return Ok(());
                    }
                    for result in results {
                        let delay = match (result.delay, result.alive) {
                            (Some(delay), true) => format!("{delay} ms"),
                            _ => "超时".to_string(),
                        };
                        println!("{}：{}", result.name, delay);
                    }
                    return Ok(());
                }
                let Some(name) = name else {
                    return Err(AppError::bad_request(
                        "请指定节点名称，或使用 --all 测速全部节点",
                    ));
                };
                let result = core.test_node(&name).await?;
                let _ = core.list_nodes().await;
                if json {
                    print_json(&json!({
                        "name": result.name,
                        "delay": result.delay,
                        "alive": result.alive,
                    }));
                } else {
                    println!(
                        "节点 {}：{}",
                        result.name,
                        match (result.delay, result.alive) {
                            (Some(delay), true) => format!("{delay} ms"),
                            _ => "超时".to_string(),
                        }
                    );
                }
                Ok(())
            }
        },
        Command::Rules { cmd } => match cmd {
            RulesCommand::Show => {
                let rules = {
                    let store = lock_store(&store);
                    store.settings().rules.clone()
                };
                if json {
                    print_json(&json!({ "rules": rules }));
                    return Ok(());
                }
                for rule in rules {
                    println!("{rule}");
                }
                Ok(())
            }
            RulesCommand::Set { file } => {
                let content = match file.as_deref() {
                    None | Some("-") => {
                        let mut buffer = String::new();
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buffer).map_err(
                            |error| AppError::internal(format!("读取标准输入失败：{error}")),
                        )?;
                        buffer
                    }
                    Some(path) => std::fs::read_to_string(path)?,
                };
                let rules: Vec<String> = content
                    .lines()
                    .map(|line| line.trim().to_string())
                    .filter(|line| !line.is_empty())
                    .collect();
                let saved = core.set_rules(&rules).await?;
                if json {
                    print_json(&json!({ "ok": true, "count": saved.len(), "rules": saved }));
                } else {
                    println!("分流规则已更新，共 {} 条", saved.len());
                }
                Ok(())
            }
            RulesCommand::Reset => {
                let saved = core.reset_rules().await?;
                if json {
                    print_json(&json!({ "ok": true, "count": saved.len(), "rules": saved }));
                } else {
                    println!("分流规则已重置，共 {} 条", saved.len());
                }
                Ok(())
            }
        },
        Command::Core { cmd } => match cmd {
            CoreCommand::Install { kinds, force } => {
                let selected = install_kinds(&kinds)?;
                let total = selected.len();
                let status = core.status();
                for kind in &selected {
                    if core.core_kind() == *kind
                        && (status.busy || status.state != CoreState::Stopped)
                    {
                        return Err(AppError::conflict(
                            "请先停止当前核心，再安装、更新或重装该核心",
                        ));
                    }
                }
                let parent_held = crate::install::install_lock_held_by_parent();
                if parent_held && selected.len() > 1 {
                    return Err(AppError::conflict(
                        "由父进程启动核心安装时只能指定一个核心",
                    ));
                }
                let results = futures_util::future::join_all(selected.iter().copied().map(|kind| async move {
                    let install_lock = match command_install_lock(parent_held, kind) {
                        Ok(lock) => lock,
                        Err(error) => return (kind, Err(error)),
                    };
                    let result = crate::install::install_core_locked(kind, force).await;
                    drop(install_lock);
                    (kind, result)
                }))
                .await;
                let mut failures = Vec::new();
                let mut installed: Vec<Value> = Vec::new();
                for (kind, result) in results {
                    match result {
                        Ok(path) => installed.push(json!({
                            "kind": kind.label(),
                            "path": path.display().to_string(),
                        })),
                        Err(error) => {
                            eprintln!("[core] {} 安装失败：{}", kind.label(), error.message);
                            failures.push(format!("{}：{}", kind.label(), error.message));
                        }
                    }
                }
                if json {
                    print_json(&json!({
                        "ok": failures.is_empty(),
                        "installed": installed,
                        "failed": failures,
                        "total": total,
                    }));
                } else {
                    println!(
                        "核心安装完成：成功 {} 个，失败 {} 个",
                        total - failures.len(),
                        failures.len()
                    );
                }
                if !failures.is_empty() {
                    return Err(AppError::internal(format!(
                        "部分核心安装失败：{}",
                        failures.join("；")
                    )));
                }
                Ok(())
            }
            CoreCommand::Path => {
                let kind = core.core_kind();
                let (path, file_status) = core_target(&core);
                if json {
                    print_json(&json!({
                        "kind": kind.label(),
                        "path": path.display().to_string(),
                        "fileStatus": file_status,
                        "fileStatusLabel": file_status.label(),
                    }));
                } else {
                    println!("{}", path.display());
                    if !file_status.is_ready() {
                        eprintln!(
                            "提示：核心文件{}；可执行 vpn-cc core install {}",
                            file_status.label(),
                            kind.label()
                        );
                    }
                }
                Ok(())
            }
            CoreCommand::Version => {
                let kind = core.core_kind();
                let (path, file_status) = core_target(&core);
                let version = if file_status.is_ready() {
                    crate::core::probe_version(kind, &path).await
                } else {
                    None
                };
                if json {
                    print_json(&json!({
                        "kind": kind.label(),
                        "path": path.display().to_string(),
                        "fileStatus": file_status,
                        "fileStatusLabel": file_status.label(),
                        "version": version,
                    }));
                } else if let Some(version) = version {
                    println!("{version}");
                } else if file_status.is_ready() {
                    println!("核心版本：未知（无法从 {} 读取版本）", path.display());
                } else {
                    println!(
                        "核心版本：未知（核心文件{}：{}）",
                        file_status.label(),
                        path.display()
                    );
                }
                Ok(())
            }
            CoreCommand::Use { kind } => {
                let parsed = CoreKind::from_label(&kind).ok_or_else(|| {
                    AppError::conflict("核心类型仅支持：mihomo / xray / sing-box")
                })?;
                let outcome = core.switch_kind(parsed).await?;
                let node_notice = {
                    let guard = lock_store(&store);
                    crate::failover::read_state(guard.file_path()).notice
                };
                let (expected, file_status) = core_target(&core);
                if json {
                    print_json(&json!({
                        "ok": true,
                        "kind": parsed.label(),
                        "previousKind": outcome.previous_kind.label(),
                        "wasRunning": outcome.was_running,
                        "switched": outcome.switched,
                        "started": outcome.started,
                        "fallbackToSystemProxy": outcome.fallback_to_system_proxy,
                        "nodeSwitchError": outcome.node_switch_error.as_deref(),
                        "path": expected.display().to_string(),
                        "fileStatus": file_status,
                        "fileStatusLabel": file_status.label(),
                        "nodeNotice": node_notice.clone(),
                    }));
                } else if !outcome.switched {
                    println!("当前已是核心类型：{}", parsed.label());
                } else if outcome.started {
                    if outcome.fallback_to_system_proxy {
                        println!(
                            "已切换核心类型并启动：{}（TUN 启动失败，已回退为系统代理）",
                            parsed.label()
                        );
                    } else {
                        println!("已切换核心类型并启动：{}", parsed.label());
                    }
                } else {
                    println!("已切换核心类型：{}", parsed.label());
                    if !file_status.is_ready() {
                        println!(
                            "核心文件{} {}；请自行下载后放入 {}，或执行 vpn-cc core install {}",
                            file_status.label(),
                            expected.display(),
                            paths::core_dir().display(),
                            parsed.label()
                        );
                    }
                }
                if !json {
                    if let Some(error) = outcome.node_switch_error {
                        eprintln!("{error}");
                    }
                    if let Some(notice) = node_notice {
                        println!("{notice}");
                    }
                }
                Ok(())
            }
            CoreCommand::Dir { value } => match value {
                None => {
                    let raw = paths::core_dir_raw();
                    let resolved = paths::core_dir();
                    if json {
                        print_json(&json!({
                            "raw": raw,
                            "path": resolved.display().to_string(),
                        }));
                    } else {
                        println!("配置值：{raw}");
                        println!("解析后路径：{}", resolved.display());
                    }
                    Ok(())
                }
                Some(raw) => {
                    if core.status().state != CoreState::Stopped {
                        return Err(AppError::conflict("请先停止核心，再修改核心目录"));
                    }
                    let _install_lock = acquire_all_core_install_guard("修改核心目录")?;
                    crate::storage::set_storage_field_unchecked(
                        paths::StorageField::Core,
                        &raw,
                    )?;
                    drop(_install_lock);
                    let dir = paths::core_dir();
                    let kind = core.core_kind();
                    let (expected, file_status) = core_target(&core);
                    if json {
                        print_json(&json!({
                            "ok": true,
                            "dir": dir.display().to_string(),
                            "path": expected.display().to_string(),
                            "fileStatus": file_status,
                            "fileStatusLabel": file_status.label(),
                        }));
                    } else {
                        println!("核心目录已设置：{}", dir.display());
                        if !file_status.is_ready() {
                            println!(
                                "核心文件{} {}；请自行下载后放入核心目录，或执行 vpn-cc core install {}",
                                file_status.label(),
                                expected.display(),
                                kind.label()
                            );
                        }
                    }
                    Ok(())
                }
            },
        },
        Command::Storage { cmd } => storage_command(&cmd, json),
        Command::Geo { cmd } => match cmd {
            GeoCommand::Install { files, force } => {
                let runtime = paths::runtime_dir();
                let selected = geo_files(&files)?;
                let installed = geo::install(&runtime, &selected, force).await?;
                if json {
                    print_json(&json!({
                        "ok": true,
                        "dir": runtime.display().to_string(),
                        "installed": installed
                            .iter()
                            .map(|(file, bytes)| json!({ "file": file, "bytes": bytes }))
                            .collect::<Vec<_>>(),
                    }));
                } else if installed.is_empty() {
                    println!("[geo] Geo 数据已就绪，无需下载；如需重装请使用 --force");
                } else {
                    println!(
                        "[geo] 下载完成：{} 个文件；重启核心后 GEOSITE / GEOIP 规则生效",
                        installed.len()
                    );
                }
                Ok(())
            }
            GeoCommand::Status => {
                let runtime = paths::runtime_dir();
                let core_kind = core.core_kind();
                let geo_status = geo::status(&runtime);
                if json {
                    print_json(&geo_status_json(&runtime, core_kind, &geo_status));
                    return Ok(());
                }
                println!("Geo 目录：{}", runtime.display());
                for file in geo::FILES {
                    let path = runtime.join(file);
                    let size = std::fs::metadata(&path)
                        .map(|meta| format!("{:.1} MB", meta.len() as f64 / 1048576.0))
                        .unwrap_or_else(|_| "—".to_string());
                    println!(
                        "{file}：{}（{}）",
                        file_status_label(&runtime, &geo_status, file),
                        size
                    );
                }
                if let Some(hint) = geo::install_hint_for(&runtime, core_kind) {
                    println!("提示：{hint}");
                }
                Ok(())
            }
        },
        Command::Cli { cmd } => match cmd {
            CliCommand::Install => {
                let outcome = crate::register::install()?;
                if json {
                    print_json(&json!({
                        "ok": true,
                        "alreadyRegistered": outcome.already,
                        "method": outcome.method,
                        "location": outcome.location,
                        "target": outcome.target,
                        "hint": outcome.hint,
                    }));
                    return Ok(());
                }
                let label = match outcome.method {
                    "symlink" => "符号链接",
                    "path" => "用户 PATH",
                    other => other,
                };
                if outcome.already {
                    println!("已注册（{label}）：{}", outcome.location);
                } else {
                    println!("已注册命令行（{label}）：{}", outcome.location);
                    println!("指向：{}", outcome.target);
                }
                println!("{}", outcome.hint);
                Ok(())
            }
            CliCommand::Remove => {
                let outcome = crate::register::remove()?;
                if json {
                    print_json(&json!({
                        "ok": true,
                        "method": outcome.method,
                        "removed": outcome.removed,
                    }));
                    return Ok(());
                }
                if outcome.removed.is_empty() {
                    println!("未发现注册项，无需取消");
                } else {
                    for item in &outcome.removed {
                        println!("已取消注册：{item}");
                    }
                }
                Ok(())
            }
            CliCommand::Show => {
                let status = crate::register::status()?;
                if json {
                    print_json(&json!({
                        "exe": status.exe.display().to_string(),
                        "exeDir": status.exe_dir.display().to_string(),
                        "method": status.method,
                        "registered": status.registered,
                        "entries": status
                            .entries
                            .iter()
                            .map(|entry| json!({
                                "location": entry.location.display().to_string(),
                                "target": entry.target.display().to_string(),
                                "kind": entry.kind,
                                "current": entry.current,
                                "exists": entry.exists,
                                "ours": entry.ours,
                            }))
                            .collect::<Vec<_>>(),
                        "userPath": status.user_path,
                    }));
                    return Ok(());
                }
                let label = match status.method {
                    "symlink" => "符号链接",
                    "path" => "用户 PATH",
                    other => other,
                };
                println!("可执行文件：{}", status.exe.display());
                println!("可执行目录：{}", status.exe_dir.display());
                println!("注册方式：{label}");
                println!(
                    "注册状态：{}",
                    if status.registered {
                        "已注册"
                    } else {
                        "未注册"
                    }
                );
                if !status.entries.is_empty() {
                    println!("注册项：");
                    for (index, entry) in status.entries.iter().enumerate() {
                        println!(
                            "  {}. {} → {}（{}）",
                            index + 1,
                            entry.location.display(),
                            entry.target.display(),
                            if entry.current {
                                "生效中"
                            } else if !entry.exists {
                                "目标已失效"
                            } else {
                                "非当前版本"
                            }
                        );
                    }
                }
                if let Some(value) = &status.user_path {
                    if status.method == "path" {
                        println!("用户 PATH：{value}");
                    }
                }
                if !status.registered {
                    println!("提示：执行 vpn-cc cli install 后可在任意目录运行 vpn-cc");
                }
                Ok(())
            }
        },
    }
}

fn ui_bytes(value: u64) -> String {
    crate::ui::widgets::format_bytes(value)
}

fn pad_display(text: &str, width: usize) -> String {
    let current = crate::ui::layout::display_width(text);
    if current >= width {
        text.to_string()
    } else {
        format!("{text}{}", " ".repeat(width - current))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_refresh_period_like_the_tui() {
        assert_eq!(crate::store::refresh_period_label(5), "5 分钟");
        assert_eq!(crate::store::refresh_period_label(15), "15 分钟");
        assert_eq!(crate::store::refresh_period_label(30), "30 分钟");
        assert_eq!(crate::store::refresh_period_label(60), "1 小时");
    }

    #[test]
    fn core_install_child_requires_parent_lock_owner_context() {
        match command_install_lock(true, CoreKind::Mihomo) {
            Err(error) => assert_eq!(error.code, 409),
            Ok(_) => panic!("缺少父锁信息时不应跳过锁校验"),
        }
    }

    #[test]
    fn start_daemon_absolutizes_relative_core_path() {
        let relative = PathBuf::from("__vpn_cc_missing_core_dir__").join("mihomo");
        let args = daemon_extra_args(&Some(relative.clone()));
        assert_eq!(args.len(), 2);
        assert_eq!(args[0], "--core-path");
        let resolved = PathBuf::from(&args[1]);
        assert!(resolved.is_absolute());
        if let Ok(cwd) = std::env::current_dir() {
            assert_eq!(resolved, cwd.join(&relative));
        }

        if std::path::Path::new("Cargo.toml").is_file() {
            let resolved = absolute_child_path(std::path::Path::new("Cargo.toml"));
            assert_eq!(resolved, std::fs::canonicalize("Cargo.toml").unwrap());
        }

        let absolute = std::env::temp_dir().join("vpn-cc-core-path");
        assert_eq!(absolute_child_path(&absolute), absolute);
    }

    #[test]
    fn core_install_lock_conflicts_use_actionable_message() {
        let error =
            core_install_lock_error("修改核心目录", AppError::conflict("已有后台守护进程运行"));
        assert_eq!(error.code, 409);
        assert!(error.message.contains("正在安装或更新"));
        assert!(error.message.contains("修改核心目录"));

        let error = core_install_lock_error("修改核心目录", AppError::internal("锁文件写入失败"));
        assert_eq!(error.code, 500);
        assert_eq!(error.message, "锁文件写入失败");
    }

    #[test]
    fn core_install_busy_error_is_actionable() {
        let error = core_install_busy_error("修改核心目录");
        assert_eq!(error.code, 409);
        assert!(error.message.contains("正在安装或更新"));
        assert!(error.message.contains("修改核心目录"));
    }

    #[test]
    fn subscription_warnings_become_command_failures() {
        assert!(subscription_failure(&[]).is_none());
        let error = subscription_failure(&["订阅已保存，但重启核心失败：冲突".to_string()])
            .expect("部分失败应返回错误");
        assert_eq!(error.code, 500);
        assert!(error.message.contains("订阅已保存"));
    }

    #[test]
    fn stop_report_does_not_claim_proxy_restore_on_failure() {
        let (message, restored, warning) =
            stopped_report("系统代理还原失败：拒绝访问", false, false);
        assert!(!restored);
        assert_eq!(warning.as_deref(), Some("系统代理还原失败：拒绝访问"));
        assert!(message.contains("核心已停止"));
        assert!(message.contains("还原失败"));
        assert!(!message.contains("已还原为原设置"));

        let (message, restored, warning) = stopped_report("", false, false);
        assert!(restored);
        assert!(warning.is_none());
        assert!(message.contains("已还原"));
    }
}
