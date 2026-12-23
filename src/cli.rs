use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::config::ProxyMode;
use crate::core::{geo, CoreKind, CoreOptions, CoreState, MihomoCore};
use crate::daemon;
use crate::error::{AppError, AppResult};
use crate::install::MirrorMode;
use crate::paths;
use crate::store::{lock_store, refresh_period_label, Store};
use crate::subscription::fetch_subscription;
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
    },
    /// 停止核心并还原系统代理
    Stop,
    /// 查看运行状态总览
    Status,
    /// 查看活动连接
    #[command(visible_alias = "conn")]
    Connections,
    /// 查看运行日志
    Logs,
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
    /// 命令行入口（把 vpn-cc 注册到系统 PATH）
    #[command(name = "cli")]
    Cli {
        #[command(subcommand)]
        cmd: CliCommand,
    },
    /// Geo 数据（GeoSite.dat / Country.mmdb）管理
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
pub enum ConfigCommand {
    /// 查看配置摘要（核心、端口、模式、测速刷新周期、CDN 模式与镜像）
    Show,
    /// 查看或设置代理模式：global / rule
    Mode {
        /// 代理模式；省略时为查看
        value: Option<String>,
    },
    /// 查看或设置监听端口：1–65535
    Port {
        /// 监听端口；省略时为查看
        value: Option<u16>,
    },
    /// 查看或设置测速刷新周期：15 / 30 / 60（分钟）
    #[command(visible_alias = "refresh")]
    RefreshMinutes {
        /// 分钟数；省略时为查看
        value: Option<u32>,
    },
    /// 查看或设置 Xray 连接保留时间：1–60（分钟）
    XrayConnMinutes {
        /// 分钟数；省略时为查看
        value: Option<u32>,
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
    /// 导入订阅地址（会重启核心并补齐 Geo 数据）
    Import {
        /// 订阅地址
        url: String,
    },
    /// 刷新已保存的订阅
    Refresh,
    /// 查看订阅摘要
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
        /// 重新下载已安装的核心
        #[arg(long)]
        force: bool,
    },
    /// 显示解析到的核心可执行文件路径
    Path,
    /// 显示核心版本（未运行时直接探测可执行文件）
    Version,
    /// 切换当前核心类型（mihomo / xray / sing-box，需核心已停止）
    Use {
        /// 核心类型
        kind: String,
    },
    /// 查看或设置核心目录（相对运行文件目录或绝对路径）
    Dir {
        /// 目录；省略时为查看
        value: Option<String>,
    },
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

fn local_proxy_port(core: &Arc<MihomoCore>, store: &Arc<Mutex<Store>>) -> Option<u16> {
    core.is_running()
        .then(|| lock_store(store).settings().mixed_port)
}

async fn ensure_geo_after_start(
    core: &Arc<MihomoCore>,
    store: &Arc<Mutex<Store>>,
) -> AppResult<()> {
    let runtime_dir = paths::runtime_dir();
    if geo::is_ready(&runtime_dir) {
        return Ok(());
    }
    println!("[geo] Geo 数据缺失，开始下载…");
    let downloaded = geo::ensure_downloaded(&runtime_dir, core.clone())
        .await
        .map_err(|error| {
            AppError::bad_gateway(format!(
                "Geo 数据下载失败：{}；可执行 vpn-cc geo install 重试",
                error.message
            ))
        })?;
    if !downloaded {
        return Ok(());
    }
    let rule = {
        let guard = lock_store(store);
        guard.settings().proxy_mode == ProxyMode::Rule
    };
    if rule && core.status().state == CoreState::Running {
        match core.restart().await {
            Ok(()) => println!("[geo] Geo 数据已就绪，核心已重启，GEOSITE / GEOIP 规则生效"),
            Err(error) => eprintln!("[geo] Geo 数据已就绪，重启核心失败：{}", error.message),
        }
    } else {
        println!("[geo] Geo 数据已就绪");
    }
    Ok(())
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

async fn wait_foreground(core: &Arc<MihomoCore>, store: &Arc<Mutex<Store>>) -> AppResult<()> {
    let owner = std::process::id();
    let stop = shutdown_signal();
    tokio::pin!(stop);
    let geo = ensure_geo_after_start(core, store);
    tokio::pin!(geo);
    let mut geo_pending = true;
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(()),
            result = &mut geo, if geo_pending => {
                geo_pending = false;
                if let Err(error) = result {
                    eprintln!("[geo] {}", error.message);
                    let _ = core.stop().await;
                    return Err(error);
                }
            }
            _ = tokio::time::sleep(daemon::CONTROL_POLL) => {
                if daemon::take_request(&paths::stop_request_path(), owner) {
                    return Ok(());
                }
                if daemon::take_request(&paths::reload_request_path(), owner) {
                    let reload = lock_store(store).reload().map_err(|error| error.message);
                    match reload {
                        Ok(()) => {
                            if let Err(error) = core.restart().await {
                                eprintln!("[core] 重载失败：{}", error.message);
                            }
                        }
                        Err(message) => eprintln!("[core] 重新读取设置失败：{message}"),
                    }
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
    };
    daemon::write_info(&info_path, &base)?;
    let outcome = async {
        core.set_host_mode(crate::core::HOST_MODE_DAEMON);
        core.start().await?;
        let started = daemon::DaemonInfo {
            core_pid: core.status().pid,
            ..base.clone()
        };
        daemon::write_info(&info_path, &started)?;
        serve_control(core.clone(), store, owner).await;
        core.stop().await
    }
    .await;
    daemon::clear_info(&info_path, owner);
    daemon::clear_request(&paths::stop_request_path());
    daemon::clear_request(&paths::reload_request_path());
    drop(lock);
    outcome
}

async fn serve_control(core: Arc<MihomoCore>, store: Arc<Mutex<Store>>, owner: u32) {
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let geo = ensure_geo_after_start(&core, &store);
    tokio::pin!(geo);
    let mut geo_pending = true;
    loop {
        tokio::select! {
            _ = &mut shutdown => return,
            result = &mut geo, if geo_pending => {
                geo_pending = false;
                match result {
                    Ok(()) => sync_daemon_core_pid(&core),
                    Err(error) => eprintln!("[daemon] Geo 数据准备失败：{}", error.message),
                }
            }
            _ = tokio::time::sleep(daemon::CONTROL_POLL) => {
                if daemon::take_request(&paths::stop_request_path(), owner) {
                    return;
                }
                if daemon::take_request(&paths::reload_request_path(), owner) {
                    let reload = lock_store(&store).reload().map_err(|error| error.message);
                    match reload {
                        Ok(()) => match core.restart().await {
                            Ok(()) => sync_daemon_core_pid(&core),
                            Err(error) => eprintln!("[daemon] 重载失败：{}", error.message),
                        },
                        Err(message) => eprintln!("[daemon] 重新读取设置失败：{message}"),
                    }
                }
            }
        }
    }
}

fn sync_daemon_core_pid(core: &MihomoCore) {
    let path = paths::daemon_path();
    let Some(mut info) = daemon::read_info(&path) else {
        return;
    };
    if info.pid != std::process::id() {
        return;
    }
    info.core_pid = core.status().pid;
    let _ = daemon::write_info(&path, &info);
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

async fn start_web_command(
    store: &Arc<Mutex<Store>>,
    web_port: Option<u16>,
    no_open: bool,
    core_path: &Option<PathBuf>,
    data_dir: &Option<PathBuf>,
    json: bool,
) -> AppResult<()> {
    if let Some(info) = crate::web::launch::live_info() {
        let open_url = info.open_url();
        let opened = if no_open {
            false
        } else {
            crate::web::launch::open_browser(&open_url).await
        };
        return report_web_start(info, true, no_open, opened, json);
    }
    let port = web_port.unwrap_or_else(paths::default_web_port);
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
    let absolute_path = |path: &std::path::Path| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    };
    let mut base_args: Vec<String> = Vec::new();
    if let Some(path) = core_path {
        base_args.push("--core-path".to_string());
        base_args.push(absolute_path(path).display().to_string());
    }
    if let Some(dir) = data_dir {
        base_args.push("--data-dir".to_string());
        base_args.push(absolute_path(dir).display().to_string());
    }
    let log_path = paths::web_log_path();
    let outcome = crate::web::launch::launch(port, &base_args, &log_path).await?;
    let opened = if no_open {
        false
    } else {
        crate::web::launch::open_browser(&outcome.info.open_url()).await
    };
    report_web_start(outcome.info, outcome.already_running, no_open, opened, json)
}

fn web_status(json: bool) -> AppResult<()> {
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
    store: &Arc<Mutex<Store>>,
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
    let mut extra_args: Vec<String> = Vec::new();
    if let Some(path) = core_path {
        extra_args.push("--core-path".to_string());
        extra_args.push(path.display().to_string());
    }
    let log_path = paths::daemon_log_path();
    let child = daemon::spawn_detached(&extra_args, &log_path)?;
    let ready = daemon::wait_ready(&paths::daemon_path(), child, daemon::START_TIMEOUT).await;
    let port = { lock_store(store).settings().mixed_port };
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
        None => Err(AppError::internal(format!(
            "后台守护进程在 {} 秒内未就绪，请查看日志：{}",
            daemon::START_TIMEOUT.as_secs(),
            log_path.display()
        ))),
    }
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
    let is_rule = {
        let guard = lock_store(store);
        guard.settings().proxy_mode == ProxyMode::Rule
    };
    if !is_rule {
        return None;
    }
    geo::install_hint(&paths::runtime_dir())
}

fn config_summary(store: &Arc<Mutex<Store>>) -> Value {
    let guard = lock_store(store);
    let settings = guard.settings();
    json!({
        "core": {
            "kind": settings.core_type.label(),
            "dir": paths::core_dir().display().to_string(),
            "dirRaw": paths::core_dir_raw(),
        },
        "proxy": {
            "mode": settings.proxy_mode.as_str(),
            "modeLabel": settings.proxy_mode.label(),
            "port": settings.mixed_port,
            "address": format!("127.0.0.1:{}", settings.mixed_port),
            "refreshMinutes": settings.refresh_minutes,
            "xrayConnMinutes": settings.xray_conn_minutes,
        },
        "cdn": {
            "mode": settings.mirror_mode.code(),
            "modeLabel": settings.mirror_mode.label(),
            "mirrors": settings.mirrors,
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
fn core_target(core: &MihomoCore, override_path: Option<&PathBuf>) -> (PathBuf, bool) {
    if let Ok(path) = core.resolve_core_path() {
        return (path, true);
    }
    if let Some(path) = override_path {
        return (path.clone(), false);
    }
    let kind = core.core_kind();
    let fallback = paths::core_candidates(kind)
        .into_iter()
        .next()
        .unwrap_or_else(|| paths::core_dir().join(kind.file_name()));
    (fallback, false)
}

pub async fn run(cli: Cli) -> AppResult<()> {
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
    if let Some(port) = cli.port {
        lock_store(&store).set_mixed_port(port)?;
    }
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: cli.core_path.clone(),
            controller_port: paths::default_controller_port(),
        },
    );
    core.initialize().await;
    if report.initialized {
        core.add_log(
            &format!("首次运行：已初始化目录 {}", report.root.display()),
            "info",
        );
    }
    let json = cli.json;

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
                )
                .await
            }
        },
        Command::ServeWeb { web_port } => {
            let port = web_port.unwrap_or_else(paths::default_web_port);
            crate::config::validate_port(port as u32, "Web 端口")?;
            core.set_host_mode(crate::core::HOST_MODE_WEB);
            crate::web::run_web_server(core, store, port).await
        }
        Command::Tui => ui::run_tui(core, store).await,
        Command::Start { daemon: background } => {
            if background {
                return start_background(&core, &store, &cli.core_path, json).await;
            }
            core.set_host_mode(crate::core::HOST_MODE_START);
            core.start().await?;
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
            core.stop().await?;
            if json {
                print_json(&json!({
                    "ok": true,
                    "state": "stopped",
                    "proxyAddress": status.proxy_address,
                    "pid": pid,
                }));
            } else {
                println!("已停止核心，系统代理已还原");
            }
            Ok(())
        }
        Command::Serve => serve_daemon(core, store).await,
        Command::Stop => {
            core.stop().await?;
            if json {
                print_json(&json!({"ok": true, "state": "stopped"}));
            } else {
                println!("本地代理已停止，系统代理已还原为原设置");
            }
            Ok(())
        }
        Command::Status => {
            let status = core.status();
            let daemon = daemon::live_info(&paths::daemon_path());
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
            let expected = paths::core_dir().join(kind.file_name());
            let geo_status = geo::status(&paths::runtime_dir());
            let hint = geo::install_hint(&paths::runtime_dir());
            if json {
                print_json(&json!({
                    "core": {
                        "state": status.state.label(),
                        "running": status.state == CoreState::Running,
                        "pid": status.pid,
                        "kind": kind.label(),
                        "dir": paths::core_dir().display().to_string(),
                        "path": expected.display().to_string(),
                        "fileFound": expected.is_file(),
                        "version": status.version,
                        "lastError": status.last_error,
                    },
                    "proxy": {
                        "address": status.proxy_address,
                        "mode": status.proxy_mode.as_str(),
                        "modeLabel": status.proxy_mode.label(),
                    },
                    "geo": {
                        "dir": paths::runtime_dir().display().to_string(),
                        "geosite": geo_status.geosite,
                        "mmdb": geo_status.mmdb,
                        "hint": hint,
                    },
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
            let run_mode_text = match &daemon {
                Some(info) => format!("后台守护（PID {}，日志文件 {}）", info.pid, info.log_path),
                None if status.running => "前台运行".to_string(),
                None => "未运行".to_string(),
            };
            println!("运行方式：{run_mode_text}");
            println!("本地代理地址：{}", status.proxy_address);
            println!("数据目录：{}", paths::data_directory().display());
            println!("核心类型：{}", kind.label());
            println!("核心目录：{}", paths::core_dir().display());
            println!(
                "核心文件：{}（{}）",
                expected.display(),
                if expected.is_file() {
                    "已找到"
                } else {
                    "未找到"
                }
            );
            println!("代理模式：{}", status.proxy_mode.label());
            println!(
                "Geo 数据：GeoSite.dat {}，Country.mmdb {}（{}）",
                if geo_status.geosite {
                    "就绪"
                } else {
                    "缺失"
                },
                if geo_status.mmdb { "就绪" } else { "缺失" },
                paths::runtime_dir().display()
            );
            if let Some(hint) = hint {
                println!("提示：{hint}");
            }
            println!(
                "核心版本：{}",
                if status.version.is_empty() {
                    "未知"
                } else {
                    status.version.as_str()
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
        Command::Logs => {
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
                let refresh_minutes =
                    summary["proxy"]["refreshMinutes"].as_u64().unwrap_or(0) as u32;
                println!("测速刷新周期：{}", refresh_period_label(refresh_minutes));
                let xray_conn_minutes =
                    summary["proxy"]["xrayConnMinutes"].as_u64().unwrap_or(0) as u32;
                println!("Xray 连接保留：{xray_conn_minutes} 分钟");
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
                        if let Some(hint) = geo::install_hint(&paths::runtime_dir()) {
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
            ConfigCommand::RefreshMinutes { value } => match value {
                None => {
                    let minutes = {
                        let guard = lock_store(&store);
                        guard.settings().refresh_minutes
                    };
                    if json {
                        print_json(&json!({ "refreshMinutes": minutes }));
                    } else {
                        println!("测速刷新周期：{}", refresh_period_label(minutes));
                    }
                    Ok(())
                }
                Some(minutes) => {
                    lock_store(&store).set_refresh_minutes(minutes)?;
                    if json {
                        print_json(&json!({ "ok": true, "refreshMinutes": minutes }));
                    } else {
                        println!("测速刷新周期已设置为 {}", refresh_period_label(minutes));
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
            SubscriptionCommand::Import { url } => {
                let result = fetch_subscription(&url, local_proxy_port(&core, &store)).await?;
                {
                    let mut store = lock_store(&store);
                    store.set_subscription(&url, &result)?;
                }
                core.restart().await?;
                ensure_geo_after_start(&core, &store).await?;
                if json {
                    print_json(&json!({
                        "ok": true,
                        "imported": result.proxies.len(),
                        "skipped": result.skipped.len(),
                        "sourceType": result.source_type,
                    }));
                } else {
                    println!(
                        "订阅已导入：新增 {} 个节点，跳过 {} 个（来源：{}）",
                        result.proxies.len(),
                        result.skipped.len(),
                        result.source_type
                    );
                }
                Ok(())
            }
            SubscriptionCommand::Refresh => {
                let saved = {
                    let store = lock_store(&store);
                    store.settings().subscription_url.clone()
                };
                if saved.is_empty() {
                    return Err(AppError::conflict(
                        "尚未保存订阅地址；请先执行 vpn-cc subscription import <url>",
                    ));
                }
                let result = fetch_subscription(&saved, local_proxy_port(&core, &store)).await?;
                {
                    let mut store = lock_store(&store);
                    store.set_subscription(&saved, &result)?;
                }
                core.restart().await?;
                ensure_geo_after_start(&core, &store).await?;
                if json {
                    print_json(&json!({
                        "ok": true,
                        "imported": result.proxies.len(),
                        "skipped": result.skipped.len(),
                    }));
                } else {
                    println!(
                        "订阅刷新完成：{} 个节点，跳过 {} 个",
                        result.proxies.len(),
                        result.skipped.len()
                    );
                }
                Ok(())
            }
            SubscriptionCommand::Show => {
                let (summary, nodes) = {
                    let store = lock_store(&store);
                    (store.summary(), store.settings().proxies.len())
                };
                if json {
                    print_json(&json!({
                        "origin": summary.origin,
                        "updatedAt": summary.updated_at,
                        "nodes": nodes,
                        "skipped": summary
                            .skipped
                            .iter()
                            .map(|item| json!({ "index": item.index, "reason": item.reason }))
                            .collect::<Vec<_>>(),
                    }));
                    return Ok(());
                }
                println!(
                    "订阅来源：{}",
                    summary.origin.unwrap_or_else(|| "尚未配置".to_string())
                );
                println!(
                    "更新时间：{}",
                    summary.updated_at.unwrap_or_else(|| "—".to_string())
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
                    println!("尚未导入节点；请先执行 vpn-cc subscription import <url>");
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
                    let results = core.test_all().await?;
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
                    println!("分流规则已重置为默认，共 {} 条", saved.len());
                }
                Ok(())
            }
        },
        Command::Core { cmd } => match cmd {
            CoreCommand::Install { kinds, force } => {
                let selected = install_kinds(&kinds)?;
                let total = selected.len();
                let mut failures = Vec::new();
                let mut installed: Vec<Value> = Vec::new();
                for kind in selected {
                    match crate::install::install_core(kind, force).await {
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
                let (path, found) = core_target(&core, cli.core_path.as_ref());
                if json {
                    print_json(&json!({
                        "kind": kind.label(),
                        "path": path.display().to_string(),
                        "fileFound": found,
                    }));
                } else {
                    println!("{}", path.display());
                    if !found {
                        eprintln!(
                            "提示：未找到核心文件；可执行 vpn-cc core install {}",
                            kind.label()
                        );
                    }
                }
                Ok(())
            }
            CoreCommand::Version => {
                let kind = core.core_kind();
                let (path, found) = core_target(&core, cli.core_path.as_ref());
                let version = if found {
                    crate::core::probe_version(kind, &path).await
                } else {
                    None
                };
                if json {
                    print_json(&json!({
                        "kind": kind.label(),
                        "path": path.display().to_string(),
                        "fileFound": found,
                        "version": version,
                    }));
                } else if let Some(version) = version {
                    println!("{version}");
                } else if found {
                    println!("核心版本：未知（无法从 {} 读取版本）", path.display());
                } else {
                    println!("核心版本：未知（未找到 {}）", path.display());
                }
                Ok(())
            }
            CoreCommand::Use { kind } => {
                let parsed = CoreKind::from_label(&kind).ok_or_else(|| {
                    AppError::conflict("核心类型仅支持：mihomo / xray / sing-box")
                })?;
                if core.status().state != CoreState::Stopped {
                    return Err(AppError::conflict("请先停止核心，再切换核心类型"));
                }
                {
                    let mut store = lock_store(&store);
                    store.set_core_kind(parsed)?;
                }
                core.clear_delays();
                let expected = paths::core_dir().join(parsed.file_name());
                let found = expected.is_file();
                if json {
                    print_json(&json!({
                        "ok": true,
                        "kind": parsed.label(),
                        "path": expected.display().to_string(),
                        "fileFound": found,
                    }));
                } else {
                    println!("已切换核心类型：{}", parsed.label());
                    if !found {
                        println!(
                            "未找到核心文件 {}；请自行下载后放入 {}，或执行 vpn-cc core install {}",
                            expected.display(),
                            paths::core_dir().display(),
                            parsed.label()
                        );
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
                    paths::save_core_dir(&raw)?;
                    let dir = paths::core_dir();
                    let kind = core.core_kind();
                    let expected = dir.join(kind.file_name());
                    let found = expected.is_file();
                    if json {
                        print_json(&json!({
                            "ok": true,
                            "dir": dir.display().to_string(),
                            "path": expected.display().to_string(),
                            "fileFound": found,
                        }));
                    } else {
                        println!("核心目录已设置：{}", dir.display());
                        if !found {
                            println!(
                                "未找到核心文件 {}；请自行下载后放入核心目录，或执行 vpn-cc core install {}",
                                expected.display(),
                                kind.label()
                            );
                        }
                    }
                    Ok(())
                }
            },
        },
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
                let geo_status = geo::status(&runtime);
                let size_of = |file: &str| {
                    std::fs::metadata(runtime.join(file))
                        .map(|meta| meta.len())
                        .unwrap_or(0)
                };
                if json {
                    print_json(&json!({
                        "dir": runtime.display().to_string(),
                        "files": {
                            geo::GEOSITE_FILE: {
                                "ready": geo_status.geosite,
                                "bytes": size_of(geo::GEOSITE_FILE),
                            },
                            geo::MMDB_FILE: {
                                "ready": geo_status.mmdb,
                                "bytes": size_of(geo::MMDB_FILE),
                            },
                        },
                        "hint": geo::install_hint(&runtime),
                    }));
                    return Ok(());
                }
                println!("Geo 目录：{}", runtime.display());
                for (file, ready) in [
                    (geo::GEOSITE_FILE, geo_status.geosite),
                    (geo::MMDB_FILE, geo_status.mmdb),
                ] {
                    let path = runtime.join(file);
                    let size = std::fs::metadata(&path)
                        .map(|meta| format!("{:.1} MB", meta.len() as f64 / 1048576.0))
                        .unwrap_or_else(|_| "—".to_string());
                    println!(
                        "{file}：{}（{}）",
                        if ready { "就绪" } else { "缺失" },
                        size
                    );
                }
                if let Some(hint) = geo::install_hint(&runtime) {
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
    #[test]
    fn formats_refresh_period_like_the_tui() {
        assert_eq!(crate::store::refresh_period_label(15), "15 分钟");
        assert_eq!(crate::store::refresh_period_label(30), "30 分钟");
        assert_eq!(crate::store::refresh_period_label(60), "1 小时");
    }
}
