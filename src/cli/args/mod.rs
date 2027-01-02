use std::path::PathBuf;

use clap::{Parser, Subcommand};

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
    #[arg(long, global = true, help = "指定 Mihomo 可执行文件路径")]
    pub core_path: Option<PathBuf>,
    #[arg(long, global = true, help = "指定数据目录")]
    pub data_dir: Option<PathBuf>,
    #[arg(long, global = true, help = "设置监听端口（写入配置）")]
    pub port: Option<u16>,
    #[arg(long, global = true, help = "以 JSON 格式输出")]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 启动 Web 控制台
    ///
    /// 全局 --port 设置核心监听端口；--web-port 指定 Web 控制台端口。
    Web {
        #[command(subcommand)]
        cmd: Option<WebCommand>,
        /// Web 控制台端口
        #[arg(long)]
        web_port: Option<u16>,
        /// 不自动打开浏览器
        #[arg(long)]
        no_open: bool,
    },
    /// 启动 TUI 界面
    Tui,
    /// 启动代理核心并常驻前台（Ctrl+C 停止）
    ///
    /// 与 `vpn-cc web` 的区别：start 启动代理核心常驻；web 启动 Web 控制台。
    Start {
        /// 后台运行，关闭终端不退出
        #[arg(long, short = 'd')]
        daemon: bool,
    },
    /// 内部命令：后台守护进程入口
    #[command(name = "__serve", hide = true)]
    Serve,
    /// 内部命令：后台 Web 服务入口
    #[command(name = "__web-serve", hide = true)]
    ServeWeb {
        /// Web 控制台端口
        #[arg(long)]
        web_port: Option<u16>,
        /// Web 启动来源（icon / cli）
        #[arg(long, hide = true)]
        launch_source: Option<String>,
    },
    /// 停止核心并还原系统代理设置
    Stop,
    /// 查看运行状态
    Status,
    /// 查看活动连接
    #[command(visible_alias = "conn")]
    Connections,
    /// 查看或清空运行日志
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
    /// 分流规则管理
    Rules {
        #[command(subcommand)]
        cmd: RulesCommand,
    },
    /// 核心管理
    Core {
        #[command(subcommand)]
        cmd: CoreCommand,
    },
    /// 存储位置管理
    Storage {
        #[command(subcommand)]
        cmd: StorageCommand,
    },
    /// 命令行入口管理
    #[command(name = "cli")]
    Cli {
        #[command(subcommand)]
        cmd: CliCommand,
    },
    /// Geo 数据管理
    Geo {
        #[command(subcommand)]
        cmd: GeoCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum WebCommand {
    /// 查看 Web 服务状态
    Status,
    /// 停止 Web 服务
    Stop,
}

#[derive(Subcommand, Debug)]
pub enum LogsCommand {
    /// 清空运行日志
    Clear,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// 查看配置摘要
    Show,
    /// 查看或设置代理模式（global / rule）
    Mode {
        /// 代理模式；省略时查看
        #[arg(long)]
        value: Option<String>,
    },
    /// 查看或设置流量接管（system-proxy / tun）
    Capture {
        /// 流量接管；省略时查看
        #[arg(long)]
        value: Option<String>,
    },
    /// 查看或设置监听端口（1–65535）
    Port {
        /// 监听端口；省略时查看
        #[arg(long)]
        value: Option<u16>,
    },
    /// 查看或设置订阅更新周期（off / 0 / 6 / 12 / 24 / daily）
    ///
    /// 取值：off / 0 / 6 / 12 / 24 / daily；兼容 关闭、每天 03:00 等中文写法。
    #[command(name = "subscription-update")]
    SubscriptionUpdate {
        /// 周期（off / 0 / 6 / 12 / 24 / daily）；省略时查看
        #[arg(long)]
        cycle: Option<String>,
    },
    /// 查看或设置 Xray 连接保留时间（1–60 分钟）
    XrayConnMinutes {
        /// 分钟数；省略时查看
        #[arg(long)]
        value: Option<u32>,
    },
    /// 查看或设置节点探测（探测周期、探测地址、采样参数）
    Probe {
        /// 探测周期（5 / 15 / 30 / 60 分钟）
        #[arg(long)]
        cycle: Option<u32>,
        /// 探测地址（http / https URL）
        #[arg(long)]
        url: Option<String>,
        /// 采样次数（1–10，默认 5）
        #[arg(long)]
        samples: Option<u8>,
        /// 并发数（1–32，默认 8）
        #[arg(long)]
        concurrency: Option<u8>,
        /// 单次超时（毫秒，1000–15000，默认 5000）
        #[arg(long)]
        timeout: Option<u32>,
    },
}

#[derive(Subcommand, Debug)]
pub enum MirrorCommand {
    /// 查看 CDN 镜像与当前模式
    List,
    /// 添加 CDN 镜像（需以 https:// 开头，可含 {url} 占位符）
    Add {
        /// 镜像地址
        url: String,
    },
    /// 删除 CDN 镜像（序号、地址或主机名）
    Remove {
        /// 镜像序号、地址或主机名
        target: String,
    },
    /// 查看或设置 CDN 模式（mixed / direct / mirror）
    Mode {
        /// CDN 模式；省略时查看
        #[arg(long)]
        value: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum SubscriptionCommand {
    /// 查看订阅列表（* 标记当前订阅）
    List,
    /// 添加订阅（未设置当前订阅时自动设为当前并拉取）
    Add {
        /// 订阅地址
        url: String,
    },
    /// 切换当前订阅并拉取
    Use {
        /// 订阅序号、地址或主机名
        target: String,
    },
    /// 删除订阅（当前订阅删除后自动切换首条并拉取）
    Remove {
        /// 订阅序号、地址或主机名
        target: String,
    },
    /// 修改订阅地址（当前订阅修改后重新拉取）
    Edit {
        /// 订阅序号、地址或主机名
        target: String,
        /// 新订阅地址
        url: String,
    },
    /// 刷新订阅（省略目标时使用当前订阅）
    ///
    /// 当前订阅：完整拉取并应用节点配置；非当前订阅：仅更新该条目的节点数据。仅更新流量与到期信息请使用 `info --refresh`。
    Refresh {
        /// 订阅序号、ID、地址或主机名；省略时使用当前订阅
        target: Option<String>,
    },
    /// 查看订阅详情与流量信息
    Info {
        /// 订阅序号、ID、地址或主机名；省略时使用当前订阅
        target: Option<String>,
        /// 仅更新流量与到期信息（不修改节点、不重启核心）
        #[arg(long)]
        refresh: bool,
    },
    /// 查看当前订阅摘要
    Show,
}

#[derive(Subcommand, Debug)]
pub enum NodeCommand {
    /// 查看节点列表
    List,
    /// 切换出口节点
    Use {
        /// 节点名称
        name: String,
    },
    /// 节点测速（指定节点，或使用 --all 测速全部节点）
    Test {
        /// 节点名称（不可与 --all 同时使用）
        name: Option<String>,
        /// 测速全部节点
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum RulesCommand {
    /// 查看分流规则
    Show,
    /// 设置分流规则（文件路径；省略或 - 读取标准输入）
    Set {
        /// 规则文件；省略或 - 为标准输入
        file: Option<String>,
    },
    /// 重置为默认规则
    Reset,
}

#[derive(Subcommand, Debug)]
pub enum CoreCommand {
    /// 安装核心（默认全部，已存在跳过，--force 重装）
    Install {
        /// 核心类型（mihomo / xray / sing-box / all，默认 all）
        #[arg(value_name = "KIND")]
        kinds: Vec<String>,
        /// 强制重新下载
        #[arg(long)]
        force: bool,
    },
    /// 显示核心可执行文件路径
    Path,
    /// 显示核心版本
    Version,
    /// 切换当前核心类型
    Use {
        /// 核心类型
        kind: String,
    },
    /// 查看或设置核心目录（相对程序目录或绝对路径）
    Dir {
        /// 目录；省略时查看
        value: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum StorageCommand {
    /// 查看存储目录
    Show,
    /// 修改指定目录并迁移现有文件
    SetField {
        /// 字段（bin / config / core / data）
        field: String,
        /// 相对程序目录或绝对路径
        path: String,
    },
    /// 迁移旧版数据目录（vpn-cc-data）
    Migrate {
        /// 仅输出迁移计划，不执行迁移
        #[arg(long)]
        dry_run: bool,
    },
    /// 初始化或修复目录结构
    Repair,
    /// 打开程序所在目录
    Open,
}

#[derive(Subcommand, Debug)]
pub enum GeoCommand {
    /// 安装 Geo 数据（默认全部，已存在跳过，--force 重装）
    Install {
        /// 目标文件（geosite / metadb / asn / mmdb / geoip / all，默认 all）
        #[arg(value_name = "FILE")]
        files: Vec<String>,
        /// 强制重新下载
        #[arg(long)]
        force: bool,
    },
    /// 查看 Geo 数据状态
    Status,
}

#[derive(Subcommand, Debug)]
pub enum CliCommand {
    /// 注册命令行入口（Unix 使用符号链接，Windows 写入用户 PATH）
    Install,
    /// 移除命令行入口
    Remove,
    /// 查看注册状态
    Show,
}

