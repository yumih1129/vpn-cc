<div align="center">
  <img src="assets/illustrations/banner.svg" alt="VPN-CC 本地代理控制台" width="100%">
  <p>
    <img alt="version" src="https://img.shields.io/badge/version-0.2.9-38bdf8?style=flat-square">
    <img alt="license" src="https://img.shields.io/badge/license-Apache--2.0-4ade80?style=flat-square">
    <img alt="rust" src="https://img.shields.io/badge/rust-1.88%2B-fbbf24?style=flat-square">
    <img alt="platform" src="https://img.shields.io/badge/macOS%20%7C%20Linux%20%7C%20Windows-0b1220?style=flat-square">
  </p>
  <p><b>VPN-CC 本地代理控制台</b>：单可执行文件集成 Web 控制台、终端 TUI 与命令行，统一管理订阅、节点、分流规则、代理核心与流量。</p>
</div>

## 目录

- [核心特性](#核心特性)
- [界面预览](#界面预览)
- [快速开始](#快速开始)
- [工作原理](#工作原理)
- [多核心支持](#多核心支持)
- [Web 控制台](#web-控制台)
- [TUI 终端界面](#tui-终端界面)
- [命令行](#命令行)
- [目录与配置](#目录与配置)
- [规则、Geo 与运行边界](#规则geo-与运行边界)
- [安装与打包](#安装与打包)
- [平台提示与排查](#平台提示与排查)
- [开源协议](#开源协议)

## 核心特性

- **单文件多入口**：默认启动 Web 控制台，同时支持 TUI 与完整 CLI；前端资源编译期嵌入二进制。
- **订阅即节点**：导入订阅链接自动解析、去重并校验节点，规避核心保留名，跳过不合法节点；每个订阅持久化唯一 ID，自动解析 `Subscription-Userinfo` 展示流量与到期信息。
- **多核心支持**：支持 mihomo（默认）、xray、sing-box，可在界面与 CLI 中下载、校验、更新和切换。
- **全局 / 规则分流**：内置 20 条默认规则，支持编辑、保存与重置，并按核心类型适配规则能力。
- **流量与连接监控**：展示上下行速率、累计流量、活动连接与进程；mihomo / sing-box 支持实时连接，Xray 支持近期访问记录与 Stats 统计。
- **系统代理与 TUN**：系统代理自动接管并在停止或退出时还原；支持 TUN 模式，macOS 图标版首次启用时按需授权安装 root Helper。
- **局域共享与后台守护**：支持局域网共享与防火墙状态展示；`start --daemon` 提供后台守护，Web / TUI 可续接核心会话。
- **统一配置与存储迁移**：Web、TUI、CLI 共用 `data/settings.json`；程序、配置、核心、数据四个目录可通过 `.vpn-cc-storage` 调整并迁移。

## 界面预览

当前版本界面如下；空状态画面展示首次使用或核心未运行时的界面。

### Web 控制台

| <img src="assets/screenshots/01.运行总览_Web.png" alt="Web 运行总览" width="100%"> | <img src="assets/screenshots/02.代理节点_Web.png" alt="Web 代理节点" width="100%"> |
| :---: | :---: |
| **运行总览** · 核心状态、流量趋势、订阅信息与运行日志 | **代理节点** · 搜索、筛选、排序、测速与切换出口 |
| <img src="assets/screenshots/03.连接监控_Web.png" alt="Web 连接监控" width="100%"> | <img src="assets/screenshots/04.订阅管理_Web.png" alt="Web 订阅管理" width="100%"> |
| **连接监控** · 活动连接、代理链路与流量统计 | **订阅管理** · 订阅地址、代理模式、默认规则、延迟检测与定时刷新 |

<p align="center">
  <img src="assets/screenshots/05.核心管理_Web.png" alt="Web 核心管理" width="86%">
</p>
<p align="center"><b>核心管理</b> · 核心信息、端口、系统平台、存储位置与 CDN 加速</p>

### TUI 终端界面

| <img src="assets/screenshots/01.运行总览.png" alt="TUI 运行总览" width="100%"> | <img src="assets/screenshots/02.代理节点.png" alt="TUI 代理节点" width="100%"> |
| :---: | :---: |
| **运行总览** · 总量、速率、核心信息、日志与 Geo 准备提示 | **代理节点** · 搜索、筛选、排序、测速与切换出口 |
| <img src="assets/screenshots/03.连接监控.png" alt="TUI 连接监控" width="100%"> | <img src="assets/screenshots/04.订阅管理.png" alt="TUI 订阅管理" width="100%"> |
| **连接监控** · 目标、进程、代理链路与流量 | **订阅管理** · 订阅地址、代理模式、规则、延迟检测与定时刷新 |

<p align="center">
  <img src="assets/screenshots/05.核心管理.png" alt="TUI 核心管理" width="86%">
</p>
<p align="center"><b>核心管理</b> · 存储位置、CDN、核心与 Geo 状态、局域共享</p>

> 截图位于 `assets/screenshots/`，设计插画位于 `assets/illustrations/`；命令行截图见「命令行」章节。

## 快速开始

### 下载即用（Release）

在 [Releases](https://github.com/yumih1129/vpn-cc/releases) 下载对应平台文件：

| 平台 | 下载文件 |
| --- | --- |
| macOS（Apple Silicon） | `vpn-cc-0.2.9-macos-arm64` |
| macOS（图标版 `.app`） | `vpn-cc.app.zip` |
| Linux x64 | `vpn-cc-0.2.9-linux-x64` |
| Windows x64 | `vpn-cc-0.2.9-windows-x64.exe` |

版本号与 `Cargo.toml` 一致，文件命名格式为 `vpn-cc-<版本>-<平台>-<架构>`。

macOS / Linux 赋予执行权限后运行；Windows 保持 `vpn-cc.exe` 原名直接运行。建议恢复默认名称 `vpn-cc`，与下文命令一致：

```bash
chmod +x vpn-cc-0.2.9-macos-arm64
mv vpn-cc-0.2.9-macos-arm64 vpn-cc
./vpn-cc
```

- **macOS 图标版**：下载 `vpn-cc.app.zip`，解压后双击 `vpn-cc.app` 打开浏览器 Web 控制台，不在 Dock 显示图标。
- **默认名称**：`vpn-cc` / `vpn-cc.exe` 可正常执行 `cli remove`。
- **带后缀文件名**：功能不变，`--version` 仍显示 `vpn-cc 0.2.9`；仅 `--help` 的 `Usage:` 显示实际文件名，Windows `cli install` 按 exe 文件名注册命令。

### 三步上手

运行 `vpn-cc` 默认启动后台 Web 服务并打开浏览器（默认 `http://127.0.0.1:7891`）；执行 `vpn-cc tui` 可打开终端界面。

<img src="assets/illustrations/flow.svg" alt="三步上手：装核心、导订阅、开代理" width="100%">

1. **安装核心**：在 Web「核心管理」安装，或执行 `vpn-cc core install`（默认全部，可指定 `mihomo` / `xray` / `sing-box`）。
2. **导入订阅**：在 Web「订阅管理」填写地址，或执行 `vpn-cc subscription import <订阅地址>`。
3. **启动代理**：在 Web 顶部点击「启动」，或执行 `vpn-cc start`（后台守护：`vpn-cc start --daemon`；TUI 按 `s`）。

客户端可指向 `127.0.0.1:7890`（默认监听端口）。mihomo / sing-box 为 HTTP / SOCKS 混合端口；Xray 在该端口提供 HTTP，并自动选择 `监听端口 + 1…+5` 的空闲端口提供 SOCKS。系统代理通常由程序自动接管。

首次运行在可执行文件同级初始化：

```text
bin/                 程序目录（预留；核心文件位于 core/）
core/                核心目录
config/.env          可选环境变量
data/settings.json   设置文件
data/logs/           Web / 守护日志
data/runtime/        运行配置、Geo 数据、会话文件、订阅调度状态与节点延迟时间
```

首次初始化写入 `data/.initialized`；自定义存储目录后生成 `.vpn-cc-storage`。

## 工作原理

<img src="assets/illustrations/architecture.svg" alt="运行架构：数据平面与控制平面" width="100%">

- **数据面**：应用 → 本地入口 `127.0.0.1:7890` → 代理核心 → 出口节点。
- **控制面**：Web / TUI / CLI 读写 `data/settings.json`，在 `data/runtime/` 生成核心配置。mihomo / sing-box 切换出口节点时热切换，Xray 重启核心；模式、规则、订阅等配置变更会重建配置并重启核心，后台守护托管时自动重载。
- **统一配置**：界面与命令行共用设置；外部修改后界面自动同步，CLI 前台 / 守护进程每秒检查共享设置文件并热加载定时任务配置；同步使用文件元数据快速判断，仅在变化时读取并校验，需要重启核心的项按提示处理。
- **系统代理**：macOS 使用 `networksetup`，Linux 使用 `gsettings`，Windows 写入注册表；接管失败仅记录日志，不阻断核心运行。
- **多实例与会话**：核心会话与系统代理备份记录属主 PID 与进程启动标识；同一数据目录只允许一个核心实例，系统代理操作跨进程串行化，PID 复用不会误判活跃属主。

## 多核心支持

| 能力 | mihomo（默认） | xray | sing-box |
| --- | --- | --- | --- |
| 全局 / 规则模式 | ✓ | ✓ | ✓ |
| 本地入口 | HTTP / SOCKS 混合端口 | HTTP，另自动分配 SOCKS 端口 | HTTP / SOCKS 混合端口 |
| 控制接口 | 有 | Stats API | Clash API |
| 切换出口 | 热切换 | 重启核心 | 热切换 |
| 连接监控 | 实时 | 最近 N 分钟（默认 5），单连接流量 —，总量用 Stats API | 实时 |
| 节点延迟检测 | 控制 API | 临时实例端到端探测 | 控制 API |
| 规则类型 | 全部 | 部分（其余忽略并提示） | 部分（其余忽略并提示） |
| Geo 数据 | `GeoSite.dat` + `Country.mmdb` | `GeoSite.dat` + `geoip.dat` | `GeoSite.dat` + `geoip.dat` |

- Xray 无连接控制接口，切换节点或修改规则会重启核心；连接列表来自访问日志，默认保留 5 分钟，可通过 `vpn-cc config xray-conn-minutes [1–60]` 调整。
- sing-box 1.14+ 通过 `evaluate` / `respond` 串联同组国内或国外 DNS 上游，首个有效响应生效；1.12 / 1.13 仅使用每组首个上游。
- 核心运行中切换核心类型会按事务顺序停止原核心并启动新核心（目标核心文件需已就绪，新核心启动失败会恢复原核心类型并尝试重启原核心；原 TUN 模式会优先尝试恢复，TUN 启动失败自动回退为系统代理；外部托管核心由托管进程执行并回传结果）；修改核心目录或监听端口前仍需先停止核心，新端口下次启动生效。

## Web 控制台

`vpn-cc` 默认仅启动后台 Web 服务，不自动启动核心；在页面顶部点击「启动」或执行 `vpn-cc start`。

```bash
vpn-cc                    # 后台启动 Web 服务（默认 127.0.0.1:7891）并打开默认浏览器
vpn-cc web                # 同上，可附加参数
vpn-cc web --web-port 8787 --no-open
vpn-cc web status         # 查看 Web 后台服务 PID、访问地址与日志
vpn-cc web stop           # 停止 Web 后台服务
vpn-cc tui                # 打开终端 TUI
```

- 服务仅监听 `127.0.0.1:7891`，每次启动生成访问令牌；访问地址形如 `http://127.0.0.1:7891/?token=...`，可通过 `vpn-cc web status` 查看。
- 关闭浏览器标签页不会停止服务；`vpn-cc web stop` 与页面「退出」按「进入退出态停止接收新操作 → 取消并等待下载任务 → 还原隧道配置 → 停止核心并还原系统代理（含管理员/root 托管的 TUN 守护核心）→ 关闭 Web 监听 → 清理信息/锁文件 → 校验端口已释放」同步执行，失败时保留 Web 运行并返回错误；Web 停止后页面倒计时 3 秒尝试关闭，等待超过 30 秒会显示超时提示。管理员/root 权限启动的 Web 需要使用相同权限查看或停止；状态文件因权限无法读取时 `web status` / `web` / `web stop` 会返回明确权限提示，避免误启第二个实例。
- 仅 Web 启动方式监听 Web 端口；`vpn-cc tui`、`vpn-cc status`、`vpn-cc node ...` 等不启动 Web 端口。
- 新打开的 Web / TUI 会续接已有核心会话，复用运行状态、节点、连接、流量与日志。
- Web UI 源码构建依赖 Node.js 20+ 与 pnpm（或 npm）；发布产物仍为单一可执行文件。

Web 页面包含五个视图：

- **运行总览**：流量总量、活动连接、可用节点、速率、核心与订阅信息、运行日志（支持清理日志）；Geo 异常时右下角显示状态提示。
- **代理节点**：搜索、协议 / 状态筛选、排序、测速与切换出口。
- **连接监控**：活动连接、目标、进程、网络、代理链路、单连接流量与开始时间；Xray 显示近期访问记录。
- **订阅管理**：订阅导入 / 行刷新 / 全部刷新、订阅列表展示剩余流量与到期时间、代理模式切换、20 条分流规则编辑 / 重置、延迟检测周期（15 / 30 / 60 分钟）与定时刷新周期（关闭 / 6 / 12 / 24 小时 / 每天 03:00）设置及下次检测时间 / 下次刷新时间、检测进行中进度展示。
- **核心管理**：核心类型、版本、文件状态、端口与进程；系统平台；四个存储位置；CDN 模式与镜像；核心 / Geo 多选并发下载；局域共享与防火墙状态。

## TUI 终端界面

执行 `vpn-cc tui` 打开终端界面，自动续接已运行的核心会话。

| 按键 | 作用 |
| --- | --- |
| `1`–`5` | 切换视图 |
| `Tab` / `Shift+Tab` | 下一 / 上一视图 |
| `↑↓` 或 `j` `k` | 移动选择 |
| `Enter` | 确认 / 编辑 / 切换 |
| `Esc` | 取消 / 关闭编辑 |
| `r` | 刷新（订阅管理视图刷新选中订阅，`R` 全部刷新；修饰键为全局刷新） |
| `s` | 启动 / 停止核心 |
| `T` | 切换明暗主题 |
| `q` / `Ctrl+C` | 退出界面；TUI 托管时停止核心并还原系统代理，其他入口托管时仅退出 |

| 视图 | 操作 |
| --- | --- |
| 运行总览 | `r` 刷新、`s` 启停核心、`c` 清理运行日志 |
| 代理节点 | `/` 搜索、`Enter` 切换出口、`t` 测速、`a` 全部测速、`p` 协议、`o` 排序、`f` 状态、`c` 清除筛选 |
| 连接监控 | `r` 刷新、`s` 启停核心 |
| 订阅管理 | `←→` / `Enter` 切换代理模式、延迟检测周期与定时刷新周期；`Enter` 编辑订阅地址或规则；`Ctrl+S` 保存规则；`r` 刷新选中订阅、`R` 全部刷新；`x` 重置默认规则；订阅列表宽窗口显示订阅地址 / 剩余流量 / 到期时间 / 更新时间四列，窄窗口保留订阅地址 / 更新时间两列；延迟检测与定时刷新区块分别独立显示下次检测时间、下次刷新时间 |
| 核心管理 | `←→` 切换核心类型（核心运行中会先停止原核心再启动新核心）；`Enter` 编辑目录 / 端口；`s` 启停核心；「存储位置」上下选择、`Enter` 编辑 / 保存、`Esc` 取消；「CDN 加速」`a` 添加、`d` 删除、`t` 测速、`m` 切模式；「核心列表」`Enter` 下载未就绪项、`u` 检查版本并更新、`Esc` 取消选中项下载；「局域共享」`←→` / `Enter` 切换、`r` 刷新 |

窗口最小 72×22，过小时提示放大；每个视图底部显示当前按键提示。

## 命令行

<p align="center">
  <img src="assets/screenshots/06.VPN-CC的CLI.png" alt="vpn-cc --help 命令总览" width="86%">
</p>
<p align="center"><b>命令行</b> · <code>vpn-cc --help</code> 分组命令</p>

全局选项：`--json`（机器可读输出）、`--port <端口>`（覆盖监听端口并写入设置，需先停止核心）、`--core-path <路径>`（指定 mihomo 可执行文件）、`--data-dir <目录>`（设置数据目录，受存储配置优先级约束）。

| 命令 | 说明 |
| --- | --- |
| `vpn-cc` / `vpn-cc web` | 后台启动 Web 控制台并打开默认浏览器（默认端口 `7891`，支持 `--web-port`、`--no-open`） |
| `vpn-cc web status` / `web stop` | 查看 / 停止后台 Web 控制台；`web stop` 同步还原隧道配置、停止核心并关闭 Web |
| `vpn-cc tui` | 打开终端 TUI（不启动 Web 端口） |
| `vpn-cc start [--daemon]` | 启动核心并常驻；`--daemon` / `-d` 转后台守护 |
| `vpn-cc stop` | 停止核心并还原系统代理 |
| `vpn-cc status` | 运行状态总览 |
| `vpn-cc connections`（别名 `conn`） | 活动连接 |
| `vpn-cc logs` / `vpn-cc logs clear` | 查看 / 清理运行日志 |
| `vpn-cc subscription`（别名 `sub`） | `list`、`add <地址>`、`use <目标>`、`remove <目标>`、`edit <目标> <地址>`、`refresh [目标]`、`info [目标] [--refresh]`、`import <地址>`、`show` |
| `vpn-cc node` | `list`、`use <名称>`、`test [名称] [--all]` |
| `vpn-cc config` | `show`、`mode [global\|rule]`、`port [端口]`、`delay-test-minutes [15\|30\|60]`（兼容 `refresh-minutes`）、`subscription-refresh-hours [off\|0\|6\|12\|24]`、`xray-conn-minutes [1–60]` |
| `vpn-cc rules` | `show`、`set [文件]`、`reset` |
| `vpn-cc core` | `install [类型…] [--force]`、`use <类型>`、`path`、`version`、`dir [路径]` |
| `vpn-cc storage` | `show`、`set <目录>`、`set-field <字段> <路径>`、`migrate [--dry-run]`、`repair`、`open` |
| `vpn-cc geo` | `install [geosite\|mmdb\|geoip\|all] [--force]`、`status` |
| `vpn-cc mirror` | `list`、`add <地址>`、`remove <序号\|地址>`、`mode [mixed\|direct\|mirror]` |
| `vpn-cc cli` | `install`、`remove`、`show` |

```bash
vpn-cc status --json
vpn-cc core install mihomo
vpn-cc subscription import "https://example.com/sub"
vpn-cc subscription info --refresh
vpn-cc subscription list
vpn-cc node test --all
vpn-cc config mode rule
vpn-cc config delay-test-minutes 30
vpn-cc config subscription-refresh-hours 12
vpn-cc rules set ./rules.txt
vpn-cc mirror add https://mirror.example.com/
vpn-cc geo install
vpn-cc cli install
```

完整说明见 `vpn-cc --help` 与 `vpn-cc <分组> --help`。

### 后台运行

```bash
vpn-cc start --daemon   # 分离守护进程后立即返回，关闭终端不退出
vpn-cc status           # 查看运行方式、PID 与日志路径
vpn-cc stop             # 通知守护进程停止核心并还原系统代理
```

- 日志：`data/logs/daemon.log`、`data/logs/web.log`；运行信息：`data/runtime/daemon.json`、`data/runtime/web.json`。
- 同一数据目录只允许一个后台守护；重复启动会提示已有 PID。
- 后台或界面入口运行核心时，新打开界面自动续接；TUI 退出仅关闭界面，Web「退出」或 `vpn-cc web stop` 会停止核心。
- 后台守护期间，Web / TUI / CLI 修改模式、规则或订阅时由守护进程自动重载核心；修改延迟检测 / 定时刷新等周期配置时，守护与前台 CLI 进程每秒检查共享设置文件并热加载，无需重启核心。
- 仅本机守护，不注册系统服务；注销或关机后结束，下次启动自动还原系统代理。

## 目录与配置

仅维护以下四个目录，默认相对可执行文件目录；Web、TUI、CLI 统一显示绝对路径。日志与运行时目录由数据目录派生：

```text
dist/vpn-cc                   可执行文件（Windows: vpn-cc.exe）
.vpn-cc-storage               可选布局配置（仅修改四目录后生成）
bin/                          程序目录（预留；核心文件位于 core/）
config/.env                   配置目录：可选环境变量
core/                         核心目录：mihomo / xray / sing-box
data/                         数据目录
  .initialized                首次初始化标记
  settings.json               订阅、节点、端口、模式、规则、DNS、局域共享、CDN 等设置
  system-proxy-backup.json    系统代理还原备份
  logs/                       Web / 守护日志
  runtime/                    运行配置、Geo 数据、会话文件、subscription-schedule.json、delay-test-schedule.json、delay-test-progress.json、node-delay-state.json、node-delay-history.jsonl、node-delay-history-state.json
```

```bash
vpn-cc storage show                        # 查看四个目录绝对路径
vpn-cc storage set <目录>                  # 修改程序目录并迁移
vpn-cc storage set-field <字段> <路径>     # 修改 bin / config / core / data 并迁移
vpn-cc storage migrate --dry-run           # 预览旧目录迁移计划
vpn-cc storage repair                      # 修复目录结构
vpn-cc storage open                        # 打开可执行文件所在目录
```

- 目录支持相对路径或绝对路径；绝对路径位于可执行文件目录内时保存为相对路径。目标不能与可执行文件目录相同或嵌套；已有目录会迁移，目标非空时拒绝覆盖。
- 修改前需停止核心与后台守护；CLI / TUI 会检查 Web 服务，核心下载任务进行中会拒绝修改。
- 修改 `bin` / `config` / `data` 后需重启生效；修改 `core` 后立即刷新核心路径。

| 环境变量 | 作用 |
| --- | --- |
| `CORE_DIR` | 旧式核心目录覆盖；存储位置未配置 `core` 时生效 |
| `MIHOMO_PATH` | 指定 mihomo 可执行文件，等同 `--core-path` |
| `RELAYSCOPE_DATA_DIR` | 旧式数据目录覆盖，等同 `--data-dir` |
| `CORE_MIRROR` | 自定义 CDN 镜像前缀（`,` 分隔），`direct` 仅直连 |
| `CORE_MIRROR_MODE` | CDN 模式：`mixed` / `direct` / `mirror` |
| `VPN_CC_GEO_SHA256_<FILE>` | 固定 Geo 文件可信 SHA-256 摘要 |

- **优先级**：`.vpn-cc-storage` 的 `coreDir` / `dataDir` 优先于旧式目录环境变量；`--core-path` / `MIHOMO_PATH` 优先。环境变量优先级：进程环境 > `config/.env` > 程序目录 `.env`（开发构建额外读取根目录 `.env`）。
- **热加载**：未被存储配置或显式环境变量覆盖时，核心停止且非过渡态时热加载 `CORE_DIR`、`MIHOMO_PATH` 的 `.env` 变更。
- **默认值**：mihomo、监听端口 `7890`、Web 端口 `7891`、控制端口 `9090`、全局模式、延迟检测周期 `30 分钟`、定时刷新 `关闭`、Xray 连接保留 `5 分钟`、CDN `混合探索`、内置 5 条镜像。

## 规则、Geo 与运行边界

### 分流规则

- 全局模式：忽略分流规则，代理流量全部走所选出口；规则模式：按规则匹配，未命中由 `MATCH` 兜底。
- 内置 20 条默认规则，支持界面与 CLI 编辑、保存、重置；最多 128 条，单条最多 256 字符。
- mihomo 支持全部规则类型；xray 支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`GEOSITE`、`GEOIP`、`DST-PORT`、`NETWORK`、`MATCH`；sing-box 额外支持 `PROCESS-NAME`。不支持的类型忽略并提示。
- `no-resolve` 在 mihomo 按规则生效；sing-box 通过顺序 `resolve` 兼容；xray 启动时告警并按 `IPIfNonMatch` 全局解析语义运行。
- 保存规则或切换模式会重启核心；后台守护托管时自动重载。

### Geo 数据

- Geo 文件位于 `data/runtime/`：`GeoSite.dat`、`Country.mmdb`、`geoip.dat`。mihomo 使用 GeoSite + MMDB；xray 使用 GeoSite + GeoIP（就绪项复制到 `data/runtime/xray-assets/`）；sing-box 从 `.ready` 校验后的文件生成 `data/runtime/singbox-rulesets/*.json` 本地规则集。
- Geo 不可用时对应 `GEOSITE` / `GEOIP` 规则临时不生效，核心可离线启动。启动或导入订阅时会按核心类型后台补齐；规则模式且核心运行时，下载完成后尝试自动重启核心使规则生效；启动初始化时清理超过 1 小时的 Geo 下载 / 上传临时残留文件与目录。
- `vpn-cc geo install` 默认安装全部文件，也支持按 `geosite` / `mmdb` / `geoip` 安装；`--force` 强制重装。安装校验现有文件摘要，失败时保留已就绪文件。
- 摘要仅取自官方 `api.github.com` 或 `VPN_CC_GEO_SHA256_<FILE>`；镜像仅用于下载，所有线路均需通过 SHA-256 校验。
- Web 核心列表上传 Geo 仅要求基础校验通过（文件大小、`.dat` 文件头、`.mmdb` 尾部标记）；与 GitHub 最新摘要或 `VPN_CC_GEO_SHA256_<FILE>` 固定摘要不一致时给出警告但仍按上传文件安装，最新版本直接上传；已就绪（`.ready` 校验通过）文件不会被缺失补齐流程按官方摘要覆盖。
- 手动放置 Geo 文件时需创建同名 `.ready` 文件，写入 `bytes=<字节数>` 与 `sha256=<官方摘要>`；仅放置数据文件不视为就绪。

### 订阅导入与安全

- 导入会校验协议字段、VMess / VLESS UUID、YAML `network` 白名单与 WireGuard 密钥 / 地址；非法节点记入 `skipped` 并跳过。保留名节点会分配无冲突运行时 tag。
- 订阅直连固定已校验 DNS；域名订阅直连失败后不使用本地代理回退，避免 SSRF 与 DNS 重绑定；公网 IP 字面量订阅可在直连失败后使用本地代理回退。
- 每条订阅记录唯一 ID（雪花算法）；刷新订阅或执行 `vpn-cc subscription info --refresh` 时解析 `Subscription-Userinfo` 响应头（兼容对象存储 meta 前缀、`totl` 错拼、无到期时间、`total=0` 不限量与毫秒/微秒时间戳），无响应头时保留上次成功数据。`subscription info` 返回订阅 ID、地址、当前状态、更新时间、流量获取时间、上/下行、已用、总量、剩余、使用比例、到期时间与剩余天数；`subscription list` 同步展示剩余流量与到期时间。
- 节点支持「默认 / 备用 / 当前」三态：Web 发节点列表操作列提供「备用」按钮，Web 与 TUI 代理节点界面统一使用 `b` 键将选中节点设为备用；默认节点与备用节点不允许相同，切换默认节点时若与备用节点重合则两者角色互换。核心运行且由当前入口托管时，按「订阅管理」延迟检测周期（15 / 30 / 60 分钟）每轮探测默认与备用节点一次（默认/备用并行探测，单次超时 4 秒；周期内已有节点真实延迟检测结果时直接复用，不重复发起探测；故障探测不写入延迟历史、延迟状态，也不更新节点列表延迟；Xray 探测实例基础设施异常时保留上一轮状态并退避重试，不计为节点不可用）：默认节点故障/超时且备用可用时切换到备用节点，当前标签动态移到备用节点（Mihomo 生成默认优先/备用优先两个原生 fallback 策略组用于切换优先级，不再自行高频健康探测，通过外层 PROXY 选择组切换优先级模式并校验运行态，内部组名纳入节点保留名避免冲突；profile 规则与 `sub-rules` 中指向自定义策略组或节点的目标统一改写为 PROXY，自定义策略组保留原有结构并将组内默认/备用成员映射为 PROXY，保留 `DIRECT`、`REJECT` 等内置策略语义，故障切换不重启核心，调整默认/备用成员时重载核心；sing-box 通过运行时接口切换、校验运行态且不重启核心；Xray 重启核心生效），切换后（含手动切换默认节点）关闭旧连接以迁移流量入口，Mihomo 与新版 sing-box 支持关闭连接接口时直接关闭全部连接，旧版 sing-box 不支持时改用重启核心迁移连接，其他核心不支持时降级为提示，连接迁移失败时记录告警并在下一探测周期重试；备选生效期间若备用节点再次故障，则探测默认节点可用时切回默认，默认仍不可用则记录告警并在 Web / TUI 提示默认与备用节点均不可用；备用为当前状态在核心重启后保持；核心切换类型探测产生的默认/备用节点不可用提示在后续周期对称保留，直至对应节点恢复或角色调整；重启型切换区分停止与启动失败并校验实际运行态，连续失败后保留告警并后台按 30 秒间隔尝试恢复核心；节点切换失败时记录失败原因、进入可见告警并自动重试（Xray 重启失败按 2 / 4 / 8 秒重试核心切换，当前核心仍在运行时重试重启而非误判成功），探测提交前通过跨进程提交锁串行化并校验设置、状态快照与监控周期代次，用户操作或生命周期变化时放弃旧周期结果；切换核心类型后探测默认与备用节点，按当前核心协议规范化当前角色，存在不可用节点时记录日志并在 Web / TUI 提示（CLI 输出 `nodeNotice`）；备用节点标记时按当前核心校验协议支持；探测地址默认 `http://www.gstatic.com/generate_204`，可通过 `vpn-cc config health-check-url`、Web/TUI「订阅管理」中的「探测地址」卡片（与订阅地址一致的内联编辑方式，Enter 保存 / Esc 取消）或配置项修改为其他合法 HTTP/HTTPS 地址，统一用于原生 fallback、故障切换探测与节点延迟检测；保存后即时生效，运行中的核心自动重载配置，失败时提示重启核心；节点延迟状态记录探测地址指纹，探测地址变化后旧地址结果自动失效并重新探测；默认/备用节点在代理节点页测速结果保存后（含外部核心托管），若当前周期内默认与备用两侧均有有效测速结果则复用结果立即更新故障切换状态，非探测节点不触发保存，缺少另一侧有效结果时不评估且不额外发送探测请求；Xray 探测实例基础设施异常不计为节点不可用并保留上一轮状态；备用为当前状态持久化到 `data/runtime/failover-state.json`，核心重启后保持当前节点。
- 订阅管理提供两个独立周期配置：「延迟检测」周期（15 / 30 / 60 分钟）仅检测最近成功更新时间已超过周期或尚未成功的节点，修改周期后从当前时间重新计算下一次检测，各节点最近成功检测时间（含节点配置指纹，节点配置变化自动失效）及最近一次延迟值与可用状态持久化到 `data/runtime/node-delay-state.json` 并在 Web / TUI / CLI 之间共享；仅记录当前代理节点的延迟观测到 `data/runtime/node-delay-history.jsonl`（保留 24 小时，按节点指纹隔离，写入使用跨进程文件锁，每 5 分钟或文件超限时压缩清理，单节点最多 18000 点且文件不超过 4 MiB；切换当前节点时清理旧节点历史并重新开始记录），Web 代理节点页通过 5 秒在线心跳由后台服务每 30 秒自动测速当前代理节点，TUI 代理节点页停留且核心运行时同样每 30 秒自动测速当前代理节点，并在节点列表下方展示带当前标识代理节点的延迟趋势卡片，支持 10min / 30min / 1h / 3h 时间范围（默认 10min），展示当前延迟、平均延迟、P95、成功率及线性折线图，仅在手动测速、页面 30 秒自动测速与定时延迟检测完成时按真实触发来源追加当前节点延迟历史，节点列表 3 秒刷新、核心内置健康探测与故障探测不再写入趋势历史或更新节点延迟展示，同时合并节点列表最新延迟作为兜底使趋势持续更新，成功折线与采样点为绿色、失败样本为红色 `×` 并断开折线，Web 与宽屏 TUI 采用两行三列布局：节点名称、当前延迟、时间范围在第一行，平均延迟、P95、成功率在第二行，窄屏 TUI 回退为节点名称与时间范围在第一行、四项统计在下方两行，两行间不加分割线；TUI 在统计区与趋势图标题之间空一行并使用 Braille 折线；10min / 30min 时间范围下 Web 横轴按分钟去重，同一分钟内仅显示第一个时间标签，TUI 隐藏与起始时间相同分钟的结束标签，1h / 3h 保持起止时间显示；检测过程中将运行态（是否检测中、轮次标识、开始 / 完成时间、总数、已完成数、可用 / 失败数）写入 `data/runtime/delay-test-progress.json`，检测轮次通过 `data/runtime/delay-test.lock` 跨进程串行化，进度超过 60 秒无更新自动失效；Web 与 TUI 实时展示进度，Web 通过节点与进度事件增量刷新，守护模式下其他进程通过共享状态每 1–2 秒同步刷新；「定时刷新」周期（关闭 / 6 / 12 / 24 小时 / 每天 03:00，默认关闭）仅在核心运行且由当前 Web / TUI / CLI 入口托管核心时触发，按周期执行订阅列表全量刷新（当前订阅同步节点、规则与流量信息，其余订阅同步更新节点列表、跳过节点、流量与更新时间），并在 Geo 数据未就绪时后台触发 Geo 下载；「每天 03:00」按本机本地时间每日 03:00 触发，滚动周期按当前时间顺延，错过每日 03:00 后重新启动不再立即补刷，直接推进到下一个本地 03:00；三端共用同一份配置数据，修改周期后滚动模式从当前时间重新计时、每日模式定位到下一个本地 03:00，定时刷新触发开始即写入下一次触发时间，失败按短间隔重试，成功或重试耗尽后按当前周期或下一个本地 03:00 顺延；下次触发时间持久化到 `data/runtime/subscription-schedule.json`，缺失或设置文件中的定时刷新周期、订阅列表或订阅更新时间发生变化时按全部订阅最新更新时间补算，关闭定时刷新或订阅列表清空时清理；延迟检测的下次检测时间持久化到 `data/runtime/delay-test-schedule.json`，启动时恢复已保存的计划（未到期不提前触发），核心启动、周期变更与检测触发后更新，忙碌无法启动检测时保留到期状态并等待锁释放后执行、不再静默推进下一次时间，核心停止时清理；各节点成功时间记录为本轮检测开始时间并按周期判断到期，避免整轮结果完成时间晚于下一次触发时间导致空跑；Web 与 TUI 均展示「下次检测时间：yyyy-MM-dd HH:mm:ss」及检测进度；TUI 每秒检测调度文件变化，仅在时间内容变化时触发重绘；全量刷新期间当前订阅被切换或删除时仅取消该订阅的配置应用、单个订阅被删除时跳过，不覆盖新状态；每条订阅刷新时同步更新其自身节点列表与跳过节点记录；Geo 下载失败作为警告不触发刷新重试；订阅配置未变化时不重启核心；订阅列表支持行刷新（当前订阅完整应用节点与规则，非当前订阅更新节点列表、跳过节点、流量与更新时间）与全部刷新（逐条刷新并汇总成功 / 失败），Web 与 TUI 均展示「下次刷新时间：yyyy-MM-dd HH:mm:ss」。

### 系统代理与备份

- 接管失败（如 Linux 非 GNOME、macOS 无网络服务权限）仅记录日志，不阻断代理运行；可手动将系统代理指向本地端口。
- 备份损坏时保留 `data/system-proxy-backup.json.corrupt-*` 隔离副本并拒绝自动接管 / 还原；确认系统代理恢复后删除 `data/system-proxy-backup.json` 再重新启用。
- Windows 注册表删除被拒绝或锁定时返回错误并保留备份。备份记录属主 PID 与启动标识，PID 复用不会误判活跃属主。

### 核心与 Geo 下载

- 文件状态统一为「未就绪 / 下载中 / 已就绪 / 校验失败」；下载中通过带进程启动标识的 `.downloading` 标记跨进程识别，进程失效后自动清理。
- `vpn-cc status --json` 中核心文件使用 `core.fileStatus` / `fileStatusLabel`，Geo 使用 `geo.status` / `statusLabel` 与 `files`；`vpn-cc geo status --json` 使用 `status` / `statusLabel` 与 `files`。
- 核心安装锁按 mihomo / xray / sing-box 分别管理，支持 Web / TUI / CLI 并发下载不同核心；修改核心类型、目录或监听端口前需停止核心。

### 局域共享

- 核心管理页可切换局域共享；默认关闭仅监听 `127.0.0.1`，开启后监听 `0.0.0.0`，局域网通过本机 IP 与监听端口访问（Xray 另含 SOCKS 端口）。
- 修改后需重启核心生效；页面展示本机局域网地址及防火墙放行状态。

## 安装与打包

### 从源码构建

需要 Rust 1.88+（`rust-toolchain.toml` 指定 stable）、Node.js 20+ 与 pnpm（或 npm）。Cargo 产物位于 `build/`。

```bash
bash scripts/common/build-web.sh        # 构建 Web UI → web/dist（PowerShell: .\scripts\common\build-web.ps1）
cargo build --release
```

`web/dist/` 不纳入版本控制；执行 `cargo build` / `cargo test` 前需先构建 Web UI。

一键打包：

```bash
bash scripts/macos/package.sh      # macOS  → dist/vpn-cc
bash scripts/linux/package.sh      # Linux  → dist/vpn-cc
.\scripts\windows\package.ps1      # Windows → dist\vpn-cc.exe
```

- 打包脚本默认输出 `vpn-cc`（Windows 为 `vpn-cc.exe`），可传入输出名生成 Release 附件名（Windows 自动补 `.exe`）；允许字符：字母、数字、`.`、`_`、`+`、`-`，首字符须为字母或数字。
- 打包前自动识别并停止本项目运行实例（含 `dist/` 下自定义输出名与 `.app` 内进程）；只处理仓库目录内进程并校验身份，无法确认退出时中止打包。
- 产物写入 `dist/` 临时文件，完成权限 / 签名处理后原子替换；前端资源嵌入单一可执行文件。

```bash
bash scripts/macos/package.sh vpn-cc-0.2.9-macos-arm64
bash scripts/linux/package.sh vpn-cc-0.2.9-linux-x64
.\scripts\windows\package.ps1 -Name vpn-cc-0.2.9-windows-x64
scripts\windows\package.cmd vpn-cc-0.2.9-windows-x64
```

图标版打包保留裸单文件，并额外生成图标产物：

```bash
bash scripts/macos/package-icon.sh      # macOS  → dist/vpn-cc.app、dist/vpn-cc.app.zip
bash scripts/linux/package-icon.sh      # Linux  → dist/vpn-cc-linux-icon/、.tar.gz
.\scripts\windows\package-icon.ps1      # Windows → 带图标 dist\vpn-cc.exe
scripts\windows\package-icon.cmd        # Windows cmd 转发入口
```

- 图标资源位于 `src/assets/icons/`；Windows 通过 `src/assets/icons/windows/build.rs` 仅在 `VPN_CC_EMBED_ICON=1` 时写入 PE 资源；macOS `.app` 含 `AppIcon.icns` 与 `Info.plist`，以 `LSUIElement` 运行、不在 Dock 显示图标，首次切换 TUN 模式时按需授权安装 root Helper；Linux 生成含 `.desktop`、`hicolor` 图标与 `install.sh` 的目录。
- macOS Helper 安装位置：`/Library/PrivilegedHelperTools/com.relayscope.vpn-cc.tun-helper` 与 `/Library/LaunchDaemons/com.relayscope.vpn-cc.tun-helper.plist`，通过 `/var/run/com.relayscope.vpn-cc.tun-helper.sock` 按需触发，空闲不保留进程。
- Linux 图标包执行 `bash install.sh` 安装到当前用户目录（`~/.local/share/vpn-cc`、`~/.local/share/applications`、`~/.local/share/icons/hicolor`、`~/.local/bin/vpn-cc`）。

上传 Release 时使用上述附件名，也可用 `gh release upload v0.2.9 dist/vpn-cc#vpn-cc-0.2.9-macos-arm64` 改名。GitHub Release 上传 `.app` 请使用 `vpn-cc.app.zip`。

开发 Web 界面：

```bash
cargo run -- __web-serve --web-port 7891   # 启动后端 API/SSE
cd web && pnpm dev                          # Vite 开发服务器，代理 /api 至 7891
```

### 清理构建产物

默认先停止本项目运行实例，再清理 `build/`、`dist/`、`web/dist/`；`--deps` / `-Deps` 同时清理 `web/node_modules`；`--no-stop` / `-NoStop` 跳过自动停止但检查运行状态。脚本不删除仓库根目录的 `data/`、`config/`、`core/`。

```powershell
.\scripts\windows\clean.ps1 [-Deps] [-NoStop]
scripts\windows\clean.cmd [-Deps] [-NoStop]
```

```bash
bash scripts/macos/clean.sh [--deps] [--no-stop]
bash scripts/linux/clean.sh [--deps] [--no-stop]
```

### 注册命令行命令

```bash
./dist/vpn-cc cli install        # Unix：PATH 建符号链接
.\dist\vpn-cc.exe cli install    # Windows：写入用户 PATH
```

开发构建（`build/`）不可注册；`cli remove` 仅撤销自己写入的项。

## 平台提示与排查

- **默认入口**：`vpn-cc` 仅启动 Web 后台服务，不自动启动核心；`vpn-cc tui` 打开终端界面，或在 Web 顶部执行「启动」。
- **端口**：默认监听端口 `7890`、Web 端口 `7891`、控制端口 `9090`；监听端口不可与 Web / 控制端口相同。
- **Windows**：`cli install` 后需重开终端；移动或删除可执行文件后需重新注册。
- **macOS**：提示损坏或被隔离时执行 `xattr -d com.apple.quarantine <路径>`；`.app` 首次切换 TUN 模式会弹出管理员授权，取消保持原模式。
- **Linux**：系统代理自动接管依赖 GNOME `gsettings`；其他桌面环境可手动将系统代理指向本地端口。
- **排查**：核心缺失执行 `vpn-cc core install`；订阅失败执行 `vpn-cc subscription import <地址>`；令牌失效或获取地址执行 `vpn-cc web status`。

## 开源协议

[Apache-2.0](LICENSE)（署名声明见 [NOTICE](NOTICE)）
