<div align="center">
  <img src="assets/illustrations/banner.svg" alt="VPN-CC 本地代理控制台" width="100%">
  <p>
    <img alt="version" src="https://img.shields.io/badge/version-0.2.11-38bdf8?style=flat-square">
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
- [规则、Geo 与运行机制](#规则geo-与运行机制)
- [安装与打包](#安装与打包)
- [平台与排查](#平台与排查)
- [开源协议](#开源协议)

## 核心特性

- **单文件多入口**：默认启动 Web 控制台，同时提供 TUI 与完整 CLI；前端资源编译期嵌入二进制。
- **订阅管理**：自动解析、去重并校验节点，支持流量与到期信息展示；每个订阅持久化唯一 ID。
- **多核心支持**：支持 mihomo（默认）、xray、sing-box，可下载、校验、更新与切换。
- **分流规则**：内置 20 条默认规则，支持编辑、保存、重置，并按核心类型适配规则能力。
- **状态监控**：展示速率、累计流量、活动连接与进程，以及当前节点延迟趋势。
- **故障切换**：节点支持默认、备用、当前三态；默认节点异常时自动切换备用节点。
- **系统代理与 TUN**：自动接管系统代理并在停止或退出时还原；支持 TUN 模式与 macOS root Helper 按需授权。
- **局域共享与守护**：支持局域网共享与防火墙状态展示；`start --daemon` 提供后台守护，Web 与 TUI 可续接会话。
- **统一配置与存储迁移**：Web、TUI、CLI 共用 `data/settings.json`；四个存储目录可通过 `.vpn-cc-storage` 调整并迁移。

## 界面预览

### Web 控制台

| <img src="assets/screenshots/01.运行总览_Web.png" alt="Web 运行总览" width="100%"> | <img src="assets/screenshots/02.代理节点_Web.png" alt="Web 代理节点" width="100%"> |
| :---: | :---: |
| **运行总览** · 核心状态、流量趋势、订阅信息与运行日志 | **代理节点** · 搜索、筛选、排序、测速与切换出口 |
| <img src="assets/screenshots/03.连接监控_Web.png" alt="Web 连接监控" width="100%"> | <img src="assets/screenshots/04.订阅管理_Web.png" alt="Web 订阅管理" width="100%"> |
| **连接监控** · 活动连接、代理节点与流量统计 | **订阅管理** · 订阅地址、代理模式、默认规则、延迟检测与定时刷新 |

<p align="center">
  <img src="assets/screenshots/05.核心管理_Web.png" alt="Web 核心管理" width="86%">
</p>
<p align="center"><b>核心管理</b> · 核心信息、端口、系统平台、存储位置与 CDN 加速</p>

### TUI 终端界面

| <img src="assets/screenshots/01.运行总览.png" alt="TUI 运行总览" width="100%"> | <img src="assets/screenshots/02.代理节点.png" alt="TUI 代理节点" width="100%"> |
| :---: | :---: |
| **运行总览** · 总量、速率、核心信息、日志与 Geo 准备提示 | **代理节点** · 搜索、筛选、排序、测速与切换出口 |
| <img src="assets/screenshots/03.连接监控.png" alt="TUI 连接监控" width="100%"> | <img src="assets/screenshots/04.订阅管理.png" alt="TUI 订阅管理" width="100%"> |
| **连接监控** · 目标、进程、代理节点与流量 | **订阅管理** · 订阅地址、代理模式、规则、延迟检测与定时刷新 |

<p align="center">
  <img src="assets/screenshots/05.核心管理.png" alt="TUI 核心管理" width="86%">
</p>
<p align="center"><b>核心管理</b> · 存储位置、CDN、核心与 Geo 状态、局域共享</p>

> 截图位于 `assets/screenshots/`，插画位于 `assets/illustrations/`；空状态画面对应首次使用或核心未运行。

## 快速开始

### 下载与运行

在 [Releases](https://github.com/yumih1129/vpn-cc/releases) 下载对应文件。版本号与 `Cargo.toml` 一致，命名格式为 `vpn-cc-<版本>-<平台>-<架构>`。

| 平台 | 下载文件 |
| --- | --- |
| macOS（Apple Silicon） | `vpn-cc-0.2.11-macos-arm64` |
| macOS（图标版 `.app`） | `vpn-cc.app.zip` |
| Linux x64 | `vpn-cc-0.2.11-linux-x64` |
| Windows x64 | `vpn-cc-0.2.11-windows-x64.exe` |

macOS / Linux 赋予执行权限后运行，Windows 可直接运行 `vpn-cc.exe`。建议使用默认名称 `vpn-cc` / `vpn-cc.exe`；带后缀文件名功能不变，仅影响帮助中的 `Usage` 与 Windows `cli install` 注册名。

```bash
chmod +x vpn-cc-0.2.11-macos-arm64
mv vpn-cc-0.2.11-macos-arm64 vpn-cc
./vpn-cc
```

- **macOS 图标版**：解压后双击 `vpn-cc.app`，自动打开浏览器 Web 控制台，不在 Dock 显示图标。
- **命令行注册**：使用默认名称时，`cli remove` 可正常移除自身注册项。

### 快速上手

运行 `vpn-cc` 默认启动后台 Web 服务并打开浏览器（`http://127.0.0.1:7891`）；执行 `vpn-cc tui` 可打开终端界面。

<img src="assets/illustrations/flow.svg" alt="快速上手：安装核心、导入订阅、启动代理" width="100%">

1. **安装核心**：在 Web「核心管理」安装，或执行 `vpn-cc core install`（可指定 `mihomo` / `xray` / `sing-box`）。
2. **导入订阅**：在 Web「订阅管理」填写地址，或执行 `vpn-cc subscription import <订阅地址>`。
3. **启动代理**：在 Web 顶部点击「启动」，或执行 `vpn-cc start`（后台守护：`vpn-cc start --daemon`；TUI 按 `s`）。

客户端默认指向 `127.0.0.1:7890`。mihomo 与 sing-box 提供 HTTP / SOCKS 混合端口；xray 在该端口提供 HTTP，并自动选择 `监听端口 + 1…+5` 的空闲端口提供 SOCKS。系统代理通常由程序自动接管。

首次运行在可执行文件同级初始化 `bin/`、`core/`、`config/.env` 与 `data/`，并写入 `data/.initialized`；自定义存储目录后生成 `.vpn-cc-storage`。详见[目录与配置](#目录与配置)。

## 工作原理

<img src="assets/illustrations/architecture.svg" alt="运行架构：数据平面与控制平面" width="100%">

- **数据面**：应用 → 本地入口 `127.0.0.1:7890` → 代理核心 → 出口节点。
- **控制面**：Web、TUI、CLI 共用 `data/settings.json`，在 `data/runtime/` 生成核心配置。mihomo 与 sing-box 切换出口节点时热切换，xray 重启核心；模式、规则、订阅等变更会重建配置并重启核心，后台守护托管时自动重载。
- **同步与系统代理**：界面与命令行共用设置，外部修改后自动同步，CLI 与守护进程每秒检查共享设置并按需热加载周期配置。macOS、Linux、Windows 分别使用 `networksetup`、`gsettings`、注册表接管系统代理；接管失败仅记录日志。
- **会话与并发**：核心会话与系统代理备份记录属主 PID 与进程启动标识；同一数据目录只允许一个核心实例，系统代理操作跨进程串行化。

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

- **xray**：无连接控制接口，切换节点或修改规则会重启核心；连接列表来自访问日志，默认保留 5 分钟，可通过 `vpn-cc config xray-conn-minutes [1–60]` 调整；访问日志不包含规则命中信息，规则模式下“命中规则”显示 `--`。
- **sing-box**：1.14+ 通过 `evaluate` / `respond` 串联同组国内或国外 DNS 上游，首个有效响应生效；1.12 / 1.13 仅使用每组首个上游。
- **核心切换**：核心运行中切换类型时按事务顺序停止原核心并启动新核心；目标文件需已就绪，启动失败会恢复原核心类型并尝试重启。原 TUN 模式优先恢复，失败自动回退系统代理；外部托管核心由托管进程执行并回传结果。
- **目录与端口**：修改核心目录或监听端口前需停止核心；新端口在下次启动时生效。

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

- 服务仅监听 `127.0.0.1`（默认端口 `7891`），每次启动生成访问令牌；访问地址可通过 `vpn-cc web status` 查看。
- 关闭浏览器标签页不会停止服务。`web stop` 与页面「退出」同步执行退出流程：停止接收新操作、取消下载、还原隧道配置、停止核心并还原系统代理、关闭监听、清理锁文件并校验端口释放；失败时保留 Web 运行并返回错误。页面在停止后倒计时 3 秒关闭，超过 30 秒提示超时。
- 以管理员 / root 权限启动的 Web 需使用相同权限查看或停止；状态文件因权限无法读取时，相关命令会返回明确权限提示。
- 仅 Web 启动方式监听 Web 端口；`tui`、`status`、`node` 等命令不启动 Web 端口。新打开的 Web / TUI 会续接已有核心会话，复用运行状态、节点、连接、流量与日志。
- Web UI 源码构建依赖 Node.js 20+ 与 pnpm（或 npm）；发布产物仍为单一可执行文件。

Web 页面包含五个视图：

- **运行总览**：流量总量、活动连接、可用节点、速率、核心与订阅信息、运行日志（Web 与 TUI 均按固定 19/7/8 列展示 `yyyy-MM-dd HH:mm:ss [级别] [方式] 消息`，Web 列间距 8px、TUI 列间距 1 个空列，Web 窄宽度自动折行不裁剪，支持清理）；Geo 异常时右下角显示状态提示。
- **代理节点**：搜索、协议 / 状态筛选、排序、测速、切换出口与设为备用；展示当前节点延迟趋势。
- **连接监控**：活动连接、目标、进程、网络、命中规则、代理节点、单连接流量与开始时间；支持表格 / 拓扑双视图切换（默认表格，服务端本地文件与浏览器本地存储共同记住上次选择，关闭重开后保持）：拓扑按应用进程 → 本地入口 → 代理核心 → 活跃出口 → 目标网络聚合实时连接，展示上下行速率、连接数、节点状态、进程 Top 3、目标 Top 6 与聚合规则，mihomo / sing-box 约 1 秒更新，xray 以访问日志聚合展示，动态粒子与流动虚线仅在对应链路存在实时数据流动时显示，无流量链路保留静态弱化线条；出口分支始终展示已配置的默认 / 备用代理与直连、拒绝，活跃的其他代理按流量补充，代理卡片显示延迟、活跃数与进程数，直连卡片显示活跃数与进程数，卡片内容统一左对齐；目标网络按当前连接聚合展示，逐行展示活跃连接数与按目标去重的进程数，长目标域名采用中间省略并保留前缀与域名后缀，悬停 Tooltip 展示完整域名；连接数可相加，全局、分支、目标进程数分别按各自范围去重，底部与 Tooltip 同步标注口径；代理节点展示节点名称、直连或拒绝，Web 悬停显示完整代理链路；规则模式展示命中规则，未命中或当前核心不提供时显示 `--`（Web 悬停提示当前核心不提供规则命中信息），全局模式显示“全局代理”；xray 显示近期访问记录。
- **订阅管理**：订阅导入、行刷新、全部刷新、流量与到期信息、代理模式、20 条分流规则编辑 / 重置、分流测试（两行两列展示测试地址、出口模式 `PROXY / DIRECT / REJECT`、原始命中规则与代理链路，按当前编辑规则与当前核心适配结果本地匹配，测试期间锁定规则编辑、重置与核心类型切换）、延迟检测周期（默认 15 分钟，可选 5 / 15 / 30 / 60 分钟）、定时刷新周期（关闭 / 6 / 12 / 24 小时 / 每天 03:00）、探测地址编辑，以及下次检测 / 刷新时间与检测进度。
- **核心管理**：核心类型、版本、文件状态、端口与进程、系统平台、四个存储位置、CDN 模式与镜像、核心 / Geo 多选并发下载、局域共享与防火墙状态。

## TUI 终端界面

执行 `vpn-cc tui` 打开终端界面，自动续接已运行的核心会话。窗口最小 72×22，过小时提示放大；每个视图底部显示当前按键提示。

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
| 代理节点 | `/` 搜索、`Enter` 切换出口、`b` 设为备用、`t` 测速、`a` 全部测速、`p` 协议、`o` 排序、`f` 状态、`c` 清除筛选；当前节点下方展示延迟趋势 |
| 连接监控 | 展示命中规则（规则模式显示规则、未命中 `--`、全局模式显示“全局代理”）与代理节点（节点、直连或拒绝）；`r` 刷新、`s` 启停核心 |
| 订阅管理 | `←→` / `Enter` 切换代理模式、延迟检测周期与定时刷新周期；`Enter` 编辑订阅地址、规则、分流测试地址或探测地址，分流测试聚焦时 `t` 执行测试；`Ctrl+S` 保存规则；`r` 刷新选中订阅、`R` 全部刷新；`x` 重置默认规则；列表宽窗口显示四列信息，窄窗口保留订阅地址与更新时间 |
| 核心管理 | `←→` 切换核心类型；`Enter` 编辑目录 / 端口；`s` 启停核心；「存储位置」上下选择、`Enter` 编辑 / 保存、`Esc` 取消；「CDN 加速」`a` 添加、`d` 删除、`t` 测速、`m` 切模式；「核心列表」`Enter` 下载、`u` 更新、`Esc` 取消下载；「局域共享」`←→` / `Enter` 切换、`r` 刷新 |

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
| `vpn-cc subscription`（别名 `sub`） | `list`、`add`、`use`、`remove`、`edit`、`refresh`、`info`、`import`、`show` |
| `vpn-cc node` | `list`、`use`、`test` |
| `vpn-cc config` | `show`、`mode [global\|rule]`、`capture [system-proxy\|tun]`、`port [端口]`、`delay-test-minutes [5\|15\|30\|60]`（默认 15，兼容 `refresh-minutes`）、`subscription-refresh-hours [off\|0\|6\|12\|24\|daily]`（默认 `off`）、`xray-conn-minutes [1–60]`、`health-check-url [地址]` |
| `vpn-cc rules` | `show`、`set [文件]`、`reset` |
| `vpn-cc core` | `install [类型…] [--force]`、`use <类型>`、`path`、`version`、`dir [路径]` |
| `vpn-cc storage` | `show`、`set <目录>`、`set-field <字段> <路径>`、`migrate [--dry-run]`、`repair`、`open` |
| `vpn-cc geo` | `install [geosite\|mmdb\|geoip\|all] [--force]`、`status` |
| `vpn-cc mirror` | `list`、`add`、`remove`、`mode [mixed\|direct\|mirror]` |
| `vpn-cc cli` | `install`、`remove`、`show` |

```bash
vpn-cc status --json
vpn-cc core install mihomo
vpn-cc subscription import "https://example.com/sub"
vpn-cc subscription info --refresh
vpn-cc subscription list
vpn-cc node test --all
vpn-cc config mode rule
vpn-cc config capture tun
vpn-cc config delay-test-minutes 15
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

- 日志位于 `data/logs/daemon.log`、`data/logs/web.log`；运行信息位于 `data/runtime/daemon.json`、`data/runtime/web.json`。
- 同一数据目录只允许一个后台守护；重复启动会提示已有 PID。
- 后台或界面入口运行核心时，新打开界面自动续接；TUI 退出仅关闭界面，Web「退出」或 `vpn-cc web stop` 会停止核心。
- 后台守护期间，Web / TUI / CLI 修改模式、规则或订阅时由守护进程自动重载核心；修改周期配置时按共享设置文件热加载，无需重启核心。
- 仅本机守护，不注册系统服务；注销或关机后结束，下次启动自动还原系统代理。

## 目录与配置

仅维护以下四个目录，默认相对可执行文件目录；Web、TUI、CLI 统一显示绝对路径。日志与运行时目录由数据目录派生。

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
  runtime/                    运行配置、Geo 数据、会话与锁文件、核心日志及调度 / 进度状态
```

`data/runtime/` 常用状态文件：`subscription-schedule.json`、`subscription-refresh-progress.json`、`delay-test-schedule.json`、`delay-test-progress.json`、`node-delay-state.json`、`node-delay-history.jsonl`、`node-delay-history-state.json`、`failover-state.json`、`xray-connections.json`。

```bash
vpn-cc storage show                        # 查看四个目录绝对路径
vpn-cc storage set <目录>                  # 修改程序目录并迁移
vpn-cc storage set-field <字段> <路径>     # 修改 bin / config / core / data 并迁移
vpn-cc storage migrate --dry-run           # 预览旧目录迁移计划
vpn-cc storage repair                      # 修复目录结构
vpn-cc storage open                        # 打开可执行文件所在目录
```

- 目录支持相对路径或绝对路径；绝对路径位于可执行文件目录内时保存为相对路径。目标不能与可执行文件目录相同或嵌套；已有目录会迁移，目标非空时拒绝覆盖。
- 修改前需停止核心与后台守护；CLI / TUI 会检查 Web 服务，核心下载任务进行中会拒绝修改。修改 `bin` / `config` / `data` 后需重启生效，修改 `core` 后立即刷新核心路径。

| 环境变量 | 作用 |
| --- | --- |
| `CORE_DIR` | 旧式核心目录覆盖；存储位置未配置 `core` 时生效 |
| `MIHOMO_PATH` | 指定 mihomo 可执行文件，等同 `--core-path` |
| `RELAYSCOPE_DATA_DIR` | 旧式数据目录覆盖，等同 `--data-dir` |
| `CORE_MIRROR` | 自定义 CDN 镜像前缀（`,` 分隔），`direct` 仅直连 |
| `CORE_MIRROR_MODE` | CDN 模式：`mixed` / `direct` / `mirror` |
| `VPN_CC_GEO_SHA256_<FILE>` | 固定 Geo 文件可信 SHA-256 摘要 |

- **优先级**：`.vpn-cc-storage` 的 `coreDir` / `dataDir` 优先于旧式目录环境变量；`--core-path` / `MIHOMO_PATH` 优先。环境变量优先级为进程环境 > `config/.env` > 程序目录 `.env`（开发构建额外读取根目录 `.env`）。
- **热加载**：未被存储配置或显式环境变量覆盖时，核心停止且非过渡态时热加载 `CORE_DIR`、`MIHOMO_PATH` 的 `.env` 变更。
- **默认值**：mihomo、监听端口 `7890`、Web 端口 `7891`、控制端口 `9090`、全局模式、系统代理、延迟检测周期 `15 分钟`、定时刷新 `关闭`、xray 连接保留 `5 分钟`、CDN `混合探索`、内置 5 条镜像。

## 规则、Geo 与运行机制

### 分流规则

- 全局模式忽略分流规则，代理流量全部走所选出口；规则模式按规则匹配，未命中时由 `MATCH` 规则处理。
- 内置 20 条默认规则，支持界面与 CLI 编辑、保存、重置；最多 128 条，单条最多 256 字符。
- mihomo 支持全部规则类型；xray 支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`GEOSITE`、`GEOIP`、`DST-PORT`、`NETWORK`、`MATCH`；sing-box 额外支持 `PROCESS-NAME`。不支持的类型忽略并提示。
- `no-resolve` 在 mihomo 按规则生效；sing-box 通过顺序 `resolve` 兼容；xray 启动时告警并按 `IPIfNonMatch` 全局解析语义运行。
- 保存规则或切换模式会重启核心；后台守护托管时自动重载。

### Geo 数据

- Geo 文件位于 `data/runtime/`：`GeoSite.dat`、`Country.mmdb`、`geoip.dat`。mihomo 使用 GeoSite + MMDB；xray 使用 GeoSite + GeoIP（复制到 `data/runtime/xray-assets/`）；sing-box 生成 `data/runtime/singbox-rulesets/*.json` 本地规则集。
- Geo 不可用时对应规则临时不生效，核心可离线启动。启动或导入订阅时按核心类型后台补齐；规则模式且核心运行时，下载完成后尝试自动重启核心使规则生效。启动时清理超过 1 小时的 Geo 临时残留文件与目录。
- `vpn-cc geo install` 默认安装全部文件，支持按 `geosite` / `mmdb` / `geoip` 安装，`--force` 强制重装；摘要仅取自官方 `api.github.com` 或 `VPN_CC_GEO_SHA256_<FILE>`，镜像仅用于下载，所有线路均需校验 SHA-256。
- Web 核心列表上传 Geo 仅做基础校验（文件大小、`.dat` 文件头、`.mmdb` 尾部标记），与官方摘要不一致时给出警告但仍按上传文件安装；已就绪文件不会被缺失补齐流程覆盖。手动放置 Geo 文件需创建同名 `.ready` 文件，写入 `bytes=<字节数>` 与 `sha256=<官方摘要>`。

### 订阅与节点

- **节点校验**：校验协议字段、VMess / VLESS UUID、YAML `network` 白名单与 WireGuard 密钥 / 地址；非法节点记入 `skipped`，与核心保留名冲突的节点分配无冲突运行时 tag。
- **直连策略**：订阅直连固定使用已校验 DNS；域名订阅直连失败后不使用本地代理回退，避免 SSRF 与 DNS 重绑定；公网 IP 字面量可在直连失败后回退本地代理。
- **订阅信息**：每条订阅持久化唯一 ID（雪花算法）。刷新或执行 `subscription info --refresh` 时解析 `Subscription-Userinfo` 响应头，兼容 meta 前缀、`totl` 错拼、无到期时间、`total=0` 不限量及毫秒 / 微秒时间戳；无响应头时保留上次成功数据。`subscription info` 返回订阅 ID、状态、流量与到期信息，`subscription list` 展示剩余流量与到期时间。
- **节点角色**：节点支持「默认 / 备用 / 当前」三态。Web 版代理节点列表提供「备用」按钮，Web 与 TUI 统一使用 `b` 键设为备用；默认与备用节点不可相同，切换默认节点时若与备用重合则两者角色互换。

### 故障切换与延迟检测

- **探测周期**：核心运行且由当前入口托管时，按延迟检测周期（默认 15 分钟，可选 5 / 15 / 30 / 60 分钟）并行探测默认与备用节点，单次超时 4 秒；周期内复用已有真实延迟结果。故障探测不写入延迟历史或节点列表延迟；xray 探测异常时保留上一轮状态并退避重试。
- **切换与恢复**：默认节点可用时始终优先选择默认；默认不可用且备用可用时切换备用；两者均不可用时保持核心运行，并在核心切换启动后于右下角提示默认节点与备用节点均不可用、当前核心网络不可用。备用当前状态持久化到 `data/runtime/failover-state.json`。
- **核心适配**：mihomo 使用默认 / 备用原生 fallback 策略组并通过 `PROXY` 切换，规则目标统一改写为 `PROXY`；sing-box 通过运行时接口切换且不重启核心；xray 重启核心生效。切换后关闭旧连接迁移流量，失败时记录告警并自动重试（xray 按 2 / 4 / 8 秒重试）。
- **探测地址与测速**：默认探测地址为 `http://www.gstatic.com/generate_204`，可通过 `vpn-cc config health-check-url` 或 Web / TUI「订阅管理」修改；保存即时生效并热重载核心，地址变化后旧延迟结果失效。默认 / 备用节点测速结果在周期内两侧均有效时立即更新故障切换状态。
- **延迟检测**：仅检测最近成功时间超过周期的节点，状态持久化到 `data/runtime/node-delay-state.json` 并在三端共享。
- **延迟历史与趋势**：当前节点历史写入 `data/runtime/node-delay-history.jsonl`（保留 24 小时，单节点上限 18000 点 / 4 MiB，切换节点重置）；Web / TUI 每 30 秒自动测速当前节点，仅在手动测速、自动测速与定时检测完成时追加历史。趋势卡片支持 10min / 30min / 1h / 3h / 6h / 24h（默认 10min），展示当前延迟、平均延迟、P95、成功率与折线图。
- **进度与调度**：进度写入 `data/runtime/delay-test-progress.json`，检测轮次串行化，60 秒无更新自动失效；三端展示进度与「下次检测时间：yyyy-MM-dd HH:mm:ss」。下次检测时间持久化到 `data/runtime/delay-test-schedule.json`，启动恢复并在核心启停、周期变更与检测触发后更新；忙碌时保留到期状态等待锁释放。

### 定时刷新

- **周期与触发**：支持关闭 / 6 / 12 / 24 小时 / 每天 03:00（默认关闭），仅在核心运行且由当前 Web / TUI / CLI 入口托管时触发。触发后有界并发拉取订阅列表，再串行应用配置与结果：当前订阅同步节点、规则与流量，其余订阅更新节点与跳过节点；配置变化时串行重启核心，Geo 未就绪时后台下载。每天 03:00 按本地时间触发，错过重启后不补刷，直接推进到下一个 03:00。
- **失败与调度**：触发开始即写入下次触发时间；失败按短间隔重试，成功或重试耗尽后按周期或下一个 03:00 顺延；Geo 下载失败仅告警。下次触发时间持久化到 `data/runtime/subscription-schedule.json`，缺失或周期、订阅列表、更新时间变化时补算，关闭或清空时清理。
- **刷新范围**：支持行刷新与全部刷新（逐条汇总成功 / 失败）。行刷新时当前订阅完整应用节点与规则，非当前订阅更新节点与跳过节点；订阅配置未变化时不重启核心。全量刷新期间当前订阅切换或删除时仅取消其配置应用，不覆盖新状态。Web 与 TUI 均显示「下次刷新时间：yyyy-MM-dd HH:mm:ss」。

### 系统代理与备份

- 接管失败（如 Linux 非 GNOME、macOS 无网络服务权限）仅记录日志，不阻断代理运行；可手动将系统代理指向本地端口。
- 备份损坏时保留 `data/system-proxy-backup.json.corrupt-*` 并拒绝自动接管 / 还原；确认系统代理恢复后删除 `data/system-proxy-backup.json` 再重新启用。Windows 注册表删除被拒绝或锁定时返回错误并保留备份；备份记录属主 PID 与启动标识，避免 PID 复用误判。

### 下载与局域共享

- 核心与 Geo 文件状态统一为「未就绪 / 下载中 / 已就绪 / 校验失败」；下载中通过带进程启动标识的 `.downloading` 标记跨进程识别，进程失效后自动清理。
- `vpn-cc status --json` 与 `vpn-cc geo status --json` 提供 `fileStatus` / `statusLabel` / `files` 等机器可读字段。核心安装锁按 mihomo / xray / sing-box 分别管理，支持并发下载不同核心。
- 局域共享在核心管理页切换；默认仅监听 `127.0.0.1`，开启后监听 `0.0.0.0`，修改后需重启核心生效；页面展示本机局域网地址及防火墙放行状态。

## 安装与打包

### 从源码构建

需要 Rust 1.88+（`rust-toolchain.toml` 指定 stable）、Node.js 20+ 与 pnpm（或 npm）。Cargo 产物位于 `build/`。

```bash
bash scripts/common/build-web.sh        # 构建 Web UI → web/dist（PowerShell: .\scripts\common\build-web.ps1）
cargo build --release
```

`web/dist/` 不纳入版本控制；执行 `cargo build` / `cargo test` 前需先构建 Web UI。

一键打包默认输出 `vpn-cc`（Windows 为 `vpn-cc.exe`），可传入输出名生成 Release 附件名（Windows 自动补 `.exe`）；允许字符为字母、数字、`.`、`_`、`+`、`-`，首字符须为字母或数字。

```bash
bash scripts/macos/package.sh      # macOS  → dist/vpn-cc
bash scripts/linux/package.sh      # Linux  → dist/vpn-cc
.\scripts\windows\package.ps1      # Windows → dist\vpn-cc.exe
```

- 打包前自动识别并停止本项目运行实例（含 `dist/` 下自定义输出名与 `.app` 内进程），只处理仓库目录内进程并校验身份；无法确认退出时中止打包。
- 三端打包、图标打包与清理脚本统一使用 `[打包]` / `[清理]` 前缀的中文日志（独立构建 Web UI 使用 `[构建]`），覆盖阶段进度、进程处理、结果摘要、参数校验与错误提示；正常信息输出到 stdout，错误与结构性失败提示统一输出到 stderr，并以非零退出码中止；结构化提示仅在终端且未设置 `NO_COLOR` 时着色，不输出脚本异常堆栈。
- 图标打包全流程统一使用 `[打包]` 前缀，保留基础打包阶段的阶段、进程与构建日志，最终由图标打包脚本统一输出产物汇总。
- 路径与产物提示按平台适配：Linux / macOS 使用 POSIX 路径与平台产物，Windows 使用原生路径与图标嵌入；公共 PowerShell 脚本保持跨平台路径写法。
- 外部构建命令（Web 依赖安装、前端构建、Cargo 编译）的原始输出保持不变并完整展示；检测到无权检查、无法停止或仅检查模式下仍在运行的 `vpn-cc` 进程时，输出包含 PID、原因和处理步骤的结构化提示。
- Windows `.cmd` 入口直接在当前终端输出日志并自动退出、交还控制权，不切换控制台代码页、不清空已有内容；帮助信息由对应 PowerShell 脚本输出。
- 产物写入 `dist/` 临时文件，完成权限 / 签名处理后原子替换；前端资源嵌入单一可执行文件。
- 生成 Release 附件名示例：

```bash
bash scripts/macos/package.sh vpn-cc-0.2.11-macos-arm64
bash scripts/linux/package.sh vpn-cc-0.2.11-linux-x64
.\scripts\windows\package.ps1 -Name vpn-cc-0.2.11-windows-x64
scripts\windows\package.cmd vpn-cc-0.2.11-windows-x64
```

图标版打包保留裸单文件，并额外生成图标产物：

```bash
bash scripts/macos/package-icon.sh      # macOS  → dist/vpn-cc.app、dist/vpn-cc.app.zip
bash scripts/linux/package-icon.sh      # Linux  → dist/vpn-cc-linux-icon/、.tar.gz
.\scripts\windows\package-icon.ps1      # Windows → 带图标 dist\vpn-cc.exe
scripts\windows\package-icon.cmd        # Windows cmd 转发入口
```

- 图标资源位于 `src/assets/icons/`；Windows 通过 `src/assets/icons/windows/build.rs` 仅在 `VPN_CC_EMBED_ICON=1` 时写入 PE 资源；macOS `.app` 以 `LSUIElement` 运行，不在 Dock 显示图标；Linux 生成含 `.desktop`、`hicolor` 图标与 `install.sh` 的目录。
- macOS Helper 安装于 `/Library/PrivilegedHelperTools/com.relayscope.vpn-cc.tun-helper` 与 `/Library/LaunchDaemons/com.relayscope.vpn-cc.tun-helper.plist`，通过 `/var/run/com.relayscope.vpn-cc.tun-helper.sock` 按需触发，空闲不保留进程。
- Linux 图标包执行 `bash install.sh` 安装到 `~/.local/share/vpn-cc`、`~/.local/share/applications`、`~/.local/share/icons/hicolor` 与 `~/.local/bin/vpn-cc`。
- 上传 Release 时使用上述附件名，或执行 `gh release upload v0.2.11 dist/vpn-cc#vpn-cc-0.2.11-macos-arm64` 改名；`.app` 请上传 `vpn-cc.app.zip`。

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

## 平台与排查

- **默认入口**：`vpn-cc` 仅启动 Web 后台服务，不自动启动核心；`vpn-cc tui` 打开终端界面，或在 Web 顶部执行「启动」。
- **端口**：默认监听端口 `7890`、Web 端口 `7891`、控制端口 `9090`；监听端口不可与 Web / 控制端口相同。
- **Windows**：`cli install` 后需重开终端；移动或删除可执行文件后需重新注册。
- **macOS**：提示损坏或被隔离时执行 `xattr -d com.apple.quarantine <路径>`；`.app` 首次切换 TUN 模式会弹出管理员授权，取消保持原模式。
- **Linux**：系统代理自动接管依赖 GNOME `gsettings`；其他桌面环境可手动将系统代理指向本地端口。
- **排查**：核心缺失执行 `vpn-cc core install`；订阅失败执行 `vpn-cc subscription import <地址>`；令牌失效或获取地址执行 `vpn-cc web status`。

## 开源协议

[Apache-2.0](LICENSE)（署名声明见 [NOTICE](NOTICE)）
