<div align="center">
  <img src="assets/illustrations/banner.svg" alt="VPN-CC 本地代理控制台" width="100%">
  <p>
    <img alt="version" src="https://img.shields.io/badge/version-0.2.3-38bdf8?style=flat-square">
    <img alt="license" src="https://img.shields.io/badge/license-Apache--2.0-4ade80?style=flat-square">
    <img alt="rust" src="https://img.shields.io/badge/rust-1.88%2B-fbbf24?style=flat-square">
    <img alt="platform" src="https://img.shields.io/badge/macOS%20%7C%20Linux%20%7C%20Windows-0b1220?style=flat-square">
  </p>
  <p><b>本地代理控制台</b> —— 一个可执行文件，内置浏览器 Web 控制台与终端 TUI，管理订阅、节点、分流与流量，附带完整命令行。</p>
</div>

## 特性

- **一个可执行文件，三种入口** —— 默认运行 Web 控制台，也可使用终端 TUI 或完整命令行；前端资源编译期嵌入二进制，无需额外部署静态目录。
- **一条订阅，全部节点** —— 导入订阅地址即解析出节点与出口，自动去重、避开核心保留名，并跳过不合法节点。
- **多核心可选** —— mihomo（默认）/ xray / sing-box，界面与命令行内下载、校验、更新和切换；不同核心可并发下载。
- **全局 / 规则两种模式** —— 内置 20 条分流规则（含私网 / 保留网段、`GEOIP,CN` 直连与兜底代理），界面内直接编辑，一键重置为默认。
- **实时看流量与连接** —— 上下行速率、累计总量、活动连接与进程；mihomo / sing-box 实时连接，Xray 支持近期访问记录与 Stats 统计。
- **系统代理自动接管** —— 启动时写入，停止或退出时还原；不支持的环境自动降级。损坏备份会持久化隔离，重启后也不会把错误状态捕获为新基线。
- **局域共享与后台守护** —— 一键开启局域网共享并查看本机地址与防火墙状态；`start --daemon` 支持后台守护，Web / TUI 可续接已有核心会话。
- **统一配置与可迁移存储** —— Web、TUI、CLI 共用 `data/settings.json`；程序、配置、核心、数据四个目录可通过 `.vpn-cc-storage` 调整并自动迁移。

## 界面预览

以下为当前版本界面截图；空状态画面展示首次使用或核心未运行时的界面。

### Web 控制台

| <img src="assets/screenshots/01.运行总览_Web.png" alt="Web 运行总览" width="100%"> | <img src="assets/screenshots/02.代理节点_Web.png" alt="Web 代理节点" width="100%"> |
| :---: | :---: |
| **运行总览** · 核心状态、流量趋势、订阅信息与运行日志 | **代理节点** · 搜索、筛选、排序、测速与切换出口 |
| <img src="assets/screenshots/03.连接监控_Web.png" alt="Web 连接监控" width="100%"> | <img src="assets/screenshots/04.订阅管理_Web.png" alt="Web 订阅管理" width="100%"> |
| **连接监控** · 活动连接、代理链路与流量统计 | **订阅管理** · 订阅地址、路由模式、20 条默认规则与节点测速 |

<p align="center">
  <img src="assets/screenshots/05.核心管理_Web.png" alt="Web 核心管理" width="86%">
</p>
<p align="center"><b>核心管理</b> · 核心信息、端口、系统平台、存储位置与 CDN 加速（首屏）</p>

### TUI 终端界面

| <img src="assets/screenshots/01.运行总览.png" alt="TUI 运行总览" width="100%"> | <img src="assets/screenshots/02.代理节点.png" alt="TUI 代理节点" width="100%"> |
| :---: | :---: |
| **运行总览** · 总量、速率、核心信息、日志与 Geo 后台准备提示 | **代理节点** · 搜索、筛选、排序、测速与切换出口 |
| <img src="assets/screenshots/03.连接监控.png" alt="TUI 连接监控" width="100%"> | <img src="assets/screenshots/04.订阅管理.png" alt="TUI 订阅管理" width="100%"> |
| **连接监控** · 目标、进程、代理链路与流量 | **订阅管理** · 订阅地址、路由模式、20 条规则与测速刷新周期 |

<p align="center">
  <img src="assets/screenshots/05.核心管理.png" alt="TUI 核心管理" width="86%">
</p>
<p align="center"><b>核心管理</b> · 存储位置、CDN、核心与 Geo 状态、局域共享</p>

> 截图位于 `assets/screenshots/`，设计插画位于 `assets/illustrations/`；命令行截图见「命令行」章节。

## 三步上手

直接运行 `vpn-cc` 会启动后台 Web 服务并打开默认浏览器（默认 `http://127.0.0.1:7891`），也可执行 `vpn-cc tui` 打开终端界面。启动后按以下三步完成配置：

<img src="assets/illustrations/flow.svg" alt="三步上手：装核心、导订阅、开代理" width="100%">

1. **装核心** —— 在 Web「核心管理」中安装，或执行 `vpn-cc core install`（默认安装全部核心，可指定 `mihomo` / `xray` / `sing-box`）
2. **导订阅** —— 在 Web「订阅管理」填写地址，或执行 `vpn-cc subscription import <订阅地址>`
3. **开代理** —— 在 Web 顶部点击「启动」，或执行 `vpn-cc start`（后台守护：`vpn-cc start --daemon`；TUI 按 `s`）

首次运行会在可执行文件同级初始化以下目录与文件：

```
bin/                 程序目录（预留；核心文件位于 core/）
core/                核心目录
config/.env          可选环境变量
data/settings.json   设置文件
data/logs/           Web / 守护日志
data/runtime/        运行配置、Geo 数据、会话文件
```

首次初始化还会写入 `data/.initialized` 标记；自定义存储目录后才生成 `.vpn-cc-storage`，详见「目录与配置」。

启动后客户端可指向 `127.0.0.1:7890`（默认监听端口）。mihomo / sing-box 为 HTTP / SOCKS 混合端口；Xray 在该端口提供 HTTP，并自动选择 `监听端口 + 1…+5` 中的空闲端口提供 SOCKS。系统代理通常由程序自动接管，无需手动设置。

## 工作原理

<img src="assets/illustrations/architecture.svg" alt="运行架构：数据平面与控制平面" width="100%">

- **数据面**：应用 → 本地入口 `127.0.0.1:7890` → 代理核心 → 出口节点。
- **控制面**：Web / TUI / CLI 读写 `data/settings.json`，为核心生成运行配置到 `data/runtime/`。切换出口节点时，mihomo / sing-box 通过控制 API 热切换，Xray 重启核心；切换模式、保存规则、导入订阅等配置变更会重建运行配置并重启核心，后台守护托管时由守护进程执行重载。
- **统一配置**：界面与命令行共用同一份设置；外部修改后界面会自动同步显示，需要重启核心才能生效的项按提示处理。
- **系统代理**：macOS 使用 `networksetup`，Linux 使用 `gsettings`，Windows 写入注册表；接管失败只记日志，不阻断核心运行。系统代理备份损坏时会保留隔离副本并拒绝自动接管 / 还原。
- **多实例与会话**：核心会话与系统代理备份都记录属主 PID 与进程启动标识（旧备份缺少启动标识时仍可读取和恢复，但不视为活跃属主）；同一份数据目录只允许一个核心实例。系统代理操作跨进程串行化，并按 PID、启动标识与 `vpn-cc` 进程身份校验属主，PID 被复用后不会阻止还原或误判为活跃属主，同时兼容同应用不同文件名 / 路径副本。

## 多核心

| 能力 | mihomo（默认） | xray | sing-box |
| --- | --- | --- | --- |
| 全局 / 规则模式 | ✓ | ✓ | ✓ |
| 本地入口 | HTTP / SOCKS 混合端口 | 监听端口 HTTP，另自动分配 SOCKS 端口 | HTTP / SOCKS 混合端口 |
| 控制接口 | 有 | Stats API | Clash API |
| 切换出口 | 热切换 | 重启核心 | 热切换 |
| 连接监控 | 实时 | 最近 N 分钟（默认 5，可配置），单连接流量显示 —，总量通过 Stats API 统计 | 实时 |
| 节点测速 | 控制 API | 临时实例端到端探测 | 控制 API |
| 规则类型 | 全部 | 部分（其余忽略并提示） | 部分（其余忽略并提示） |
| Geo 数据 | `GeoSite.dat` + `Country.mmdb` | `GeoSite.dat` + `geoip.dat` | `GeoSite.dat` + `geoip.dat` |

- Xray 无连接控制接口：切换节点与修改规则会重启核心；连接列表来自访问日志，默认保留最近 5 分钟，可通过 `vpn-cc config xray-conn-minutes [1–60]` 调整。
- sing-box 1.14 及以上会通过 `evaluate` / `respond` 串联同一分组内的全部国内或国外 DNS 上游，首个有效响应生效；1.12 / 1.13 受上游配置能力限制，仅使用每组首个上游。
- 切换核心类型、修改核心目录、修改监听端口前需先停止核心；新端口在下次启动生效。

## Web 控制台

`vpn-cc` 默认只启动后台 Web 服务，不会自动启动核心；请在页面顶部点击「启动」或执行 `vpn-cc start`。

```bash
vpn-cc                    # 后台启动 Web 服务（默认 127.0.0.1:7891）并打开默认浏览器
vpn-cc web                # 同上，可附加参数
vpn-cc web --web-port 8787 --no-open
vpn-cc web status         # 查看 Web 后台服务 PID、访问地址与日志
vpn-cc web stop           # 停止 Web 后台服务
vpn-cc tui                # 打开终端 TUI
```

- Web 服务默认只监听 `127.0.0.1:7891`。每次启动会随机生成访问令牌，服务存活期间有效；访问地址形如 `http://127.0.0.1:7891/?token=...`，可通过 `vpn-cc web status` 重新查看。
- Web 服务为后台进程，关闭浏览器标签页不会停止服务。停止 Web 服务使用 `vpn-cc web stop`；`web stop` 或页面「退出」按「还原隧道网络配置（如启用，并重置隧道模式配置为系统代理）→ 停止核心并还原系统代理 → 关闭 Web 服务」同步串行执行，准备失败时保持 Web 服务运行并返回错误；Web 停止后页面倒计时 3 秒尝试关闭界面。只想停止核心时使用页面顶部「停止」或 `vpn-cc stop`，Web 服务会继续运行。
- 只有 Web 启动方式会监听 Web 端口；`vpn-cc tui`、`vpn-cc status`、`vpn-cc node ...` 等命令不会启动 Web 端口。
- 无论核心由 Web、TUI 还是 CLI（前台 `start` / 后台守护）启动，新打开的 Web / TUI 都会探测现有核心会话并续接运行状态、节点、连接、流量与日志，不会重复启动核心；没有运行中的核心时显示空运行态。
- 源码构建 Web UI 需要 Node.js 20+ 与 pnpm（或 npm）；发布产物仍是单一可执行文件，前端静态资源在 release 编译时嵌入二进制。

Web 页面覆盖以下五个视图：

- **运行总览**：下载 / 上传总量、活动连接、可用节点、上下行速率、核心与订阅信息、运行日志；顶部提供刷新、启动 / 停止与退出按钮。
- **代理节点**：搜索、协议 / 状态筛选、排序、单节点测速、全部测速与切换出口。
- **连接监控**：活动连接、目标、进程、网络、代理链路、单连接流量与开始时间；Xray 显示最近访问记录且单连接流量为 —。
- **订阅管理**：订阅地址导入 / 刷新、全局 / 规则路由模式切换、20 条分流规则编辑与重置、节点测速周期（15 / 30 / 60 分钟）设置。
- **核心管理**：核心类型、版本、文件状态、监听端口与进程号；系统平台信息；程序 / 配置 / 核心 / 数据四个存储位置；CDN 模式、镜像线路添加 / 删除 / 测速；核心与 Geo 数据多选并发下载、更新与取消；局域共享开关与防火墙状态。

## TUI 终端界面

执行 `vpn-cc tui` 打开终端界面；TUI 会与已运行的核心会话续接，空状态时显示未运行界面。

全局按键：

| 按键 | 作用 |
| --- | --- |
| `1`–`5` | 切换视图 |
| `Tab` / `Shift+Tab` | 下一 / 上一视图 |
| `↑↓` 或 `j` `k` | 移动选择 |
| `Enter` | 确认 / 编辑 / 切换 |
| `Esc` | 取消 / 关闭编辑 |
| `r` | 刷新（订阅管理视图为重新拉取订阅；带 Ctrl / Alt / Cmd 修饰键时仍为全局刷新） |
| `s` | 启动 / 停止核心 |
| `T` | 切换明暗主题 |
| `q` / `Ctrl+C` | 退出界面；核心由当前 TUI 托管时停止核心并还原系统代理，核心由其他入口托管时仅退出界面 |

各视图操作：

| 视图 | 操作 |
| --- | --- |
| 运行总览 | `r` 刷新、`s` 启停核心 |
| 代理节点 | `/` 搜索、`Enter` 切换出口、`t` 测速、`a` 全部测速、`p` 协议、`o` 排序、`f` 状态、`c` 清除筛选 |
| 连接监控 | `r` 刷新、`s` 启停核心 |
| 订阅管理 | `←→` / `Enter` 切换路由模式与测速刷新周期（15 / 30 / 60 分钟）、`Enter` 编辑订阅地址或分流规则、`Ctrl+S` 保存规则、`r` 重新拉取订阅（未配置订阅时提示先导入）、`x` 重置默认规则 |
| 核心管理 | `←→` 切换核心类型、`Enter` 编辑目录 / 端口、`s` 启停核心；「存储位置」中上下选择四项、`Enter` 编辑 / 保存、`Esc` 取消编辑；「CDN 加速」中 `a` 添加、`d` 删除、`t` 测速、`m` 切模式；「核心列表」中 `Enter` 下载非已就绪项（已就绪时提示按 `u` 更新）、`u` 检查本地核心版本并按提示更新、`Esc` 取消选中项下载；「局域共享」中 `←→` / `Enter` 切换开关、`r` 刷新状态；可同时启动多个核心或 Geo 下载任务 |

窗口最小 72×22，过小时会提示放大；每个视图底部都有当前可用按键提示。

## 命令行

<p align="center">
  <img src="assets/screenshots/06.VPN-CC的CLI.png" alt="vpn-cc --help 命令总览" width="86%">
</p>
<p align="center"><b>命令行</b> · <code>vpn-cc --help</code> 分组命令</p>

全局选项：`--json`（机器可读输出）、`--port <端口>`（覆盖监听端口并写入设置，需先停止核心）、`--core-path <路径>`（指定 mihomo 可执行文件）、`--data-dir <目录>`（设置数据目录，受存储位置配置优先级约束，详见「目录与配置」）。

| 命令 | 说明 |
| --- | --- |
| `vpn-cc` / `vpn-cc web` | 后台启动 Web 控制台并打开默认浏览器（默认端口 `7891`，支持 `--web-port <端口>`、`--no-open`） |
| `vpn-cc web status` / `vpn-cc web stop` | 查看 / 停止后台 Web 控制台；`web stop` 会先尝试停止当前运行的核心 |
| `vpn-cc tui` | 打开终端 TUI 界面（不启动 Web 端口） |
| `vpn-cc start [--daemon]` | 启动核心并常驻：默认前台（`Ctrl+C` 停止并还原），`--daemon`（`-d`）转后台守护（不启动 Web 端口） |
| `vpn-cc stop` | 停止核心并还原系统代理（前台 / 后台托管均可） |
| `vpn-cc status` | 运行状态总览（含运行方式：前台 / 后台守护） |
| `vpn-cc connections`（别名 `conn`） | 活动连接 |
| `vpn-cc logs` | 运行日志 |
| `vpn-cc subscription`（别名 `sub`） | `import <地址>` 导入、`refresh` 刷新、`show` 摘要 |
| `vpn-cc node` | `list` 列表、`use <名称>` 切换、`test [名称] [--all]` 测速 |
| `vpn-cc config` | `show` 摘要、`mode [global\|rule]`、`port [端口]`、`refresh-minutes [15\|30\|60]`（别名 `refresh`）、`xray-conn-minutes [1–60]` |
| `vpn-cc rules` | `show` 查看、`set [文件]` 写入（省略或 `-` 读标准输入）、`reset` 重置为默认 |
| `vpn-cc core` | `install [类型…] [--force]`（默认全部核心，支持并发）、`use <类型>`、`path`、`version`、`dir [路径]` |
| `vpn-cc storage` | `show` 查看四目录、`set <目录>` 修改程序目录并迁移、`set-field <字段> <路径>` 修改 `bin` / `config` / `core` / `data` 并迁移、`migrate [--dry-run]`、`repair`、`open` |
| `vpn-cc geo` | `install [geosite\|mmdb\|geoip\|all] [--force]`（默认全部）、`status` |
| `vpn-cc mirror` | `list`、`add <地址>`、`remove <序号\|地址>`、`mode [mixed\|direct\|mirror]` |
| `vpn-cc cli` | `install` 注册到 PATH、`remove` 取消、`show` 状态 |

```bash
vpn-cc status --json
vpn-cc core install mihomo
vpn-cc subscription import "https://example.com/sub"
vpn-cc node test --all
vpn-cc config mode rule
vpn-cc rules set ./rules.txt
vpn-cc mirror add https://mirror.example.com/
vpn-cc geo install
vpn-cc cli install
```

完整说明见 `vpn-cc --help` 与 `vpn-cc <分组> --help`。

### 后台运行

```bash
vpn-cc start --daemon   # 分离出守护进程后立即返回，关闭终端不退出
vpn-cc status           # 运行方式：后台守护（PID、日志路径）
vpn-cc stop             # 通知守护进程停止核心并还原系统代理
```

- 守护进程日志：`data/logs/daemon.log`，运行信息：`data/runtime/daemon.json`。
- Web 后台服务日志：`data/logs/web.log`，运行信息：`data/runtime/web.json`。
- 同一数据目录只允许一个后台守护；已在运行时 `start --daemon` 会直接提示 PID。
- 后台或任一界面入口运行核心时仍可打开界面查看：启动即以当前运行状态、节点、连接、速率与最新日志初始化，并持续同步。TUI 退出仅关闭界面，不停止由其他入口托管的核心；Web「退出」或 `vpn-cc web stop` 会停止当前核心。
- 后台守护运行期间，通过 Web / TUI / CLI 修改模式、规则或订阅会由守护进程自动重载核心，无需手动重启。
- 仅本机守护：不注册系统服务，注销或关机后结束，下次启动自动还原系统代理。

## 目录与配置

仅维护以下四个目录，默认相对可执行文件所在目录；Web、TUI、CLI 统一按绝对路径展示。日志目录与运行时目录固定派生自数据目录，不单独维护：

```
dist/vpn-cc                   可执行文件（Windows: vpn-cc.exe）
.vpn-cc-storage               可选布局配置：仅修改四个目录后生成
bin/                          程序目录（预留；核心文件位于 core/）
config/.env                   配置目录：可选环境变量
core/                         核心目录：mihomo / xray / sing-box
data/                         数据目录
  .initialized                首次初始化标记
  settings.json               订阅、节点、端口、模式、规则、DNS、局域共享、CDN 等设置
  system-proxy-backup.json    系统代理还原备份（启用系统代理时生成）
  logs/                       Web / 守护日志（由 data 派生）
  runtime/                    运行配置、Geo 数据、会话文件（由 data 派生）
```

存储目录维护命令：

```bash
vpn-cc storage show                        # 查看程序 / 配置 / 核心 / 数据四个目录绝对路径
vpn-cc storage set <目录>                  # 修改程序目录（bin）并迁移现有文件
vpn-cc storage set-field <字段> <路径>     # 修改 bin（程序） / config（配置） / core（核心） / data（数据）
vpn-cc storage migrate --dry-run           # 预览旧版目录迁移计划
vpn-cc storage repair                      # 初始化或修复当前配置的目录结构
vpn-cc storage open                        # 打开可执行文件所在目录
```

- 四个目录支持相对可执行文件目录的路径或绝对路径；绝对路径位于可执行文件目录内时保存为相对路径。目标不能与可执行文件目录相同或互相嵌套；已有目录会迁移到新路径，目标目录已存在且非空时拒绝覆盖。
- 修改前需停止核心与后台守护；CLI / TUI 还会检查 Web 服务，Web 页面自身不检查 Web 服务；核心安装 / 下载任务进行中会拒绝修改。
- 修改 `bin` / `config` / `data` 后会标记需要重启：Web 与 TUI 会阻止后续非只读操作，重启 `vpn-cc` 后完全生效；修改 `core` 目录会立即刷新核心路径。Web 与 TUI 核心管理页的「存储位置」以两列编辑四项绝对路径。

| 环境变量 | 作用 |
| --- | --- |
| `CORE_DIR` | 旧式核心目录覆盖；仅在存储位置未单独配置 `core` 时生效 |
| `MIHOMO_PATH` | 指定 mihomo 可执行文件，等同 `--core-path`；优先于核心目录 |
| `RELAYSCOPE_DATA_DIR` | 旧式数据目录覆盖，等同 `--data-dir`；仅在存储位置未单独配置 `data` 时生效 |
| `CORE_MIRROR` | 自定义 CDN 镜像前缀（`,` 分隔），`direct` 仅直连 |
| `CORE_MIRROR_MODE` | CDN 模式：`mixed` / `direct` / `mirror` |
| `VPN_CC_GEO_SHA256_<FILE>` | 固定 Geo 文件的可信 SHA-256 摘要（如 `VPN_CC_GEO_SHA256_GEOIP_DAT`） |

- **配置优先级**：`.vpn-cc-storage` 中的 `coreDir` / `dataDir` 优先于对应的旧式目录环境变量；`--core-path` / `MIHOMO_PATH` 对 mihomo 可执行文件优先。环境变量读取优先级为非空进程环境变量 > `config/.env` > 程序目录 `.env`（开发构建额外读取项目根 `.env`）。
- 在未被存储位置配置或显式进程环境变量覆盖时，核心停止且非启动 / 停止过渡态时，界面会热加载 `CORE_DIR` 与 `MIHOMO_PATH` 的 `.env` 变更。
- 默认值：核心类型 `mihomo`、监听端口 `7890`、Web 端口 `7891`、核心控制端口 `9090`、路由模式 `全局`、节点测速刷新周期 `30 分钟`、Xray 连接保留 `5 分钟`、CDN 模式 `混合探索`、内置 5 条镜像线路。

## 规则、Geo 与运行边界

### 分流规则

- 全局模式：全部流量经由所选出口节点转发；规则模式：按规则匹配，未命中由 `MATCH` 兜底规则处理。
- 内置 20 条默认规则，界面与 CLI 均可编辑、保存和重置；规则最多 128 条，单条最多 256 字符，每条一行。
- mihomo 支持全部规则类型；xray 支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`GEOSITE`、`GEOIP`、`DST-PORT`、`NETWORK`、`MATCH`；sing-box 在此基础上额外支持 `PROCESS-NAME`。不支持的类型会被忽略并提示。
- `no-resolve` 在 mihomo 中按规则生效；sing-box 通过顺序 `resolve` 动作兼容；xray 不支持逐规则表达，启动时会明确告警并按 `IPIfNonMatch` 的全局解析语义运行。
- 保存规则或切换模式会重建运行配置并重启核心；后台守护托管时由守护进程自动重载。

### Geo 数据

- Geo 文件位于 `data/runtime/`：`GeoSite.dat`、`Country.mmdb`、`geoip.dat`。mihomo 使用 `GeoSite.dat` 与 `Country.mmdb`；xray 使用 `GeoSite.dat` 与 `geoip.dat`，就绪项复制到 `data/runtime/xray-assets/`，单文件就绪时先启用对应规则并继续补齐其余文件；sing-box 从通过 `.ready` 校验的 `GeoSite.dat` 与 `geoip.dat` 生成 `data/runtime/singbox-rulesets/*.json` 本地 source 规则集，不依赖远程 `.srs` / CDN。
- Geo 数据不可用时，对应的 `GEOSITE` / `GEOIP` 规则临时不生效，核心仍可离线启动。启动或导入订阅时若 Geo 不完整，程序会按当前核心类型在后台补齐（mihomo 为 GeoSite + MMDB，xray / sing-box 为 GeoSite + GeoIP）；下载完成后，若当前为规则模式且核心正在运行，Web / TUI / CLI 托管路径会在动作锁空闲时尝试自动重启核心使规则生效，冲突时提示稍后手动重启。
- `vpn-cc geo install` 默认安装 `GeoSite.dat`、`Country.mmdb` 与 `geoip.dat`，也可按 `geosite` / `mmdb` / `geoip` 分别安装，`--force` 强制重装。安装会校验现有文件是否属于本次官方发布；未就绪或摘要不一致的文件会重新下载，避免混用不同 release；更新失败时保留原有已就绪文件，后台自动准备在已有文件全部就绪时仍可离线使用。
- 自动下载支持环境代理；摘要只取自官方 `api.github.com` 或用户显式设置的 `VPN_CC_GEO_SHA256_<FILE>`。镜像仅用于下载数据，不作为摘要来源；所有线路仍必须通过 SHA-256 校验。
- 手动放置 Geo 文件时，需同时创建同名 `.ready` 标记，内容为 `bytes=<文件字节数>` 与 `sha256=<官方摘要>` 两行；仅放置数据文件或只写 `bytes` 不会被视作就绪。

### 订阅导入与安全

- 订阅导入会校验协议必需字段、VMess / VLESS UUID 格式、YAML `network` 白名单与 WireGuard 密钥 / 地址字段；不合法节点记入 `skipped` 并跳过。存量保留名节点在生成配置时会分配不与任何原始名称冲突的运行时 tag，规则可按该 tag 无歧义引用。
- 订阅直连会固定已校验的 DNS 地址；域名订阅直连失败时不会自动走本地代理回退，以避免代理侧 DNS 重绑定绕过 SSRF 防护。公网 IP 字面量订阅仍可在直连失败后使用本地代理回退。

### 系统代理与备份

- 系统代理接管失败（如 Linux 非 GNOME 桌面、macOS 无修改网络服务权限）只记录日志，不阻断代理运行；可手动把系统代理指向本地监听端口。
- 系统代理备份损坏时，程序会保留 `data/system-proxy-backup.json.corrupt-*` 隔离副本，并在 `data/system-proxy-backup.json` 写入持久化隔离状态；重启后仍拒绝捕获新基线。确认系统代理已手动恢复后，删除 `data/system-proxy-backup.json` 再重新启用。
- Windows 注册表删除遇到访问拒绝或锁定会返回错误并保留备份，需解决权限问题后重试还原。
- 系统代理备份会校验版本与平台快照结构；Windows 早期缺少可选注册表值键的备份按缺失值兼容还原，其他残缺或畸形备份可能被隔离为 `.corrupt-*`，需手动确认系统代理状态后再清理隔离记录。
- 系统代理备份记录属主进程启动标识；PID 被其他 `vpn-cc` 实例复用后旧备份不会被误判为活跃属主，也不会阻止还原；早期不含启动标识的旧备份仅在属主已退出或无法识别为受管进程时按非活跃处理，若仍为活跃受管进程则拒绝抢占。

### 核心与 Geo 下载

- 核心管理的文件状态统一为「未就绪 / 下载中 / 已就绪 / 校验失败」，适用于核心文件与 Geo 数据；下载失败原因仅作为任务提示。下载中通过带进程启动标识的隐藏 `.downloading` 标记跨进程识别，进程失效后自动清理；Geo 各文件按实际下载项判定。
- `vpn-cc status --json` 中核心文件使用 `core.fileStatus` / `fileStatusLabel`，Geo 使用 `geo.status` / `statusLabel` 与 `files` 对象；`vpn-cc geo status --json` 使用 `status` / `statusLabel` 与 `files` 对象。
- 核心安装锁按 mihomo / xray / sing-box 分别管理，Web 多选、TUI 多任务与 `vpn-cc core install a b c` 可并发下载不同核心；修改核心类型或目录会等待全部核心安装完成。切换核心类型、修改核心目录或监听端口前需停止核心。

### 局域共享

- 核心管理页可切换局域共享；默认关闭，只监听 `127.0.0.1`；开启后监听 `0.0.0.0`，局域网设备可通过本机局域网 IP 与监听端口（Xray 还包括自动分配的 SOCKS 端口）访问。
- 局域共享修改后需重启核心生效；页面显示本机局域网地址及防火墙放行状态（可用 / 未放行 / 未知），如防火墙未放行需先在系统中允许对应核心程序或端口。

## 安装与打包

### 下载即用（Release）

在 Releases 页面按系统选择对应文件：

| 你的系统 | 下载文件 |
| --- | --- |
| macOS（Apple Silicon） | `vpn-cc-0.2.3-macos-arm64` |
| Linux x64 | `vpn-cc-0.2.3-linux-x64` |
| Windows x64 | `vpn-cc-0.2.3-windows-x64.exe` |

文件名格式为 `vpn-cc-<版本>-<平台>-<架构>`：版本号同 `Cargo.toml`，架构为 `arm64` / `x64`。

下载后免安装：macOS / Linux 加执行权限即可运行，Windows 保持 `vpn-cc.exe` 原名直接运行；建议先改回默认名，与下文命令一致：

```bash
chmod +x vpn-cc-0.2.3-macos-arm64        # macOS / Linux
mv vpn-cc-0.2.3-macos-arm64 vpn-cc
./vpn-cc
```

- 保持默认名（`vpn-cc` / `vpn-cc.exe`）：命令名固定，`vpn-cc cli remove` 能正常移除已注册的链接。
- 直接用带后缀的名字：功能相同（`--version` 仍显示 `vpn-cc 0.2.3`，界面与数据目录不变），差异有三：
  - `--help` 的 `Usage:` 行显示实际文件名，而非 `vpn-cc`；
  - Windows 的 `cli install` 按 exe 文件名注册命令，之后需输入完整文件名；
  - Unix 的 `cli install` 仍生成 `vpn-cc` 命令；`cli remove` 会撤销指向当前可执行文件的链接，不会删除其他文件。

### 从源码构建

需要 Rust 1.88 及以上（`rust-toolchain.toml` 指定 stable），以及构建 Web UI 所需的 Node.js 20+ 与 pnpm（或 npm）。Cargo 构建产物落在 `build/`，由 `.cargo/config.toml` 指定。

仅编译：

```bash
bash scripts/common/build-web.sh        # 构建 Web UI → web/dist（PowerShell: .\scripts\common\build-web.ps1）
cargo build --release
```

`web/dist/` 为构建产物，不纳入版本控制；直接执行 `cargo build` 或 `cargo test` 前需先运行 Web UI 构建脚本。

一键打包（自动执行 Web UI 构建、Release 编译并输出到 `dist/`）：

```bash
bash scripts/macos/package.sh      # macOS  → dist/vpn-cc
bash scripts/linux/package.sh      # Linux  → dist/vpn-cc
.\scripts\windows\package.ps1      # Windows → dist\vpn-cc.exe
```

- 打包脚本会先识别并停止本项目正在运行的实例（包括 `dist/` 下使用自定义输出名的产物），只处理仓库目录内进程并校验进程身份，不误杀其他 `vpn-cc` 或无关进程；无法确认退出时中止打包。普通权限下若检测到疑似以管理员 / root 权限运行且无法验证路径或停止的 `vpn-cc` 进程，脚本会输出 PID 并中止打包，需先停止实例或使用对应管理员 / root 终端重新执行。`scripts\windows\package.cmd` 是 `package.ps1` 的转发入口，具有相同行为。
- 脚本将前端资源嵌入可执行文件，最终产物仍是单一文件，无需随包携带前端静态目录；产物先写入 `dist/` 临时文件，完成权限 / 签名处理后原子替换目标文件。
- 打包脚本默认输出 `vpn-cc`（Windows 为 `vpn-cc.exe`）；也可传入输出名直接得到 Release 附件名（Windows 自动补 `.exe`）。输出名仅允许字母、数字、`.`、`_`、`+`、`-`，且首字符必须是字母或数字：

```bash
bash scripts/macos/package.sh vpn-cc-0.2.3-macos-arm64
bash scripts/linux/package.sh vpn-cc-0.2.3-linux-x64
.\scripts\windows\package.ps1 -Name vpn-cc-0.2.3-windows-x64
scripts\windows\package.cmd vpn-cc-0.2.3-windows-x64
```

带图标的打包脚本保留上述裸单文件产物不变，并在 `dist/` 额外生成对应平台的图标产物：

```bash
bash scripts/macos/package-icon.sh      # macOS  → dist/vpn-cc.app、dist/vpn-cc.app.zip
bash scripts/linux/package-icon.sh      # Linux  → dist/vpn-cc-linux-icon/、dist/vpn-cc-linux-icon.tar.gz
.\scripts\windows\package-icon.ps1      # Windows → 带图标的 dist\vpn-cc.exe
scripts\windows\package-icon.cmd        # Windows cmd 转发入口，行为与 package-icon.ps1 相同
```

- 图标资源位于 `src/assets/icons/`；Windows 通过 `build.rs` 仅在 `package-icon.ps1` 设置 `VPN_CC_EMBED_ICON=1` 时写入 PE 资源，macOS 将 `AppIcon.icns` 与 `Info.plist` 写入 `.app`（`LSUIElement` 声明为辅助型应用，双击后不在 Dock 显示图标，以普通用户启动 Web 服务并打开默认浏览器；Web 中首次切换到隧道模式时弹出系统管理员授权并安装按需 root Helper，后续隧道模式免密启动，取消授权保持原模式；macOS 非图标版 `package.sh` 产物不受影响），Linux 生成含 `vpn-cc.desktop`、`hicolor` 图标与 `install.sh` 的目录和压缩包。
- macOS 隧道模式 Helper 安装位置为 `/Library/PrivilegedHelperTools/com.relayscope.vpn-cc.tun-helper` 与 `/Library/LaunchDaemons/com.relayscope.vpn-cc.tun-helper.plist`，按需通过 `/var/run/com.relayscope.vpn-cc.tun-helper.sock` 触发，空闲时不保留 Helper 进程。
- Linux 图标包进入 `dist/vpn-cc-linux-icon/` 后执行 `bash install.sh`，将程序、启动器与图标安装到当前用户目录（`~/.local/share/vpn-cc`、`~/.local/share/applications`、`~/.local/share/icons/hicolor` 与 `~/.local/bin/vpn-cc`）。

上传到 Release 时即用上述附件名；也可用 `gh release upload v0.2.3 dist/vpn-cc#vpn-cc-0.2.3-macos-arm64` 上传时改名。

开发 Web 界面时可分别运行：

```bash
cargo run -- __web-serve --web-port 7891   # 仅启动后端 API/SSE
cd web && pnpm dev                          # Vite 开发服务器，代理 /api 到 7891
```

### 清理构建与打包产物

与打包脚本对应，可直接运行一键清理脚本。默认先停止本项目运行中的实例，再清理 `build/`、`dist/`、`web/dist/`；`-Deps` / `--deps` 同时清理 `web/node_modules`。`-NoStop` / `--no-stop` 跳过自动停止步骤，但仍会检查运行状态，检测到运行实例或疑似管理员 / root 实例时输出 PID 并中止清理。脚本不会删除 `data/`、`config/`、`core/` 等运行数据。

```powershell
# Windows：PowerShell 或 cmd
.\scripts\windows\clean.ps1 [-Deps] [-NoStop]
scripts\windows\clean.cmd [-Deps] [-NoStop]
```

```bash
# macOS
bash scripts/macos/clean.sh [--deps] [--no-stop]

# Linux
bash scripts/linux/clean.sh [--deps] [--no-stop]
```

如需手动清理，等价目标为 `build/`、`dist/`、`web/dist/`；加上 `web/node_modules/` 时会同时清理前端依赖。

### 注册命令行命令

想让任何目录都能直接敲 `vpn-cc`：

```bash
./dist/vpn-cc cli install        # Unix：在 PATH 建符号链接
.\dist\vpn-cc.exe cli install    # Windows：写入用户 PATH
```

开发构建（`build/` 下）不可注册；`cli remove` 只撤销自己写入的项（指向改名文件的链接除外，见上）。

## 平台提示

- **默认入口**：`vpn-cc` 只启动 Web 后台服务，不自动启动核心；原终端界面通过 `vpn-cc tui` 打开，也可在 Web 页面顶部点击「启动」或执行 `vpn-cc start`。
- **端口**：默认监听端口 `7890`、Web 端口 `7891`、核心控制端口 `9090`；监听端口不能与 Web 端口或核心控制端口相同，修改前需先停止核心。
- **Windows**：执行 `cli install` 后需重开终端；移动或删除可执行文件后要重新注册。
- **macOS**：提示文件已损坏或被隔离时执行 `xattr -d com.apple.quarantine dist/vpn-cc`（按实际可执行文件路径调整）。
- **Linux**：系统代理自动接管依赖 GNOME `gsettings`；其他桌面环境可手动把系统代理指向本地监听端口。
- **排查顺序**：核心文件缺失先执行 `vpn-cc core install`；无法拉取订阅先执行 `vpn-cc subscription import <地址>`；Web 令牌失效或需要重新获取访问地址时执行 `vpn-cc web status`。

## 开源协议

[Apache-2.0](LICENSE)（署名声明见 [NOTICE](NOTICE)）
