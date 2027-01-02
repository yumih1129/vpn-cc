<div align="center">
  <img src="assets/illustrations/banner.svg" alt="VPN-CC 本地代理控制台" width="100%">
  <h1>VPN-CC 本地代理控制台</h1>
  <p>
    <img alt="version" src="https://img.shields.io/badge/version-0.3.0-38bdf8?style=flat-square">
    <img alt="license" src="https://img.shields.io/badge/license-Apache--2.0-4ade80?style=flat-square">
    <img alt="rust" src="https://img.shields.io/badge/rust-1.88%2B-fbbf24?style=flat-square">
    <img alt="platform" src="https://img.shields.io/badge/macOS%20%7C%20Linux%20%7C%20Windows-0b1220?style=flat-square">
  </p>
  <p>本地代理控制台：以单一可执行文件集成 Web 控制台、终端 TUI 与命令行，统一管理订阅、节点、分流规则、代理核心与流量。</p>
</div>

## 目录

- [功能特性](#功能特性)
- [快速开始](#快速开始)
- [注意事项](#注意事项)
- [界面预览](#界面预览)
- [使用指南](#使用指南)
- [系统架构](#系统架构)
- [多核心支持](#多核心支持)
- [配置与目录](#配置与目录)
- [构建与打包](#构建与打包)
- [常见问题](#常见问题)
- [开源协议](#开源协议)

## 功能特性

- **多入口统一管理**：Web、TUI、CLI 共用配置与运行状态，单文件部署。
- **多核心支持**：支持 mihomo（默认）、xray、sing-box 的安装、更新与切换。
- **订阅管理**：支持多订阅（上限 50 条）、自动解析去重、节点校验及流量 / 到期信息展示。
- **节点与故障切换**：节点支持默认、备用、当前三态；默认节点异常时自动切换备用节点。
- **分流规则**：内置 20 条默认规则，支持编辑、重置、分流测试及按核心类型适配。
- **实时监控**：展示流量、速率、活动连接、进程、命中规则与质量趋势（延迟 / 丢包 / 抖动）；连接监控支持表格与拓扑视图。
- **流量接管**：支持系统代理自动接管与还原，以及 TUN 模式。
- **局域网与后台运行**：支持局域网共享、防火墙状态展示与后台守护模式。
- **配置与资源**：存储目录可配置并迁移；核心与 Geo 数据支持镜像下载、校验与本地文件上传。

## 快速开始

### 下载

在 [Releases](https://github.com/yumih1129/vpn-cc/releases) 下载对应平台附件。版本号与 `Cargo.toml` 一致，命名为 `vpn-cc-<版本>-<平台>-<架构>`。

| 平台 | 下载文件 |
| --- | --- |
| macOS（Apple Silicon） | `vpn-cc-0.3.0-macos-arm64.app.zip` |
| Linux x64 | `vpn-cc-0.3.0-linux-x64` |
| Windows x64 | `vpn-cc-0.3.0-windows-x64.exe` |

建议使用默认文件名 `vpn-cc` / `vpn-cc.exe`；执行 `vpn-cc cli install` 可注册命令行入口。

### 启动

macOS 解压后双击 `vpn-cc.app`，自动打开 Web 控制台，不在 Dock 显示图标。

Linux 可执行文件：

```bash
chmod +x vpn-cc-0.3.0-linux-x64
mv vpn-cc-0.3.0-linux-x64 vpn-cc
./vpn-cc        # 启动 Web 控制台并打开浏览器
./vpn-cc tui    # 打开终端 TUI
```

Windows 直接运行 `vpn-cc.exe`。`vpn-cc` 默认启动后台 Web 服务，不自动启动核心。访问地址为 `http://127.0.0.1:7891` 并附带本次启动令牌，可通过 `vpn-cc web status` 查看。

### 三步完成配置

<img src="assets/illustrations/flow.svg" alt="安装核心、导入订阅、启动代理" width="100%">

1. **安装核心**：在 Web「核心管理」安装，或执行 `vpn-cc core install [mihomo|xray|sing-box]`。
2. **导入订阅**：在 Web「订阅管理」填写地址，或执行 `vpn-cc subscription add <订阅地址>`。
3. **启动代理**：在 Web 顶部点击「启动」，或执行 `vpn-cc start`；后台运行使用 `vpn-cc start --daemon`，TUI 中按 `s`。

客户端默认使用 `127.0.0.1:7890`。mihomo 与 sing-box 提供 HTTP / SOCKS 混合端口；xray 提供 HTTP，并自动使用监听端口 `+1…+5` 中的空闲端口提供 SOCKS。系统代理通常由程序自动接管。

首次运行将在可执行文件同级初始化 `bin/`、`core/`、`config/.env` 与 `data/`，并写入 `data/.initialized`。

## 注意事项

- **启动条件**：启动代理前需安装对应核心并导入有效订阅；无订阅节点时将拒绝启动。
- **默认入口**：`vpn-cc` 仅启动 Web 服务，不自动启动核心。
- **端口约束**：默认代理端口 `7890`、Web 端口 `7891`、控制端口 `9090`；监听端口不得与 Web / 控制端口相同，修改监听端口前需停止核心。
- **首次运行与存储**：程序在可执行文件同级创建运行目录，请确保目录可写，移动程序时保留 `data/`。修改存储目录前需停止核心与后台守护，目标目录不能是程序目录或其子目录，非空目录将被拒绝；修改 `bin` / `config` / `data` 后需重启程序。
- **Web 访问**：Web 仅监听 `127.0.0.1` 并校验访问令牌；关闭标签页不会停止服务；执行 `vpn-cc web stop` 或页面「退出」将串行停止后台任务、下载/测速子进程与核心，并还原系统代理与 TUN 配置，任一清理项未确认时会保留 Web 服务等待重试；管理员权限启动时需以相同权限管理。
- **TUN 权限**：TUN 模式在 Windows 需管理员权限，在 macOS / Linux 需 root 权限；macOS 应用版首次启用 TUN 时会请求管理员授权，取消后保持原模式。
- **系统代理**：自动接管失败仅记录日志，不影响代理运行；Linux 自动接管依赖桌面环境支持（GNOME `gsettings`），其他环境需手动配置。
- **核心切换**：切换前需准备目标核心文件，切换失败时恢复原核心类型并尝试重启。
- **规则与 Geo**：规则上限 128 条、单条 256 字符，部分规则类型在 xray / sing-box 下会被忽略；Geo 不可用时相关规则暂时失效，通常不影响核心启动；手动放置 Geo 文件时需提供同名 `.ready` 文件。
- **xray 限制**：切换节点或修改规则会重启核心；连接记录来自访问日志，默认保留 5 分钟，可通过 `vpn-cc config xray-conn-minutes --value [1-60]` 调整。
- **会话与界面**：同一数据目录仅允许一个核心实例和一个后台守护；TUI 最小窗口 `72×22`，由 TUI 托管核心时退出会停止核心并还原系统代理。
- **平台差异**：macOS 提示应用被隔离时可执行 `xattr -d com.apple.quarantine <路径>`；Windows 执行 `cli install` 后需重开终端，移动可执行文件后需重新注册。
- **源码构建**：构建前需先生成 `web/dist/`；开发构建不可执行 `cli install`。

## 界面预览

### Web 控制台

| <img src="assets/screenshots/01.运行总览_Web.png" alt="Web 运行总览" width="100%"> | <img src="assets/screenshots/02.代理节点_Web.png" alt="Web 代理节点" width="100%"> |
| :---: | :---: |
| **运行总览** | **代理节点** |
| <img src="assets/screenshots/03.连接监控_Web.png" alt="Web 连接监控" width="100%"> | <img src="assets/screenshots/04.订阅管理_Web.png" alt="Web 订阅管理" width="100%"> |
| **连接监控** | **订阅管理** |

<p align="center">
  <img src="assets/screenshots/05.核心管理_Web.png" alt="Web 核心管理" width="86%">
</p>
<p align="center"><b>核心管理</b></p>

### TUI 终端界面

| <img src="assets/screenshots/01.运行总览.png" alt="TUI 运行总览" width="100%"> | <img src="assets/screenshots/02.代理节点.png" alt="TUI 代理节点" width="100%"> |
| :---: | :---: |
| **运行总览** | **代理节点** |
| <img src="assets/screenshots/03.连接监控.png" alt="TUI 连接监控" width="100%"> | <img src="assets/screenshots/04.订阅管理.png" alt="TUI 订阅管理" width="100%"> |
| **连接监控** | **订阅管理** |

<p align="center">
  <img src="assets/screenshots/05.核心管理.png" alt="TUI 核心管理" width="86%">
</p>
<p align="center"><b>核心管理</b></p>

## 使用指南

### Web 控制台

```bash
vpn-cc
vpn-cc web --web-port 8787 --no-open
vpn-cc web status
vpn-cc web stop
```

| 视图 | 功能 |
| --- | --- |
| 运行总览 | 核心状态、流量趋势、订阅信息、运行日志与 Geo 状态提示 |
| 代理节点 | 搜索、筛选、排序、测速（延迟 / 丢包 / 抖动与质量趋势）、出口切换与备用设置 |
| 连接监控 | 活动连接表格与拓扑视图，展示进程、命中规则、出口节点与流量 |
| 订阅管理 | 订阅导入 / 刷新、代理模式、分流规则与测试、节点探测（探测周期、探测地址与采样参数）、订阅更新 |
| 核心管理 | 核心与 Geo 管理、端口与存储、CDN 镜像、局域网共享、系统代理 / TUN 切换 |

Web 退出流程按固定顺序执行：拦截新的写操作并停止后台采集、测速与订阅任务，取消并确认下载/Geo 子进程退出，停止核心与 daemon/外部托管核心，确认端口释放、系统代理还原和 TUN 清理，最后关闭 Web 端口与进程；任一步骤失败会返回错误并保留服务以便重试。

### TUI 终端界面

执行 `vpn-cc tui` 打开界面，自动续接已运行的核心会话。

| 按键 | 作用 |
| --- | --- |
| `1`–`5` / `Tab` | 切换视图 |
| `↑↓` / `j` `k` | 移动选择 |
| `Enter` / `Esc` | 确认 / 取消 |
| `r` / `R` | 刷新 / 全部刷新 |
| `s` | 启动 / 停止核心 |
| `T` | 切换主题 |
| `q` / `Ctrl+C` | 退出界面 |

- **运行总览**：`r` 刷新，`s` 启停核心，`c` 清理日志。
- **代理节点**：`/` 搜索，`Enter` 切换出口，`b` 设为备用，`t` 测速，`a` 全部测速。
- **连接监控**：展示命中规则与代理节点，`r` 刷新，`s` 启停核心。
- **订阅管理**：方向键 / `Enter` 切换模式与周期、编辑配置；节点探测区块内 `←`/`→` 选择探测周期、探测地址、采样次数、并发数、单次超时，`Enter` 切换周期或编辑配置；`t` 执行分流测试；`Ctrl+S` 保存规则；`x` 重置默认规则。
- **核心管理**：方向键 / `Enter` 切换核心类型及编辑配置，`s` 启停核心，`u` 更新核心。

### 命令行

全局选项：`--json`、`--port <端口>`、`--core-path <路径>`、`--data-dir <目录>`。

| 命令 | 说明 |
| --- | --- |
| `vpn-cc` / `vpn-cc web` | 启动 Web 控制台（支持 `--web-port`、`--no-open`） |
| `vpn-cc tui` | 打开终端 TUI |
| `vpn-cc start [--daemon]` / `stop` | 启动 / 停止代理服务 |
| `vpn-cc status` / `connections` / `logs` | 查看运行状态、活动连接与日志 |
| `vpn-cc core` | 安装、更新与切换核心 |
| `vpn-cc subscription`（`sub`） | 管理订阅、刷新信息与导入地址 |
| `vpn-cc node` | 列出节点、切换出口与测速 |
| `vpn-cc config` | 查看或设置模式、端口、接管方式、节点探测（探测周期、探测地址、采样参数）与订阅更新周期 |
| `vpn-cc rules` | 查看、设置或重置分流规则 |
| `vpn-cc geo` | 安装或查看 Geo 数据 |
| `vpn-cc mirror` | 管理 CDN 镜像与模式 |
| `vpn-cc storage` | 查看、配置和迁移存储目录 |
| `vpn-cc web status` / `web stop` | 查看 / 停止 Web 服务 |
| `vpn-cc cli` | 注册或移除命令行入口 |

```bash
vpn-cc status --json
vpn-cc core install mihomo
vpn-cc subscription add "https://example.com/sub"
vpn-cc node test --all
vpn-cc config probe --cycle 15 --url http://www.gstatic.com/generate_204 --samples 5 --concurrency 8 --timeout 5000
vpn-cc config subscription-update --cycle 12
vpn-cc config mode --value rule
vpn-cc rules set ./rules.txt
vpn-cc geo install
```

完整子命令与参数见 `vpn-cc --help` 与 `vpn-cc <分组> --help`。

### 后台运行

```bash
vpn-cc start --daemon
vpn-cc status
vpn-cc stop
```

- 日志位于 `data/logs/`，运行信息位于 `data/runtime/`。
- 同一数据目录仅允许一个后台守护；后台运行期间，Web / TUI / CLI 修改配置或订阅后自动重载核心。
- 后台守护仅在当前会话有效，不注册系统服务；注销或关机后结束。

## 系统架构

<img src="assets/illustrations/architecture.svg" alt="运行架构：数据平面与控制平面" width="100%">

- **数据面**：应用 → `127.0.0.1:7890` → 代理核心 → 出口节点。
- **控制面**：Web、TUI、CLI 共用 `data/settings.json`，配置变更后自动生成核心配置并按需重启核心。
- **系统代理**：macOS、Linux、Windows 分别通过系统接口接管与还原系统代理，接管失败仅记录日志。
- **会话管理**：同一数据目录仅允许一个核心实例，避免多入口冲突；系统代理在停止或退出时自动还原。

## 多核心支持

| 能力 | mihomo（默认） | xray | sing-box |
| --- | --- | --- | --- |
| 全局 / 规则模式 | ✓ | ✓ | ✓ |
| 本地入口 | HTTP / SOCKS 混合端口 | HTTP，另分配 SOCKS 端口 | HTTP / SOCKS 混合端口 |
| 切换出口 | 热切换 | 重启核心 | 热切换 |
| 连接监控 | 实时 | 访问日志（默认 5 分钟） | 实时 |
| 延迟检测 | 控制接口 | 临时实例探测 | 临时实例探测 |
| 规则类型 | 全部 | 部分 | 部分 |
| Geo 数据 | `GeoSite.dat` + `geoip.metadb` + `ASN.mmdb`（兼容回退 `Country.mmdb`） | `GeoSite.dat` + `geoip.dat` | `GeoSite.dat` + `geoip.dat` |

- **Geo 自动下载**：首次进入且基础三件套缺失，或当前核心实际不可用时触发自动下载，补齐全部 5 个文件中缺失项（`GeoSite.dat`、`geoip.metadb`、`ASN.mmdb`、`Country.mmdb`、`geoip.dat`）；Geo 摘要校验文件同样按当前 CDN 模式与镜像配置从对应线路获取（混合探索并发择优，直链优先先直链再回退，镜像优先先镜像/CDN 再回退直链）；手动上传基础三件套后再次打开不再触发后台自动下载，可选增强仅保留提示，运行时按核心类型选用。
- **核心与 Geo 下载线路**：核心列表中的核心下载、更新检查与 Geo 下载均遵循当前 CDN 模式与配置镜像：混合探索并发探测并立即选用最小耗时可用线路，直链优先先尝试直链再回退镜像/CDN，镜像优先先尝试镜像与 CDN 再回退直链；同组线路并发探测取最小耗时线路立即下载，下载或校验失败时剔除失败线路重试同组其余线路，同组均失败后再切换下一分组。
- **Geo 上传**：支持单文件或分批多次上传，不做上传集合校验；列表展示以 `country.mmdb`、`geoip.dat`、`geosite.dat` 齐全为已就绪，各核心运行仍按自身所需文件判定；`geoip.metadb` 与 `GeoLite2-ASN.mmdb` 作为 mihomo 可选增强，未补齐时在列表下方提示，成对补齐后自动切换为新方式解析并取消提示；支持 `.zip`、`.gz`、`.tgz`、`.tar.gz` 或文件夹，同名文件以本次上传覆盖已有活动文件。
- **xray**：切换节点或修改规则会重启核心；Windows TUN 模式需 `wintun.dll`。
- **sing-box**：要求 1.12 及以上。
- **延迟检测**：三核心统一使用配置的探测地址，在同一连接上连续请求两次并取第二次响应耗时（与 mihomo `unified-delay` 口径一致，任意有效 HTTP 响应均视为可用），临时测速实例启动时间不计入节点延迟；TUN 模式下临时测速实例绑定物理网卡，避免探测流量被主核心再次接管。服务启动后先执行一次启动探测，探测结束后再开始计时下一探测周期；Web / TUI 停留在代理节点页时每 30 秒探测当前节点，期间抑制定时全量探测并顺延下一周期，离开节点页后按顺延计划继续，不立即补跑。
- **核心切换**：按顺序停止原核心并启动新核心，原 TUN 模式优先恢复，失败时回退系统代理。

## 配置与目录

四个目录默认位于可执行文件同级，日志与运行时文件由数据目录派生。

```text
dist/vpn-cc                   可执行文件（Windows: vpn-cc.exe）
.vpn-cc-storage               可选存储布局配置
bin/                          程序目录
config/.env                   可选环境变量
core/                         核心目录
data/
  .initialized                首次初始化标记
  settings.json               订阅、节点、端口、模式、规则等设置
  system-proxy-backup.json    系统代理还原备份
  logs/                       Web / 守护日志
  runtime/                    运行配置、Geo 数据、会话与调度状态
```

常用管理命令：

```bash
vpn-cc storage show
vpn-cc storage set-field <字段> <路径>
vpn-cc storage migrate --dry-run
vpn-cc storage repair
```

| 环境变量 | 作用 |
| --- | --- |
| `CORE_DIR` | 核心目录覆盖（存储配置未指定时生效） |
| `MIHOMO_PATH` | 指定 mihomo 可执行文件，等同 `--core-path` |
| `RELAYSCOPE_DATA_DIR` | 数据目录覆盖，等同 `--data-dir` |
| `CORE_MIRROR` | CDN 镜像前缀，`,` 分隔 |
| `CORE_MIRROR_MODE` | CDN 模式：`mixed` / `direct` / `mirror` |
| `VPN_CC_GEO_SHA256_<FILE>` | 固定 Geo 文件 SHA-256 摘要 |

配置优先级：命令行参数与 `MIHOMO_PATH` > 存储布局配置 > 旧式目录环境变量；环境变量优先级为进程环境 > `config/.env` > 程序目录 `.env`。

默认配置：mihomo、代理端口 `7890`、Web 端口 `7891`、控制端口 `9090`、全局模式、系统代理、节点探测周期 `15 分钟`、订阅更新关闭、xray 连接保留 `5 分钟`、CDN 混合探索；节点探测默认采样次数 `5`（`probeSamples`，连续探测次数 1–10）、并发数 `8`（`probeConcurrency`，并发探测节点数 1–32）、单次超时 `5000` 毫秒（`probeTimeoutMs`，1000–15000），采样次数与超时用于节点探测（丢包 / 抖动），并发数用于批量测速与失败切换探测。

## 构建与打包

环境要求：Rust 1.88+、Node.js 20+、pnpm（或 npm）。

```bash
bash scripts/common/build-web.sh        # 生成 web/dist
cargo build --release
```

开发 Web 界面：

```bash
cargo run -- __web-serve --web-port 7891
cd web && pnpm dev
```

| 平台 | 打包命令 | 图标版命令 |
| --- | --- | --- |
| macOS | `bash scripts/macos/package.sh` | `bash scripts/macos/package-icon.sh` |
| Linux | `bash scripts/linux/package.sh` | `bash scripts/linux/package-icon.sh` |
| Windows | `.\scripts\windows\package.ps1` | `.\scripts\windows\package-icon.ps1` |

- 打包可传入输出名生成 Release 附件名；macOS 图标版由 `package-icon.sh` 生成 `dist/vpn-cc.app.zip`，发布时命名为 `vpn-cc-0.3.0-macos-arm64.app.zip`。
- 清理产物使用 `scripts/<平台>/clean.sh`（Windows 为 `clean.ps1` / `clean.cmd`），支持 `--deps` 与 `--no-stop`。
- 注册命令：`./dist/vpn-cc cli install`；Windows 为 `.\dist\vpn-cc.exe cli install`。

## 常见问题

| 场景 | 处理方式 |
| --- | --- |
| 核心文件缺失 | 执行 `vpn-cc core install`，或在 Web「核心管理」下载 / 上传 |
| 提示「请先导入订阅，再启动代理」 | 执行 `vpn-cc subscription add <订阅地址>` |
| 订阅导入失败 | 检查订阅地址与网络后重试 |
| 找不到 Web 访问地址 | 执行 `vpn-cc web status` 查看 PID、地址与日志 |
| Web 状态文件权限不足 | 使用与启动时相同的管理员 / root 权限执行命令 |
| 端口冲突 | 停止核心并确认监听、Web、控制端口互不相同 |
| macOS 提示应用损坏或被隔离 | 执行 `xattr -d com.apple.quarantine <路径>` |
| Linux 系统代理未自动生效 | 确认桌面环境支持 `gsettings`，或手动配置系统代理 |
| Windows 命令不可用 | 重新打开终端；移动可执行文件后重新执行 `cli install` |
| 系统代理备份损坏 | 恢复系统代理后删除 `data/system-proxy-backup.json`，再重新启用 |

## 开源协议

[Apache-2.0](LICENSE)（署名声明见 [NOTICE](NOTICE)）
