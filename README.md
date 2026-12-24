<div align="center">
  <img src="assets/illustrations/banner.svg" alt="VPN-CC 本地代理控制台" width="100%">
  <p>
    <img alt="version" src="https://img.shields.io/badge/version-0.2.2-38bdf8?style=flat-square">
    <img alt="license" src="https://img.shields.io/badge/license-Apache--2.0-4ade80?style=flat-square">
    <img alt="rust" src="https://img.shields.io/badge/rust-1.88%2B-fbbf24?style=flat-square">
    <img alt="platform" src="https://img.shields.io/badge/macOS%20%7C%20Linux%20%7C%20Windows-0b1220?style=flat-square">
  </p>
  <p><b>本地代理控制台</b> —— 一个可执行文件，内置浏览器 Web 控制台与终端 TUI，管理订阅、节点、分流与流量，附带完整命令行。</p>
</div>

## 特性

- **一条订阅，全部节点** —— 导入订阅地址即解析出节点与出口，自动去重并避开核心保留名。
- **多核心可选** —— mihomo（默认）/ xray / sing-box，界面内下载、校验、切换。
- **全局 / 规则两种模式** —— 内置 20 条分流规则（含私网 / 保留网段、`GEOIP,CN` 直连与兜底代理），界面内直接编辑，一键重置为默认。
- **实时看流量** —— 上下行速率、累计总量、活动连接与进程，只统计经过代理节点的流量。
- **系统代理自动接管** —— 启动时写入，停止或退出时还原；不支持的环境自动降级。损坏备份会持久化隔离，重启后也不会把错误状态捕获为新基线。
- **界面与命令行同一份设置** —— 一处修改，另一处立即可见。
- **Web 控制台** —— 默认运行 `vpn-cc` 启动后台 Web 服务并打开系统浏览器；前端资源编译期嵌入单一可执行文件，无需额外部署静态目录。

## 界面预览

| <img src="assets/screenshots/01.运行总览.png" alt="运行总览" width="100%"> | <img src="assets/screenshots/02.代理节点.png" alt="代理节点" width="100%"> |
| :---: | :---: |
| **运行总览** · 速率、总量、核心与订阅信息、运行日志 | **代理节点** · 搜索、筛选、排序、测速与切换出口 |
| <img src="assets/screenshots/03.连接监控.png" alt="连接监控" width="100%"> | <img src="assets/screenshots/04.核心管理.png" alt="订阅管理" width="100%"> |
| **连接监控** · 目标、进程、代理链路与流量 | **订阅管理** · 订阅地址、代理模式、分流规则、测速刷新周期 |
| <img src="assets/screenshots/05.核心管理.png" alt="核心管理" width="100%"> | <img src="assets/screenshots/06.VPN-CC的CLI.png" alt="命令行" width="100%"> |
| **核心管理** · 核心类型与目录、CDN 线路、下载与更新 | **命令行** · `vpn-cc --help` 分组命令 |

> 截图位于 `assets/screenshots/`，设计插画位于 `assets/illustrations/`；其中 `04.核心管理.png` 的实际画面为「订阅管理」，文件名沿用原素材。

## 三步上手

<img src="assets/illustrations/flow.svg" alt="三步上手：装核心、导订阅、开代理" width="100%">

1. **运行控制台** —— 直接运行 `vpn-cc` 会启动后台 Web 服务并打开浏览器（默认 `http://127.0.0.1:7891`）；也可使用 `vpn-cc tui` 打开终端界面
2. **装核心** —— 在 Web「核心管理」中安装，或执行 `vpn-cc core install`
3. **导订阅** —— 在 Web「订阅管理」填写地址，或执行 `vpn-cc subscription import <订阅地址>`
4. **开代理** —— 在 Web 顶部点击「启动核心」，或执行 `vpn-cc start`（后台：`vpn-cc start --daemon`；TUI 中按 `s`）

首次运行会在可执行文件同级建好空骨架：

```
bin/   core/   config/.env   data/runtime/
```

启动后把客户端指向本地端口即可：`127.0.0.1:7890`（默认，HTTP / SOCKS 混合端口）。系统代理由程序自动接管，无需手动设置。

## 工作原理

<img src="assets/illustrations/architecture.svg" alt="运行架构：数据平面与控制平面" width="100%">

- **数据面**：应用 → 本地入口 `127.0.0.1:7890` → 代理核心 → 出口节点。
- **控制面**：界面与命令行读写 `data/settings.json`，为核心生成运行配置到 `data/runtime/`；mihomo、sing-box 通过控制 API 热切换，xray 重启核心生效。
- **系统代理**：macOS 用 `networksetup`，Linux 用 `gsettings`，Windows 写注册表；接管失败只记日志，不阻断核心运行。备份损坏后会保留隔离副本并拒绝自动接管/还原，需手动检查系统代理设置。
- **多实例保护**：核心会话与系统代理备份都带属主 PID 与进程启动标识（旧备份缺少启动标识时仍可读取并恢复，但不视为活跃属主），同一份数据目录只允许一个核心实例；系统代理操作跨进程串行化，并按 PID、启动标识与 vpn-cc 进程身份校验属主，PID 被复用后不会阻止还原或误判为活跃属主，同时兼容同应用不同文件名/路径副本。

## 多核心

| 能力 | mihomo（默认） | xray | sing-box |
| --- | --- | --- | --- |
| 全局 / 规则模式 | ✓ | ✓ | ✓ |
| 控制接口 | 有 | Stats API | Clash API |
| 切换出口 | 热切换 | 重启核心 | 热切换 |
| 连接监控 | 实时 | 最近 N 分钟（默认 5，可配置），单连接流量显示 —，总量通过 Stats API 统计 | 实时 |
| 节点测速 | 控制 API | 临时实例端到端探测 | 控制 API |
| 规则类型 | 全部 | 部分（其余忽略并提示） | 部分（其余忽略并提示） |

## Web 控制台

默认命令已切换为 Web 方式：

```bash
vpn-cc                    # 后台启动 Web 服务（默认 127.0.0.1:7891）并打开默认浏览器
vpn-cc web                # 同上，可附加参数
vpn-cc web --web-port 8787 --no-open
vpn-cc web status         # 查看 Web 后台服务 PID、访问地址与日志
vpn-cc web stop           # 停止 Web 后台服务
vpn-cc tui                # 仍可打开终端 TUI
```

- Web 服务默认只监听 `127.0.0.1:7891`，启动后生成一次性访问令牌（token），访问地址形如 `http://127.0.0.1:7891/?token=...`；请保留该地址，`vpn-cc web status` 可重新查看。
- Web 服务为后台进程，关闭浏览器标签页不会停止服务；停止 Web 服务使用 `vpn-cc web stop`，停止核心仍使用 `vpn-cc stop` 或页面按钮。若核心由该 Web 服务启动，停止 Web 服务时会一并停止核心并还原系统代理；连接已运行的后台守护核心时不会影响原守护进程。
- 只有 Web 启动方式会监听 Web 端口；`vpn-cc tui`、`vpn-cc status`、`vpn-cc node ...` 等 CLI 命令不会启动 Web 端口。
- Web 页面覆盖运行总览、代理节点、连接监控、订阅管理、核心管理五个视图，功能与 TUI / CLI 共用同一份 `data/settings.json`、核心进程与守护逻辑。
- 无论核心由 Web、TUI 还是 CLI（前台 `start` / 后台守护）启动，新打开的 Web / TUI 都会探测现有核心会话并续接运行状态、节点、连接、流量与日志，不会重复启动核心；没有运行中的核心时显示空运行态。
- 源码构建 Web UI 需要 Node.js 20+ 与 pnpm（或 npm）；发布产物仍为单一可执行文件，前端静态资源在 release 编译时嵌入二进制。

## 界面操作

以下为 TUI 操作说明（`vpn-cc tui`）。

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
| `q` / `Ctrl+C` | 退出（停止核心并还原系统代理） |

各视图操作：

| 视图 | 操作 |
| --- | --- |
| 运行总览 | `r` 刷新、`s` 启停核心 |
| 代理节点 | `/` 搜索、`Enter` 切换出口、`t` 测速、`a` 全部测速、`p` 协议、`o` 排序、`f` 状态、`c` 清除筛选 |
| 连接监控 | `r` 刷新、`s` 启停核心 |
| 订阅管理 | `←→` / `Enter` 切换代理模式与测速刷新周期（15 / 30 / 60 分钟）、`Enter` 编辑订阅地址或分流规则、`Ctrl+S` 保存规则、`r` 重新拉取订阅（未配置订阅时提示先导入）、`x` 重置默认规则 |
| 核心管理 | `←→` 切换核心类型、`Enter` 编辑目录 / 端口、`s` 启停核心；「CDN 加速」中 `a` 添加、`d` 删除、`t` 测速、`m` 切模式；「核心列表」中 `Enter` 下载非已就绪项（已就绪时提示按 `u` 更新）、`u` 检查本地核心版本并按提示更新、`Esc` 取消下载 |

窗口最小 72×22，过小时会提示放大；每个视图底部都有当前可用按键提示。

## 命令行

全局选项：`--json`（机器可读输出）、`--port <端口>`（覆盖监听端口并写入设置）、`--core-path <路径>`（指定 mihomo 可执行文件）、`--data-dir <目录>`。

| 命令 | 说明 |
| --- | --- |
| `vpn-cc` / `vpn-cc web` | 后台启动 Web 控制台并打开默认浏览器（默认端口 `7891`，支持 `--web-port <端口>`、`--no-open`） |
| `vpn-cc web status` / `vpn-cc web stop` | 查看 / 停止后台 Web 控制台 |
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
| `vpn-cc core` | `install [类型…] [--force]`、`use <类型>`、`path`、`version`、`dir [路径]` |
| `vpn-cc geo` | `install [geosite\|mmdb\|geoip\|all] [--force]`、`status` |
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

- 守护进程日志：`data/logs/daemon.log`，运行信息：`data/runtime/daemon.json`
- Web 后台服务日志：`data/logs/web.log`，运行信息：`data/runtime/web.json`
- 同一数据目录只允许一个后台守护；已在运行时 `start --daemon` 会直接提示 PID
- 后台或任一界面入口运行核心时仍可打开界面查看：启动即以当前运行状态、节点、连接、速率与最新日志初始化，并持续同步；退出界面仅关闭界面，不停止代理
- 后台运行期间修改配置（模式、规则、订阅）由守护进程自动重载核心
- 仅本机守护：不注册系统服务，注销或关机后结束，下次启动自动还原系统代理

## 目录与配置

所有内容都放在可执行文件同级目录，整体移动或备份即可：

```
dist/vpn-cc          可执行文件（Windows: vpn-cc.exe）
core/                核心程序（mihomo / xray / sing-box）
data/
  settings.json      订阅、节点、端口、模式、规则、镜像
  runtime/           运行配置、运行日志、Geo 数据、会话文件
config/.env          可选环境变量
bin/                 预留目录
```

| 环境变量 | 作用 |
| --- | --- |
| `CORE_DIR` | 核心目录（相对可执行文件或绝对路径），等同 `core dir` |
| `MIHOMO_PATH` | 指定 mihomo 可执行文件，等同 `--core-path` |
| `RELAYSCOPE_DATA_DIR` | 数据目录，等同 `--data-dir` |
| `CORE_MIRROR` | 自定义 CDN 镜像前缀（`,` 分隔），`direct` 仅直连 |
| `CORE_MIRROR_MODE` | CDN 模式：`mixed` / `direct` / `mirror` |

读取优先级：进程环境变量 > `config/.env` > 程序目录 `.env`（开发构建额外读取项目根 `.env`）；核心停止且非启动/停止过渡态时，界面会热加载 `CORE_DIR` 与 `MIHOMO_PATH` 的 `.env` 变更。

默认值：监听端口 `7890`、代理模式 `全局`、测速刷新周期 `30 分钟`、CDN 模式 `混合探索`、内置 5 条镜像线路。

## 安装与打包

### 下载即用（Release）

在 Releases 页面按系统选择对应文件：

| 你的系统 | 下载文件 |
| --- | --- |
| macOS（Apple Silicon） | `vpn-cc-0.2.2-macos-arm64` |
| Linux x64 | `vpn-cc-0.2.2-linux-x64` |
| Windows x64 | `vpn-cc-0.2.2-windows-x64.exe` |

文件名格式为 `vpn-cc-<版本>-<平台>-<架构>`：版本号同 `Cargo.toml`，架构为 `arm64` / `x64`。

下载后免安装：macOS / Linux 加执行权限即可运行，Windows 保持 `vpn-cc.exe` 原名直接运行；建议先改回默认名，与下文命令一致：

```bash
chmod +x vpn-cc-0.2.2-macos-arm64        # macOS / Linux
mv vpn-cc-0.2.2-macos-arm64 vpn-cc
./vpn-cc
```

- 保持默认名（`vpn-cc` / `vpn-cc.exe`）：命令名固定，`vpn-cc cli remove` 能正常移除已注册的链接。
- 直接用带后缀的名字：功能相同（`--version` 仍显示 `vpn-cc 0.2.2`，界面与数据目录不变），差异有三：
  - `--help` 的 `Usage:` 行显示实际文件名，而非 `vpn-cc`；
  - Windows 的 `cli install` 按 exe 文件名注册命令，之后需输入完整文件名；
  - Unix 的 `cli install` 仍生成 `vpn-cc` 命令；`cli remove` 会撤销指向当前可执行文件的链接，不会删除其他文件。

### 从源码构建

需要 Rust 1.88 及以上（`rust-toolchain.toml` 指定 stable），以及构建 Web UI 所需的 Node.js 20+ 与 pnpm（或 npm）。产物落在 `build/`，由 `.cargo/config.toml` 指定。

```bash
bash scripts/build-web.sh        # 构建 Web UI → web/dist（PowerShell: .\scripts\build-web.ps1）
cargo build --release
bash scripts/package-mac.sh      # macOS  → dist/vpn-cc
bash scripts/package-linux.sh    # Linux  → dist/vpn-cc
.\scripts\package.ps1            # Windows → dist\vpn-cc.exe
```

`web/dist/` 为构建产物，不纳入版本控制；直接执行 `cargo build` 或 `cargo test` 前需先运行 Web UI 构建脚本，完整打包脚本会自动完成该步骤。

打包脚本会按真实可执行路径检测本项目正在运行的实例，包括 `dist/` 下使用自定义输出名的产物；仅停止仓库目录内的进程，通过符号链接或含空格的仓库路径也能识别。Unix 会在发送信号前记录目标 vpn-cc 进程及后代的身份（Linux 使用可执行路径与 `/proc/<pid>/stat` 启动时间，macOS 使用可执行路径与 `ps lstart` 启动时间），发送 SIGTERM 后及发送 SIGKILL 前重新收集后代并核对身份，只终止仍匹配同一实例的进程，不按进程组强杀，避免误伤共享进程组的管道进程；随后等待所有已跟踪进程退出并再次确认，无法确认退出时中止打包。Windows 优先调用 `web stop` / `stop`，超时后复核 `Get-Process` 的 `StartTime` 与 `Path` 并持有进程句柄，再执行 `taskkill /T /F`，缩小 PID 复用窗口。随后脚本自动执行 Web UI 构建（`web/dist`），再执行 `cargo build --release` 将前端资源嵌入可执行文件；最终发布物仍是单一文件，无需随包携带前端静态目录。产物先写入 `dist/` 临时文件，完成权限/签名处理后原子替换目标文件。`scripts\package.cmd` 是 `package.ps1` 的转发入口，具有相同行为。开发 Web 界面时可分别运行：

```bash
cargo run -- __web-serve --web-port 7891   # 仅启动后端 API/SSE
cd web && pnpm dev                          # Vite 开发服务器，代理 /api 到 7891
```

打包脚本默认输出 `vpn-cc`（Windows 为 `vpn-cc.exe`）；也可传入输出名直接得到 Release 附件名（Windows 自动补 `.exe`）。输出名仅允许字母、数字、`.`、`_`、`+`、`-`，且首字符必须是字母或数字：

```bash
bash scripts/package-mac.sh vpn-cc-0.2.2-macos-arm64
bash scripts/package-linux.sh vpn-cc-0.2.2-linux-x64
.\scripts\package.ps1 -Name vpn-cc-0.2.2-windows-x64
scripts\package.cmd vpn-cc-0.2.2-windows-x64
```

上传到 Release 时即用上述附件名；也可用 `gh release upload v0.2.2 dist/vpn-cc#vpn-cc-0.2.2-macos-arm64` 上传时改名。

### 清理构建与打包产物

与打包脚本对应，可直接运行一键清理脚本。默认先停止本项目运行中的实例，再清理 `build/`、`dist/`、`web/dist/`；`-Deps` / `--deps` 同时清理 `web/node_modules`，`-NoStop` / `--no-stop` 跳过停止步骤。脚本不会删除 `data/`、`config/`、`core/` 等运行数据：

```powershell
# Windows：PowerShell 或 cmd
.\scripts\clean.ps1 [-Deps] [-NoStop]
scripts\clean.cmd [-Deps] [-NoStop]
```

```bash
# macOS
bash scripts/clean-mac.sh [--deps] [--no-stop]

# Linux
bash scripts/clean-linux.sh [--deps] [--no-stop]
```

等效手动清理命令：

```powershell
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue -Path build, dist, web\dist
# 需要连同前端依赖一起清理时
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue -Path web\node_modules
```

```bash
rm -rf build dist web/dist
# 需要连同前端依赖一起清理时
rm -rf web/node_modules
```

### 注册命令行命令

想让任何目录都能直接敲 `vpn-cc`：

```bash
./dist/vpn-cc cli install        # Unix：在 PATH 建符号链接
.\dist\vpn-cc.exe cli install    # Windows：写入用户 PATH
```

开发构建（`build/` 下）不可注册；`cli remove` 只撤销自己写入的项（指向改名文件的链接除外，见上）。

## 注意事项

- `vpn-cc` 默认启动的是 Web 后台服务，不会自动启动核心；需要在 Web 页面点击启动或执行 `vpn-cc start`。原终端界面通过 `vpn-cc tui` 打开。
- Web 端口默认 `7891`，仅 Web 启动方式监听；TUI 与普通 CLI 命令不会占用该端口。
- 界面不会自动启动核心：按 `s`（TUI），点击「启动核心」（Web），或执行 `vpn-cc start`。
- 退出即停：`q` 或 `Ctrl+C` 会停止核心并还原系统代理；核心由后台守护托管时退出界面不会停止核心，需 `vpn-cc stop`。
- 后台守护运行期间修改模式 / 规则 / 订阅由守护进程自动重载核心，无需手动重启。
- 切换核心类型、修改核心目录、修改监听端口前先停止核心；新端口在下次启动生效。
- Geo 数据位于 `data/runtime/`：mihomo 使用 `GeoSite.dat` 与 `Country.mmdb`，xray 使用 `geosite.dat` 与 `geoip.dat`（就绪项复制到 `data/runtime/xray-assets/`，单文件就绪时先启用对应规则再后台补齐未就绪项）；sing-box 从已通过 `.ready` 校验的 `GeoSite.dat` 与 `geoip.dat` 解析生成 `data/runtime/singbox-rulesets/*.json` 本地 source 规则集，配置引用本地文件，不依赖远程 `.srs` / CDN。Geo 数据不可用时对应的 `GEOSITE` / `GEOIP` 规则临时不生效，仍可离线启动；自动准备会按当前核心类型补齐所需文件（mihomo 为 GeoSite + MMDB，xray/sing-box 为 GeoSite + GeoIP），后台准备不会直接重启核心，重启由持有动作锁的控制路径决定。
- `vpn-cc geo install` 默认安装 `GeoSite.dat`、`Country.mmdb` 与 xray 所需的 `geoip.dat`，也可按 `geosite` / `mmdb` / `geoip` 分别安装。自动下载支持环境代理；摘要只取自官方 `api.github.com` 或用户显式设置的 `VPN_CC_GEO_SHA256_<FILE>` 固定可信摘要（如 `VPN_CC_GEO_SHA256_GEOIP_DAT`）。镜像仅用于下载数据，不作为摘要来源；所有线路仍必须通过 SHA-256 校验。
- 手动放置 Geo 文件时，需同时创建同名 `.ready` 标记，内容为 `bytes=<文件字节数>` 与 `sha256=<官方摘要>` 两行；仅放置数据文件或只写 `bytes` 不会被视作就绪。
- 订阅导入会校验协议必需字段、VMess / VLESS UUID 格式、YAML `network` 白名单与 WireGuard 密钥/地址字段；不合法节点记入 `skipped` 并跳过。存量保留名节点在生成配置时分配不与任何原始名称冲突的运行时 tag，规则可按该 tag 无歧义引用。
- 订阅直连会固定已校验的 DNS 地址；域名订阅直连失败时不会自动走本地代理回退，以避免代理侧 DNS 重绑定绕过 SSRF 防护。公网 IP 字面量订阅仍可在直连失败后使用本地代理回退。
- xray 无连接控制接口：切换节点与修改规则会重启核心；连接列表来自访问日志，默认保留最近 5 分钟（`vpn-cc config xray-conn-minutes` 可调 1–60 分钟），单连接流量未知显示为 —，累计流量与速率通过 Xray Stats API 统计。规则依赖的 Geo 数据不可用时会临时忽略对应规则并在后台准备，单项就绪时先启用该项，补齐后需重启核心。
- sing-box 1.14 及以上会通过 `evaluate` / `respond` 串联同一分组内的全部国内或国外 DNS 上游，首个有效响应生效；1.12/1.13 受上游配置能力限制，仅使用每组首个上游。
- 同一数据目录同时只允许一个核心实例运行。
- 界面与命令行共用 `data/settings.json`，另一进程修改后界面会自动重载设置。
- 系统代理接管失败（如 Linux 非 GNOME 桌面、macOS 无修改网络服务权限）只记录日志，不阻断代理运行；可手动把系统代理指向本地监听端口。
- 系统代理备份损坏时，程序会保留 `data/system-proxy-backup.json.corrupt-*` 隔离副本，并在 `data/system-proxy-backup.json` 写入持久化隔离状态；重启后仍拒绝捕获新基线。确认系统代理已手动恢复后，删除该隔离状态文件再重新启用。Windows 注册表删除遇到访问拒绝或锁定会返回错误并保留备份，需解决权限问题后重试还原。
- 系统代理备份会记录属主进程启动标识，PID 被其他 vpn-cc 实例复用后旧备份不会被误判为活跃属主，也不会阻止还原；早期不含启动标识的旧备份仅在属主已退出或无法识别为受管进程时按非活跃处理，若仍为活跃受管进程则拒绝抢占。
- `no-resolve` 在 Mihomo 中按规则生效；sing-box 通过顺序 `resolve` 动作兼容；Xray 不支持逐规则表达，启动时会明确告警并按 `IPIfNonMatch` 的全局解析语义运行。
- `vpn-cc geo install` 会校验现有文件是否属于本次官方发布；未就绪或摘要不一致的文件会重新下载，避免混用不同 release。更新失败时保留原有已就绪文件；后台自动准备在已有文件全部就绪时仍保持离线可用。
- 核心管理的文件状态统一为「未就绪 / 下载中 / 已就绪 / 校验失败」，适用于核心文件与 Geo 数据；下载失败原因仅作为任务提示。下载中通过带进程启动标识的隐藏 `.downloading` 标记跨进程识别，进程失效后自动清理；Geo 各文件按实际下载项判定。`vpn-cc status --json` 中核心文件使用 `core.fileStatus` / `fileStatusLabel`，Geo 使用 `geo.status` / `statusLabel` 与 `files[]`；`vpn-cc geo status --json` 使用 `status` / `statusLabel` 与 `files`。
- 系统代理备份会校验版本与平台快照结构；Windows 早期缺少可选注册表值键的备份按缺失值兼容还原，其他残缺或畸形备份可能被隔离为 `.corrupt-*`，需手动确认系统代理状态后再清理隔离记录。
- Windows 执行 `cli install` 后需重开终端；移动或删除可执行文件后要重新注册。
- macOS 提示文件已损坏或被隔离：`xattr -d com.apple.quarantine dist/vpn-cc`。

## 开源协议

[Apache-2.0](LICENSE)（署名声明见 [NOTICE](NOTICE)）
