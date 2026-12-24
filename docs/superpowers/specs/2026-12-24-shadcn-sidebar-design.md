# Shadcn Sidebar 改造设计

## 目标

将 Web 控制台左侧导航迁移到 shadcn/ui `Sidebar`，按 Header、Content、Footer 组织，并保持现有路由、分组菜单和业务逻辑不变。

## 范围

- 桌面端使用固定 260px 侧栏，不增加折叠交互。
- Header 使用 `Workflow` 链路图标，依次展示图标、`VPN-CC`、淡灰竖线、`操作台`。
- Content 保留「运行 / 配置」分组及现有五个菜单项。
- Footer 展示代理模式、运行状态、本地代理三项状态。
- 主题切换移至顶部操作区，桌面端与移动端均可使用。
- 移动端保留现有顶部横向导航，不引入 Sidebar 抽屉。
- 更新 `CHANGELOG.md`。

## 组件与数据

- 新增 shadcn/ui `Sidebar` 基础组件及必要的 `Sheet`、`Tooltip`、`useIsMobile` 依赖。
- 新增 `AppSidebar`，负责侧栏展示、菜单激活态和 Footer 状态映射。
- 代理模式优先使用 `data.config.proxyModeLabel`，回退为「规则代理 / 全局代理」。
- 运行状态使用 `stateBadge(core.state).label`，状态点按运行中、启动/停止中、未运行分别显示绿色、琥珀色、灰色。
- 本地代理使用 `core.proxyAddress`，等宽字体展示。

## 验证

- 静态走查组件引用、TypeScript 类型、Tailwind 类名与现有业务逻辑衔接。
- 不执行构建、测试或浏览器验证，除非用户明确要求。
