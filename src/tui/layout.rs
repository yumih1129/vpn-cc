use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;

use crate::tui::app::{App, View};
use crate::config::ProxyMode;
use crate::core::CoreState;
use crate::tui::theme::Theme;
use crate::tui::views;
use crate::tui::widgets;

const LEFT_WIDTH: u16 = 28;
const NAV_GROUPS: [(&str, &[View]); 2] = [
    ("运行", &[View::Overview, View::Nodes, View::Connections]),
    ("配置", &[View::Subscription, View::Core]),
];

pub fn render(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    if area.width < 72 || area.height < 22 {
        frame.render_widget(
            Paragraph::new("终端窗口过小，请放大后重试（至少 72x22）")
                .style(Style::default().fg(app.theme.warn)),
            area,
        );
        return;
    }
    let columns =
        Layout::horizontal([Constraint::Length(LEFT_WIDTH), Constraint::Min(44)]).split(area);
    let left = Layout::vertical([Constraint::Min(9), Constraint::Length(6)]).split(columns[0]);
    sidebar(frame, left[0], app);
    status_panel(frame, left[1], app);
    view_panel(frame, columns[1], app);
    widgets::toast::render(frame, area, app);
    widgets::dialog::render(frame, area, app);
}

fn view_panel(frame: &mut Frame, area: Rect, app: &mut App) {
    let theme = app.theme;
    let block = panel_block(theme, app.view.title());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 4 {
        return;
    }
    let hint = format!(" {}", view_hint(app));
    let hint_width = display_width(&hint);
    let columns = (inner.width as usize).max(1);
    let hint_rows = hint_width.div_ceil(columns).clamp(1, 3) as u16;
    let rows = Layout::vertical([Constraint::Min(3), Constraint::Length(hint_rows)]).split(inner);
    match app.view {
        View::Overview => views::overview::render(frame, rows[0], app),
        View::Nodes => views::nodes::render(frame, rows[0], app),
        View::Connections => views::connections::render(frame, rows[0], app),
        View::Subscription => views::subscription::render(frame, rows[0], app),
        View::Core => views::core::render(frame, rows[0], app),
    }
    frame.render_widget(
        Paragraph::new(hint)
            .wrap(ratatui::widgets::Wrap { trim: false })
            .style(Style::default().fg(theme.muted)),
        rows[1],
    );
}

fn panel_block(theme: Theme, title: &str) -> Block<'static> {
    Block::bordered()
        .title(format!(" {title} "))
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.surface))
}

fn sidebar(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let block = Block::bordered()
        .title(" 导航 ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let mut lines: Vec<Line> = Vec::new();
    let row_width = inner.width as usize;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " VPN-CC 操作台",
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(""));
    for (group_index, (group, views)) in NAV_GROUPS.iter().enumerate() {
        if group_index > 0 {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            format!(" {group}"),
            Style::default()
                .fg(theme.muted)
                .add_modifier(Modifier::BOLD),
        )));
        for view in views.iter() {
            let active = *view == app.view;
            let style = if active {
                Style::default()
                    .fg(theme.fg)
                    .bg(theme.highlight_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.fg)
            };
            let title = view.title();
            let fill = row_width.saturating_sub(1 + display_width(title) + 2);
            let label = format!(" {title}{}{} ", " ".repeat(fill), view.index() + 1);
            lines.push(Line::from(Span::styled(label, style)));
        }
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

pub(crate) fn display_width(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

pub(crate) fn char_width(ch: char) -> usize {
    if is_zero_width_char(ch) {
        0
    } else if is_wide_char(ch) {
        2
    } else {
        1
    }
}

pub(crate) fn is_zero_width_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x200B..=0x200F | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F | 0xFEFF
    )
}

pub(crate) fn is_wide_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3041..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xA000..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE30..=0xFE4F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F200..=0x1F2FF
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    )
}

fn status_panel(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let block = panel_block(theme, "状态");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 4 {
        return;
    }
    let status = &app.status;
    let state_color = match status.state {
        CoreState::Running => theme.status_running,
        CoreState::Starting | CoreState::Stopping => theme.status_transition,
        CoreState::Stopped => theme.muted,
    };
    let mode_color = match status.proxy_mode {
        ProxyMode::Rule => theme.mode_rule,
        ProxyMode::Global => theme.mode_global,
    };
    let capture_mode = {
        let store = crate::store::lock_store(&app.store);
        store.settings().capture_mode
    };
    let capture_color = match capture_mode {
        crate::config::CaptureMode::Tun => theme.capture_tun,
        crate::config::CaptureMode::SystemProxy => theme.capture_system_proxy,
    };
    let lines = vec![
        Line::from(vec![
            Span::styled(" 流量接管：", Style::default().fg(theme.muted)),
            Span::styled(
                capture_mode.label(),
                Style::default()
                    .fg(capture_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" 代理模式：", Style::default().fg(theme.muted)),
            Span::styled(
                status.proxy_mode.label(),
                Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" 运行状态：", Style::default().fg(theme.muted)),
            Span::styled(
                format!("● {}", status.state.label()),
                Style::default()
                    .fg(state_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(" 本地代理：", Style::default().fg(theme.muted)),
            Span::styled(status.proxy_address.clone(), Style::default().fg(theme.fg_soft)),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), inner);
}

fn view_hint(app: &App) -> &'static str {
    if app.view == View::Subscription {
        if app.rule_test_editing {
            return "Enter 测试 Esc 取消";
        }
        if app.subscription_editing || app.health_check_editing || app.probe_editing {
            return "Enter 保存 Esc 取消";
        }
        if app.subscription_focus == crate::tui::app::SubscriptionField::Subscription {
            return "↑↓ 选择 Enter 切换/刷新 a 添加 e 编辑 d 删除 r 刷新选中 R 全部刷新 x 重置默认规则";
        }
        if app.subscription_focus == crate::tui::app::SubscriptionField::RuleTest {
            return "Enter 编辑地址 t 测试";
        }
        if app.subscription_focus == crate::tui::app::SubscriptionField::Probe {
            return "←→ 选择项目 Enter 编辑/切换";
        }
    }
    if app.view == View::Core {
        match app.core_focus {
            crate::tui::app::CoreField::Cdn => {
                return "↑↓ 选择 Enter 编辑/切模式 ←→ 切模式 a 添加 d 删除 t 测速 m 切模式";
            }
            crate::tui::app::CoreField::Download => {
                return "↑↓ 选择 Enter 下载 u 检查/更新 Esc 取消下载"
            }
            crate::tui::app::CoreField::Lan => return "←→/Enter 切换局域共享 r 刷新状态",
            crate::tui::app::CoreField::Capture => return "←→/Enter 切换流量接管",
            crate::tui::app::CoreField::Storage => {
                return "↑↓ 选择存储项 Enter 编辑/保存 Esc 取消";
            }
            _ => {}
        }
    }
    action_hint(app.view)
}

fn action_hint(view: View) -> &'static str {
    match view {
        View::Overview => "r 刷新 s 启动/停止核心 c 清理日志",
        View::Nodes => {
            "↑↓ 选择 ←→ 时间范围 / 搜索 Enter 设为默认 b 设为备用 p 切换协议 o 切换排序 f 切换状态 c 清除筛选 t 测速 a 全部测速"
        }
        View::Connections => "r 刷新 s 启动/停止核心",
        View::Subscription => "↑↓ 选择 Enter 确认/编辑 ←→ 切换 r 刷新 R 全部刷新 x 重置默认规则",
        View::Core => "↑↓ 选择 ←→/Enter 切换类型 Enter 编辑目录/端口/存储 s 启动/停止核心",
    }
}
