use ratatui::layout::{Alignment, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph, Wrap};
use ratatui::Frame;

use crate::tui::app::{App, ConfirmAction};
use crate::tui::layout::{display_width, is_wide_char};

const MIN_INNER_WIDTH: usize = 40;
const MAX_INNER_WIDTH: u16 = 56;
const HORIZONTAL_MARGIN: u16 = 4;
const MIN_LAYOUT_WIDTH: usize = 24;
const MIN_LAYOUT_HEIGHT: u16 = 8;
const ACTION_GAP: &str = "     ";

struct ConfirmCopy {
    title: &'static str,
    question: &'static str,
    note: &'static str,
    confirm: &'static str,
}

fn copy_of(action: &ConfirmAction, daemon_hosted: bool) -> ConfirmCopy {
    match action {
        ConfirmAction::StopCore if daemon_hosted => ConfirmCopy {
            title: "停止后台服务",
            question: "确认停止后台托管的代理服务？",
            note: "将结束后台守护进程并还原系统代理，连接会中断；可用 vpn-cc start --daemon 重启。",
            confirm: "确认停止",
        },
        ConfirmAction::StopCore => ConfirmCopy {
            title: "停止核心",
            question: "确认停止本地代理服务？",
            note: "系统代理将还原为接管前的设置，正在进行的连接会中断。",
            confirm: "确认停止",
        },
        ConfirmAction::ResetRules => ConfirmCopy {
            title: "重置默认规则",
            question: "确认重置为内置默认规则？",
            note: "当前自定义的分流规则将被丢弃，且无法还原。",
            confirm: "确认重置",
        },
        ConfirmAction::DeleteSubscription(_) => ConfirmCopy {
            title: "删除当前订阅",
            question: "确认删除当前订阅？",
            note: "删除后将自动切换到列表中剩余第一条订阅并拉取；若没有其它订阅，将清空当前节点与订阅配置。",
            confirm: "确认删除",
        },
    }
}

fn wrap_lines(text: &str, width: usize) -> usize {
    if width == 0 {
        return 1;
    }
    let mut lines = 1usize;
    let mut used = 0usize;
    for ch in text.chars() {
        let cell = if is_wide_char(ch) { 2 } else { 1 };
        if used + cell > width {
            lines += 1;
            used = cell;
        } else {
            used += cell;
        }
    }
    lines
}

fn confirm_label(copy: &ConfirmCopy) -> String {
    format!("{} [Y/Enter]", copy.confirm)
}

const CANCEL_LABEL: &str = "取消 [N/Esc]";

pub fn render(frame: &mut Frame, area: Rect, app: &App) {
    let Some(action) = app.confirm.as_ref() else {
        return;
    };
    let theme = app.theme;
    let copy = copy_of(action, app.stop_daemon_hosted);

    let confirm = confirm_label(&copy);
    let actions_width =
        display_width(&confirm) + display_width(ACTION_GAP) + display_width(CANCEL_LABEL);
    let needed = display_width(copy.question)
        .max(display_width(copy.note))
        .max(actions_width)
        .max(MIN_INNER_WIDTH);
    let max_inner = area
        .width
        .saturating_sub(HORIZONTAL_MARGIN)
        .min(MAX_INNER_WIDTH) as usize;
    if max_inner < MIN_LAYOUT_WIDTH || area.height < MIN_LAYOUT_HEIGHT {
        return;
    }
    let inner_width = needed.min(max_inner);
    let question_lines = wrap_lines(copy.question, inner_width);
    let note_lines = wrap_lines(copy.note, inner_width);
    let content_height = question_lines + 1 + note_lines + 1 + 1;
    let popup = Rect {
        x: area.x + (area.width - (inner_width as u16 + 4)) / 2,
        y: area.y + (area.height.saturating_sub(content_height as u16 + 2)) / 2,
        width: inner_width as u16 + 4,
        height: content_height as u16 + 2,
    };
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent))
        .style(theme.overlay_style())
        .padding(Padding::horizontal(1))
        .title(Span::styled(
            format!(" {} ", copy.title),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ));
    let lines = vec![
        Line::from(Span::styled(
            copy.question,
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            copy.note,
            Style::default().fg(theme.muted),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                confirm,
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(ACTION_GAP),
            Span::styled(CANCEL_LABEL, Style::default().fg(theme.muted)),
        ])
        .alignment(Alignment::Center),
    ];
    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, popup);
}
