use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::widgets::{Clear, Paragraph};
use ratatui::Frame;

use crate::tui::app::{App, ToastLevel};
use crate::tui::layout::display_width;
use crate::tui::widgets::truncate_width;

pub fn render(frame: &mut Frame, area: Rect, app: &App) {
    let Some(toast) = &app.toast else {
        return;
    };
    let theme = app.theme;
    let color = match toast.level {
        ToastLevel::Info => theme.accent,
        ToastLevel::Success => theme.success,
        ToastLevel::Warning => theme.warn,
        ToastLevel::Error => theme.danger,
    };
    let max_width = area.width.saturating_sub(2);
    if max_width < 8 || area.height < 3 {
        return;
    }
    let message = truncate_width(&toast.message, max_width.saturating_sub(2) as usize);
    let width = (display_width(&message) as u16 + 2).min(max_width);
    let rect = Rect {
        x: area.x + area.width.saturating_sub(width + 2),
        y: area.y + area.height.saturating_sub(2),
        width,
        height: 1,
    };
    frame.render_widget(Clear, rect);
    let paragraph =
        Paragraph::new(format!(" {message} ")).style(Style::default().fg(color).bg(theme.overlay));
    frame.render_widget(paragraph, rect);
}
