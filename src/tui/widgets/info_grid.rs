use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;

use crate::tui::cursor;
use crate::tui::theme::Theme;
use crate::tui::widgets::{display_width, tail_fit, truncate_width};

pub struct InfoCell<'a> {
    pub label: &'a str,
    pub short_label: Option<&'a str>,
    pub value: String,
    pub focused: bool,
    pub editing: bool,
    pub glyph_fallback: bool,
    pub value_color: Option<ratatui::style::Color>,
}

impl<'a> InfoCell<'a> {
    pub fn new(label: &'a str, value: impl Into<String>) -> Self {
        Self {
            label,
            short_label: None,
            value: value.into(),
            focused: false,
            editing: false,
            glyph_fallback: false,
            value_color: None,
        }
    }

    pub fn value_color(mut self, color: ratatui::style::Color) -> Self {
        self.value_color = Some(color);
        self
    }

    pub fn short_label(mut self, label: &'a str) -> Self {
        self.short_label = Some(label);
        self
    }

    pub fn focused(mut self, focused: bool) -> Self {
        self.focused = focused;
        self
    }

    pub fn editing(mut self, editing: bool) -> Self {
        self.editing = editing;
        self
    }

    pub fn glyph_fallback(mut self, fallback: bool) -> Self {
        self.glyph_fallback = fallback;
        self
    }
}

pub fn row(frame: &mut Frame, area: Rect, theme: Theme, cells: &[InfoCell]) {
    let columns = Layout::horizontal([Constraint::Ratio(1, 3); 3]).split(area);
    for (index, cell) in cells.iter().enumerate().take(3) {
        let border = if cell.focused || cell.editing {
            theme.accent
        } else {
            theme.border
        };
        let block = Block::bordered()
            .border_style(Style::default().fg(border))
            .style(Style::default().bg(theme.surface));
        let inner = block.inner(columns[index]);
        frame.render_widget(block, columns[index]);
        if inner.height == 0 || inner.width == 0 {
            continue;
        }
        let label_style = Style::default().fg(if cell.focused || cell.editing {
            theme.accent
        } else {
            theme.muted
        });
        let value_width = display_width(&cell.value).max(1);
        let fits = |label: &str, lead: usize| {
            lead + display_width(label) + 1 + value_width < inner.width as usize
        };
        let short = cell.short_label.unwrap_or(cell.label);
        let (label, lead) = if fits(cell.label, 1) {
            (cell.label, 1usize)
        } else if fits(short, 1) {
            (short, 1usize)
        } else {
            (short, 0usize)
        };
        let label_span = Span::styled(format!("{}{label}", " ".repeat(lead)), label_style);
        let value_space = (inner.width as usize).saturating_sub(label_span.width() + 1);
        let (value_span, fill) = if cell.editing {
            let glyph = cursor::glyph(cell.glyph_fallback);
            let caret_w = display_width(glyph);
            let shown = tail_fit(&cell.value, value_space.saturating_sub(caret_w).max(1));
            let used = display_width(&shown) + caret_w;
            (
                Span::styled(
                    format!("{shown}{glyph} "),
                    Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                ),
                value_space.saturating_sub(used),
            )
        } else {
            let value = truncate_width(&cell.value, value_space);
            let used = display_width(&value);
            (
                Span::styled(
                    format!("{value} "),
                    Style::default()
                        .fg(cell.value_color.unwrap_or(theme.fg))
                        .add_modifier(Modifier::BOLD),
                ),
                value_space.saturating_sub(used),
            )
        };
        let line = Line::from(vec![label_span, Span::raw(" ".repeat(fill)), value_span]);
        frame.render_widget(Paragraph::new(line), inner);
        if cell.editing && !cell.glyph_fallback {
            let cursor_x = inner.x + inner.width.saturating_sub(1);
            frame.set_cursor_position(Position::new(cursor_x, inner.y));
        }
    }
}
