use ratatui::style::{Color, Style};

const SELECT_KEEP: f32 = 0.5;
const OVERLAY_KEEP: f32 = 0.6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeKind {
    Dark,
    Light,
}

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub kind: ThemeKind,
    pub fg: Color,
    pub fg_soft: Color,
    pub ink: Color,
    pub surface: Color,
    pub overlay: Color,
    pub muted: Color,
    pub faint: Color,
    pub accent: Color,
    pub active_connections: Color,
    pub upload: Color,
    pub capture_tun: Color,
    pub capture_system_proxy: Color,
    pub mode_rule: Color,
    pub mode_global: Color,
    pub status_running: Color,
    pub status_transition: Color,
    pub success: Color,
    pub warn: Color,
    pub danger: Color,
    pub border: Color,
    pub highlight_bg: Color,
}

fn channels(color: Color) -> (f32, f32, f32) {
    match color {
        Color::Rgb(r, g, b) => (r as f32, g as f32, b as f32),
        _ => (0.0, 0.0, 0.0),
    }
}

fn blend(color: Color, under: Color, keep: f32) -> Color {
    let (r, g, b) = channels(color);
    let (ur, ug, ub) = channels(under);
    let mix = |c: f32, u: f32| (c * keep + u * (1.0 - keep)).round() as u8;
    Color::Rgb(mix(r, ur), mix(g, ug), mix(b, ub))
}

impl Theme {
    pub fn dark() -> Self {
        let ink = Color::Rgb(0, 0, 0);
        let panel = Color::Rgb(12, 15, 20);
        let select = Color::Rgb(30, 41, 59);
        let fg = Color::Rgb(226, 232, 240);
        Self {
            kind: ThemeKind::Dark,
            fg,
            fg_soft: blend(fg, panel, 0.8),
            ink,
            surface: Color::Reset,
            overlay: blend(panel, ink, OVERLAY_KEEP),
            muted: Color::Rgb(148, 163, 184),
            faint: Color::Rgb(100, 116, 139),
            accent: Color::Rgb(56, 189, 248),
            active_connections: Color::Rgb(245, 158, 11),
            upload: Color::Rgb(167, 139, 250),
            capture_tun: Color::Rgb(221, 214, 254),
            capture_system_proxy: Color::Rgb(226, 232, 240),
            mode_rule: Color::Rgb(186, 230, 253),
            mode_global: Color::Rgb(254, 215, 170),
            status_running: Color::Rgb(52, 211, 153),
            status_transition: Color::Rgb(251, 191, 36),
            success: Color::Rgb(74, 222, 128),
            warn: Color::Rgb(251, 191, 36),
            danger: Color::Rgb(248, 113, 113),
            border: Color::Rgb(71, 85, 105),
            highlight_bg: blend(select, ink, SELECT_KEEP),
        }
    }

    pub fn light() -> Self {
        let ink = Color::Rgb(248, 250, 252);
        let panel = Color::Rgb(238, 242, 247);
        let select = Color::Rgb(219, 234, 254);
        let fg = Color::Rgb(15, 23, 42);
        Self {
            kind: ThemeKind::Light,
            fg,
            fg_soft: blend(fg, panel, 0.8),
            ink,
            surface: Color::Reset,
            overlay: blend(panel, ink, OVERLAY_KEEP),
            muted: Color::Rgb(100, 116, 139),
            faint: Color::Rgb(148, 163, 184),
            accent: Color::Rgb(2, 132, 199),
            active_connections: Color::Rgb(245, 158, 11),
            upload: Color::Rgb(124, 58, 237),
            capture_tun: Color::Rgb(91, 33, 182),
            capture_system_proxy: Color::Rgb(30, 41, 59),
            mode_rule: Color::Rgb(7, 89, 133),
            mode_global: Color::Rgb(154, 52, 18),
            status_running: Color::Rgb(4, 120, 87),
            status_transition: Color::Rgb(180, 83, 9),
            success: Color::Rgb(22, 163, 74),
            warn: Color::Rgb(217, 119, 6),
            danger: Color::Rgb(220, 38, 38),
            border: Color::Rgb(148, 163, 184),
            highlight_bg: blend(select, ink, SELECT_KEEP),
        }
    }

    pub fn toggle(self) -> Self {
        match self.kind {
            ThemeKind::Dark => Self::light(),
            ThemeKind::Light => Self::dark(),
        }
    }

    pub fn label(self) -> &'static str {
        match self.kind {
            ThemeKind::Dark => "暗色",
            ThemeKind::Light => "亮色",
        }
    }

    pub fn overlay_style(self) -> Style {
        Style::default().fg(self.fg).bg(self.overlay)
    }
}
