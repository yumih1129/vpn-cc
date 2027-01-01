//! 终端光标形状：优先原生闪烁竖条（DECSCUSR），不支持的终端回退字符光标。

use std::io::stdout;

use ratatui::crossterm::cursor::SetCursorStyle;
use ratatui::crossterm::execute;

pub const GLYPH: &str = "▏";

/// 回退字符光标内容；原生模式下为空串
pub fn glyph(fallback: bool) -> &'static str {
    if fallback {
        GLYPH
    } else {
        ""
    }
}

/// 已知不支持 DECSCUSR 的终端需要回退字符光标
pub fn glyph_fallback_for(term_program: &str, term: &str) -> bool {
    if term_program.eq_ignore_ascii_case("Apple_Terminal") {
        return true;
    }
    let term = term.trim().to_ascii_lowercase();
    if matches!(term.as_str(), "linux" | "dumb" | "ansi") {
        return true;
    }
    let Some(rest) = term.strip_prefix("vt") else {
        return false;
    };
    rest.chars().next().is_some_and(|ch| ch.is_ascii_digit())
}

/// 按当前终端环境判断是否回退字符光标
pub fn glyph_fallback() -> bool {
    let program = std::env::var("TERM_PROGRAM").unwrap_or_default();
    let term = std::env::var("TERM").unwrap_or_default();
    glyph_fallback_for(&program, &term)
}

/// 进入 TUI 时设置为闪烁竖条光标，离开时还原默认形状
pub struct CursorStyleGuard;

impl CursorStyleGuard {
    pub fn enter() -> Self {
        let _ = execute!(stdout(), SetCursorStyle::BlinkingBar);
        Self
    }
}

impl Drop for CursorStyleGuard {
    fn drop(&mut self) {
        let _ = execute!(stdout(), SetCursorStyle::DefaultUserShape);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unsupported_terminals() {
        assert!(glyph_fallback_for("Apple_Terminal", "xterm-256color"));
        assert!(glyph_fallback_for("", "linux"));
        assert!(glyph_fallback_for("", "dumb"));
        assert!(glyph_fallback_for("", "DUMB"));
        assert!(glyph_fallback_for("", "vt100"));
        assert!(glyph_fallback_for("", "vt220"));
        assert!(glyph_fallback_for("", "ansi"));
    }

    #[test]
    fn keeps_native_cursor_for_supported_terminals() {
        assert!(!glyph_fallback_for("iTerm.app", "xterm-256color"));
        assert!(!glyph_fallback_for("WezTerm", "xterm-256color"));
        assert!(!glyph_fallback_for("", "xterm-256color"));
        assert!(!glyph_fallback_for("", "vte-256color"));
        assert!(!glyph_fallback_for("", "screen-256color"));
        assert!(!glyph_fallback_for("", ""));
    }
}
