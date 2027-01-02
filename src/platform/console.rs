//! 外部命令输出的文本解码。

/// 解码外部命令输出：Windows 识别 BOM 并按 OEM 代码页与控制台代码页回退解码，其他平台按 UTF-8 解码。
pub fn decode_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    platform::decode(bytes)
}

#[cfg(windows)]
mod platform {
    use std::ptr;

    #[repr(C)]
    struct CpInfo {
        max_char_size: u32,
        default_char: [u8; 2],
        #[allow(dead_code)]
        _lead_byte: [u8; 12],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleOutputCP() -> u32;
        fn GetOEMCP() -> u32;
        fn GetCPInfo(code_page: u32, info: *mut CpInfo) -> i32;
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte: *const u8,
            multi_byte_len: i32,
            wide_char: *mut u16,
            wide_char_len: i32,
        ) -> i32;
    }

    // CREATE_NO_WINDOW 子进程默认使用 OEM 代码页；OEM 代码页缺失时回退控制台输出代码页。
    pub(super) fn code_page() -> u32 {
        let oem = unsafe { GetOEMCP() };
        if oem != 0 {
            oem
        } else {
            unsafe { GetConsoleOutputCP() }
        }
    }

    pub(super) fn decode(bytes: &[u8]) -> String {
        if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            return String::from_utf8_lossy(rest).into_owned();
        }
        if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            return decode_utf16(rest, true);
        }
        if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
            return decode_utf16(rest, false);
        }
        let primary = code_page();
        let console = unsafe { GetConsoleOutputCP() };
        decode_with_code_pages(bytes, primary, console)
    }

    pub(super) fn decode_with_code_pages(bytes: &[u8], primary: u32, console: u32) -> String {
        let console = if console == primary { 0 } else { console };
        if primary == 65001 {
            let fallback = if console != 0 && console != 65001 {
                console
            } else {
                0
            };
            return decode_utf8_with_fallback(bytes, fallback);
        }
        if primary != 0 && is_dbcs_code_page(primary) {
            if let Ok(text) = std::str::from_utf8(bytes) {
                if text.chars().any(|ch| !ch.is_ascii() && is_cjk_char(ch)) {
                    return text.to_string();
                }
            }
            if let Some(text) = decode_code_page_checked(primary, bytes) {
                return text;
            }
            if let Ok(text) = std::str::from_utf8(bytes) {
                return text.to_string();
            }
            if console != 0 {
                if let Some(text) = decode_code_page_checked(console, bytes) {
                    return text;
                }
            }
            if let Some(text) = decode_with_code_page(primary, bytes) {
                return text;
            }
            if console != 0 {
                if let Some(text) = decode_with_code_page(console, bytes) {
                    return text;
                }
            }
            return String::from_utf8_lossy(bytes).into_owned();
        }
        if let Ok(text) = std::str::from_utf8(bytes) {
            return text.to_string();
        }
        if console != 0 && is_dbcs_code_page(console) {
            if let Some(text) = decode_code_page_checked(console, bytes) {
                return text;
            }
        }
        if primary != 0 {
            if let Some(text) = decode_with_code_page(primary, bytes) {
                return text;
            }
        }
        if console != 0 {
            if let Some(text) = decode_with_code_page(console, bytes) {
                return text;
            }
        }
        String::from_utf8_lossy(bytes).into_owned()
    }

    pub(super) fn decode_utf8_with_fallback(bytes: &[u8], fallback_code_page: u32) -> String {
        if let Ok(text) = std::str::from_utf8(bytes) {
            return text.to_string();
        }
        if fallback_code_page != 0 && fallback_code_page != 65001 {
            if let Some(text) = decode_code_page_checked(fallback_code_page, bytes) {
                return text;
            }
        }
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
        let mut chunks = bytes.chunks_exact(2);
        let mut units: Vec<u16> = chunks
            .by_ref()
            .map(|chunk| {
                if little_endian {
                    u16::from_le_bytes([chunk[0], chunk[1]])
                } else {
                    u16::from_be_bytes([chunk[0], chunk[1]])
                }
            })
            .collect();
        if !chunks.remainder().is_empty() {
            units.push(0xFFFD);
        }
        String::from_utf16_lossy(&units)
    }

    fn cp_info(code_page: u32) -> Option<CpInfo> {
        if code_page == 0 {
            return None;
        }
        let mut info = CpInfo {
            max_char_size: 0,
            default_char: [0; 2],
            _lead_byte: [0; 12],
        };
        (unsafe { GetCPInfo(code_page, &mut info) } != 0).then_some(info)
    }

    fn is_dbcs_code_page(code_page: u32) -> bool {
        code_page != 65001 && cp_info(code_page).is_some_and(|info| info.max_char_size > 1)
    }

    fn is_cjk_char(ch: char) -> bool {
        matches!(
            ch as u32,
            0x3400..=0x4DBF
                | 0x4E00..=0x9FFF
                | 0xF900..=0xFAFF
                | 0x20000..=0x3FFFD
                | 0x3000..=0x303F
                | 0xFF00..=0xFFEF
        )
    }

    fn code_page_default_char(code_page: u32) -> Option<char> {
        let info = cp_info(code_page)?;
        let byte = info.default_char[0];
        (byte < 0x80).then_some(byte as char)
    }

    fn decode_code_page_checked(code_page: u32, bytes: &[u8]) -> Option<String> {
        if code_page == 0 || code_page == 65001 {
            return None;
        }
        if let Some(text) = decode_valid_code_page(code_page, bytes) {
            return Some(text);
        }
        if is_dbcs_code_page(code_page) {
            return decode_dbcs_checked(code_page, bytes);
        }
        decode_with_code_page(code_page, bytes)
    }

    fn decode_dbcs_checked(code_page: u32, bytes: &[u8]) -> Option<String> {
        let text = decode_with_code_page(code_page, bytes)?;
        if text.contains('\u{FFFD}') {
            return None;
        }
        if let Some(default_char) = code_page_default_char(code_page) {
            let source_defaults = bytes
                .iter()
                .filter(|&&byte| byte < 0x80 && byte as char == default_char)
                .count();
            let decoded_defaults = text
                .chars()
                .filter(|character| *character == default_char)
                .count();
            if decoded_defaults > source_defaults {
                return None;
            }
        }
        Some(text)
    }

    fn decode_valid_code_page(code_page: u32, bytes: &[u8]) -> Option<String> {
        decode_with_code_page_flags(code_page, bytes, 0x0000_0008)
    }

    fn decode_with_code_page(code_page: u32, bytes: &[u8]) -> Option<String> {
        decode_with_code_page_flags(code_page, bytes, 0)
    }

    fn decode_with_code_page_flags(code_page: u32, bytes: &[u8], flags: u32) -> Option<String> {
        if code_page == 0 {
            return None;
        }
        let len = bytes.len().min(i32::MAX as usize) as i32;
        let needed = unsafe {
            MultiByteToWideChar(code_page, flags, bytes.as_ptr(), len, ptr::null_mut(), 0)
        };
        if needed <= 0 {
            return None;
        }
        let mut wide = vec![0u16; needed as usize];
        let written = unsafe {
            MultiByteToWideChar(
                code_page,
                flags,
                bytes.as_ptr(),
                len,
                wide.as_mut_ptr(),
                needed,
            )
        };
        if written <= 0 {
            return None;
        }
        wide.truncate(written as usize);
        Some(String::from_utf16_lossy(&wide))
    }
}

#[cfg(not(windows))]
mod platform {
    pub(super) fn decode(bytes: &[u8]) -> String {
        let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_bytes() {
        let text = "路径：C:\\Users\\张三\\bin";
        #[cfg(not(windows))]
        assert_eq!(decode_output(text.as_bytes()), text);
        #[cfg(windows)]
        {
            if platform::code_page() == 65001 {
                assert_eq!(decode_output(text.as_bytes()), text);
            }
        }
    }

    #[test]
    fn handles_empty_and_invalid_bytes_without_panic() {
        assert_eq!(decode_output(&[]), "");
        let _ = decode_output(&[0xFF, 0xFE, 0x00, 0xD5]);
    }

    #[cfg(windows)]
    #[test]
    fn decodes_utf8_bom_regardless_of_code_page() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice("路径".as_bytes());
        assert_eq!(decode_output(&bytes), "路径");
    }

    #[cfg(windows)]
    #[test]
    fn decodes_legacy_code_page_bytes() {
        if platform::code_page() == 936 {
            assert_eq!(decode_output(&[0xD5, 0xC5, 0xC8, 0xFD]), "张三");
            assert_eq!(
                decode_output(&[0xC2, 0xB7]),
                "路",
                "GBK 字节恰好为合法 UTF-8 时仍应按代码页解码"
            );
            assert_eq!(
                decode_output("路径".as_bytes()),
                "路径",
                "OEM 代码页无法严格解码的 UTF-8 字节应回退 UTF-8"
            );
        }
        if platform::code_page() == 65001 {
            assert_eq!(decode_output("路径".as_bytes()), "路径");
        }
    }

    #[cfg(windows)]
    #[test]
    fn decodes_explicit_code_pages_by_script() {
        assert_eq!(
            platform::decode_with_code_pages("路径".as_bytes(), 936, 936),
            "路径",
            "DBCS 代码页无法严格解码的 UTF-8 字节应回退 UTF-8"
        );
        assert_eq!(
            platform::decode_with_code_pages(&[0xC2, 0xB7], 936, 936),
            "路",
            "GBK 字节恰好为合法 UTF-8 时仍应按代码页解码"
        );
        assert_eq!(
            platform::decode_with_code_pages(&[0xD5, 0xC5, 0xC8, 0xFD], 936, 0),
            "张三"
        );
        assert_eq!(
            platform::decode_with_code_pages("路径".as_bytes(), 437, 437),
            "路径",
            "单字节代码页下无 BOM 的 UTF-8 输出应优先按 UTF-8 解码"
        );
        assert_eq!(platform::decode_with_code_pages(&[0x82], 437, 437), "é");
    }

    #[cfg(windows)]
    #[test]
    fn utf8_decode_falls_back_to_oem_code_page() {
        assert_eq!(
            platform::decode_utf8_with_fallback("路径".as_bytes(), 936),
            "路径"
        );
        assert_eq!(
            platform::decode_utf8_with_fallback(&[0xD5, 0xC5, 0xC8, 0xFD], 936),
            "张三",
            "UTF-8 代码页下遇到非 UTF-8 字节应回退 OEM 代码页"
        );
        let _ = platform::decode_utf8_with_fallback(&[0xFF], 65001);
    }
}
