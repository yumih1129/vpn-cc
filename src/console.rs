//! 控制台命令输出的文本解码。

/// 解码外部命令输出：优先 UTF-8，Windows 上回退到控制台/OEM 代码页。
pub fn decode_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    platform::decode_legacy(bytes)
}

#[cfg(windows)]
mod platform {
    use std::ptr;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleOutputCP() -> u32;
        fn GetOEMCP() -> u32;
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte: *const u8,
            multi_byte_len: i32,
            wide_char: *mut u16,
            wide_char_len: i32,
        ) -> i32;
    }

    pub(super) fn code_page() -> u32 {
        let console = unsafe { GetConsoleOutputCP() };
        if console != 0 {
            console
        } else {
            unsafe { GetOEMCP() }
        }
    }

    pub(super) fn decode_legacy(bytes: &[u8]) -> String {
        let code_page = code_page();
        if code_page == 0 || code_page == 65001 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let len = bytes.len().min(i32::MAX as usize) as i32;
        let needed =
            unsafe { MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, ptr::null_mut(), 0) };
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = unsafe {
            MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), needed)
        };
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        wide.truncate(written as usize);
        String::from_utf16_lossy(&wide)
    }
}

#[cfg(not(windows))]
mod platform {
    pub(super) fn decode_legacy(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_bytes() {
        let text = "路径：C:\\Users\\张三\\bin";
        assert_eq!(decode_output(text.as_bytes()), text);
    }

    #[test]
    fn handles_empty_and_invalid_bytes_without_panic() {
        assert_eq!(decode_output(&[]), "");
        let _ = decode_output(&[0xFF, 0xFE, 0x00, 0xD5]);
    }

    #[cfg(windows)]
    #[test]
    fn decodes_gbk_bytes_on_chinese_code_page() {
        if platform::code_page() == 936 {
            assert_eq!(decode_output(&[0xD5, 0xC5, 0xC8, 0xFD]), "张三");
        }
    }
}
