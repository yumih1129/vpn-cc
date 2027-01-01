#[cfg(test)]
use std::path::{Path, PathBuf};

mod core;
mod dirs;
mod env;
mod layout;

pub use self::core::*;
pub use self::dirs::*;
pub use self::env::*;
pub use self::layout::*;


const CORE_DIR_KEY: &str = "CORE_DIR";
const ENV_FILE_KEYS_ENV: &str = "VPN_CC_ENV_FILE_KEYS";
const STORAGE_CONFIG_FILE: &str = ".vpn-cc-storage";
const DEFAULT_BIN_SUBDIR: &str = "bin";
const DEFAULT_CORE_SUBDIR: &str = "core";
const DEFAULT_CONFIG_SUBDIR: &str = "config";
const DEFAULT_DATA_SUBDIR: &str = "data";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_relative_and_absolute_core_dir() {
        let root = Path::new("/opt/vpn-cc");
        assert_eq!(
            resolve_core_dir(root, None),
            PathBuf::from("/opt/vpn-cc/core")
        );
        assert_eq!(
            resolve_core_dir(root, Some("  ")),
            PathBuf::from("/opt/vpn-cc/core")
        );
        assert_eq!(
            resolve_core_dir(root, Some("cores/xray")),
            PathBuf::from("/opt/vpn-cc/cores/xray")
        );
        assert_eq!(
            resolve_core_dir(root, Some("/data/vpn/cores")),
            PathBuf::from("/data/vpn/cores")
        );
        assert_eq!(
            resolve_core_dir(root, Some("core")),
            PathBuf::from("/opt/vpn-cc/core")
        );
        let home = home_directory().expect("存在用户主目录");
        assert_eq!(
            resolve_core_dir(root, Some("~/vpn-cores")),
            home.join("vpn-cores")
        );
    }

    #[test]
    fn normalizes_core_dir_input() {
        assert_eq!(normalize_core_dir(""), "core");
        assert_eq!(normalize_core_dir("  core  "), "core");
        assert_eq!(normalize_core_dir("\"cores/xray\""), "cores/xray");
        assert_eq!(normalize_core_dir("/data/cores"), "/data/cores");
        let home = home_directory().expect("存在用户主目录");
        assert_eq!(
            normalize_core_dir("~/vpn-cores"),
            home.join("vpn-cores").display().to_string()
        );
        assert_eq!(normalize_core_dir("~"), home.display().to_string());
    }

    #[test]
    fn rejects_core_dir_with_newline() {
        assert!(normalize_storage_subdir(StorageField::Core, "bad\npath").is_err());
    }

    #[test]
    fn parses_env_values() {
        let content = "# comment\nexport MIHOMO_PATH=\"/opt/mihomo\" # inline\nCORE_DIR='cores/xray' # inline\nIGNORED=1\n";
        let (core_dir, mihomo_path) = parse_env_values(content);
        assert_eq!(core_dir.as_deref(), Some("cores/xray"));
        assert_eq!(mihomo_path.as_deref(), Some("/opt/mihomo"));
        assert_eq!(parse_env_values(""), (None, None));
        for raw in ["/opt/core #1", "#cores", r#"C:\cores\"quoted""#] {
            let line = format!("CORE_DIR={}", quote_env_value(raw));
            assert_eq!(
                parse_env_entry(&line),
                Some(("CORE_DIR".to_string(), raw.to_string())),
                "{line}"
            );
        }
    }

    #[test]
    fn parses_export_quotes_and_inline_comments() {
        let content = "\
export CORE_DIR = \"~/cores/xray\" # comment
MIHOMO_PATH='/opt/mihomo #1' # comment
URL=https://example.com/path#fragment
EMPTY= # comment
HASH=abc#def
INVALID-KEY=value
";
        assert_eq!(
            parse_env_entry(content.lines().nth(0).unwrap()),
            Some(("CORE_DIR".to_string(), "~/cores/xray".to_string()))
        );
        assert_eq!(
            parse_env_entry(content.lines().nth(1).unwrap()),
            Some(("MIHOMO_PATH".to_string(), "/opt/mihomo #1".to_string()))
        );
        assert_eq!(
            parse_env_entry(content.lines().nth(2).unwrap()),
            Some((
                "URL".to_string(),
                "https://example.com/path#fragment".to_string()
            ))
        );
        assert_eq!(
            parse_env_entry(content.lines().nth(3).unwrap()),
            Some(("EMPTY".to_string(), String::new()))
        );
        assert_eq!(
            parse_env_entry(content.lines().nth(4).unwrap()),
            Some(("HASH".to_string(), "abc#def".to_string()))
        );
        assert_eq!(parse_env_entry(content.lines().nth(5).unwrap()), None);
        assert_eq!(
            parse_env_entry(r#"WINDOWS_PATH="C:\new\test""#),
            Some(("WINDOWS_PATH".to_string(), r"C:\new\test".to_string()))
        );
    }

    #[test]
    fn merges_env_files_by_priority_and_absence() {
        let files = vec![
            "CORE_DIR=/config/core\nMIHOMO_PATH=/config/mihomo\n".to_string(),
            "CORE_DIR=/root/core\n".to_string(),
        ];
        assert_eq!(
            env_values_from_files(&files),
            (
                Some("/config/core".to_string()),
                Some("/config/mihomo".to_string())
            )
        );
        let empty_override = vec![
            "CORE_DIR=\n".to_string(),
            "CORE_DIR=/root/core\n".to_string(),
        ];
        assert_eq!(
            env_values_from_files(&empty_override),
            (Some("/root/core".to_string()), None),
            "空值不应屏蔽低优先级文件"
        );
        assert_eq!(env_values_from_files(&[]), (None, None));
        let fallback = vec!["CORE_DIR=/root/core\n".to_string()];
        assert_eq!(
            env_values_from_files(&fallback),
            (Some("/root/core".to_string()), None)
        );
    }

    #[test]
    fn strips_windows_verbatim_prefix() {
        assert_eq!(
            simplify_path(PathBuf::from(r"\\?\D:\Github\vpn-cc\dist\data\runtime")),
            PathBuf::from(r"D:\Github\vpn-cc\dist\data\runtime")
        );
        assert_eq!(
            simplify_path(PathBuf::from(r"\\?\UNC\server\share\runtime")),
            PathBuf::from(r"\\server\share\runtime")
        );
        assert_eq!(
            simplify_path(PathBuf::from(r"\\?\Volume{1b2c}\data")),
            PathBuf::from(r"\\?\Volume{1b2c}\data")
        );
        assert_eq!(
            simplify_path(PathBuf::from("/opt/vpn-cc/data")),
            PathBuf::from("/opt/vpn-cc/data")
        );
    }
}
