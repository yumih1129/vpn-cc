use std::path::{Path, PathBuf};

use crate::error::{AppError, AppResult};
use crate::paths;

pub const BIN_NAME: &str = "vpn-cc";

#[derive(Clone, Debug)]
pub struct Entry {
    pub location: PathBuf,
    pub target: PathBuf,
    pub kind: &'static str,
    pub current: bool,
    pub exists: bool,
    pub ours: bool,
}

#[derive(Clone, Debug)]
pub struct Status {
    pub exe: PathBuf,
    pub exe_dir: PathBuf,
    pub method: &'static str,
    pub registered: bool,
    pub entries: Vec<Entry>,
    pub user_path: Option<String>,
}

#[derive(Clone, Debug)]
pub struct InstallOutcome {
    pub already: bool,
    pub method: &'static str,
    pub location: String,
    pub target: String,
    pub hint: String,
}

#[derive(Clone, Debug)]
pub struct RemoveOutcome {
    pub method: &'static str,
    pub removed: Vec<String>,
}

pub fn executable() -> AppResult<PathBuf> {
    let exe = std::env::current_exe()
        .map_err(|error| AppError::internal(format!("无法解析当前可执行文件：{error}")))?;
    Ok(paths::canonical_path(&exe))
}

fn require_packaged(exe: &Path) -> AppResult<()> {
    if paths::is_dev_build_exe() {
        return Err(AppError::conflict(format!(
            "开发构建不可注册（{}），请先打包到 dist/ 再运行",
            exe.display()
        )));
    }
    Ok(())
}

pub fn status() -> AppResult<Status> {
    let exe = executable()?;
    imp::status(&exe)
}

pub fn install() -> AppResult<InstallOutcome> {
    let exe = executable()?;
    require_packaged(&exe)?;
    imp::install(&exe)
}

pub fn remove() -> AppResult<RemoveOutcome> {
    let exe = executable()?;
    imp::remove(&exe)
}

#[cfg(any(windows, test))]
fn normalize_dir(dir: &str) -> String {
    dir.trim().trim_end_matches(['\\', '/']).trim().to_string()
}

#[cfg(any(windows, test))]
pub fn parse_reg_query(text: &str) -> Option<(String, String)> {
    for line in text.lines() {
        let trimmed = line.trim_start();
        let Some(prefix) = trimmed.get(..4) else {
            continue;
        };
        if !prefix.eq_ignore_ascii_case("Path") {
            continue;
        }
        let Some(rest) = trimmed.get(4..) else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let rest = rest.trim_start();
        let mut parts = rest.splitn(2, char::is_whitespace);
        let kind = parts.next()?.to_string();
        if !kind.starts_with("REG_") {
            continue;
        }
        let value = parts.next().unwrap_or("").trim().to_string();
        return Some((kind, value));
    }
    None
}

#[cfg(any(windows, test))]
pub fn path_entries(value: &str) -> Vec<String> {
    value
        .split(';')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(any(windows, test))]
pub fn path_contains_dir(value: &str, dir: &str) -> bool {
    let needle = normalize_dir(dir).to_ascii_lowercase();
    path_entries(value)
        .iter()
        .any(|entry| normalize_dir(entry).to_ascii_lowercase() == needle)
}

#[cfg(any(windows, test))]
pub fn path_without_dir(value: &str, dir: &str) -> (String, bool) {
    let needle = normalize_dir(dir).to_ascii_lowercase();
    let mut removed = false;
    let kept: Vec<String> = path_entries(value)
        .into_iter()
        .filter(|entry| {
            if normalize_dir(entry).to_ascii_lowercase() == needle {
                removed = true;
                false
            } else {
                true
            }
        })
        .collect();
    (kept.join(";"), removed)
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::symlink;

    fn path_dirs() -> Vec<PathBuf> {
        let Some(raw) = std::env::var_os("PATH") else {
            return Vec::new();
        };
        std::env::split_paths(&raw)
            .filter(|dir| dir.is_absolute())
            .collect()
    }

    fn resolve_target(dir: &Path, link: &Path) -> PathBuf {
        let Ok(raw) = std::fs::read_link(link) else {
            return PathBuf::new();
        };
        let joined = if raw.is_absolute() {
            raw
        } else {
            dir.join(raw)
        };
        paths::canonical_path(&joined)
    }

    fn exe_on_path(exe: &Path) -> bool {
        if exe.file_name().and_then(|name| name.to_str()) != Some(BIN_NAME) {
            return false;
        }
        let Some(dir) = exe.parent() else {
            return false;
        };
        let dir = paths::canonical_path(dir);
        path_dirs()
            .iter()
            .any(|entry| paths::canonical_path(entry) == dir)
    }

    fn candidate_entries(exe: &Path) -> Vec<Entry> {
        let exe_dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
        let mut entries = Vec::new();
        for dir in path_dirs() {
            if dir == exe_dir {
                continue;
            }
            let location = dir.join(BIN_NAME);
            let Ok(meta) = std::fs::symlink_metadata(&location) else {
                continue;
            };
            let is_link = meta.file_type().is_symlink();
            let target = if is_link {
                resolve_target(&dir, &location)
            } else {
                location.clone()
            };
            let current = is_link && target == exe;
            let ours = current;
            entries.push(Entry {
                exists: target.exists(),
                kind: if is_link { "symlink" } else { "file" },
                current,
                ours,
                location,
                target,
            });
        }
        entries
    }

    pub fn status(exe: &Path) -> AppResult<Status> {
        let entries = candidate_entries(exe);
        let linked = entries.iter().any(|entry| entry.current);
        let direct = exe_on_path(exe);
        Ok(Status {
            exe: exe.to_path_buf(),
            exe_dir: exe.parent().map(Path::to_path_buf).unwrap_or_default(),
            method: if direct && !linked { "path" } else { "symlink" },
            registered: linked || direct,
            entries,
            user_path: None,
        })
    }

    pub fn install(exe: &Path) -> AppResult<InstallOutcome> {
        let entries = candidate_entries(exe);
        if let Some(entry) = entries.iter().find(|entry| entry.current) {
            return Ok(InstallOutcome {
                already: true,
                method: "symlink",
                location: entry.location.display().to_string(),
                target: exe.display().to_string(),
                hint: "提示：新开终端后可直接运行 vpn-cc".to_string(),
            });
        }
        if exe_on_path(exe) {
            return Ok(InstallOutcome {
                already: true,
                method: "path",
                location: exe.display().to_string(),
                target: exe.display().to_string(),
                hint: "提示：可执行文件已在 PATH 中，新开终端后可直接运行 vpn-cc".to_string(),
            });
        }
        if let Some(entry) = entries.first() {
            return Err(AppError::conflict(format!(
                "PATH 中已存在同名命令：{}（{}）；请先处理后重试",
                entry.location.display(),
                entry.target.display()
            )));
        }
        let exe_dir = exe.parent().map(Path::to_path_buf);
        for dir in path_dirs() {
            if Some(&dir) == exe_dir.as_ref() {
                continue;
            }
            if !dir.is_dir() {
                continue;
            }
            let location = dir.join(BIN_NAME);
            if std::fs::symlink_metadata(&location).is_ok() {
                continue;
            }
            if symlink(exe, &location).is_ok() {
                return Ok(InstallOutcome {
                    already: false,
                    method: "symlink",
                    location: location.display().to_string(),
                    target: exe.display().to_string(),
                    hint: "提示：新开终端后可在任意目录运行 vpn-cc".to_string(),
                });
            }
        }
        Err(AppError::conflict(format!(
            "PATH 中无可写目录；请执行 sudo ln -sf \"{}\" /usr/local/bin/{BIN_NAME}，或将 ~/.local/bin 加入 PATH 后重试",
            exe.display()
        )))
    }

    pub fn remove(exe: &Path) -> AppResult<RemoveOutcome> {
        let mut removed = Vec::new();
        let mut failures = Vec::new();
        for entry in candidate_entries(exe) {
            if !entry.current {
                continue;
            }
            match std::fs::remove_file(&entry.location) {
                Ok(()) => removed.push(entry.location.display().to_string()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => failures.push(format!("{}：{error}", entry.location.display())),
            }
        }
        if !failures.is_empty() {
            return Err(AppError::internal(format!(
                "无法取消注册的命令链接：{}",
                failures.join("；")
            )));
        }
        Ok(RemoveOutcome {
            method: "symlink",
            removed,
        })
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::process::Command;

    const KEY: &str = r"HKCU\Environment";
    const NAME: &str = "Path";
    const DEFAULT_KIND: &str = "REG_EXPAND_SZ";

    #[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
    struct PathOwnership {
        #[serde(default)]
        entries: Vec<OwnedPath>,
    }

    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
    struct OwnedPath {
        directory: String,
        target: String,
    }

    fn same_path(left: &str, right: &str) -> bool {
        normalize_dir(left).eq_ignore_ascii_case(&normalize_dir(right))
    }

    fn ownership_path() -> PathBuf {
        paths::data_directory().join("cli-path.json")
    }

    fn read_ownership() -> AppResult<Option<PathOwnership>> {
        let path = ownership_path();
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text)
                .map(Some)
                .map_err(|error| AppError::internal(format!("读取 PATH 所有权记录失败：{error}"))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(AppError::internal(format!(
                "读取 PATH 所有权记录失败：{error}"
            ))),
        }
    }

    fn write_ownership(record: &PathOwnership) -> AppResult<()> {
        crate::store::atomic_write_json(&ownership_path(), record)
    }

    fn owned_entries(record: &PathOwnership, exe: &Path) -> Vec<OwnedPath> {
        let target = exe.display().to_string();
        record
            .entries
            .iter()
            .filter(|entry| same_path(&entry.target, &target))
            .cloned()
            .collect()
    }

    fn record_ownership(exe: &Path, directory: &str) -> AppResult<()> {
        let mut record = read_ownership()?.unwrap_or_default();
        let target = exe.display().to_string();
        if !record.entries.iter().any(|entry| {
            same_path(&entry.directory, directory) && same_path(&entry.target, &target)
        }) {
            record.entries.push(OwnedPath {
                directory: directory.to_string(),
                target,
            });
        }
        write_ownership(&record)
    }

    fn clear_ownership(exe: &Path) -> AppResult<()> {
        let Some(mut record) = read_ownership()? else {
            return Ok(());
        };
        let target = exe.display().to_string();
        record
            .entries
            .retain(|entry| !same_path(&entry.target, &target));
        if record.entries.is_empty() {
            let _ = std::fs::remove_file(ownership_path());
            Ok(())
        } else {
            write_ownership(&record)
        }
    }

    fn exe_dir_text(exe: &Path) -> String {
        exe.parent()
            .map(|dir| dir.display().to_string())
            .unwrap_or_default()
    }

    fn run_reg(args: &[&str]) -> std::io::Result<std::process::Output> {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut command = Command::new("reg");
        command.args(args);
        command.creation_flags(CREATE_NO_WINDOW);
        command.output()
    }

    fn query_user_path() -> AppResult<Option<(String, String)>> {
        let output = run_reg(&["query", KEY])
            .map_err(|error| AppError::internal(format!("调用注册表命令 reg 失败：{error}")))?;
        if !output.status.success() {
            let detail = crate::console::decode_output(&output.stderr)
                .trim()
                .to_string();
            return Err(AppError::internal(format!(
                "读取用户 PATH 失败：{}",
                if detail.is_empty() {
                    "未知错误".to_string()
                } else {
                    detail
                }
            )));
        }
        Ok(parse_reg_query(&crate::console::decode_output(
            &output.stdout,
        )))
    }

    fn write_user_path(kind: &str, value: &str) -> AppResult<()> {
        let output = run_reg(&["add", KEY, "/v", NAME, "/t", kind, "/d", value, "/f"])
            .map_err(|error| AppError::internal(format!("调用注册表命令 reg 失败：{error}")))?;
        if !output.status.success() {
            let detail = crate::console::decode_output(&output.stderr)
                .trim()
                .to_string();
            return Err(AppError::internal(format!(
                "写入用户 PATH 失败：{}",
                if detail.is_empty() {
                    "未知错误".to_string()
                } else {
                    detail
                }
            )));
        }
        notify_environment_change();
        Ok(())
    }

    fn rollback_path_write(
        directory: &str,
        original: Option<&(String, String)>,
        updated: &str,
    ) -> AppResult<()> {
        let Some((kind, value)) = query_user_path()? else {
            return Ok(());
        };
        if !same_path_value(&value, updated) {
            return Err(AppError::conflict(
                "PATH 已被其他进程修改，未自动回滚以避免删除并发写入的条目；请手动检查用户 PATH",
            ));
        }
        let (_, removed) = path_without_dir(&value, directory);
        if removed {
            let restored = original.map(|(_, value)| value.as_str()).unwrap_or("");
            write_user_path(&kind, restored)?;
        }
        Ok(())
    }

    fn same_path_value(left: &str, right: &str) -> bool {
        left.trim().eq_ignore_ascii_case(right.trim())
    }

    fn notify_environment_change() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let script = "Add-Type -Namespace VpnCc -Name Native -MemberDefinition '[DllImport(\"user32.dll\", CharSet=CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'; $result = [UIntPtr]::Zero; [VpnCc.Native]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result) | Out-Null";
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    pub fn status(exe: &Path) -> AppResult<Status> {
        let dir = exe_dir_text(exe);
        let current = query_user_path()?;
        let (_, value) = current.unwrap_or((DEFAULT_KIND.to_string(), String::new()));
        let present = path_contains_dir(&value, &dir);
        let owned = read_ownership()?.as_ref().is_some_and(|record| {
            owned_entries(record, exe)
                .iter()
                .any(|entry| same_path(&entry.directory, &dir))
        });
        let entries = if present {
            vec![Entry {
                location: PathBuf::from(&dir),
                target: exe.to_path_buf(),
                kind: "path",
                current: true,
                exists: true,
                ours: owned,
            }]
        } else {
            Vec::new()
        };
        Ok(Status {
            exe: exe.to_path_buf(),
            exe_dir: exe.parent().map(Path::to_path_buf).unwrap_or_default(),
            method: "path",
            registered: present,
            entries,
            user_path: Some(value),
        })
    }

    pub fn install(exe: &Path) -> AppResult<InstallOutcome> {
        let dir = exe_dir_text(exe);
        let original = query_user_path()?;
        let (kind, value) = original
            .clone()
            .unwrap_or((DEFAULT_KIND.to_string(), String::new()));
        if path_contains_dir(&value, &dir) {
            return Ok(InstallOutcome {
                already: true,
                method: "path",
                location: dir,
                target: exe.display().to_string(),
                hint: "提示：目录已在用户 PATH 中；未写入所有权记录".to_string(),
            });
        }
        let updated = if value.trim().is_empty() {
            dir.clone()
        } else {
            format!("{};{}", value.trim_end_matches(';'), dir)
        };
        write_user_path(&kind, &updated)?;
        if let Err(error) = record_ownership(exe, &dir) {
            let rollback = rollback_path_write(&dir, original.as_ref(), &updated);
            return Err(match rollback {
                Ok(()) => error,
                Err(rollback) => AppError::internal(format!(
                    "{}；同时撤销 PATH 修改失败：{}",
                    error.message, rollback.message
                )),
            });
        }
        Ok(InstallOutcome {
            already: false,
            method: "path",
            location: dir,
            target: exe.display().to_string(),
            hint: "提示：已追加至用户 PATH；重新打开终端后生效".to_string(),
        })
    }

    pub fn remove(exe: &Path) -> AppResult<RemoveOutcome> {
        let Some(record) = read_ownership()? else {
            return Err(AppError::conflict(
                "未找到 PATH 所有权记录；为保护原有 PATH，已拒绝修改。请手动确认后处理",
            ));
        };
        let owned = owned_entries(&record, exe);
        if owned.is_empty() {
            return Err(AppError::conflict(
                "未找到当前可执行文件的 PATH 所有权记录；为保护原有 PATH，已拒绝修改",
            ));
        }
        let Some((kind, value)) = query_user_path()? else {
            clear_ownership(exe)?;
            return Ok(RemoveOutcome {
                method: "path",
                removed: Vec::new(),
            });
        };
        let mut updated = value;
        let mut removed = Vec::new();
        for entry in owned {
            let (next, changed) = path_without_dir(&updated, &entry.directory);
            if changed {
                removed.push(entry.directory);
                updated = next;
            }
        }
        if !removed.is_empty() {
            write_user_path(&kind, &updated)?;
        }
        clear_ownership(exe)?;
        Ok(RemoveOutcome {
            method: "path",
            removed,
        })
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::*;

    pub fn status(exe: &Path) -> AppResult<Status> {
        Ok(Status {
            exe: exe.to_path_buf(),
            exe_dir: exe.parent().map(Path::to_path_buf).unwrap_or_default(),
            method: "none",
            registered: false,
            entries: Vec::new(),
            user_path: None,
        })
    }

    pub fn install(_exe: &Path) -> AppResult<InstallOutcome> {
        Err(AppError::conflict("当前平台不支持命令行注册"))
    }

    pub fn remove(_exe: &Path) -> AppResult<RemoveOutcome> {
        Ok(RemoveOutcome {
            method: "none",
            removed: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reg_query_output() {
        let text = "\r\nHKEY_CURRENT_USER\\Environment\r\n    Path    REG_EXPAND_SZ    C:\\Users\\me\\bin;%USERPROFILE%\\tools\r\n\r\n";
        let (kind, value) = parse_reg_query(text).expect("解析 Path");
        assert_eq!(kind, "REG_EXPAND_SZ");
        assert_eq!(value, r"C:\Users\me\bin;%USERPROFILE%\tools");
        let lower =
            "\r\nHKEY_CURRENT_USER\\Environment\r\n    PATH    REG_EXPAND_SZ    C:\\Tools\r\n";
        let (kind, value) = parse_reg_query(lower).expect("解析小写 PATH");
        assert_eq!(kind, "REG_EXPAND_SZ");
        assert_eq!(value, r"C:\Tools");
        let mixed = "\r\nHKEY_CURRENT_USER\\Environment\r\n    路径    REG_SZ    C:\\工具\r\n    Path    REG_EXPAND_SZ    C:\\Tools\r\n";
        let (kind, value) = parse_reg_query(mixed).expect("跳过非 ASCII 值名后解析 Path");
        assert_eq!(kind, "REG_EXPAND_SZ");
        assert_eq!(value, r"C:\Tools");
        assert!(parse_reg_query("    路径    REG_SZ    C:\\工具").is_none());
    }

    #[test]
    fn ignores_unrelated_reg_values() {
        let text = "    PathMap    REG_SZ    x\r\n";
        assert!(parse_reg_query(text).is_none());
    }

    #[test]
    fn detects_dir_in_path_value() {
        let value = r"C:\Tools;D:\vpn-cc\dist\;";
        assert!(path_contains_dir(value, r"d:\vpn-cc\dist"));
        assert!(path_contains_dir(value, r"C:\Tools\"));
        assert!(!path_contains_dir(value, r"C:\Other"));
    }

    #[test]
    fn removes_dir_from_path_value() {
        let value = r"C:\Tools;D:\vpn-cc\dist;C:\Bin";
        let (updated, removed) = path_without_dir(value, r"D:\vpn-cc\dist\\");
        assert!(removed);
        assert_eq!(updated, r"C:\Tools;C:\Bin");
        let (same, again) = path_without_dir(&updated, r"D:\vpn-cc\dist");
        assert!(!again);
        assert_eq!(same, updated);
    }

    #[test]
    fn normalizes_trailing_separators() {
        assert_eq!(normalize_dir("/opt/homebrew/bin/"), "/opt/homebrew/bin");
        assert_eq!(normalize_dir(r"C:\Tools\\"), r"C:\Tools");
    }
}
