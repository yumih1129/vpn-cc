use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Child;

use crate::core::{CoreKind, MihomoCore};
use crate::error::{AppError, AppResult};

pub(super) fn spawn_core(
    executable: &Path,
    runtime_dir: &Path,
    config_path: &Path,
    kind: CoreKind,
    core: Arc<MihomoCore>,
    xray_assets: Option<&Path>,
) -> AppResult<Child> {
    let mut command = tokio::process::Command::new(executable);
    match kind {
        CoreKind::Mihomo => {
            command
                .arg("-d")
                .arg(runtime_dir)
                .arg("-f")
                .arg(config_path);
        }
        CoreKind::Xray | CoreKind::SingBox => {
            command
                .arg("run")
                .arg("-c")
                .arg(config_path)
                .current_dir(runtime_dir);
        }
    }
    if let Some(dir) = xray_assets {
        command.env("XRAY_LOCATION_ASSET", dir);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command
        .spawn()
        .map_err(|error| AppError::internal(format!("核心启动失败：{error}")))?;
    if let Some(stdout) = child.stdout.take() {
        spawn_reader(stdout, core.clone(), false);
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_reader(stderr, core, true);
    }
    Ok(child)
}

fn spawn_reader<R>(reader: R, core: Arc<MihomoCore>, warn: bool)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut reader = BufReader::new(reader);
        let mut buffer = Vec::new();
        loop {
            buffer.clear();
            match reader.read_until(b'\n', &mut buffer).await {
                Ok(0) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buffer);
                    let text = line.trim();
                    if !text.is_empty() {
                        core.add_process_log(text, if warn { "warn" } else { "info" });
                    }
                }
                Err(_) => break,
            }
        }
    });
}
