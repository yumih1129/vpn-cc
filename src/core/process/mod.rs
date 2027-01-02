pub(crate) mod tun;

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt};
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
    #[cfg(unix)]
    {
        command.process_group(0);
    }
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

fn spawn_reader<R>(mut reader: R, core: Arc<MihomoCore>, warn: bool)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let stream_level = if warn { "warn" } else { "info" };
    tokio::spawn(async move {
        let mut chunk = [0u8; 8192];
        let mut pending: Vec<u8> = Vec::new();
        loop {
            let read = match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            pending.extend_from_slice(&chunk[..read]);
            let mut lines: Vec<String> = Vec::new();
            while let Some(position) = pending.iter().position(|byte| *byte == b'\n') {
                let raw: Vec<u8> = pending.drain(..=position).collect();
                let line_bytes = &raw[..raw.len().saturating_sub(1)];
                let line_bytes = if line_bytes.last() == Some(&b'\r') {
                    &line_bytes[..line_bytes.len() - 1]
                } else {
                    line_bytes
                };
                let line = String::from_utf8_lossy(line_bytes);
                let text = line.trim();
                if !text.is_empty() {
                    lines.push(text.to_string());
                }
            }
            if !lines.is_empty() {
                core.add_process_logs(&lines, stream_level);
            }
            if pending.len() > 64 * 1024 {
                let line = String::from_utf8_lossy(&pending);
                let text = line.trim().to_string();
                pending.clear();
                if !text.is_empty() {
                    core.add_process_logs(&[text], stream_level);
                }
            }
        }
        if !pending.is_empty() {
            let line = String::from_utf8_lossy(&pending);
            let text = line.trim();
            if !text.is_empty() {
                core.add_process_logs(&[text.to_string()], stream_level);
            }
        }
    });
}
