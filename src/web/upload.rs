use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::Multipart;
use axum::http::StatusCode;
use tokio::io::AsyncWriteExt;

use crate::error::{AppError, AppResult};
use crate::install::UploadFile;
use crate::paths;

const MAX_UPLOAD_FILE_BYTES: u64 = 100 * 1024 * 1024;
const MAX_UPLOAD_FILES: usize = 16;
const STALE_UPLOAD_AGE: Duration = Duration::from_secs(60 * 60);
static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) struct UploadTempDir {
    path: PathBuf,
}

impl UploadTempDir {
    pub(super) fn create() -> AppResult<Self> {
        let root = paths::runtime_dir();
        std::fs::create_dir_all(&root)?;
        cleanup_stale_upload_dirs(&root);
        let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        let path = root.join(format!(
            ".vpn-cc-upload-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir(&path)?;
        let _ = crate::config::mihomo::restrict_dir(&path);
        Ok(Self { path })
    }
}

impl Drop for UploadTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn cleanup_stale_upload_dirs(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(".vpn-cc-upload-") {
            continue;
        }
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let old = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|time| time.elapsed().ok())
            .is_some_and(|elapsed| elapsed > STALE_UPLOAD_AGE);
        if old {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn sanitize_upload_name(raw: &str) -> AppResult<String> {
    let base = raw
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty()
        || base == "."
        || base == ".."
        || base.contains('\0')
        || base.chars().count() > 240
    {
        return Err(AppError::bad_request("上传文件名无效"));
    }
    Ok(base.to_string())
}

fn map_multipart_error(error: axum::extract::multipart::MultipartError) -> AppError {
    let status = error.status();
    let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
        "上传内容超过大小上限".to_string()
    } else {
        format!("上传请求解析失败：{}", error.body_text())
    };
    AppError::new(message, status.as_u16())
}

pub(super) async fn receive_upload_files(
    mut multipart: Multipart,
    temp: &UploadTempDir,
) -> AppResult<Vec<UploadFile>> {
    let mut files: Vec<UploadFile> = Vec::new();
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(map_multipart_error)?
    {
        let Some(raw_name) = field.file_name().map(str::to_string) else {
            continue;
        };
        let name = sanitize_upload_name(&raw_name)?;
        if files.len() >= MAX_UPLOAD_FILES {
            return Err(AppError::new("一次最多上传 16 个文件", 413));
        }
        let index = files.len() + 1;
        let path = temp.path.join(format!("{index:02}.upload"));
        let mut output = tokio::fs::File::create(&path).await?;
        let mut bytes = 0u64;
        while let Some(chunk) = field.chunk().await.map_err(map_multipart_error)? {
            bytes += chunk.len() as u64;
            if bytes > MAX_UPLOAD_FILE_BYTES {
                return Err(AppError::new(
                    format!("文件 {name} 超过 100 MB 上限，已中止上传"),
                    413,
                ));
            }
            output.write_all(&chunk).await?;
        }
        output.flush().await?;
        drop(output);
        if bytes == 0 {
            return Err(AppError::unprocessable(format!("文件 {name} 为空，校验失败")));
        }
        files.push(UploadFile { name, path });
    }
    if files.is_empty() {
        return Err(AppError::bad_request("请选择要上传的文件"));
    }
    Ok(files)
}

