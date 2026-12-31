pub mod launch;

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::multipart::MultipartRejection;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Multipart, Path as AxumPath, Query, Request, State};
use axum::http::header::{self, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast;

use crate::core::MihomoCore;
use crate::error::{AppError, AppResult};
use crate::install::UploadFile;
use crate::paths;
use crate::service::{ConfigPatch, ControlService, ServiceEvent};
use crate::store::Store;

use launch::{WebInfo, WebLock};

const INDEX: &str = "index.html";
const UPLOAD_BODY_LIMIT: usize = 320 * 1024 * 1024;
const MAX_UPLOAD_FILE_BYTES: u64 = 100 * 1024 * 1024;
const MAX_UPLOAD_FILES: usize = 16;
const STALE_UPLOAD_AGE: Duration = Duration::from_secs(60 * 60);
const WEB_EXIT_GRACE: Duration = Duration::from_secs(6);
const WEB_EXIT_AUTO_CONFIRM: Duration = Duration::from_secs(10);
const WEB_PORT_RELEASE_WAIT: Duration = Duration::from_secs(5);
static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(RustEmbed)]
#[folder = "web/dist/"]
struct WebAssets;

struct UploadTempDir {
    path: PathBuf,
}

impl UploadTempDir {
    fn create() -> AppResult<Self> {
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

async fn receive_upload_files(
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

#[derive(Default)]
struct WebExitState {
    prepared: bool,
    result: Option<Value>,
    running: bool,
    attempt: u64,
    last_error: Option<AppError>,
}

struct WebExitCoordinator {
    service: Arc<ControlService>,
    port: u16,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    exiting: Arc<AtomicBool>,
    state: tokio::sync::Mutex<WebExitState>,
    progress_tx: tokio::sync::watch::Sender<u64>,
}

impl WebExitCoordinator {
    fn new(
        service: Arc<ControlService>,
        port: u16,
        shutdown_tx: tokio::sync::watch::Sender<bool>,
    ) -> Arc<Self> {
        let (progress_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(Self {
            service,
            port,
            shutdown_tx,
            exiting: Arc::new(AtomicBool::new(false)),
            state: tokio::sync::Mutex::new(WebExitState::default()),
            progress_tx,
        })
    }

    fn is_exiting(&self) -> bool {
        self.exiting.load(Ordering::SeqCst)
    }

    async fn prepare(self: &Arc<Self>) -> AppResult<Value> {
        self.exiting.store(true, Ordering::SeqCst);
        let mut observed_attempt: Option<u64> = None;
        loop {
            let mut progress = self.progress_tx.subscribe();
            let mut state = self.state.lock().await;
            if state.prepared {
                return Ok(state
                    .result
                    .clone()
                    .unwrap_or_else(|| json!({ "ok": true })));
            }
            if let Some(attempt) = observed_attempt {
                if state.attempt == attempt && !state.running {
                    if let Some(error) = state.last_error.clone() {
                        return Err(error);
                    }
                }
            }
            if state.running {
                observed_attempt = Some(state.attempt);
                drop(state);
                if progress.changed().await.is_err() {
                    return Err(AppError::internal("Web 退出准备状态已关闭"));
                }
                continue;
            }
            state.running = true;
            state.attempt += 1;
            state.last_error = None;
            let attempt = state.attempt;
            observed_attempt = Some(attempt);
            drop(state);
            let coordinator = self.clone();
            tokio::spawn(async move {
                let result = coordinator.service.prepare_web_exit().await;
                let mut state = coordinator.state.lock().await;
                state.running = false;
                match result {
                    Ok(value) => {
                        state.prepared = true;
                        state.result = Some(value);
                        let confirm_coordinator = coordinator.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(WEB_EXIT_AUTO_CONFIRM).await;
                            let _ = confirm_coordinator.confirm().await;
                        });
                    }
                    Err(error) => {
                        coordinator.exiting.store(false, Ordering::SeqCst);
                        state.last_error = Some(error);
                    }
                }
                let _ = coordinator.progress_tx.send(state.attempt);
            });
            if progress.changed().await.is_err() {
                return Err(AppError::internal("Web 退出准备状态已关闭"));
            }
        }
    }

    async fn confirm(&self) -> AppResult<Value> {
        let state = self.state.lock().await;
        if !state.prepared {
            return Err(AppError::conflict(
                "退出尚未准备完成，请等待隧道还原与核心停止完成",
            ));
        }
        let _ = self.shutdown_tx.send(true);
        Ok(state.result.clone().unwrap_or_else(|| {
            json!({ "ok": true, "message": "Web 服务正在退出" })
        }))
    }
}

#[derive(Clone)]
struct WebState {
    service: Arc<ControlService>,
    token: Arc<String>,
    port: u16,
    shutdown: tokio::sync::watch::Receiver<bool>,
    exit: Arc<WebExitCoordinator>,
}

struct ApiError(AppError);

impl From<AppError> for ApiError {
    fn from(error: AppError) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = Json(json!({
            "ok": false,
            "error": {
                "code": self.0.code,
                "message": self.0.message,
            }
        }));
        (status, body).into_response()
    }
}

fn api_ok(result: AppResult<Value>) -> Result<Json<Value>, ApiError> {
    result.map(Json).map_err(ApiError)
}

fn parse_json<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    payload.map(|Json(value)| value).map_err(|rejection| {
        ApiError(AppError::bad_request(format!(
            "请求参数格式错误：{}",
            rejection.body_text()
        )))
    })
}

fn token_matches(provided: &str, expected: &str) -> bool {
    if provided.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in provided.bytes().zip(expected.bytes()) {
        diff |= left ^ right;
    }
    diff == 0
}

fn host_allowed(host: &str, port: u16) -> bool {
    let host = host.trim().to_ascii_lowercase();
    let mut candidates = vec![
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    if port == 80 {
        candidates.extend([
            "127.0.0.1".to_string(),
            "localhost".to_string(),
            "[::1]".to_string(),
        ]);
    }
    candidates.iter().any(|candidate| candidate == &host)
}

fn origin_allowed(origin: &str, port: u16) -> bool {
    let origin = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    let mut candidates = vec![
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        format!("http://[::1]:{port}"),
    ];
    if port == 80 {
        candidates.extend([
            "http://127.0.0.1".to_string(),
            "http://localhost".to_string(),
            "http://[::1]".to_string(),
        ]);
    }
    candidates.iter().any(|candidate| candidate == &origin)
}

fn token_from_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "token")
        .map(|(_, value)| value.into_owned())
}

async fn host_guard(State(state): State<WebState>, request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !host_allowed(host, state.port) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "error": { "code": 403, "message": "Host 不受信任" }
            })),
        )
            .into_response();
    }
    next.run(request).await
}

async fn auth_middleware(State(state): State<WebState>, request: Request, next: Next) -> Response {
    if let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    {
        if !origin_allowed(origin, state.port) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "error": { "code": 403, "message": "Origin 不受信任" }
                })),
            )
                .into_response();
        }
    }
    let header_token = request
        .headers()
        .get("x-vpn-cc-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let query_token = if request.method() == Method::GET {
        token_from_query(request.uri().query())
    } else {
        None
    };
    let provided = header_token.or(query_token);
    let authorized = provided
        .as_deref()
        .is_some_and(|token| token_matches(token, state.token.as_str()));
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "error": { "code": 401, "message": "访问令牌无效或已过期，请通过 vpn-cc web 命令重新打开控制台" }
            })),
        )
            .into_response();
    }
    let path = request.uri().path();
    if state.exit.is_exiting()
        && request.method() != Method::GET
        && !path.ends_with("/web/exit")
        && !path.ends_with("/web/exit/confirm")
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "error": { "code": 409, "message": "Web 服务正在退出，已停止接收新的操作请求" }
            })),
        )
            .into_response();
    }
    if crate::storage::restart_required()
        && request.method() != Method::GET
        && !path.ends_with("/storage")
        && !path.ends_with("/logs/clear")
        && !path.ends_with("/web/exit")
        && !path.ends_with("/web/exit/confirm")
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "error": { "code": 409, "message": "存储路径已修改，请重启 vpn-cc 后继续操作" }
            })),
        )
            .into_response();
    }
    next.run(request).await
}

fn asset_response(path: &str, content: rust_embed::EmbeddedFile) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache = if path == INDEX {
        "no-cache"
    } else if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600"
    };
    let mut response = Response::new(axum::body::Body::from(content.data.into_owned()));
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(mime.as_ref()) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = HeaderValue::from_str(cache) {
        headers.insert(header::CACHE_CONTROL, value);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        ),
    );
    response
}

async fn static_handler(uri: axum::http::Uri) -> Response {
    let raw = uri.path().trim_start_matches('/');
    if raw.starts_with("api/") || raw == "api" {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": { "code": 404, "message": "接口不存在" }
            })),
        )
            .into_response();
    }
    let lower = raw.to_ascii_lowercase();
    if raw.contains('\\')
        || raw.contains('\0')
        || raw
            .split('/')
            .any(|segment| segment == ".." || segment == ".")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    let path = if raw.is_empty() { INDEX } else { raw };
    if let Some(content) = WebAssets::get(path) {
        return asset_response(path, content);
    }
    if path.starts_with("assets/")
        || path
            .rsplit('/')
            .next()
            .is_some_and(|name| name.contains('.'))
    {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    match WebAssets::get(INDEX) {
        Some(content) => asset_response(INDEX, content),
        None => (
            StatusCode::NOT_FOUND,
            "Web UI 未构建，请先执行 pnpm --dir web build",
        )
            .into_response(),
    }
}

fn exit_event() -> Event {
    Event::default()
        .event("exit")
        .data(r#"{"ok":true,"message":"Web 服务已退出"}"#)
}

fn serialize_event(event: ServiceEvent) -> (&'static str, Option<String>) {
    match event {
        ServiceEvent::Status(data) => ("status", serde_json::to_string(&data).ok()),
        ServiceEvent::Config(data) => ("config", serde_json::to_string(&data).ok()),
        ServiceEvent::Cores(data) => ("cores", serde_json::to_string(&data).ok()),
        ServiceEvent::Nodes(data) => ("nodes", serde_json::to_string(&data).ok()),
        ServiceEvent::NodeTested(name) => (
            "node-tested",
            serde_json::to_string(&json!({ "name": name })).ok(),
        ),
        ServiceEvent::DelayProgress(data) => {
            ("delay-progress", serde_json::to_string(&data).ok())
        }
        ServiceEvent::Connections(data) => ("connections", serde_json::to_string(&data).ok()),
        ServiceEvent::Logs(data) => ("logs", serde_json::to_string(&data).ok()),
        ServiceEvent::Traffic(data) => ("traffic", serde_json::to_string(&data).ok()),
        ServiceEvent::Job(data) => ("job", serde_json::to_string(&data).ok()),
        ServiceEvent::Toast(data) => ("toast", serde_json::to_string(&data).ok()),
    }
}

async fn api_health(State(state): State<WebState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "pid": std::process::id(),
        "port": state.port,
    }))
}

async fn api_logs_clear(State(state): State<WebState>) -> Result<Json<Value>, ApiError> {
    api_ok(state.service.clear_logs())
}

async fn api_snapshot(State(state): State<WebState>) -> Response {
    let snapshot = state.service.snapshot().await;
    let mut response = Json(serde_json::to_value(snapshot).unwrap_or_else(|_| json!({}))).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}

fn drain_pending_events(
    receiver: &mut broadcast::Receiver<ServiceEvent>,
) -> VecDeque<ServiceEvent> {
    let mut drained = VecDeque::new();
    loop {
        match receiver.try_recv() {
            Ok(event) => drained.push_back(event),
            Err(broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(broadcast::error::TryRecvError::Empty)
            | Err(broadcast::error::TryRecvError::Closed) => return drained,
        }
    }
}

async fn snapshot_for_stream(
    service: &ControlService,
    receiver: &mut broadcast::Receiver<ServiceEvent>,
) -> (String, VecDeque<ServiceEvent>) {
    let mut preserved: VecDeque<ServiceEvent> = drain_pending_events(receiver)
        .into_iter()
        .filter(|event| matches!(event, ServiceEvent::Toast(_)))
        .collect();
    let snapshot =
        serde_json::to_string(&service.snapshot().await).unwrap_or_else(|_| "{}".to_string());
    preserved.extend(drain_pending_events(receiver));
    (snapshot, preserved)
}

async fn api_events(
    State(state): State<WebState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let service = state.service.clone();
    let mut receiver = service.subscribe();
    let (initial, queued) = snapshot_for_stream(&service, &mut receiver).await;
    service.probe_nodes_after_load();
    let interval = tokio::time::interval(Duration::from_secs(15));
    let shutdown = state.shutdown.clone();
    let state = (Some(initial), queued, receiver, interval, shutdown, service, false);
    let stream = stream::unfold(
        state,
        |(mut initial, mut queued, mut receiver, mut interval, mut shutdown, service, exit_sent)| async move {
            if initial.is_none() && queued.is_empty() && *shutdown.borrow() {
                if exit_sent {
                    return None;
                }
                return Some((
                    Ok::<_, Infallible>(exit_event()),
                    (initial, queued, receiver, interval, shutdown, service, true),
                ));
            }
            if let Some(data) = initial.take() {
                let event = Event::default().event("snapshot").data(data);
                return Some((
                    Ok::<_, Infallible>(event),
                    (initial, queued, receiver, interval, shutdown, service, exit_sent),
                ));
            }
            if let Some(message) = queued.pop_front() {
                let (name, data) = serialize_event(message);
                if let Some(data) = data {
                    let event = Event::default().event(name).data(data);
                    return Some((
                        Ok(event),
                        (initial, queued, receiver, interval, shutdown, service, exit_sent),
                    ));
                }
            }
            loop {
                tokio::select! {
                    result = receiver.recv() => {
                        match result {
                            Ok(message) => {
                                let (name, data) = serialize_event(message);
                                if let Some(data) = data {
                                    let event = Event::default().event(name).data(data);
                                    return Some((
                                        Ok(event),
                                        (initial, queued, receiver, interval, shutdown, service, exit_sent),
                                    ));
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                let (data, pending) = snapshot_for_stream(&service, &mut receiver).await;
                                queued = pending;
                                let event = Event::default().event("snapshot").data(data);
                                return Some((
                                    Ok(event),
                                    (initial, queued, receiver, interval, shutdown, service, exit_sent),
                                ));
                            }
                            Err(broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                    _ = interval.tick() => {
                        let event = Event::default().comment("keep-alive");
                        return Some((
                            Ok(event),
                            (initial, queued, receiver, interval, shutdown, service, exit_sent),
                        ));
                    }
                    _ = shutdown.changed() => {
                        if exit_sent {
                            return None;
                        }
                        return Some((
                            Ok(exit_event()),
                            (initial, queued, receiver, interval, shutdown, service, true),
                        ));
                    }
                }
            }
        },
    );
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn api_core_start(State(state): State<WebState>) -> Result<Json<Value>, ApiError> {
    api_ok(state.service.start_core().await)
}

async fn api_core_stop(State(state): State<WebState>) -> Result<Json<Value>, ApiError> {
    api_ok(state.service.stop_core().await)
}

async fn api_web_exit(State(state): State<WebState>) -> Result<Response, ApiError> {
    let core = state.exit.prepare().await.map_err(ApiError)?;
    let mut response = Json(json!({
        "ok": true,
        "message": "隧道网络配置已还原，核心已停止，请确认退出",
        "core": core,
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    Ok(response)
}

async fn api_web_exit_confirm(State(state): State<WebState>) -> Result<Response, ApiError> {
    state.exit.confirm().await.map_err(ApiError)?;
    let mut response = Json(json!({
        "ok": true,
        "message": "Web 服务正在退出",
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    Ok(response)
}

#[derive(Deserialize)]
struct NamePayload {
    name: String,
}

async fn api_node_select(
    State(state): State<WebState>,
    payload: Result<Json<NamePayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.select_node(&payload.name).await)
}

async fn api_node_backup(
    State(state): State<WebState>,
    payload: Result<Json<NamePayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.set_backup_node(&payload.name).await)
}

#[derive(Deserialize)]
struct NodeTestPayload {
    name: Option<String>,
    #[serde(default)]
    all: bool,
}

#[derive(Deserialize)]
struct NodeHistoryQuery {
    name: String,
    #[serde(default)]
    range: Option<String>,
}

async fn api_node_history(
    State(state): State<WebState>,
    Query(query): Query<NodeHistoryQuery>,
) -> Result<Json<Value>, ApiError> {
    let range = query.range.as_deref().unwrap_or("10min");
    api_ok(state.service.node_delay_history(&query.name, range))
}

async fn api_node_test(
    State(state): State<WebState>,
    payload: Result<Json<NodeTestPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    if payload.all {
        api_ok(state.service.test_all().await)
    } else if let Some(name) = payload.name {
        api_ok(state.service.test_node(&name).await)
    } else {
        Err(ApiError(AppError::bad_request(
            "请指定节点名称，或使用 all: true 测速全部节点",
        )))
    }
}

async fn api_node_page_presence(
    State(state): State<WebState>,
    payload: Result<Json<NamePayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.touch_node_page_presence(&payload.name))
}

async fn api_node_page_presence_clear(
    State(state): State<WebState>,
) -> Result<Json<Value>, ApiError> {
    state.service.clear_node_page_presence();
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct UrlPayload {
    url: String,
}

async fn api_subscription_import(
    State(state): State<WebState>,
    payload: Result<Json<UrlPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.import_subscription(&payload.url).await)
}

async fn api_subscription_add(
    State(state): State<WebState>,
    payload: Result<Json<UrlPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.add_subscription(&payload.url).await)
}

#[derive(Deserialize)]
struct SubscriptionTargetPayload {
    target: String,
}

async fn api_subscription_use(
    State(state): State<WebState>,
    payload: Result<Json<SubscriptionTargetPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.use_subscription(&payload.target).await)
}

async fn api_subscription_remove(
    State(state): State<WebState>,
    payload: Result<Json<SubscriptionTargetPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.remove_subscription(&payload.target).await)
}

#[derive(Deserialize)]
struct SubscriptionEditPayload {
    target: String,
    url: String,
}

async fn api_subscription_edit(
    State(state): State<WebState>,
    payload: Result<Json<SubscriptionEditPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(
        state
            .service
            .edit_subscription(&payload.target, &payload.url)
            .await,
    )
}

#[derive(Deserialize, Default)]
struct SubscriptionRefreshPayload {
    #[serde(default)]
    target: Option<String>,
}

async fn api_subscription_refresh(
    State(state): State<WebState>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let target = if body.is_empty() {
        None
    } else {
        let payload: SubscriptionRefreshPayload = serde_json::from_slice(&body)
            .map_err(|_| ApiError(AppError::bad_request("请求内容格式错误")))?;
        payload.target
    };
    api_ok(
        state
            .service
            .refresh_subscription_target(target.as_deref())
            .await,
    )
}

async fn api_subscription_refresh_all(
    State(state): State<WebState>,
) -> Result<Json<Value>, ApiError> {
    api_ok(state.service.refresh_all_subscriptions().await)
}

#[derive(Deserialize)]
struct RulesPayload {
    rules: Vec<String>,
}

async fn api_rules_set(
    State(state): State<WebState>,
    payload: Result<Json<RulesPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.set_rules(payload.rules).await)
}

async fn api_rules_reset(State(state): State<WebState>) -> Result<Json<Value>, ApiError> {
    api_ok(state.service.reset_rules().await)
}

#[derive(Deserialize)]
struct RuleTestPayload {
    target: String,
    #[serde(default)]
    rules: Option<Vec<String>>,
}

async fn api_rules_test(
    State(state): State<WebState>,
    payload: Result<Json<RuleTestPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.test_rules(payload.target, payload.rules).await)
}

async fn api_config_patch(
    State(state): State<WebState>,
    payload: Result<Json<ConfigPatch>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.patch_config(payload).await)
}

#[derive(Deserialize)]
struct KindPayload {
    kind: String,
}

async fn api_core_use(
    State(state): State<WebState>,
    payload: Result<Json<KindPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.set_core_kind(&payload.kind).await)
}

#[derive(Deserialize)]
struct InstallPayload {
    target: String,
    #[serde(default)]
    force: bool,
}

async fn api_core_install(
    State(state): State<WebState>,
    payload: Result<Json<InstallPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    let job = state
        .service
        .start_download_job(&payload.target, payload.force)
        .await
        .map_err(ApiError)?;
    Ok(Json(json!({ "ok": true, "job": job })))
}

#[derive(Deserialize)]
struct BatchInstallItem {
    target: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
struct BatchInstallPayload {
    targets: Vec<BatchInstallItem>,
}

async fn api_cores_install(
    State(state): State<WebState>,
    payload: Result<Json<BatchInstallPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    if payload.targets.is_empty() {
        return Err(ApiError(AppError::bad_request("请选择至少一个核心")));
    }
    let mut jobs = Vec::new();
    let mut failed = Vec::new();
    for item in payload.targets {
        match state
            .service
            .start_download_job(&item.target, item.force)
            .await
        {
            Ok(job) => jobs.push(job),
            Err(error) => failed.push(json!({
                "target": item.target,
                "code": error.code,
                "message": error.message,
            })),
        }
    }
    let started = jobs.len();
    let failure_count = failed.len();
    let message = if failure_count == 0 {
        format!("已开始 {started} 个下载任务")
    } else {
        format!("已开始 {started} 个下载任务，{failure_count} 个启动失败")
    };
    Ok(Json(json!({
        "ok": failure_count == 0,
        "jobs": jobs,
        "failed": failed,
        "message": message,
    })))
}

#[derive(Deserialize)]
struct StorageFieldPayload {
    field: String,
    value: String,
}

async fn api_storage_set(
    State(_state): State<WebState>,
    payload: Result<Json<StorageFieldPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    let field = paths::StorageField::parse(&payload.field).ok_or_else(|| {
        ApiError(AppError::bad_request(
            "字段仅支持：bin（程序目录） / config（配置目录） / core（核心目录） / data（数据目录）",
        ))
    })?;
    let outcome = crate::storage::set_storage_field(field, &payload.value, false)
        .map_err(ApiError)?;
    let message = if outcome.restart_required {
        format!("已保存{}，重启 vpn-cc 后完全生效", outcome.field_label)
    } else {
        format!("已保存{}", outcome.field_label)
    };
    Ok(Json(json!({
        "ok": true,
        "field": outcome.field,
        "fieldLabel": outcome.field_label,
        "restartRequired": outcome.restart_required,
        "storage": paths::storage_info(),
        "message": message,
    })))
}

async fn api_check_updates(State(state): State<WebState>) -> Result<Json<Value>, ApiError> {
    api_ok(state.service.check_updates().await)
}

#[derive(Deserialize)]
struct MirrorUrlPayload {
    url: String,
}

async fn api_mirror_add(
    State(state): State<WebState>,
    payload: Result<Json<MirrorUrlPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.add_mirror(&payload.url))
}

#[derive(Deserialize)]
struct MirrorTargetPayload {
    target: String,
}

async fn api_mirror_remove(
    State(state): State<WebState>,
    payload: Result<Json<MirrorTargetPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.remove_mirror(&payload.target))
}

#[derive(Deserialize)]
struct MirrorModePayload {
    mode: String,
}

async fn api_mirror_mode(
    State(state): State<WebState>,
    payload: Result<Json<MirrorModePayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    api_ok(state.service.set_mirror_mode(&payload.mode))
}

async fn api_mirror_probe(State(state): State<WebState>) -> Result<Json<Value>, ApiError> {
    api_ok(state.service.probe_mirrors().await)
}

#[derive(Deserialize, Default)]
struct GeoInstallPayload {
    #[serde(default)]
    force: bool,
}

async fn api_geo_install(
    State(state): State<WebState>,
    payload: Result<Json<GeoInstallPayload>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    let job = state
        .service
        .start_download_job("geo", payload.force)
        .await
        .map_err(ApiError)?;
    Ok(Json(json!({ "ok": true, "job": job })))
}

async fn api_core_upload(
    State(state): State<WebState>,
    AxumPath(target): AxumPath<String>,
    multipart: Result<Multipart, MultipartRejection>,
) -> Result<Json<Value>, ApiError> {
    let multipart = multipart.map_err(|_| {
        ApiError(AppError::bad_request(
            "上传请求格式错误：必须为 multipart/form-data",
        ))
    })?;
    let temp = UploadTempDir::create().map_err(ApiError)?;
    let files = receive_upload_files(multipart, &temp).await.map_err(ApiError)?;
    api_ok(state.service.upload_core(&target, &files).await)
}

async fn api_geo_upload(
    State(state): State<WebState>,
    multipart: Result<Multipart, MultipartRejection>,
) -> Result<Json<Value>, ApiError> {
    let multipart = multipart.map_err(|_| {
        ApiError(AppError::bad_request(
            "上传请求格式错误：必须为 multipart/form-data",
        ))
    })?;
    let temp = UploadTempDir::create().map_err(ApiError)?;
    let files = receive_upload_files(multipart, &temp).await.map_err(ApiError)?;
    api_ok(state.service.upload_geo(&files).await)
}

async fn api_job_cancel(
    State(state): State<WebState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let job = state.service.cancel_job(&id).map_err(ApiError)?;
    Ok(Json(json!({ "ok": true, "job": job })))
}

async fn api_download_cancel(
    State(state): State<WebState>,
    AxumPath(target): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let job = state.service.cancel_download(&target).map_err(ApiError)?;
    Ok(Json(json!({ "ok": true, "job": job })))
}

async fn api_download_restart(
    State(state): State<WebState>,
    AxumPath(target): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let job = state
        .service
        .restart_download_job(&target)
        .await
        .map_err(ApiError)?;
    Ok(Json(json!({ "ok": true, "job": job })))
}

const UI_STATE_FILE: &str = "web-ui-state.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UiState {
    #[serde(default)]
    connections_view: String,
    #[serde(default)]
    node_trend_range: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct UiStatePatch {
    connections_view: Option<String>,
    node_trend_range: Option<String>,
}

fn normalize_connections_view(value: &str) -> Option<&'static str> {
    match value {
        "table" => Some("table"),
        "topology" => Some("topology"),
        _ => None,
    }
}

fn normalize_trend_range(value: &str) -> Option<&'static str> {
    match value {
        "10min" => Some("10min"),
        "30min" => Some("30min"),
        "1h" => Some("1h"),
        "3h" => Some("3h"),
        "6h" => Some("6h"),
        "24h" => Some("24h"),
        _ => None,
    }
}

fn ui_state_path() -> PathBuf {
    paths::data_directory().join(UI_STATE_FILE)
}

fn read_ui_state() -> UiState {
    let Ok(raw) = std::fs::read_to_string(ui_state_path()) else {
        return UiState::default();
    };
    let Ok(state) = serde_json::from_str::<UiState>(&raw) else {
        return UiState::default();
    };
    UiState {
        connections_view: normalize_connections_view(&state.connections_view)
            .unwrap_or_default()
            .to_string(),
        node_trend_range: normalize_trend_range(&state.node_trend_range)
            .unwrap_or_default()
            .to_string(),
    }
}

fn write_ui_state(state: &UiState) -> AppResult<()> {
    let path = ui_state_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut raw = serde_json::to_string_pretty(state)?;
    raw.push('\n');
    crate::store::atomic_write_text(&path, &raw, false)
}

async fn api_ui_state() -> Result<Json<Value>, ApiError> {
    let state = read_ui_state();
    Ok(Json(json!({
        "ok": true,
        "connectionsView": (!state.connections_view.is_empty()).then_some(state.connections_view),
        "nodeTrendRange": (!state.node_trend_range.is_empty()).then_some(state.node_trend_range),
    })))
}

async fn api_ui_state_set(
    payload: Result<Json<UiStatePatch>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let payload = parse_json(payload)?;
    let current = read_ui_state();
    let connections_view = match payload.connections_view.as_deref() {
        Some(value) => normalize_connections_view(value)
            .ok_or_else(|| ApiError(AppError::bad_request("连接监控视图仅支持：table / topology")))?
            .to_string(),
        None => current.connections_view,
    };
    let node_trend_range = match payload.node_trend_range.as_deref() {
        Some(value) => normalize_trend_range(value)
            .ok_or_else(|| {
                ApiError(AppError::bad_request(
                    "质量趋势时间范围仅支持：10min / 30min / 1h / 3h / 6h / 24h",
                ))
            })?
            .to_string(),
        None => current.node_trend_range,
    };
    let state = UiState {
        connections_view,
        node_trend_range,
    };
    write_ui_state(&state).map_err(ApiError)?;
    Ok(Json(json!({
        "ok": true,
        "connectionsView": (!state.connections_view.is_empty()).then_some(state.connections_view),
        "nodeTrendRange": (!state.node_trend_range.is_empty()).then_some(state.node_trend_range),
    })))
}

fn build_router(state: WebState) -> Router {
    let api = Router::new()
        .route("/health", get(api_health))
        .route("/snapshot", get(api_snapshot))
        .route("/logs/clear", post(api_logs_clear))
        .route("/ui-state", get(api_ui_state).put(api_ui_state_set))
        .route("/events", get(api_events))
        .route("/core/start", post(api_core_start))
        .route("/core/stop", post(api_core_stop))
        .route("/web/exit", post(api_web_exit))
        .route("/web/exit/confirm", post(api_web_exit_confirm))
        .route("/nodes/select", post(api_node_select))
        .route("/nodes/backup", post(api_node_backup))
        .route("/nodes/test", post(api_node_test))
        .route("/nodes/page-presence", post(api_node_page_presence))
        .route(
            "/nodes/page-presence/clear",
            post(api_node_page_presence_clear),
        )
        .route("/nodes/history", get(api_node_history))
        .route("/subscription/import", post(api_subscription_import))
        .route("/subscription/add", post(api_subscription_add))
        .route("/subscription/use", post(api_subscription_use))
        .route("/subscription/remove", post(api_subscription_remove))
        .route("/subscription/edit", post(api_subscription_edit))
        .route("/subscription/refresh", post(api_subscription_refresh))
        .route("/subscription/refresh-all", post(api_subscription_refresh_all))
        .route("/rules", put(api_rules_set))
        .route("/rules/reset", post(api_rules_reset))
        .route("/rules/test", post(api_rules_test))
        .route("/config", put(api_config_patch))
        .route("/storage", put(api_storage_set))
        .route("/cores/use", post(api_core_use))
        .route("/cores/install", post(api_core_install))
        .route("/cores/install-batch", post(api_cores_install))
        .route(
            "/cores/{target}/upload",
            post(api_core_upload).layer(DefaultBodyLimit::max(UPLOAD_BODY_LIMIT)),
        )
        .route("/cores/check-updates", post(api_check_updates))
        .route("/mirrors", post(api_mirror_add))
        .route("/mirrors/remove", post(api_mirror_remove))
        .route("/mirrors/mode", put(api_mirror_mode))
        .route("/mirrors/probe", post(api_mirror_probe))
        .route(
            "/geo/upload",
            post(api_geo_upload).layer(DefaultBodyLimit::max(UPLOAD_BODY_LIMIT)),
        )
        .route("/geo/install", post(api_geo_install))
        .route("/jobs/{id}/cancel", post(api_job_cancel))
        .route("/downloads/{target}/cancel", post(api_download_cancel))
        .route("/downloads/{target}/restart", post(api_download_restart))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));
    Router::new()
        .nest("/api/v1", api)
        .fallback(get(static_handler))
        .layer(middleware::from_fn_with_state(state.clone(), host_guard))
        .with_state(state)
}

enum ShutdownTrigger {
    Signal,
    Stop(crate::daemon::ControlRequest),
}

async fn wait_shutdown(owner: u32) -> ShutdownTrigger {
    let shutdown = crate::cli::shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => return ShutdownTrigger::Signal,
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                if let Some(request) = crate::daemon::take_request(&paths::web_stop_request_path(), owner) {
                    return ShutdownTrigger::Stop(request);
                }
            }
        }
    }
}

pub async fn run_web_server(
    core: Arc<MihomoCore>,
    store: Arc<std::sync::Mutex<Store>>,
    port: u16,
    launch_source: String,
) -> AppResult<()> {
    let _lock = WebLock::acquire(&paths::web_lock_path())?;
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AddrInUse {
                AppError::conflict(format!(
                    "Web 端口 {port} 已被占用；可关闭占用程序或使用 --web-port 指定其他端口；如由管理员/root 启动 vpn-cc，请使用相同权限执行 vpn-cc web stop"
                ))
            } else {
                AppError::internal(format!("Web 端口 {port} 启动失败：{error}"))
            }
        })?;
    let token = launch::generate_token()?;
    let launch_source = if launch_source == "icon" {
        "icon".to_string()
    } else {
        "cli".to_string()
    };
    let service = ControlService::new(
        core.clone(),
        store,
        Some(port),
        Some(launch_source),
    );
    service.prepare_geo();
    service.start_collector();
    core.attach_live_monitor();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let shutdown_watch = shutdown_rx.clone();
    let patrol_shutdown = shutdown_rx.clone();
    let patrol_service = service.clone();
    let coordinator = WebExitCoordinator::new(service.clone(), port, shutdown_tx);
    let state = WebState {
        service: service.clone(),
        token: Arc::new(token.clone()),
        port,
        shutdown: shutdown_rx,
        exit: coordinator.clone(),
    };
    let owner = std::process::id();
    {
        enum PatrolTaskKind {
            Stop,
            Reload,
        }
        let patrol_service = patrol_service;
        let patrol_exit = coordinator.clone();
        let control_task: Arc<Mutex<Option<(PatrolTaskKind, tokio::task::JoinHandle<()>)>>> =
            Arc::new(Mutex::new(None));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if *patrol_shutdown.borrow() {
                    return;
                }
                if patrol_exit.is_exiting() {
                    continue;
                }
                if control_task.lock().ok().is_some_and(|slot| {
                    slot.as_ref()
                        .is_some_and(|(_, handle)| handle.is_finished())
                }) {
                    if let Ok(mut slot) = control_task.lock() {
                        *slot = None;
                    }
                }
                if crate::daemon::take_request(&paths::stop_request_path(), owner).is_some() {
                    let busy = {
                        let slot = match control_task.lock() {
                            Ok(slot) => slot,
                            Err(_) => {
                                crate::cli::requeue_control_request_if_empty(
                                    &paths::stop_request_path(),
                                    owner,
                                );
                                continue;
                            }
                        };
                        match slot.as_ref() {
                            Some((PatrolTaskKind::Reload, _)) => true,
                            Some((PatrolTaskKind::Stop, _)) => true,
                            None => false,
                        }
                    };
                    if busy {
                        crate::cli::requeue_control_request_if_empty(
                            &paths::stop_request_path(),
                            owner,
                        );
                    } else {
                        let patrol_service = patrol_service.clone();
                        let handle = tokio::spawn(async move {
                            if let Err(error) = patrol_service.stop_core().await {
                                eprintln!("[vpn-cc] 处理停止核心请求失败：{}", error.message);
                            }
                        });
                        if let Ok(mut slot) = control_task.lock() {
                            *slot = Some((PatrolTaskKind::Stop, handle));
                        }
                    }
                }
                let reload_busy = control_task.lock().ok().is_some_and(|slot| slot.is_some());
                if !reload_busy {
                    if crate::daemon::take_request(&paths::reload_request_path(), owner).is_some() {
                        let patrol_service = patrol_service.clone();
                        let handle = tokio::spawn(async move {
                            if let Err(error) = patrol_service.handle_external_reload().await {
                                if error.code == 409 {
                                    crate::cli::requeue_control_request_if_empty(
                                        &paths::reload_request_path(),
                                        owner,
                                    );
                                } else {
                                    eprintln!("[vpn-cc] 处理重载请求失败：{}", error.message);
                                }
                            }
                        });
                        if let Ok(mut slot) = control_task.lock() {
                            *slot = Some((PatrolTaskKind::Reload, handle));
                        }
                    } else if let Some(request) = crate::daemon::take_switch_request(owner) {
                        let patrol_service = patrol_service.clone();
                        let handle = tokio::spawn(async move {
                            if let Err(error) =
                                patrol_service.handle_control_switch_request(&request).await
                            {
                                eprintln!("[vpn-cc] 处理核心切换请求失败：{}", error.message);
                            }
                        });
                        if let Ok(mut slot) = control_task.lock() {
                            *slot = Some((PatrolTaskKind::Reload, handle));
                        }
                    }
                }
            }
        });
    }
    let info = WebInfo {
        pid: owner,
        port,
        started_at: crate::store::now_iso(),
        log_path: paths::web_log_path().display().to_string(),
        url: format!("http://127.0.0.1:{port}/"),
        token,
        process_start: launch::process_start_key(owner).unwrap_or_default(),
    };
    launch::write_info(&info)?;
    println!("[vpn-cc] Web 控制台已启动：{}（PID {owner}）", info.url);
    let app = build_router(state);
    let mut trigger_shutdown = shutdown_watch.clone();
    let trigger = {
        let coordinator = coordinator.clone();
        async move {
            loop {
                if *trigger_shutdown.borrow() {
                    return;
                }
                let trigger = tokio::select! {
                    trigger = wait_shutdown(owner) => trigger,
                    _ = trigger_shutdown.changed() => {
                        if *trigger_shutdown.borrow() {
                            return;
                        }
                        continue;
                    }
                };
                match trigger {
                    ShutdownTrigger::Stop(request) => {
                        crate::daemon::clear_request_if_matches(
                            &paths::web_stop_request_path(),
                            &request,
                        );
                        match coordinator.prepare().await {
                            Ok(result) => {
                                let message = result
                                    .get("message")
                                    .and_then(|item| item.as_str())
                                    .unwrap_or("隧道网络配置已还原，核心已停止");
                                let _ = crate::store::atomic_write_json(
                                    &paths::web_stop_result_path(),
                                    &json!({
                                        "token": request.token,
                                        "ok": true,
                                        "message": message,
                                        "port": coordinator.port,
                                    }),
                                );
                                let _ = coordinator.shutdown_tx.send(true);
                                return;
                            }
                            Err(error) => {
                                let _ = crate::store::atomic_write_json(
                                    &paths::web_stop_result_path(),
                                    &json!({
                                        "token": request.token,
                                        "ok": false,
                                        "message": error.message,
                                    }),
                                );
                                eprintln!(
                                    "[vpn-cc] Web 退出前还原隧道配置或停止核心失败：{}",
                                    error.message
                                );
                            }
                        }
                    }
                    ShutdownTrigger::Signal => match coordinator.prepare().await {
                        Ok(_) => {
                            let _ = coordinator.shutdown_tx.send(true);
                            return;
                        }
                        Err(error) => {
                            eprintln!(
                                "[vpn-cc] Web 退出前还原隧道配置或停止核心失败，保留 Web 服务并等待重试：{}",
                                error.message
                            );
                        }
                    },
                }
            }
        }
    };
    let served = {
        let server = async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(trigger)
                .await
        };
        tokio::pin!(server);
        let mut watch = shutdown_watch.clone();
        loop {
            tokio::select! {
                result = &mut server => break result,
                result = watch.changed() => {
                    if result.is_err() || *watch.borrow() {
                        match tokio::time::timeout(WEB_EXIT_GRACE, &mut server).await {
                            Ok(result) => break result,
                            Err(_) => {
                                eprintln!("[vpn-cc] Web 服务关闭超时，强制释放监听端口");
                                break Ok(());
                            }
                        }
                    }
                }
            }
        }
    };
    if let Err(error) = coordinator.prepare().await {
        eprintln!(
            "[vpn-cc] Web 服务退出清理失败：{}",
            error.message
        );
    }
    let port_released =
        launch::wait_web_port_released(port, WEB_PORT_RELEASE_WAIT).await;
    if !port_released {
        eprintln!("[vpn-cc] Web 端口 {port} 尚未释放");
    }
    launch::clear_info(owner);
    drop(_lock);
    if !port_released {
        return Err(AppError::internal(format!(
            "Web 服务已退出，但端口 {port} 仍被占用，请检查占用进程"
        )));
    }
    served.map_err(|error| AppError::internal(format!("Web 服务运行失败：{error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_tokens_in_constant_length() {
        assert!(token_matches("abcdef", "abcdef"));
        assert!(!token_matches("abcdef", "abcdeg"));
        assert!(!token_matches("abc", "abcdef"));
    }

    #[test]
    fn drains_events_queued_before_snapshot() {
        let (sender, mut receiver) = broadcast::channel(4);
        assert!(sender
            .send(ServiceEvent::Toast(crate::service::Toast {
                level: "info".to_string(),
                message: "queued".to_string(),
            }))
            .is_ok());
        assert_eq!(drain_pending_events(&mut receiver).len(), 1);
        assert!(drain_pending_events(&mut receiver).is_empty());
    }

    #[test]
    fn preserves_events_queued_after_snapshot() {
        let (sender, mut receiver) = broadcast::channel(4);
        assert!(
            sender
                .send(ServiceEvent::Toast(crate::service::Toast {
                    level: "info".to_string(),
                    message: "before".to_string(),
                }))
                .is_ok(),
            "发送快照前事件"
        );
        drain_pending_events(&mut receiver);
        for message in ["after-first", "after-second"] {
            assert!(
                sender
                    .send(ServiceEvent::Toast(crate::service::Toast {
                        level: "info".to_string(),
                        message: message.to_string(),
                    }))
                    .is_ok(),
                "发送快照后事件"
            );
        }
        let queued = drain_pending_events(&mut receiver);
        let messages: Vec<String> = queued
            .into_iter()
            .map(|event| match event {
                ServiceEvent::Toast(toast) => toast.message,
                _ => panic!("预期 Toast 事件"),
            })
            .collect();
        assert_eq!(messages, vec!["after-first", "after-second"]);
    }

    #[test]
    fn drains_lagged_events_before_snapshot() {
        let (sender, mut receiver) = broadcast::channel(1);
        for message in ["first", "second"] {
            assert!(sender
                .send(ServiceEvent::Toast(crate::service::Toast {
                    level: "info".to_string(),
                    message: message.to_string(),
                }))
                .is_ok());
        }
        let drained = drain_pending_events(&mut receiver);
        let messages: Vec<String> = drained
            .into_iter()
            .map(|event| match event {
                ServiceEvent::Toast(toast) => toast.message,
                _ => panic!("预期 Toast 事件"),
            })
            .collect();
        assert_eq!(messages, vec!["second"]);
        assert!(drain_pending_events(&mut receiver).is_empty());
    }

    #[test]
    fn restricts_hosts_and_origins_to_loopback() {
        assert!(host_allowed("127.0.0.1:7891", 7891));
        assert!(host_allowed("localhost:7891", 7891));
        assert!(host_allowed("[::1]:7891", 7891));
        assert!(!host_allowed("evil.example:7891", 7891));
        assert!(!host_allowed("127.0.0.1:9999", 7891));
        assert!(origin_allowed("http://127.0.0.1:7891", 7891));
        assert!(origin_allowed("http://localhost:7891/", 7891));
        assert!(!origin_allowed("http://evil.example:7891", 7891));
        assert!(!origin_allowed("http://localhost:5173", 7891));
        assert!(!host_allowed("localhost:5173", 7891));
        assert!(!origin_allowed("null", 7891));
    }
}
