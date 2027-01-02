use axum::extract::{Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use super::WebState;

pub(super) fn token_matches(provided: &str, expected: &str) -> bool {
    if provided.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in provided.bytes().zip(expected.bytes()) {
        diff |= left ^ right;
    }
    diff == 0
}

pub(super) fn host_allowed(host: &str, port: u16) -> bool {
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

pub(super) fn origin_allowed(origin: &str, port: u16) -> bool {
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

pub(super) fn token_from_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "token")
        .map(|(_, value)| value.into_owned())
}

pub(super) async fn host_guard(State(state): State<WebState>, request: Request, next: Next) -> Response {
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

pub(super) async fn auth_middleware(State(state): State<WebState>, request: Request, next: Next) -> Response {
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
    let is_exit_endpoint =
        path.ends_with("/web/exit") || path.ends_with("/web/exit/confirm");
    let _mutation_guard = if request.method() != Method::GET && !is_exit_endpoint {
        match state.exit.enter_mutation() {
            Some(guard) => Some(guard),
            None => {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "ok": false,
                        "error": { "code": 409, "message": "Web 服务正在退出，已停止接收新的操作请求" }
                    })),
                )
                    .into_response();
            }
        }
    } else {
        None
    };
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

