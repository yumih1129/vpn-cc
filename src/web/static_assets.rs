use axum::http::header::{self, HeaderValue};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rust_embed::RustEmbed;
use serde_json::json;

const INDEX: &str = "index.html";

#[derive(RustEmbed)]
#[folder = "web/dist/"]
struct WebAssets;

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

pub(super) async fn static_handler(uri: axum::http::Uri) -> Response {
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

