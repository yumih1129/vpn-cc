use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use serde::Deserialize;
use tokio::sync::{broadcast, watch};
use tokio_tungstenite::tungstenite::Message;

use crate::core::CoreEvent;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveSession {
    #[serde(default)]
    controller_port: u16,
    secret: String,
}

fn live_endpoint(session_path: &Path, fallback_port: u16) -> Option<(u16, String)> {
    let content = std::fs::read_to_string(session_path).ok()?;
    let session: LiveSession = serde_json::from_str(&content).ok()?;
    if session.secret.is_empty() {
        return None;
    }
    let port = if session.controller_port == 0 {
        fallback_port
    } else {
        session.controller_port
    };
    Some((port, session.secret))
}

async fn consume(
    url: &str,
    events: &broadcast::Sender<CoreEvent>,
    cancel: &mut watch::Receiver<bool>,
) -> bool {
    if let Ok((mut socket, _)) = tokio_tungstenite::connect_async(url).await {
        loop {
            tokio::select! {
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        let _ = socket.close(None).await;
                        return false;
                    }
                }
                message = socket.next() => {
                    match message {
                        Some(Ok(Message::Text(text))) => {
                            if let Ok(data) = serde_json::from_str::<serde_json::Value>(text.as_str()) {
                                let up = data
                                    .get("up")
                                    .and_then(|value| value.as_f64())
                                    .unwrap_or(0.0)
                                    .max(0.0) as u64;
                                let down = data
                                    .get("down")
                                    .and_then(|value| value.as_f64())
                                    .unwrap_or(0.0)
                                    .max(0.0) as u64;
                                let _ = events.send(CoreEvent::Traffic { up, down });
                            }
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(_)) => break,
                        _ => {}
                    }
                }
            }
        }
    }
    true
}

async fn wait_retry(cancel: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        changed = cancel.changed() => changed.is_err() || *cancel.borrow(),
        _ = tokio::time::sleep(Duration::from_millis(1500)) => false,
    }
}

pub(super) fn spawn(
    port: u16,
    secret: String,
    events: broadcast::Sender<CoreEvent>,
    mut cancel: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            if *cancel.borrow() {
                break;
            }
            let url = format!("ws://127.0.0.1:{port}/traffic?token={secret}");
            if !consume(&url, &events, &mut cancel).await {
                break;
            }
            if wait_retry(&mut cancel).await {
                break;
            }
        }
    });
}

pub(super) fn spawn_session(
    session_path: PathBuf,
    fallback_port: u16,
    events: broadcast::Sender<CoreEvent>,
    mut cancel: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            if *cancel.borrow() {
                break;
            }
            if let Some((port, secret)) = live_endpoint(&session_path, fallback_port) {
                let url = format!("ws://127.0.0.1:{port}/traffic?token={secret}");
                if !consume(&url, &events, &mut cancel).await {
                    break;
                }
            }
            if wait_retry(&mut cancel).await {
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_live_session_endpoint_and_falls_back_on_port() {
        let dir = std::env::temp_dir().join(format!("vpn-cc-traffic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("session.json");
        std::fs::write(
            &path,
            r#"{"pid": 1, "ownerPid": 2, "controllerPort": 9091, "secret": "abc", "mixedPort": 7890}"#,
        )
        .expect("写入 session");
        assert_eq!(
            live_endpoint(&path, 9090),
            Some((9091, "abc".to_string()))
        );
        std::fs::write(
            &path,
            r#"{"pid": 1, "secret": "abc", "mixedPort": 7890}"#,
        )
        .expect("写入 session");
        assert_eq!(
            live_endpoint(&path, 9090),
            Some((9090, "abc".to_string()))
        );
        std::fs::write(&path, r#"{"pid": 1, "secret": ""}"#).expect("写入空密钥");
        assert_eq!(live_endpoint(&path, 9090), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
