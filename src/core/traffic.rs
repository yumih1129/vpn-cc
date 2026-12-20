use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::{broadcast, watch};
use tokio_tungstenite::tungstenite::Message;

use crate::core::CoreEvent;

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
            if let Ok((mut socket, _)) = tokio_tungstenite::connect_async(&url).await {
                loop {
                    tokio::select! {
                        changed = cancel.changed() => {
                            if changed.is_err() || *cancel.borrow() {
                                let _ = socket.close(None).await;
                                return;
                            }
                        }
                        message = socket.next() => {
                            match message {
                                Some(Ok(Message::Text(text))) => {
                                    if let Ok(data) =
                                        serde_json::from_str::<serde_json::Value>(text.as_str())
                                    {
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
            tokio::select! {
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(1500)) => {}
            }
        }
    });
}
