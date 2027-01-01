use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::error::{AppError, AppResult};
use crate::redact::redact;

#[derive(Clone)]
pub struct Controller {
    base: String,
    secret: String,
    client: reqwest::Client,
    gate: Option<Arc<tokio::sync::RwLock<()>>>,
    controller_epoch: Option<(Arc<AtomicU64>, u64)>,
}

impl Controller {
    pub fn new(port: u16, secret: &str) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self::with_client(port, secret, client)
    }

    pub fn with_client(port: u16, secret: &str, client: reqwest::Client) -> Self {
        Self {
            base: format!("http://127.0.0.1:{port}"),
            secret: secret.to_string(),
            client,
            gate: None,
            controller_epoch: None,
        }
    }

    pub fn with_client_gate(
        port: u16,
        secret: &str,
        client: reqwest::Client,
        gate: Arc<tokio::sync::RwLock<()>>,
        controller_epoch: Arc<AtomicU64>,
    ) -> Self {
        let epoch = controller_epoch.load(Ordering::SeqCst);
        Self {
            base: format!("http://127.0.0.1:{port}"),
            secret: secret.to_string(),
            client,
            gate: Some(gate),
            controller_epoch: Some((controller_epoch, epoch)),
        }
    }

    pub async fn get(&self, path: &str, timeout: Duration) -> AppResult<Value> {
        let request = self.client.get(format!("{}{}", self.base, path));
        self.send(request, timeout).await
    }

    pub async fn put(&self, path: &str, body: Value, timeout: Duration) -> AppResult<Value> {
        let request = self
            .client
            .put(format!("{}{}", self.base, path))
            .json(&body);
        self.send(request, timeout).await
    }

    pub async fn delete(&self, path: &str, timeout: Duration) -> AppResult<Value> {
        let request = self.client.delete(format!("{}{}", self.base, path));
        self.send(request, timeout).await
    }

    async fn send(&self, request: reqwest::RequestBuilder, timeout: Duration) -> AppResult<Value> {
        if let Some((epoch, expected)) = &self.controller_epoch {
            if epoch.load(Ordering::SeqCst) != *expected {
                return Err(AppError::conflict("核心已停止或正在切换模式"));
            }
        }
        let _guard = match &self.gate {
            Some(gate) => Some(gate.read().await),
            None => None,
        };
        if let Some((epoch, expected)) = &self.controller_epoch {
            if epoch.load(Ordering::SeqCst) != *expected {
                return Err(AppError::conflict("核心已停止或正在切换模式"));
            }
        }
        let response = request
            .header("Authorization", format!("Bearer {}", self.secret))
            .header("Content-Type", "application/json")
            .timeout(timeout)
            .send()
            .await
            .map_err(|error| {
                AppError::bad_gateway(redact(&format!("核心 API 请求失败：{error}")))
            })?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let message = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|value| {
                    value
                        .get("message")
                        .and_then(|message| message.as_str())
                        .map(|message| message.to_string())
                })
                .unwrap_or_else(|| {
                    let snippet: String = body.trim().chars().take(200).collect();
                    if snippet.is_empty() {
                        format!("核心 API 返回 HTTP {}", status.as_u16())
                    } else {
                        format!("核心 API 返回 HTTP {}：{snippet}", status.as_u16())
                    }
                });
            return Err(AppError::bad_gateway(redact(&message)));
        }
        if status.as_u16() == 204 {
            return Ok(Value::Null);
        }
        let body = response
            .text()
            .await
            .map_err(|error| AppError::bad_gateway(format!("核心 API 响应读取失败：{error}")))?;
        if body.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str::<Value>(&body)
            .map_err(|error| AppError::bad_gateway(format!("核心 API 响应无效：{error}")))
    }
}
