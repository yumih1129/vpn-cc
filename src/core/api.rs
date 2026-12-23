use std::time::Duration;

use serde_json::Value;

use crate::error::{AppError, AppResult};
use crate::redact::redact;

#[derive(Clone)]
pub struct Controller {
    base: String,
    secret: String,
    client: reqwest::Client,
}

impl Controller {
    pub fn new(port: u16, secret: &str) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self::with_client(port, secret, client)
    }

    pub fn with_client(port: u16, secret: &str, client: reqwest::Client) -> Self {
        Self {
            base: format!("http://127.0.0.1:{port}"),
            secret: secret.to_string(),
            client,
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

    async fn send(&self, request: reqwest::RequestBuilder, timeout: Duration) -> AppResult<Value> {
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
        response
            .json::<Value>()
            .await
            .map_err(|error| AppError::bad_gateway(format!("核心 API 响应无效：{error}")))
    }
}
