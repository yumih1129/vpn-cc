use std::fmt;

#[derive(Debug, Clone)]
pub struct AppError {
    pub message: String,
    pub code: u16,
}

impl AppError {
    pub fn new(message: impl Into<String>, code: u16) -> Self {
        Self {
            message: message.into(),
            code,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(message, 400)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(message, 404)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(message, 409)
    }

    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::new(message, 422)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(message, 500)
    }

    pub fn bad_gateway(message: impl Into<String>) -> Self {
        Self::new(message, 502)
    }

    pub fn gateway_timeout(message: impl Into<String>) -> Self {
        Self::new(message, 504)
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AppError {}

impl From<std::io::Error> for AppError {
    fn from(error: std::io::Error) -> Self {
        Self::internal(format!("文件操作失败：{error}"))
    }
}

impl From<serde_json::Error> for AppError {
    fn from(error: serde_json::Error) -> Self {
        Self::internal(format!("数据解析失败：{error}"))
    }
}

pub type AppResult<T> = Result<T, AppError>;
