//! Typed API errors with sanitized client responses and safe structured logs.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::storage::StorageError;

#[derive(Debug)]
pub enum AppError {
    BadRequest(String),
    Unauthorized(&'static str),
    Locked,
    SetupRequired,
    Forbidden,
    NotFound,
    Conflict(String),
    PayloadTooLarge,
    UnsupportedMediaType,
    TooManyRequests { retry_after_secs: u64 },
    Internal,
}

impl AppError {
    pub fn internal(context: &'static str, err: impl std::fmt::Display) -> Self {
        // Logs carry a static context plus the error chain, never request
        // bodies, passwords, keys, or plaintext names.
        tracing::error!(context = context, error = %err, "internal error");
        AppError::Internal
    }

    pub fn code(&self) -> &'static str {
        match self {
            AppError::BadRequest(_) => "bad_request",
            AppError::Unauthorized(_) => "unauthorized",
            AppError::Locked => "vault_locked",
            AppError::SetupRequired => "setup_required",
            AppError::Forbidden => "forbidden",
            AppError::NotFound => "not_found",
            AppError::Conflict(_) => "conflict",
            AppError::PayloadTooLarge => "payload_too_large",
            AppError::UnsupportedMediaType => "unsupported_media_type",
            AppError::TooManyRequests { .. } => "too_many_requests",
            AppError::Internal => "internal_error",
        }
    }

    pub fn public_message(&self) -> String {
        match self {
            AppError::BadRequest(m) => m.clone(),
            AppError::Unauthorized(m) => (*m).to_owned(),
            AppError::Locked => {
                "The vault is locked. Sign in with your password to unlock it.".into()
            }
            AppError::SetupRequired => "The vault has not been set up yet.".into(),
            AppError::Forbidden => "You do not have permission to perform this action.".into(),
            AppError::NotFound => "The requested resource was not found.".into(),
            AppError::Conflict(m) => m.clone(),
            AppError::PayloadTooLarge => "The request body is too large.".into(),
            AppError::UnsupportedMediaType => "Unsupported media type.".into(),
            AppError::TooManyRequests { .. } => "Too many attempts. Please try again later.".into(),
            AppError::Internal => "An internal error occurred.".into(),
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            AppError::BadRequest(_) => StatusCode::BAD_REQUEST,
            AppError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            AppError::Locked => StatusCode::LOCKED,
            AppError::SetupRequired => StatusCode::CONFLICT,
            AppError::Forbidden => StatusCode::FORBIDDEN,
            AppError::NotFound => StatusCode::NOT_FOUND,
            AppError::Conflict(_) => StatusCode::CONFLICT,
            AppError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            AppError::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            AppError::TooManyRequests { .. } => StatusCode::TOO_MANY_REQUESTS,
            AppError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.public_message())
    }
}

impl std::error::Error for AppError {}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status();
        let code = self.code();
        let message = self.public_message();
        let body = Json(json!({
            "error": {
                "code": code,
                "message": message,
            }
        }));
        let mut resp = (status, body).into_response();
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let AppError::TooManyRequests { retry_after_secs } = self {
            if let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        resp
    }
}

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        AppError::internal("database error", err)
    }
}

impl From<StorageError> for AppError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::NotFound(_) => AppError::NotFound,
            StorageError::InvalidId(_) | StorageError::InvalidPath(_) => {
                AppError::BadRequest("Invalid identifier.".into())
            }
            StorageError::AlreadyExists(_) | StorageError::Conflict(_) => AppError::Conflict(
                "The resource already exists or conflicts with an existing one.".into(),
            ),
            other => AppError::internal("storage error", other),
        }
    }
}

impl From<crate::crypto::CryptoError> for AppError {
    fn from(err: crate::crypto::CryptoError) -> Self {
        match err {
            crate::crypto::CryptoError::Decrypt => AppError::Unauthorized("Invalid credentials."),
            crate::crypto::CryptoError::InvalidFormat(msg)
            | crate::crypto::CryptoError::InvalidLength(msg) => {
                AppError::BadRequest(format!("Invalid encrypted data: {msg}"))
            }
            other => AppError::internal("crypto error", other),
        }
    }
}

impl From<crate::storage::engine::EngineError> for AppError {
    fn from(err: crate::storage::engine::EngineError) -> Self {
        use crate::storage::engine::EngineError as E;
        match err {
            E::ChunkAuthenticationFailed { .. } | E::FileIdMismatch => AppError::Conflict(
                "The encrypted file failed authentication. It is corrupted or was modified.".into(),
            ),
            E::LengthMismatch { .. } | E::IncompleteWrite { .. } => AppError::Conflict(
                "The encrypted file length does not match its header (truncated or padded).".into(),
            ),
            E::Format(_) => {
                AppError::Conflict("The file is not a valid amo-vault encrypted file.".into())
            }
            E::InvalidRange { .. } => {
                AppError::BadRequest("The requested byte range is outside the file.".into())
            }
            E::WriteBeyondDeclaredLength | E::WriterFinished => {
                AppError::Conflict("The encryption writer was used incorrectly.".into())
            }
            E::Io(e) => AppError::internal("storage I/O", e),
            E::Crypto(e) => AppError::from(e),
        }
    }
}

impl From<axum::extract::rejection::JsonRejection> for AppError {
    fn from(rej: axum::extract::rejection::JsonRejection) -> Self {
        match rej.status() {
            StatusCode::PAYLOAD_TOO_LARGE => AppError::PayloadTooLarge,
            StatusCode::UNSUPPORTED_MEDIA_TYPE => AppError::UnsupportedMediaType,
            _ => AppError::BadRequest("Invalid JSON request body.".into()),
        }
    }
}
