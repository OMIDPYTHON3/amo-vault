//! Authentication, recovery, key rotation, and encrypted metadata backup
//! endpoints.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Serialize;

use crate::api::{json_response, json_with_cookie};
use crate::auth::{
    clear_session_cookie_header, cookie_value, create_session, find_valid_session,
    revoke_other_sessions, revoke_session, session_cookie_header, user_agent_text, AuthContext,
    SESSION_ABSOLUTE_TTL_SECS, SESSION_COOKIE,
};
use crate::error::AppError;
use crate::models::{MessageResponse, PasswordRequest, SecretString};
use crate::state::AppState;
use crate::util::unix_secs;
use crate::vault::{self, MetadataBackup};

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
    pub initialized: bool,
}

pub async fn health(State(state): State<Arc<AppState>>) -> Response {
    let initialized = vault::is_initialized(&state.pool).await.unwrap_or(false);
    json_response(
        StatusCode::OK,
        &HealthResponse {
            status: "ok",
            service: "amo-vault",
            version: env!("CARGO_PKG_VERSION"),
            initialized,
        },
    )
}

async fn current_key_version(state: &AppState) -> Result<Option<i64>, AppError> {
    let v: Option<i64> =
        sqlx::query_scalar("SELECT key_version FROM encryption_config WHERE id = 1")
            .fetch_optional(&state.pool)
            .await?;
    Ok(v)
}

#[derive(Serialize)]
pub struct AuthStatusResponse {
    pub initialized: bool,
    pub locked: bool,
    pub authenticated: bool,
    pub csrf_token: Option<String>,
    pub username: Option<String>,
    pub key_version: Option<i64>,
    pub format_version: u16,
}

pub async fn auth_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match auth_status_inner(&state, &headers).await {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(e) => e.into_response(),
    }
}

async fn auth_status_inner(
    state: &Arc<AppState>,
    headers: &HeaderMap,
) -> Result<AuthStatusResponse, AppError> {
    let initialized = vault::is_initialized(&state.pool).await?;
    if !initialized {
        return Ok(AuthStatusResponse {
            initialized: false,
            locked: false,
            authenticated: false,
            csrf_token: None,
            username: None,
            key_version: None,
            format_version: crate::storage::format::FORMAT_VERSION,
        });
    }
    let unlocked = state.vault.is_unlocked();
    let mut authenticated = false;
    let mut csrf_token = None;
    if unlocked {
        if let Some(token) = cookie_value(headers, SESSION_COOKIE) {
            if let Some(session) = find_valid_session(&state.pool, &token).await? {
                authenticated = true;
                csrf_token = Some(session.csrf_token);
            }
        }
    }
    Ok(AuthStatusResponse {
        initialized: true,
        locked: !unlocked,
        authenticated,
        csrf_token,
        username: if authenticated {
            Some("admin".to_string())
        } else {
            None
        },
        key_version: current_key_version(state).await?,
        format_version: crate::storage::format::FORMAT_VERSION,
    })
}

#[derive(serde::Deserialize)]
pub struct SetupRequest {
    pub password: SecretString,
}

#[derive(Serialize)]
pub struct AuthSessionResponse {
    pub initialized: bool,
    pub authenticated: bool,
    pub username: String,
    pub csrf_token: String,
    pub key_version: i64,
}

#[derive(Serialize)]
pub struct SetupResponse {
    pub initialized: bool,
    pub authenticated: bool,
    pub username: String,
    pub csrf_token: String,
    pub key_version: i64,
    pub recovery_key: String,
}

pub async fn setup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SetupRequest>,
) -> Result<Response, AppError> {
    let _guard = state.key_lock.write().await;
    let created = vault::setup(
        &state.pool,
        &state.vault,
        &req.password,
        state.config.kdf_params,
    )
    .await?;
    crate::inplace::spawn_recovery(&state);
    let session = create_session(&state.pool, user_agent_text(&headers)).await?;
    let cookie = session_cookie_header(
        &session.token,
        session.max_age_secs,
        state.config.cookie_secure,
    );
    let body = SetupResponse {
        initialized: true,
        authenticated: true,
        username: "admin".to_string(),
        csrf_token: session.session.csrf_token,
        key_version: created.key_version,
        recovery_key: created.recovery_key.as_str().to_owned(),
    };
    Ok(json_with_cookie(StatusCode::OK, &body, Some(cookie)))
}

#[derive(serde::Deserialize)]
pub struct LoginRequest {
    pub password: SecretString,
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, AppError> {
    state.login_limiter.check()?;
    let _guard = state.key_lock.write().await;
    if !vault::is_initialized(&state.pool).await? {
        return Err(AppError::SetupRequired);
    }
    if let Err(e) = vault::unlock_with_password(&state.pool, &state.vault, &req.password).await {
        if matches!(e, AppError::Unauthorized(_)) {
            state.login_limiter.record_failure();
        }
        return Err(e);
    }
    state.login_limiter.reset();
    crate::inplace::spawn_recovery(&state);
    let key_version = current_key_version(&state).await?.unwrap_or(1);

    // Reuse an existing valid session cookie if present to avoid session
    // proliferation across lock/unlock cycles.
    let existing = match cookie_value(&headers, SESSION_COOKIE) {
        Some(token) => find_valid_session(&state.pool, &token)
            .await?
            .map(|session| (token, session)),
        None => None,
    };
    let (token, session, max_age, set_cookie) = match existing {
        Some((token, session)) => {
            let remaining = (session.expires_at - unix_secs()).max(0);
            (token, session, remaining, true)
        }
        None => {
            let new = create_session(&state.pool, user_agent_text(&headers)).await?;
            (new.token, new.session, SESSION_ABSOLUTE_TTL_SECS, true)
        }
    };
    let cookie = if set_cookie {
        Some(session_cookie_header(
            &token,
            max_age,
            state.config.cookie_secure,
        ))
    } else {
        None
    };
    let body = AuthSessionResponse {
        initialized: true,
        authenticated: true,
        username: "admin".to_string(),
        csrf_token: session.csrf_token,
        key_version,
    };
    Ok(json_with_cookie(StatusCode::OK, &body, cookie))
}

#[derive(Serialize)]
pub struct MeResponse {
    pub username: String,
    pub session_id: String,
    pub csrf_token: String,
    pub key_version: Option<i64>,
    pub initialized: bool,
}

pub async fn me(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Response, AppError> {
    Ok(json_response(
        StatusCode::OK,
        &MeResponse {
            username: "admin".to_string(),
            session_id: ctx.session_id,
            csrf_token: ctx.csrf_token,
            key_version: current_key_version(&state).await?,
            initialized: true,
        },
    ))
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Response, AppError> {
    revoke_session(&state.pool, &ctx.session_id).await?;
    let cookie = clear_session_cookie_header(state.config.cookie_secure);
    let mut resp = json_response(StatusCode::OK, &MessageResponse::new("Signed out."));
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    Ok(resp)
}

pub async fn lock_vault(
    State(state): State<Arc<AppState>>,
    Extension(_ctx): Extension<AuthContext>,
) -> Result<Response, AppError> {
    let _guard = state.key_lock.write().await;
    state.vault.lock();
    state.storage.clear_cache();
    Ok(json_response(
        StatusCode::OK,
        &MessageResponse::new("Vault locked. Sign in with your password to unlock it."),
    ))
}

#[derive(serde::Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: SecretString,
    pub new_password: SecretString,
}

pub async fn change_password(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Response, AppError> {
    state.login_limiter.check()?;
    let _guard = state.key_lock.write().await;
    match vault::change_password(
        &state.pool,
        &state.vault,
        &req.current_password,
        &req.new_password,
    )
    .await
    {
        Ok(()) => {
            state.login_limiter.reset();
            revoke_other_sessions(&state.pool, &ctx.session_id).await?;
            Ok(json_response(
                StatusCode::OK,
                &MessageResponse::new("Password changed. Other sessions have been signed out."),
            ))
        }
        Err(e) => {
            if matches!(e, AppError::Unauthorized(_)) {
                state.login_limiter.record_failure();
            }
            Err(e)
        }
    }
}

pub async fn regenerate_recovery(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PasswordRequest>,
) -> Result<Response, AppError> {
    state.login_limiter.check()?;
    let _guard = state.key_lock.write().await;
    match vault::regenerate_recovery_key(&state.pool, &state.vault, &req.password).await {
        Ok(recovery_key) => {
            state.login_limiter.reset();
            #[derive(Serialize)]
            struct Body {
                recovery_key: String,
            }
            Ok(json_response(
                StatusCode::OK,
                &Body {
                    recovery_key: recovery_key.as_str().to_owned(),
                },
            ))
        }
        Err(e) => {
            if matches!(e, AppError::Unauthorized(_)) {
                state.login_limiter.record_failure();
            }
            Err(e)
        }
    }
}

pub async fn rotate_master(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    Json(req): Json<PasswordRequest>,
) -> Result<Response, AppError> {
    state.login_limiter.check()?;
    let _guard = state.key_lock.write().await;
    match vault::rotate_master_key(&state.pool, &state.vault, &req.password).await {
        Ok(result) => {
            state.login_limiter.reset();
            revoke_other_sessions(&state.pool, &ctx.session_id).await?;
            #[derive(Serialize)]
            struct Body {
                recovery_key: String,
                key_version: i64,
            }
            Ok(json_response(
                StatusCode::OK,
                &Body {
                    recovery_key: result.recovery_key.as_str().to_owned(),
                    key_version: result.key_version,
                },
            ))
        }
        Err(e) => {
            if matches!(e, AppError::Unauthorized(_)) {
                state.login_limiter.record_failure();
            }
            Err(e)
        }
    }
}

#[derive(serde::Deserialize)]
pub struct RecoveryResetRequest {
    pub recovery_key: SecretString,
    pub new_password: SecretString,
}

pub async fn recovery_reset(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RecoveryResetRequest>,
) -> Result<Response, AppError> {
    state.recovery_limiter.check()?;
    let _guard = state.key_lock.write().await;
    match vault::reset_with_recovery(
        &state.pool,
        &state.vault,
        &req.recovery_key,
        &req.new_password,
    )
    .await
    {
        Ok(()) => {
            state.recovery_limiter.reset();
            crate::inplace::spawn_recovery(&state);
            let session = create_session(&state.pool, user_agent_text(&headers)).await?;
            let cookie = session_cookie_header(
                &session.token,
                session.max_age_secs,
                state.config.cookie_secure,
            );
            let key_version = current_key_version(&state).await?.unwrap_or(1);
            let body = AuthSessionResponse {
                initialized: true,
                authenticated: true,
                username: "admin".to_string(),
                csrf_token: session.session.csrf_token,
                key_version,
            };
            Ok(json_with_cookie(StatusCode::OK, &body, Some(cookie)))
        }
        Err(e) => {
            if matches!(e, AppError::Unauthorized(_)) {
                state.recovery_limiter.record_failure();
            }
            Err(e)
        }
    }
}

pub async fn export_backup(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    let backup = vault::export_metadata_backup(&state.pool).await?;
    let mut resp = json_response(StatusCode::OK, &backup);
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"amo-vault-encryption-metadata.json\""),
    );
    Ok(resp)
}

#[derive(serde::Deserialize)]
pub struct ImportBackupRequest {
    pub backup: MetadataBackup,
    pub password: SecretString,
}

pub async fn import_backup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ImportBackupRequest>,
) -> Result<Response, AppError> {
    let _guard = state.key_lock.write().await;
    vault::import_metadata_backup(&state.pool, &state.vault, &req.backup, &req.password).await?;
    let session = create_session(&state.pool, user_agent_text(&headers)).await?;
    let cookie = session_cookie_header(
        &session.token,
        session.max_age_secs,
        state.config.cookie_secure,
    );
    let key_version = current_key_version(&state).await?.unwrap_or(1);
    let body = AuthSessionResponse {
        initialized: true,
        authenticated: true,
        username: "admin".to_string(),
        csrf_token: session.session.csrf_token,
        key_version,
    };
    Ok(json_with_cookie(StatusCode::OK, &body, Some(cookie)))
}
