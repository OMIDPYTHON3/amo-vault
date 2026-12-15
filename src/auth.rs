//! Session authentication, CSRF protection, cookies, and login rate limiting.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, Method};
use axum::middleware::Next;
use axum::response::Response;
use sqlx::{Row, SqlitePool};

use crate::crypto::{blake2b_256, constant_time_eq, random_bytes, random_hex};
use crate::error::AppError;
use crate::state::AppState;
use crate::util::{base64url_no_pad, unix_secs};

pub const SESSION_COOKIE: &str = "amo_session";
pub const SESSION_ABSOLUTE_TTL_SECS: i64 = 30 * 24 * 3600;
pub const SESSION_IDLE_TTL_SECS: i64 = 7 * 24 * 3600;
const CSRF_HEADER: &str = "x-csrf-token";
const LAST_SEEN_UPDATE_INTERVAL_SECS: i64 = 60;

/// In-process sliding-window failure limiter for password/recovery attempts.
/// Single-user nature of the vault means a global limiter is sufficient and
/// cannot be bypassed by rotating client IP addresses.
pub struct AttemptLimiter {
    failures: Mutex<VecDeque<Instant>>,
    max_failures: usize,
    window: Duration,
}

impl AttemptLimiter {
    pub fn new(max_failures: usize, window: Duration) -> Self {
        Self {
            failures: Mutex::new(VecDeque::new()),
            max_failures: max_failures.max(1),
            window,
        }
    }

    fn prune(&self, queue: &mut VecDeque<Instant>, now: Instant) {
        while let Some(front) = queue.front().copied() {
            if now.saturating_duration_since(front) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    /// Fail fast with 429 if the attempt budget is exhausted.
    pub fn check(&self) -> Result<(), AppError> {
        let now = Instant::now();
        let mut queue = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        self.prune(&mut queue, now);
        if queue.len() >= self.max_failures {
            let oldest = queue.front().copied().unwrap_or(now);
            let elapsed = now.saturating_duration_since(oldest);
            let remaining = self.window.saturating_sub(elapsed);
            let retry_after_secs = remaining.as_secs().max(1);
            return Err(AppError::TooManyRequests { retry_after_secs });
        }
        Ok(())
    }

    pub fn record_failure(&self) {
        let now = Instant::now();
        let mut queue = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        self.prune(&mut queue, now);
        if queue.len() < 4096 {
            queue.push_back(now);
        }
    }

    pub fn reset(&self) {
        let mut queue = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        queue.clear();
    }
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub session_id: String,
    pub csrf_token: String,
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: String,
    pub csrf_token: String,
    pub expires_at: i64,
    pub idle_expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewSession {
    pub token: String,
    pub session: SessionRow,
    pub max_age_secs: i64,
}

fn hash_token(token: &str) -> Vec<u8> {
    blake2b_256(token.as_bytes())
}

/// Create a new authenticated session and return the opaque cookie token.
pub async fn create_session(
    pool: &SqlitePool,
    user_agent: Option<&str>,
) -> Result<NewSession, AppError> {
    let session_id = random_hex(16)?;
    let token = base64url_no_pad(&random_bytes(32)?);
    let csrf_token = base64url_no_pad(&random_bytes(32)?);
    let token_hash = hash_token(&token);
    let now = unix_secs();
    let expires_at = now + SESSION_ABSOLUTE_TTL_SECS;
    let idle_expires_at = now + SESSION_IDLE_TTL_SECS;
    let ua: Option<String> = user_agent.map(|s| {
        s.chars()
            .filter(|c| !c.is_control())
            .take(255)
            .collect::<String>()
    });
    sqlx::query(
        "INSERT INTO sessions
         (id, user_id, token_hash, csrf_token, created_at, last_seen_at, expires_at, idle_expires_at, revoked_at, user_agent)
         VALUES (?, 1, ?, ?, ?, ?, ?, ?, NULL, ?)",
    )
    .bind(&session_id)
    .bind(&token_hash)
    .bind(&csrf_token)
    .bind(now)
    .bind(now)
    .bind(expires_at)
    .bind(idle_expires_at)
    .bind(ua)
    .execute(pool)
    .await?;
    Ok(NewSession {
        token,
        session: SessionRow {
            id: session_id,
            csrf_token,
            expires_at,
            idle_expires_at,
        },
        max_age_secs: SESSION_ABSOLUTE_TTL_SECS,
    })
}

/// Look up a session by opaque cookie token, validating revocation and both
/// absolute and idle expiry. Refreshes idle expiry at most once per minute.
pub async fn find_valid_session(
    pool: &SqlitePool,
    token: &str,
) -> Result<Option<SessionRow>, AppError> {
    if token.is_empty() || token.len() > 256 {
        return Ok(None);
    }
    let token_hash = hash_token(token);
    let row = sqlx::query(
        "SELECT id, csrf_token, expires_at, idle_expires_at, revoked_at, last_seen_at
         FROM sessions WHERE token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let revoked_at: Option<i64> = row.try_get("revoked_at")?;
    if revoked_at.is_some() {
        return Ok(None);
    }
    let now = unix_secs();
    let expires_at: i64 = row.try_get("expires_at")?;
    let idle_expires_at: i64 = row.try_get("idle_expires_at")?;
    if now >= expires_at || now >= idle_expires_at {
        return Ok(None);
    }
    let last_seen_at: i64 = row.try_get("last_seen_at")?;
    if now - last_seen_at >= LAST_SEEN_UPDATE_INTERVAL_SECS {
        let new_idle = now + SESSION_IDLE_TTL_SECS;
        sqlx::query(
            "UPDATE sessions SET last_seen_at = ?, idle_expires_at = ?
             WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(new_idle)
        .bind(row.try_get::<String, _>("id")?)
        .execute(pool)
        .await?;
    }
    Ok(Some(SessionRow {
        id: row.try_get("id")?,
        csrf_token: row.try_get("csrf_token")?,
        expires_at,
        idle_expires_at,
    }))
}

pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for header_value in headers.get_all(header::COOKIE) {
        let Ok(text) = header_value.to_str() else {
            continue;
        };
        for part in text.split(';') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub fn user_agent_text(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
}

fn cookie_secure_suffix(secure: bool) -> &'static str {
    if secure {
        "; Secure"
    } else {
        ""
    }
}

/// Safe `Set-Cookie` header value for a session token. Tokens are base64url so
/// no escaping is required.
pub fn session_cookie_header(token: &str, max_age_secs: i64, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
        max_age_secs.max(0),
        cookie_secure_suffix(secure)
    )
}

pub fn clear_session_cookie_header(secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        cookie_secure_suffix(secure)
    )
}

/// Authenticate an HTTP request from its session cookie and require the vault
/// to be unlocked.
pub async fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthContext, AppError> {
    let token = cookie_value(headers, SESSION_COOKIE)
        .ok_or(AppError::Unauthorized("Authentication required."))?;
    let session = find_valid_session(&state.pool, &token)
        .await?
        .ok_or(AppError::Unauthorized("Authentication required."))?;
    if !state.vault.is_unlocked() {
        return Err(AppError::Locked);
    }
    Ok(AuthContext {
        session_id: session.id,
        csrf_token: session.csrf_token,
    })
}

/// Enforce double-submit CSRF token for mutating requests. Session cookies are
/// SameSite=Strict, and the token is only exposed to authenticated same-origin
/// JavaScript via `/api/auth/status`; it is never stored in localStorage.
pub fn check_csrf(method: &Method, headers: &HeaderMap, ctx: &AuthContext) -> Result<(), AppError> {
    match *method {
        Method::GET | Method::HEAD | Method::OPTIONS => Ok(()),
        _ => {
            let provided = headers
                .get(CSRF_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if constant_time_eq(provided.as_bytes(), ctx.csrf_token.as_bytes()) {
                Ok(())
            } else {
                Err(AppError::Forbidden)
            }
        }
    }
}

/// Middleware for normal protected routes. Holds a shared key-operation guard
/// for the full handler execution so key rotations cannot race with metadata
/// decryption or DEK unwrapping.
pub async fn auth_read_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let ctx = authenticate_request(&state, req.headers()).await?;
    check_csrf(req.method(), req.headers(), &ctx)?;
    let _guard = state.key_lock.clone().read_owned().await;
    req.extensions_mut().insert(ctx);
    Ok(next.run(req).await)
}

/// Middleware for administrative auth/key endpoints that acquire the exclusive
/// key-operation write lock themselves.
pub async fn auth_admin_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let ctx = authenticate_request(&state, req.headers()).await?;
    check_csrf(req.method(), req.headers(), &ctx)?;
    req.extensions_mut().insert(ctx);
    Ok(next.run(req).await)
}

pub async fn revoke_session(pool: &SqlitePool, session_id: &str) -> Result<(), AppError> {
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
        .bind(unix_secs())
        .bind(session_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn revoke_other_sessions(
    pool: &SqlitePool,
    keep_session_id: &str,
) -> Result<u64, AppError> {
    let result =
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id != ? AND revoked_at IS NULL")
            .bind(unix_secs())
            .bind(keep_session_id)
            .execute(pool)
            .await?;
    Ok(result.rows_affected())
}

/// Purge long-expired/revoked session rows to keep the database small.
pub async fn purge_stale_sessions(pool: &SqlitePool) -> Result<u64, AppError> {
    let cutoff = unix_secs() - 7 * 24 * 3600;
    let result = sqlx::query(
        "DELETE FROM sessions WHERE (expires_at < ?) OR (revoked_at IS NOT NULL AND revoked_at < ?)",
    )
    .bind(cutoff)
    .bind(cutoff)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_blocks_and_recovers() {
        let limiter = AttemptLimiter::new(2, Duration::from_millis(60));
        assert!(limiter.check().is_ok());
        limiter.record_failure();
        limiter.record_failure();
        assert!(matches!(
            limiter.check(),
            Err(AppError::TooManyRequests { .. })
        ));
        std::thread::sleep(Duration::from_millis(90));
        assert!(limiter.check().is_ok());
        limiter.reset();
    }

    #[test]
    fn cookie_header_is_hardened() {
        let c = session_cookie_header("abc", 3600, true);
        assert!(c.contains("HttpOnly"));
        assert!(c.contains("SameSite=Strict"));
        assert!(c.contains("Secure"));
        assert!(c.contains("Max-Age=3600"));
        assert!(clear_session_cookie_header(false).contains("Max-Age=0"));
    }
}
