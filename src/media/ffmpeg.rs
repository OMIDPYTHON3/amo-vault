//! Optional FFmpeg/FFprobe integration.
//!
//! All media jobs read decrypted bytes through a transient loopback-only HTTP
//! server (127.0.0.1, ephemeral port, one-time 256-bit capability URL, tied to
//! the job lifetime). Input supports HTTP Range via the encrypted random-access
//! reader so FFprobe/FFmpeg can seek efficiently without any plaintext file.
//! Output is captured from stdout with strict size/time bounds or streamed
//! directly to the HTTP response for transcoding.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, ChildStdout, Command};
use tokio::sync::{oneshot, OwnedSemaphorePermit};
use tokio::task::JoinHandle;

use crate::config::AppConfig;
use crate::crypto::constant_time_eq;
use crate::crypto::random_hex;
use crate::error::AppError;
use crate::limit::ResizableSemaphore;
use crate::storage::{MediaSource, StorageManager};
use crate::stream::{parse_range_header, source_range_stream};
use sqlx::SqlitePool;

#[derive(Debug, Clone, Serialize)]
pub struct ToolStatus {
    pub ffmpeg_available: bool,
    pub ffprobe_available: bool,
    pub ffmpeg_path: Option<String>,
    pub ffprobe_path: Option<String>,
}

struct ToolPaths {
    ffmpeg: Option<PathBuf>,
    ffprobe: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct TranscodeOptions {
    pub audio_stream_index: Option<u32>,
    pub start_secs: f64,
    pub preset: String,
    pub crf: u32,
    pub threads: u32,
    pub max_height: u32,
}

pub struct TranscodeHandle {
    pub child: Child,
    pub stdout: Option<ChildStdout>,
    pub input: LoopbackInput,
    pub permit: OwnedSemaphorePermit,
}

pub struct MediaEngine {
    storage: Arc<StorageManager>,
    config: Arc<AppConfig>,
    job_limit: ResizableSemaphore,
}

impl MediaEngine {
    pub fn new(storage: Arc<StorageManager>, config: Arc<AppConfig>, max_jobs: usize) -> Self {
        Self {
            storage,
            config,
            job_limit: ResizableSemaphore::new(max_jobs),
        }
    }

    pub fn set_max_jobs(&self, limit: usize) {
        self.job_limit.set_limit(limit);
    }

    pub fn max_jobs(&self) -> usize {
        self.job_limit.limit()
    }

    pub fn storage(&self) -> &Arc<StorageManager> {
        &self.storage
    }

    async fn tool_paths(&self, pool: &SqlitePool) -> Result<ToolPaths, AppError> {
        let ffmpeg_setting = crate::db::get_setting(pool, "ffmpeg_path")
            .await?
            .unwrap_or_default();
        let ffprobe_setting = crate::db::get_setting(pool, "ffprobe_path")
            .await?
            .unwrap_or_default();
        let ffmpeg_spec = if !ffmpeg_setting.trim().is_empty() {
            ffmpeg_setting
        } else if let Some(p) = &self.config.ffmpeg_path_env {
            p.clone()
        } else {
            "ffmpeg".to_string()
        };
        let ffprobe_spec = if !ffprobe_setting.trim().is_empty() {
            ffprobe_setting
        } else if let Some(p) = &self.config.ffprobe_path_env {
            p.clone()
        } else {
            "ffprobe".to_string()
        };
        Ok(ToolPaths {
            ffmpeg: resolve_executable(&ffmpeg_spec),
            ffprobe: resolve_executable(&ffprobe_spec),
        })
    }

    pub async fn tool_status(&self, pool: &SqlitePool) -> Result<ToolStatus, AppError> {
        let paths = self.tool_paths(pool).await?;
        Ok(ToolStatus {
            ffmpeg_available: paths.ffmpeg.is_some(),
            ffprobe_available: paths.ffprobe.is_some(),
            ffmpeg_path: paths.ffmpeg.map(|p| p.display().to_string()),
            ffprobe_path: paths.ffprobe.map(|p| p.display().to_string()),
        })
    }

    pub async fn ffmpeg_available(&self, pool: &SqlitePool) -> Result<bool, AppError> {
        Ok(self.tool_paths(pool).await?.ffmpeg.is_some())
    }
}

impl MediaEngine {
    /// Run FFprobe via loopback input and return bounded raw JSON stdout.
    pub async fn probe_raw(&self, pool: &SqlitePool, reader: Arc<MediaSource>) -> Option<Vec<u8>> {
        let paths = self.tool_paths(pool).await.ok()?;
        let ffprobe = paths.ffprobe?;
        let _permit = self.job_limit.acquire().await?;
        let input = LoopbackInput::start(Arc::clone(&reader)).await.ok()?;
        let mut cmd = Command::new(ffprobe);
        cmd.arg("-v")
            .arg("error")
            .arg("-print_format")
            .arg("json")
            .arg("-show_format")
            .arg("-show_streams")
            .arg("-i")
            .arg(input.url());
        run_capture(cmd, Duration::from_secs(30), 4 * 1024 * 1024)
            .await
            .ok()
    }

    /// Generate a poster JPEG from the first suitable frame. Returns None if
    /// FFmpeg is unavailable or fails.
    pub async fn generate_poster(
        &self,
        pool: &SqlitePool,
        reader: Arc<MediaSource>,
        media_kind: &str,
    ) -> Option<Vec<u8>> {
        let paths = self.tool_paths(pool).await.ok()?;
        let ffmpeg = paths.ffmpeg?;
        let _permit = self.job_limit.acquire().await?;
        let input = LoopbackInput::start(Arc::clone(&reader)).await.ok()?;
        let mut cmd = Command::new(ffmpeg);
        cmd.arg("-v")
            .arg("error")
            .arg("-nostdin")
            .arg("-hide_banner");
        if media_kind == "video" {
            cmd.arg("-ss").arg("1");
        }
        cmd.arg("-i")
            .arg(input.url())
            .arg("-frames:v")
            .arg("1")
            .arg("-vf")
            .arg("scale=w='min(640,iw)':h=-2")
            .arg("-f")
            .arg("image2")
            .arg("-vcodec")
            .arg("mjpeg")
            .arg("-q:v")
            .arg("5")
            .arg("pipe:1");
        match run_capture(cmd, Duration::from_secs(30), 8 * 1024 * 1024).await {
            Ok(bytes) if bytes.len() > 2 && bytes[0] == 0xFF && bytes[1] == 0xD8 => Some(bytes),
            Ok(_) => None,
            Err(_) => None,
        }
    }

    /// Generate a single preview frame at `t` seconds (bounded, not persisted).
    pub async fn generate_preview(
        &self,
        pool: &SqlitePool,
        reader: Arc<MediaSource>,
        t_secs: f64,
    ) -> Option<Vec<u8>> {
        let paths = self.tool_paths(pool).await.ok()?;
        let ffmpeg = paths.ffmpeg?;
        let _permit = self.job_limit.acquire().await?;
        let input = LoopbackInput::start(Arc::clone(&reader)).await.ok()?;
        let t = if t_secs.is_finite() && t_secs >= 0.0 {
            t_secs
        } else {
            0.0
        };
        let mut cmd = Command::new(ffmpeg);
        cmd.arg("-v")
            .arg("error")
            .arg("-nostdin")
            .arg("-hide_banner")
            .arg("-ss")
            .arg(format!("{t:.3}"))
            .arg("-i")
            .arg(input.url())
            .arg("-frames:v")
            .arg("1")
            .arg("-vf")
            .arg("scale=w='min(320,iw)':h=-2")
            .arg("-f")
            .arg("image2")
            .arg("-vcodec")
            .arg("mjpeg")
            .arg("-q:v")
            .arg("7")
            .arg("pipe:1");
        match run_capture(cmd, Duration::from_secs(25), 4 * 1024 * 1024).await {
            Ok(bytes) if bytes.len() > 2 && bytes[0] == 0xFF && bytes[1] == 0xD8 => Some(bytes),
            _ => None,
        }
    }

    /// Extract embedded text subtitle stream `stream_index` as WebVTT bytes.
    pub async fn extract_subtitle(
        &self,
        pool: &SqlitePool,
        reader: Arc<MediaSource>,
        stream_index: u32,
    ) -> Option<Vec<u8>> {
        let paths = self.tool_paths(pool).await.ok()?;
        let ffmpeg = paths.ffmpeg?;
        let _permit = self.job_limit.acquire().await?;
        let input = LoopbackInput::start(Arc::clone(&reader)).await.ok()?;
        let mut cmd = Command::new(ffmpeg);
        cmd.arg("-v")
            .arg("error")
            .arg("-nostdin")
            .arg("-hide_banner")
            .arg("-i")
            .arg(input.url())
            .arg("-map")
            .arg(format!("0:{stream_index}"))
            .arg("-f")
            .arg("webvtt")
            .arg("pipe:1");
        run_capture(cmd, Duration::from_secs(60), 16 * 1024 * 1024)
            .await
            .ok()
    }

    /// Start an optional on-demand transcode stream (fragmented MP4 over
    /// stdout). The caller must stream `stdout` and then reap `child`.
    pub async fn start_transcode(
        &self,
        pool: &SqlitePool,
        reader: Arc<MediaSource>,
        opts: TranscodeOptions,
    ) -> Result<TranscodeHandle, AppError> {
        let paths = self.tool_paths(pool).await?;
        let ffmpeg = paths.ffmpeg.ok_or_else(|| {
            AppError::Conflict(
                "FFmpeg is not available on this server; transcoding is disabled.".into(),
            )
        })?;
        let permit = self
            .job_limit
            .acquire()
            .await
            .ok_or_else(|| AppError::internal("transcode limiter closed", "permit error"))?;
        let input = LoopbackInput::start(Arc::clone(&reader)).await?;
        let start = if opts.start_secs.is_finite() && opts.start_secs > 0.0 {
            opts.start_secs.min(86400.0)
        } else {
            0.0
        };
        let preset = sanitize_preset(&opts.preset);
        let crf = opts.crf.min(51);
        let threads = opts.threads.clamp(1, 16);
        let max_height = opts.max_height.clamp(144, 2160);
        let audio_map = match opts.audio_stream_index {
            Some(idx) => format!("0:{idx}"),
            None => "0:a:0".to_string(),
        };
        let mut cmd = Command::new(ffmpeg);
        cmd.arg("-v")
            .arg("error")
            .arg("-nostdin")
            .arg("-hide_banner");
        if start > 0.0 {
            cmd.arg("-ss").arg(format!("{start:.3}"));
        }
        cmd.arg("-i")
            .arg(input.url())
            .arg("-map")
            .arg("0:v:0?")
            .arg("-map")
            .arg(format!("{audio_map}?"))
            .arg("-sn")
            .arg("-dn")
            .arg("-c:v")
            .arg("libx264")
            .arg("-preset")
            .arg(preset)
            .arg("-crf")
            .arg(crf.to_string())
            .arg("-threads")
            .arg(threads.to_string())
            .arg("-pix_fmt")
            .arg("yuv420p")
            .arg("-vf")
            .arg(format!("scale=-2:'min({max_height},ih)'"))
            .arg("-c:a")
            .arg("aac")
            .arg("-b:a")
            .arg("128k")
            .arg("-ac")
            .arg("2")
            .arg("-movflags")
            .arg("frag_keyframe+empty_moov+default_base_moof")
            .arg("-f")
            .arg("mp4")
            .arg("pipe:1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| AppError::internal("spawn ffmpeg transcode", e))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::internal("ffmpeg stdout pipe", "missing stdout"))?;
        Ok(TranscodeHandle {
            child,
            stdout: Some(stdout),
            input,
            permit,
        })
    }
}

fn sanitize_preset(preset: &str) -> &'static str {
    match preset {
        "ultrafast" => "ultrafast",
        "superfast" => "superfast",
        "veryfast" => "veryfast",
        "faster" => "faster",
        "fast" => "fast",
        "medium" => "medium",
        "slow" => "slow",
        _ => "veryfast",
    }
}

fn resolve_executable(spec: &str) -> Option<PathBuf> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let candidate = Path::new(spec);
    if spec.contains('/') {
        return is_executable(candidate).then(|| candidate.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(spec);
        if is_executable(&full) {
            return Some(full);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

/// Run a short-lived media command with bounded stdout capture, no stdin,
/// discarded stderr, and a hard timeout. On timeout or limit violation the child
/// is killed via kill_on_drop.
async fn run_capture(
    mut cmd: Command,
    timeout: Duration,
    max_stdout: usize,
) -> Result<Vec<u8>, AppError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::internal("spawn media process", e))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::internal("media process stdout", "missing pipe"))?;
    let work = async move {
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = stdout
                .read(&mut buf)
                .await
                .map_err(|e| AppError::internal("read media process output", e))?;
            if n == 0 {
                break;
            }
            if out.len() + n > max_stdout {
                return Err(AppError::internal(
                    "media process output limit",
                    "output exceeded bound",
                ));
            }
            out.extend_from_slice(&buf[..n]);
        }
        let status = child
            .wait()
            .await
            .map_err(|e| AppError::internal("wait media process", e))?;
        if !status.success() {
            tracing::debug!(code = status.code(), "media process exited unsuccessfully");
            return Err(AppError::BadRequest("Media processing failed.".into()));
        }
        Ok(out)
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(res) => res,
        Err(_) => Err(AppError::internal("media process timeout", "timed out")),
    }
}

struct LoopbackState {
    token: String,
    reader: Arc<MediaSource>,
}

/// Job-scoped plaintext loopback HTTP server. Bound only to 127.0.0.1 on an
/// ephemeral port; unguessable token path; no plaintext is ever written to disk.
pub struct LoopbackInput {
    url: String,
    shutdown: Option<oneshot::Sender<()>>,
    join: JoinHandle<()>,
}

impl LoopbackInput {
    pub async fn start(reader: Arc<MediaSource>) -> Result<Self, AppError> {
        let token = random_hex(32)?;
        let state = Arc::new(LoopbackState {
            token: token.clone(),
            reader,
        });
        let app = Router::new()
            .route("/{token}", get(loopback_get).head(loopback_head))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| AppError::internal("bind loopback media input", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| AppError::internal("loopback media input address", e))?;
        let (tx, rx) = oneshot::channel::<()>();
        let join = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async move {
                let _ = rx.await;
            });
            if let Err(e) = server.await {
                tracing::debug!(error = %e, "loopback media input stopped");
            }
        });
        let url = format!("http://127.0.0.1:{}/{token}", addr.port());
        Ok(Self {
            url,
            shutdown: Some(tx),
            join,
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

impl Drop for LoopbackInput {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.join.abort();
    }
}

fn loopback_authorized(state: &LoopbackState, token: &str) -> bool {
    constant_time_eq(token.as_bytes(), state.token.as_bytes())
}

async fn loopback_get(
    State(state): State<Arc<LoopbackState>>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if !loopback_authorized(&state, &token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let total = state.reader.plaintext_len();
    let range_header = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status, start, len, content_range) = match range_header {
        Some(raw) => match parse_range_header(raw, total) {
            Ok(r) => (
                StatusCode::PARTIAL_CONTENT,
                r.start,
                r.len(),
                Some(r.content_range_header(total)),
            ),
            Err(_) => {
                let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
                    resp.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                return resp;
            }
        },
        None => (StatusCode::OK, 0, total, None),
    };
    let stream = source_range_stream(Arc::clone(&state.reader), start, len);
    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(cr) = content_range {
        resp = resp.header(header::CONTENT_RANGE, cr);
    }
    match resp.body(Body::from_stream(stream)) {
        Ok(response) => response,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn loopback_head(
    State(state): State<Arc<LoopbackState>>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    if !loopback_authorized(&state, &token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let total = state.reader.plaintext_len();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, total.to_string())
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
