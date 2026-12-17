//! amo-vault server entrypoint.

use std::sync::Arc;

use amo_vault::api::build_app;
use amo_vault::api::uploads::{cleanup_expired_uploads, recover_finalizing_uploads};
use amo_vault::auth::purge_stale_sessions;
use amo_vault::config::AppConfig;
use amo_vault::crypto;
use amo_vault::state::{build_state, setting_string};
use tracing_subscriber::EnvFilter;

fn print_help() {
    println!(
        "amo-vault {}\n\n\
Self-hosted encrypted media vault and streaming server.\n\n\
Usage:\n  \
amo-vault                     Start the server (reads configuration from the environment)\n  \
amo-vault --init [options]    Create the vault and add media libraries, then exit\n  \
amo-vault --version           Print the version\n\n\
--init options:\n  \
--password <value>            Use this password instead of generating one\n  \
--library <path>              Add a media library (repeatable)\n  \
--if-needed                   Succeed without changes if the vault already exists\n\n\
Environment:\n  \
AMO_VAULT_DATA_DIR      Application data directory (default: ./data)\n  \
AMO_VAULT_STORAGE_DIR   Initial encrypted storage directory (default: <data>/storage)\n  \
AMO_VAULT_WEB_DIR       Built frontend directory (optional)\n  \
AMO_VAULT_BIND          Default listen address (default: 127.0.0.1:8090)\n  \
AMO_VAULT_COOKIE_SECURE Set to 1/true to mark cookies Secure (use behind HTTPS)\n  \
AMO_VAULT_FFMPEG        Optional ffmpeg executable path\n  \
AMO_VAULT_FFPROBE       Optional ffprobe executable path\n  \
AMO_VAULT_MOUNTS_DIR    Root for virtual disk mount points (default: /srv/amo-vault/disks)\n  \
AMO_VAULT_DISKS_DIR     Default folder for virtual disk images (default: /srv/amo-vault/images)\n  \
AMO_VAULT_DISK_HELPER_SOCKET  Privileged disk helper socket (default: /run/amo-vault/disk-helper.sock)\n  \
RUST_LOG                Tracing filter (default: amo_vault=info,tower_http=warn)\n",
        env!("CARGO_PKG_VERSION")
    );
}

struct InitArgs {
    password: Option<String>,
    libraries: Vec<String>,
    /// When set, an already-initialized vault is not an error: provisioning is
    /// skipped and the command reports `ALREADY_INITIALIZED=1`. This is what
    /// makes a re-run of the one-line installer safe without deleting data.
    if_needed: bool,
}

/// Parse `--init` arguments.
fn parse_init_args(args: &[String]) -> Result<InitArgs, String> {
    let mut password = None;
    let mut libraries = Vec::new();
    let mut if_needed = false;
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--if-needed" => {
                if_needed = true;
            }
            "--password" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--password needs a value".to_string())?;
                password = Some(value.clone());
            }
            "--library" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--library needs a path".to_string())?;
                libraries.push(value.clone());
            }
            other => {
                // Accept `--password=value` / `--library=path` too.
                if let Some(value) = other.strip_prefix("--password=") {
                    password = Some(value.to_string());
                } else if let Some(value) = other.strip_prefix("--library=") {
                    libraries.push(value.to_string());
                } else {
                    return Err(format!("unknown option for --init: {other}"));
                }
            }
        }
    }
    Ok(InitArgs {
        password,
        libraries,
        if_needed,
    })
}

/// `amo-vault --init`: create the vault and libraries without the web UI.
async fn run_init(args: &[String]) -> i32 {
    let parsed = match parse_init_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("amo-vault: {message}");
            eprintln!("Run `amo-vault --help` for usage.");
            return 2;
        }
    };
    let InitArgs {
        password,
        libraries,
        if_needed,
    } = parsed;
    let config = AppConfig::from_env();
    if let Err(e) = crypto::ensure_init() {
        eprintln!("amo-vault: failed to initialize libsodium: {e}");
        return 1;
    }
    let state = match build_state(config).await {
        Ok(state) => state,
        Err(e) => {
            eprintln!("amo-vault: startup failed: {e}");
            return 1;
        }
    };
    if if_needed
        && amo_vault::vault::is_initialized(&state.pool)
            .await
            .unwrap_or(false)
    {
        println!("ALREADY_INITIALIZED=1");
        return 0;
    }
    match amo_vault::provision::provision(&state, password, &libraries).await {
        Ok(result) => {
            // Machine-readable on stdout so the installer can parse it, human
            // readable for anyone running it by hand.
            println!("PASSWORD={}", result.password);
            println!("RECOVERY_KEY={}", result.recovery_key);
            for library in &result.libraries {
                println!(
                    "LIBRARY={}\t{}\t{}\t{}\t{}",
                    library.name, library.path, library.files, library.folders, library.bytes
                );
            }
            0
        }
        Err(e) => {
            eprintln!("amo-vault: {e}");
            1
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// Minimal periodic maintenance: recover/finish interrupted uploads, remove
/// expired upload staging and stale session rows. Runs infrequently to keep
/// idle CPU and disk activity near zero on Raspberry Pi class hardware.
async fn maintenance_loop(state: Arc<amo_vault::state::AppState>) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First tick completes immediately; initial startup already performs
    // recovery explicitly below, so consume it first.
    interval.tick().await;
    loop {
        interval.tick().await;
        match recover_finalizing_uploads(&state).await {
            Ok(()) => {}
            Err(e) => tracing::warn!(error = %e, "upload recovery maintenance failed"),
        }
        match cleanup_expired_uploads(&state).await {
            Ok((sessions, staging)) if sessions > 0 || staging > 0 => {
                tracing::info!(sessions, staging, "expired uploads cleaned up");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "upload cleanup maintenance failed"),
        }
        match purge_stale_sessions(&state.pool).await {
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "session purge maintenance failed"),
        }
        if state.vault.is_unlocked() {
            amo_vault::inplace::spawn_recovery(&state);
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("amo-vault {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if let Some(position) = args.iter().position(|a| a == "--init") {
        let rest: Vec<String> = args[position + 1..].to_vec();
        std::process::exit(run_init(&rest).await);
    }

    let config = AppConfig::from_env();
    let filter =
        EnvFilter::try_new(&config.log_env).unwrap_or_else(|_| EnvFilter::new("amo_vault=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    if let Err(e) = crypto::ensure_init() {
        eprintln!("failed to initialize libsodium: {e}");
        std::process::exit(1);
    }

    let state = match build_state(config).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "failed to initialize application state");
            eprintln!("amo-vault: startup failed: {e}");
            std::process::exit(1);
        }
    };

    // Finish any upload that committed metadata but crashed before moving its
    // encrypted staging file into blobs/.
    if let Err(e) = recover_finalizing_uploads(&state).await {
        tracing::warn!(error = %e, "startup upload recovery failed");
    }
    if let Err(e) = cleanup_expired_uploads(&state).await {
        tracing::warn!(error = %e, "startup expired upload cleanup failed");
    }
    if let Err(e) = purge_stale_sessions(&state.pool).await {
        tracing::debug!(error = %e, "startup session purge failed");
    }

    // Restore virtual disks that were mounted before the restart. Each disk is
    // handled independently; a failure is recorded on the row, never fatal.
    amo_vault::virtual_disks::startup_recover(&state).await;

    let bind_address = setting_string(
        &state.pool,
        "bind_address",
        state.config.bind_default.clone(),
    )
    .await;
    let listener = match tokio::net::TcpListener::bind(&bind_address).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(address = %bind_address, error = %e, "failed to bind listen address");
            eprintln!("amo-vault: cannot listen on {bind_address}: {e}");
            std::process::exit(1);
        }
    };
    let local_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| bind_address.clone());

    let app = build_app(Arc::clone(&state));
    let maintenance = tokio::spawn(maintenance_loop(Arc::clone(&state)));

    tracing::info!(
        address = %local_addr,
        data_dir = %state.config.data_dir.display(),
        storage_root = %state.storage.root().display(),
        frontend = state.config.web_dir.is_some(),
        "amo-vault listening"
    );

    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    maintenance.abort();
    // Flush and unmount virtual disks before the process exits. This runs after
    // the HTTP server stopped accepting requests, so no new upload/stream can
    // start; the operation counters decide whether a lazy unmount is safe.
    amo_vault::virtual_disks::shutdown_unmount_all(&state).await;
    state.vault.lock();
    if let Err(e) = result {
        tracing::error!(error = %e, "server error");
        eprintln!("amo-vault: server error: {e}");
        std::process::exit(1);
    }
}
