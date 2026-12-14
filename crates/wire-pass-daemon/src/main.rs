use clap::Parser;
use rand::RngCore;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;
use wire_pass_daemon::hardening::apply_process_hardening;
use wire_pass_daemon::hitl::{HitlApprover, NativeOsHitlApprover, StaticHitlApprover};
use wire_pass_daemon::server::{build_router, AppState};
use wire_pass_daemon::state::{DaemonConfig, DaemonCore};

#[derive(Debug, Parser)]
#[command(name = "wire-passd", about = "wire-pass local security daemon")]
struct Args {
    #[arg(long)]
    vault: PathBuf,
    #[arg(long, default_value = "127.0.0.1:47891")]
    bind: SocketAddr,
    #[arg(long)]
    token_file: Option<PathBuf>,
    #[arg(long, default_value_t = 900)]
    warm_ttl_secs: u64,
    #[arg(long, default_value = "native")]
    hitl: String,
    #[arg(long, default_value_t = false)]
    harden: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    if args.harden {
        let _ = apply_process_hardening();
    }

    let approver: Arc<dyn HitlApprover> = match args.hitl.as_str() {
        "auto-approve" => Arc::new(StaticHitlApprover::always_approve()),
        "auto-deny" => Arc::new(StaticHitlApprover::always_deny()),
        _ => Arc::new(NativeOsHitlApprover),
    };

    let config = DaemonConfig {
        warm_ttl_secs: args.warm_ttl_secs,
        ..DaemonConfig::default()
    };
    let core = DaemonCore::new(args.vault, config, approver)?;

    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);
    let bearer_token = hex::encode(token_bytes);

    let token_path = args.token_file.unwrap_or_else(|| {
        dirs::runtime_dir()
            .or_else(dirs::data_local_dir)
            .unwrap_or_else(std::env::temp_dir)
            .join("wire-pass")
            .join("daemon.token")
    });
    if let Some(parent) = token_path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_restricted_file(&token_path, &bearer_token)?;

    let app_state = AppState {
        daemon: Arc::new(Mutex::new(core)),
        bearer_token: Arc::new(bearer_token),
    };
    let router = build_router(app_state);
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    tracing::info!(addr = %listener.local_addr()?, token_file = %token_path.display(), "wire-passd listening");
    axum::serve(listener, router).await?;
    Ok(())
}

fn write_restricted_file(path: &PathBuf, content: &str) -> Result<(), std::io::Error> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
