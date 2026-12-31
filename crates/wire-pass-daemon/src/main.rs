use clap::Parser;
use rand::RngCore;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use wire_pass_core::memory::ZeroingSystemAlloc;
use wire_pass_daemon::hardening::apply_process_hardening;
use wire_pass_daemon::hitl::{HitlApprover, NativeOsHitlApprover, StaticHitlApprover};
use wire_pass_daemon::server::{build_router, AppState};
use wire_pass_daemon::state::{DaemonConfig, DaemonCore};

#[global_allocator]
static ALLOC: ZeroingSystemAlloc = ZeroingSystemAlloc;

#[derive(Debug, Parser)]
#[command(name = "wire-passd", about = "WirePass local KDBX security daemon")]
struct Args {
    #[arg(long)]
    db: PathBuf,
    #[arg(long)]
    keyfile: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1:47891")]
    bind: SocketAddr,
    #[arg(long)]
    token_file: Option<PathBuf>,
    #[arg(long)]
    admin_token_file: Option<PathBuf>,
    #[arg(long)]
    ssh_agent_socket: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    sync_system_ssh_agent: bool,
    #[arg(long, default_value_t = false)]
    keep_ssh_on_lock: bool,
    #[arg(long)]
    system_ssh_agent_socket: Option<PathBuf>,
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
        sync_system_ssh_agent: args.sync_system_ssh_agent,
        clear_ssh_agent_on_lock: !args.keep_ssh_on_lock,
        system_ssh_agent_socket: args.system_ssh_agent_socket,
        own_ssh_agent_socket: args.ssh_agent_socket.clone(),
        ..DaemonConfig::default()
    };
    let core = DaemonCore::new(args.db, args.keyfile, config, approver)?;
    let daemon_arc = Arc::new(Mutex::new(core));

    let sweep_daemon = Arc::clone(&daemon_arc);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            let mut guard = sweep_daemon.lock().await;
            guard.check_idle_timeout();
            guard.check_scheduled_backup();
        }
    });

    #[cfg(unix)]
    if let Some(ssh_sock) = args.ssh_agent_socket {
        let ssh_daemon = Arc::clone(&daemon_arc);
        spawn_unix_ssh_agent(ssh_sock, ssh_daemon)?;
    }

    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);
    let client_token = hex::encode(token_bytes);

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
    write_restricted_file(&token_path, &client_token)?;

    let use_queue = args.hitl == "queue";
    let app_state = if let Some(admin_path) = args.admin_token_file {
        let mut admin_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut admin_bytes);
        let admin_token = hex::encode(admin_bytes);
        if let Some(parent) = admin_path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_restricted_file(&admin_path, &admin_token)?;
        AppState::new_with_roles(
            Arc::clone(&daemon_arc),
            Arc::new(admin_token),
            Arc::new(client_token),
        )
        .with_async_approval_queue(use_queue)
    } else {
        AppState::new(Arc::clone(&daemon_arc), Arc::new(client_token))
            .with_async_approval_queue(use_queue)
    };
    let router = build_router(app_state);
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    tracing::info!(
        addr = %listener.local_addr()?,
        token_file = %token_path.display(),
        "wire-passd listening"
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    daemon_arc
        .lock()
        .await
        .lock_with_options("daemon_exit", Some(true));
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(unix)]
fn spawn_unix_ssh_agent(
    socket_path: PathBuf,
    daemon: Arc<Mutex<DaemonCore>>,
) -> Result<(), std::io::Error> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let listener = tokio::net::UnixListener::bind(&socket_path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
    }
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let d_ref = Arc::clone(&daemon);
            tokio::spawn(async move {
                let mut len_buf = [0u8; 4];
                while stream.read_exact(&mut len_buf).await.is_ok() {
                    let msg_len = u32::from_be_bytes(len_buf) as usize;
                    if msg_len == 0 || msg_len > 262_144 {
                        break;
                    }
                    let mut body = vec![0u8; msg_len];
                    if stream.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let reply = {
                        let mut d = d_ref.lock().await;
                        wire_pass_daemon::ssh_agent::handle_ssh_agent_message(&mut d, &body)
                            .unwrap_or_else(|_| {
                                vec![wire_pass_daemon::ssh_agent::SSH_AGENT_FAILURE]
                            })
                    };
                    let reply_len = (reply.len() as u32).to_be_bytes();
                    if stream.write_all(&reply_len).await.is_err()
                        || stream.write_all(&reply).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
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
