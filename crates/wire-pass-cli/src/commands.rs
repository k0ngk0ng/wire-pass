use crate::nmh::run_nmh_loop;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use wire_pass_bio::platform::discover_all_biometric_devices;
use wire_pass_core::kdbx::save_kdbx4_atomic;
use wire_pass_core::kdbx_model::{AiEntryPolicy, CompositeKey, KdbxDatabase, KdbxKdfParams};
use wire_pass_core::keyfile::{parse_keyfile_bytes, write_keyfile_v2};
use wire_pass_core::passgen::{generate_passphrase, generate_password, PasswordOptions};
use zeroize::Zeroizing;

pub const BUILTIN_SKILL_MD: &str = include_str!("../../../skills/wirepass/SKILL.md");

#[derive(Debug, Parser)]
#[command(
    name = "wirepass",
    version,
    about = "WirePass CLI for KeePass (.kdbx) vaults and zero-plaintext AI secret injection"
)]
pub struct Cli {
    #[arg(long)]
    pub daemon: Option<String>,
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Init {
        db: PathBuf,
        #[arg(long, default_value = "WirePass")]
        name: String,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long, default_value = "WIREPASS_MASTER_PASSWORD")]
        password_env: String,
        #[arg(long, default_value_t = false)]
        fast_kdf: bool,
    },
    Status,
    Unlock {
        #[arg(long)]
        slot_id: Option<String>,
        #[arg(long)]
        hardware_secret_hex: Option<String>,
        #[arg(long)]
        password_env: Option<String>,
        #[arg(short = 'p', long, default_value_t = false)]
        password_prompt: bool,
        #[arg(long, default_value_t = false)]
        desktop: bool,
        #[arg(long, default_value_t = 120)]
        timeout: u64,
        #[arg(long)]
        keyfile: Option<PathBuf>,
    },
    Lock {
        #[arg(long, default_value_t = false)]
        keep_ssh: bool,
    },
    Ssh {
        #[command(subcommand)]
        action: SshCommand,
    },
    List {
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long, default_value_t = false)]
        ai_only: bool,
    },
    Add {
        #[arg(long, default_value = "日常网站")]
        group: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password_env: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        totp_env: Option<String>,
        #[arg(long)]
        ssh_key_env: Option<String>,
        #[arg(long, default_value_t = false)]
        ai_run: bool,
        #[arg(long, default_value_t = false)]
        ai_proxy: bool,
        #[arg(long = "allowed-host")]
        allowed_hosts: Vec<String>,
        #[arg(long)]
        inject_header: Option<String>,
    },
    Run {
        #[arg(long, default_value = "cli")]
        caller: String,
        #[arg(long)]
        lease: Option<String>,
        #[arg(long = "env")]
        env_bindings: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Proxy {
        #[arg(long, default_value = "cli")]
        caller: String,
        #[arg(long)]
        lease: Option<String>,
        #[arg(long)]
        entry: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long)]
        url: String,
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        body: Option<String>,
    },
    Totp {
        #[arg(long, default_value = "cli")]
        caller: String,
        #[arg(long)]
        lease: Option<String>,
        entry: String,
    },
    Merge,
    Sync,
    Backup,
    Attachment {
        #[command(subcommand)]
        action: AttachmentCommand,
    },
    History {
        #[command(subcommand)]
        action: HistoryCommand,
    },
    Genpass {
        #[arg(long, default_value_t = 24)]
        length: usize,
        #[arg(long, default_value_t = false)]
        no_symbols: bool,
        #[arg(long, default_value_t = false)]
        passphrase: bool,
        #[arg(long, default_value_t = 6)]
        words: usize,
        #[arg(long, default_value = "-")]
        separator: String,
    },
    Bio {
        #[command(subcommand)]
        action: BioCommand,
    },
    Skill,
    Nmh {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        _browser_args: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum BioCommand {
    List,
    Biokey {
        #[command(subcommand)]
        action: BiokeyCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum BiokeyCommand {
    Probe {
        port: String,
        #[arg(long, default_value_t = 57600)]
        baud: u32,
    },
    Led {
        port: String,
        #[arg(long, default_value_t = 57600)]
        baud: u32,
        #[arg(long, default_value = "breathing")]
        mode: String,
        #[arg(long, default_value = "cyan")]
        color: String,
        #[arg(long, default_value_t = 128)]
        speed: u8,
        #[arg(long, default_value_t = 2)]
        count: u8,
    },
    Enroll {
        port: String,
        #[arg(long, default_value_t = 57600)]
        baud: u32,
        #[arg(long)]
        slot: Option<u8>,
    },
    Delete {
        port: String,
        #[arg(long, default_value_t = 57600)]
        baud: u32,
        #[arg(long)]
        slot: u16,
    },
    Bind {
        #[arg(long)]
        port: Option<String>,
        #[arg(long, default_value_t = 57600)]
        baud: u32,
        #[arg(long, default_value = "BioKey")]
        label: String,
        #[arg(long)]
        serial: Option<String>,
        #[arg(long, default_value = "auto")]
        mode: String,
    },
    Unlock {
        slot_id: String,
        #[arg(long)]
        port: Option<String>,
        #[arg(long)]
        baud: Option<u32>,
        #[arg(long)]
        serial: Option<String>,
        #[arg(long, default_value = "auto")]
        mode: String,
        #[arg(long, default_value_t = false)]
        read_only: bool,
    },
    Listen {
        #[arg(long)]
        serial: Option<String>,
        #[arg(long, default_value_t = false)]
        once: bool,
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum SshCommand {
    Clear,
    List,
    Load { entry_id: String },
    Unload { entry_id: String },
}

#[derive(Debug, Subcommand)]
pub enum AttachmentCommand {
    List {
        entry_id: String,
    },
    Add {
        entry_id: String,
        file: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    Save {
        entry_id: String,
        name: String,
        #[arg(long)]
        out: PathBuf,
    },
    Remove {
        entry_id: String,
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum HistoryCommand {
    List { entry_id: String },
    Restore { entry_id: String, index: usize },
}

fn default_token_path() -> PathBuf {
    dirs::runtime_dir()
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(std::env::temp_dir)
        .join("wire-pass")
        .join("daemon.token")
}

fn read_token(token_file: Option<&PathBuf>) -> Result<String, String> {
    let path = token_file
        .cloned()
        .or_else(|| std::env::var("WIREPASS_TOKEN_FILE").ok().map(PathBuf::from))
        .unwrap_or_else(default_token_path);
    fs::read_to_string(&path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("failed to read daemon token at {}: {e}", path.display()))
}

fn default_daemon_url_path() -> PathBuf {
    dirs::runtime_dir()
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(std::env::temp_dir)
        .join("wire-pass")
        .join("daemon.url")
}

fn resolve_daemon_url(arg: Option<&str>) -> String {
    arg.map(str::to_string)
        .or_else(|| std::env::var("WIREPASS_DAEMON").ok())
        .or_else(|| {
            fs::read_to_string(default_daemon_url_path())
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "http://127.0.0.1:47891".to_string())
}

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| e.to_string())
}

async fn daemon_get(daemon: &str, token: &str, path: &str) -> Result<Value, String> {
    let client = http_client()?;
    let url = format!("{}{}", daemon.trim_end_matches('/'), path);
    let resp = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let val: Value = resp.json().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("daemon error")
            .to_string());
    }
    Ok(val)
}

async fn daemon_post(daemon: &str, token: &str, path: &str, body: Value) -> Result<Value, String> {
    daemon_post_with_timeout(
        daemon,
        token,
        path,
        body,
        std::time::Duration::from_secs(120),
    )
    .await
}

async fn daemon_post_with_timeout(
    daemon: &str,
    token: &str,
    path: &str,
    body: Value,
    timeout: std::time::Duration,
) -> Result<Value, String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
        .map_err(|e| e.to_string())?;
    let url = format!("{}{}", daemon.trim_end_matches('/'), path);
    let resp = client
        .post(url)
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    if status.as_u16() == 204 {
        return Ok(json!({ "ok": true }));
    }
    let val: Value = resp.json().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("daemon error")
            .to_string());
    }
    Ok(val)
}

async fn daemon_delete(daemon: &str, token: &str, path: &str) -> Result<Value, String> {
    let client = http_client()?;
    let url = format!("{}{}", daemon.trim_end_matches('/'), path);
    let resp = client
        .delete(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    if status.as_u16() == 204 {
        return Ok(json!({ "ok": true }));
    }
    let val: Value = resp.json().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("daemon error")
            .to_string());
    }
    Ok(val)
}

fn parse_kv_pairs(items: &[String], sep: char) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some((k, v)) = item.split_once(sep) else {
            return Err(format!("expected KEY{sep}VALUE format, got: {item}"));
        };
        out.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(out)
}

pub fn is_biokey_quick_slot(slot_id: &str, provider: Option<&str>) -> bool {
    provider == Some("biokey")
        || slot_id.starts_with("biokey:")
        || slot_id.starts_with("biokey-hid:")
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnlockOptions {
    pub slot_id: Option<String>,
    pub password_env: Option<String>,
    pub password_prompt: bool,
    pub desktop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockStrategy {
    AlreadyUnlocked,
    PasswordEnv(String),
    InteractivePrompt,
    DesktopRequest,
    QuickSlot {
        slot_id: String,
        provider: Option<String>,
    },
}

pub fn determine_unlock_strategy(
    status: &Value,
    opts: &UnlockOptions,
    stdin_is_tty: bool,
) -> Result<UnlockStrategy, String> {
    if let Some(var) = &opts.password_env {
        return Ok(UnlockStrategy::PasswordEnv(var.clone()));
    }
    if opts.password_prompt {
        if !stdin_is_tty {
            return Err("--password-prompt requires an interactive terminal".to_string());
        }
        return Ok(UnlockStrategy::InteractivePrompt);
    }
    let locked = status
        .get("locked")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if opts.desktop {
        if !locked {
            return Ok(UnlockStrategy::AlreadyUnlocked);
        }
        return Ok(UnlockStrategy::DesktopRequest);
    }
    if let Some(id) = &opts.slot_id {
        return Ok(UnlockStrategy::QuickSlot {
            slot_id: id.clone(),
            provider: None,
        });
    }
    if !locked {
        return Ok(UnlockStrategy::AlreadyUnlocked);
    }
    if let Some(first) = status
        .get("quick_unlock_slots")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    {
        let id = first
            .get("slot_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing quick unlock slot_id".to_string())?
            .to_string();
        let provider = first
            .get("provider")
            .and_then(Value::as_str)
            .map(str::to_string);
        return Ok(UnlockStrategy::QuickSlot {
            slot_id: id,
            provider,
        });
    }
    if stdin_is_tty {
        Ok(UnlockStrategy::InteractivePrompt)
    } else {
        Ok(UnlockStrategy::DesktopRequest)
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn read_master_password_prompt() -> Result<Zeroizing<String>, String> {
    use std::mem::MaybeUninit;

    struct TermiosGuard {
        fd: libc::c_int,
        orig: libc::termios,
    }

    impl Drop for TermiosGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }

    let mut stderr = io::stderr();
    stderr
        .write_all(b"Master password: ")
        .and_then(|()| stderr.flush())
        .map_err(|e| e.to_string())?;

    let fd = libc::STDIN_FILENO;
    let mut orig = MaybeUninit::<libc::termios>::uninit();
    let _guard = if unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) } == 0 {
        let orig = unsafe { orig.assume_init() };
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } == 0 {
            Some(TermiosGuard { fd, orig })
        } else {
            None
        }
    } else {
        None
    };

    let mut line = Zeroizing::new(String::new());
    let mut stdin = io::stdin().lock();
    stdin.read_line(&mut line).map_err(|e| e.to_string())?;
    drop(_guard);
    let _ = stderr.write_all(b"\n");
    let _ = stderr.flush();
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err("master password is empty".to_string());
    }
    Ok(line)
}

#[cfg(not(unix))]
fn read_master_password_prompt() -> Result<Zeroizing<String>, String> {
    let mut stderr = io::stderr();
    stderr
        .write_all(b"Master password: ")
        .and_then(|()| stderr.flush())
        .map_err(|e| e.to_string())?;
    let mut line = Zeroizing::new(String::new());
    let mut stdin = io::stdin().lock();
    stdin.read_line(&mut line).map_err(|e| e.to_string())?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err("master password is empty".to_string());
    }
    Ok(line)
}

pub fn parse_cli() -> Cli {
    Cli::parse()
}

pub async fn run_cli(cli: Cli) -> Result<(), String> {
    let daemon_url = resolve_daemon_url(cli.daemon.as_deref());
    match cli.command {
        Commands::Init {
            db,
            name,
            keyfile,
            password_env,
            fast_kdf,
        } => {
            let pw = std::env::var(&password_env)
                .map_err(|_| format!("master password env var '{password_env}' is not set"))?;
            let kf_bytes = match &keyfile {
                Some(kf_path) => {
                    let xml = if kf_path.exists() {
                        fs::read_to_string(kf_path).map_err(|e| e.to_string())?
                    } else {
                        write_keyfile_v2(kf_path).map_err(|e| e.to_string())?
                    };
                    Some(parse_keyfile_bytes(xml.as_bytes()).map_err(|e| e.to_string())?)
                }
                None => None,
            };
            let composite = CompositeKey::from_credentials(Some(&pw), kf_bytes.as_deref())
                .map_err(|e| e.to_string())?;
            let kdf = if fast_kdf {
                KdbxKdfParams::fast_for_tests()
            } else {
                KdbxKdfParams::standard()
            };
            let database = KdbxDatabase::new(&name, kdf);
            save_kdbx4_atomic(&db, &database, &composite, false).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "db_path": db.to_string_lossy(),
                    "keyfile_path": keyfile.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    "format": "KDBX 4.0",
                    "name": name
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Status => {
            let token = read_token(cli.token_file.as_ref())?;
            let st = daemon_get(&daemon_url, &token, "/v1/status").await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Unlock {
            slot_id,
            hardware_secret_hex,
            password_env,
            password_prompt,
            desktop,
            timeout,
            keyfile,
        } => {
            let token = read_token(cli.token_file.as_ref())?;
            let res = if let Some(pw_env) = password_env {
                let pw = Zeroizing::new(
                    std::env::var(&pw_env).map_err(|_| format!("env var '{pw_env}' is not set"))?,
                );
                daemon_post(
                    &daemon_url,
                    &token,
                    "/v1/unlock",
                    json!({
                        "master_password": pw.as_str(),
                        "keyfile_path": keyfile,
                        "enable_quick_unlock": true
                    }),
                )
                .await?
            } else {
                let st = daemon_get(&daemon_url, &token, "/v1/status").await?;
                let strategy = determine_unlock_strategy(
                    &st,
                    &UnlockOptions {
                        slot_id,
                        password_env: None,
                        password_prompt,
                        desktop,
                    },
                    io::stdin().is_terminal(),
                )?;
                match strategy {
                    UnlockStrategy::AlreadyUnlocked => st,
                    UnlockStrategy::PasswordEnv(pw_env) => {
                        let pw = Zeroizing::new(
                            std::env::var(&pw_env)
                                .map_err(|_| format!("env var '{pw_env}' is not set"))?,
                        );
                        daemon_post(
                            &daemon_url,
                            &token,
                            "/v1/unlock",
                            json!({
                                "master_password": pw.as_str(),
                                "keyfile_path": keyfile,
                                "enable_quick_unlock": true
                            }),
                        )
                        .await?
                    }
                    UnlockStrategy::InteractivePrompt => {
                        let pw = read_master_password_prompt()?;
                        daemon_post(
                            &daemon_url,
                            &token,
                            "/v1/unlock",
                            json!({
                                "master_password": pw.as_str(),
                                "keyfile_path": keyfile,
                                "enable_quick_unlock": true
                            }),
                        )
                        .await?
                    }
                    UnlockStrategy::DesktopRequest => {
                        eprintln!("Waiting for unlock in WirePass desktop app...");
                        daemon_post_with_timeout(
                            &daemon_url,
                            &token,
                            "/v1/unlock/request",
                            json!({ "timeout_secs": timeout }),
                            std::time::Duration::from_secs(timeout.clamp(1, 300).saturating_add(10)),
                        )
                        .await
                        .map_err(|e| {
                            if e.contains("desktop app is not attached") {
                                "no quick unlock slot enrolled and stdin is not a TTY; unlock in WirePass desktop app or pass --password-env <VAR>".to_string()
                            } else {
                                e
                            }
                        })?
                    }
                    UnlockStrategy::QuickSlot {
                        slot_id: target_slot,
                        provider: target_provider,
                    } => {
                        if hardware_secret_hex.is_none()
                            && is_biokey_quick_slot(&target_slot, target_provider.as_deref())
                        {
                            daemon_post(
                                &daemon_url,
                                &token,
                                "/v1/bio/biokey/unlock",
                                json!({
                                    "slot_id": target_slot,
                                    "read_only": false
                                }),
                            )
                            .await?
                        } else {
                            daemon_post(
                                &daemon_url,
                                &token,
                                "/v1/unlock/quick",
                                json!({
                                    "slot_id": target_slot,
                                    "hardware_secret_hex": hardware_secret_hex
                                }),
                            )
                            .await?
                        }
                    }
                }
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Lock { keep_ssh } => {
            let token = read_token(cli.token_file.as_ref())?;
            let payload = if keep_ssh {
                json!({ "keep_ssh_keys": true })
            } else {
                json!({})
            };
            let res = daemon_post(&daemon_url, &token, "/v1/lock", payload).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Ssh { action } => match action {
            SshCommand::Clear => {
                let token = read_token(cli.token_file.as_ref())?;
                let res = daemon_post(&daemon_url, &token, "/v1/ssh/clear", json!({})).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            SshCommand::List => {
                let token = read_token(cli.token_file.as_ref())?;
                let res = daemon_get(&daemon_url, &token, "/v1/ssh/loaded").await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            SshCommand::Load { entry_id } => {
                let token = read_token(cli.token_file.as_ref())?;
                let path = format!("/v1/entries/{entry_id}/ssh/load");
                let res = daemon_post(&daemon_url, &token, &path, json!({})).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            SshCommand::Unload { entry_id } => {
                let token = read_token(cli.token_file.as_ref())?;
                let path = format!("/v1/entries/{entry_id}/ssh/unload");
                let res = daemon_post(&daemon_url, &token, &path, json!({})).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
                Ok(())
            }
        },
        Commands::List {
            group,
            search,
            ai_only,
        } => {
            let token = read_token(cli.token_file.as_ref())?;
            let mut query = Vec::new();
            if let Some(g) = group {
                query.push(format!(
                    "group={}",
                    url::form_urlencoded::byte_serialize(g.as_bytes()).collect::<String>()
                ));
            }
            if let Some(s) = search {
                query.push(format!(
                    "search={}",
                    url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>()
                ));
            }
            if ai_only {
                query.push("ai_only=true".to_string());
            }
            let path = if query.is_empty() {
                "/v1/cli/entries".to_string()
            } else {
                format!("/v1/cli/entries?{}", query.join("&"))
            };
            let res = daemon_get(&daemon_url, &token, &path).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Add {
            group,
            title,
            username,
            password_env,
            url,
            notes,
            totp_env,
            ssh_key_env,
            ai_run,
            ai_proxy,
            allowed_hosts,
            inject_header,
        } => {
            let token = read_token(cli.token_file.as_ref())?;
            let password = match password_env {
                Some(var) => Some(std::env::var(&var).map_err(|_| format!("missing env {var}"))?),
                None => None,
            };
            let totp_secret = match totp_env {
                Some(var) => Some(std::env::var(&var).map_err(|_| format!("missing env {var}"))?),
                None => None,
            };
            let ssh_private_key = match ssh_key_env {
                Some(var) => Some(std::env::var(&var).map_err(|_| format!("missing env {var}"))?),
                None => None,
            };
            let policy = AiEntryPolicy {
                allow_run: ai_run,
                allow_proxy: ai_proxy,
                allowed_hosts,
                inject_header,
                require_biometric: false,
            };
            let res = daemon_post(
                &daemon_url,
                &token,
                "/v1/entries",
                json!({
                    "group_name": group,
                    "title": title,
                    "username": username,
                    "password": password,
                    "url": url,
                    "notes": notes,
                    "totp_secret": totp_secret,
                    "ssh_private_key": ssh_private_key,
                    "ai_policy": policy
                }),
            )
            .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "uuid": res.get("uuid"),
                    "reference": res.get("reference"),
                    "title": res.get("title"),
                    "group_path": res.get("group_path")
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Run {
            caller,
            lease,
            env_bindings,
            command,
        } => {
            let token = read_token(cli.token_file.as_ref())?;
            let env_refs = parse_kv_pairs(&env_bindings, '=')?;
            let res = daemon_post(
                &daemon_url,
                &token,
                "/v1/cli/run",
                json!({
                    "caller": caller,
                    "command": command,
                    "env_refs": env_refs,
                    "lease_id": lease
                }),
            )
            .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Proxy {
            caller,
            lease,
            entry,
            method,
            url,
            headers,
            body,
        } => {
            let token = read_token(cli.token_file.as_ref())?;
            let parsed_headers = parse_kv_pairs(&headers, ':')?;
            let res = daemon_post(
                &daemon_url,
                &token,
                "/v1/cli/proxy",
                json!({
                    "caller": caller,
                    "entry": entry,
                    "method": method,
                    "url": url,
                    "headers": parsed_headers,
                    "body": body,
                    "lease_id": lease
                }),
            )
            .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Totp {
            caller,
            lease,
            entry,
        } => {
            let token = read_token(cli.token_file.as_ref())?;
            let res = daemon_post(
                &daemon_url,
                &token,
                "/v1/cli/totp",
                json!({ "caller": caller, "lease_id": lease, "entry": entry }),
            )
            .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Merge => {
            let token = read_token(cli.token_file.as_ref())?;
            let res = daemon_post(&daemon_url, &token, "/v1/database/merge", json!({})).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Sync => {
            let token = read_token(cli.token_file.as_ref())?;
            let res = daemon_post(&daemon_url, &token, "/v1/sync/run", json!({})).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Backup => {
            let token = read_token(cli.token_file.as_ref())?;
            let res = daemon_post(&daemon_url, &token, "/v1/backups/run", json!({})).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Attachment { action } => {
            let token = read_token(cli.token_file.as_ref())?;
            match action {
                AttachmentCommand::List { entry_id } => {
                    let path = format!("/v1/entries/{entry_id}");
                    let detail = daemon_get(&daemon_url, &token, &path).await?;
                    let atts = detail.get("attachments").cloned().unwrap_or(json!([]));
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&atts).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                AttachmentCommand::Add {
                    entry_id,
                    file,
                    name,
                } => {
                    let bytes = fs::read(&file).map_err(|e| e.to_string())?;
                    let att_name = name.unwrap_or_else(|| {
                        file.file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("attachment.bin")
                            .to_string()
                    });
                    let path = format!("/v1/entries/{entry_id}/attachment");
                    let res = daemon_post(
                        &daemon_url,
                        &token,
                        &path,
                        json!({
                            "name": att_name,
                            "data_b64": B64.encode(&bytes)
                        }),
                    )
                    .await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                AttachmentCommand::Save {
                    entry_id,
                    name,
                    out,
                } => {
                    let encoded: String =
                        url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
                    let path = format!("/v1/entries/{entry_id}/attachment?name={encoded}");
                    let res = daemon_get(&daemon_url, &token, &path).await?;
                    let b64 = res
                        .get("data_b64")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "missing data_b64".to_string())?;
                    let bytes = B64.decode(b64).map_err(|e| e.to_string())?;
                    fs::write(&out, &bytes).map_err(|e| e.to_string())?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "saved": out.to_string_lossy(),
                            "bytes": bytes.len()
                        }))
                        .map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                AttachmentCommand::Remove { entry_id, name } => {
                    let encoded: String =
                        url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
                    let path = format!("/v1/entries/{entry_id}/attachment?name={encoded}");
                    let res = daemon_delete(&daemon_url, &token, &path).await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
            }
        }
        Commands::History { action } => {
            let token = read_token(cli.token_file.as_ref())?;
            match action {
                HistoryCommand::List { entry_id } => {
                    let path = format!("/v1/entries/{entry_id}");
                    let detail = daemon_get(&daemon_url, &token, &path).await?;
                    let hist = detail.get("history").cloned().unwrap_or(json!([]));
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&hist).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                HistoryCommand::Restore { entry_id, index } => {
                    let path = format!("/v1/entries/{entry_id}/history/{index}/restore");
                    let res = daemon_post(&daemon_url, &token, &path, json!({})).await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
            }
        }
        Commands::Genpass {
            length,
            no_symbols,
            passphrase,
            words,
            separator,
        } => {
            let value = if passphrase {
                generate_passphrase(words, &separator)
            } else {
                let opts = PasswordOptions {
                    length,
                    symbols: !no_symbols,
                    ..PasswordOptions::default()
                };
                generate_password(&opts)
            }
            .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "value": value }))
                    .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Bio { action } => {
            match action {
                BioCommand::List => {
                    let devices = discover_all_biometric_devices();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "platform": std::env::consts::OS,
                            "devices": devices
                        }))
                        .map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                BioCommand::Biokey { action } => {
                    if let BiokeyCommand::Listen {
                        serial,
                        once,
                        timeout_secs,
                    } = action
                    {
                        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let cancel_task = std::sync::Arc::clone(&cancel);
                        let mut port =
                            wire_pass_bio::biokey_hid::HidApiSmartPort::open(serial.as_deref())
                                .map_err(|e| e.to_string())?;
                        let cfg = wire_pass_bio::biokey_hid::BioKeySmartSessionConfig {
                            max_wait: std::time::Duration::from_secs(timeout_secs.clamp(5, 3600)),
                            ..wire_pass_bio::biokey_hid::BioKeySmartSessionConfig::default()
                        };
                        let res = wire_pass_bio::biokey_hid::run_smart_session(
                            &mut port,
                            &cancel_task,
                            &cfg,
                            |ev| {
                                if let Ok(line) = serde_json::to_string(&ev) {
                                    println!("{line}");
                                }
                                if once
                                    && matches!(
                                        ev,
                                        wire_pass_bio::biokey_hid::BioKeySmartEvent::Matched { .. }
                                    )
                                {
                                    std::ops::ControlFlow::Break(())
                                } else {
                                    std::ops::ControlFlow::Continue(())
                                }
                            },
                        );
                        return res.map_err(|e| e.to_string());
                    }
                    let token = read_token(cli.token_file.as_ref())?;
                    let res =
                        match action {
                            BiokeyCommand::Probe { port, baud } => {
                                daemon_post(
                                    &daemon_url,
                                    &token,
                                    "/v1/bio/biokey/probe",
                                    json!({ "port_path": port, "baud_rate": baud }),
                                )
                                .await?
                            }
                            BiokeyCommand::Led {
                                port,
                                baud,
                                mode,
                                color,
                                speed,
                                count,
                            } => {
                                daemon_post(
                                    &daemon_url,
                                    &token,
                                    "/v1/bio/biokey/led",
                                    json!({
                                        "port_path": port,
                                        "baud_rate": baud,
                                        "mode": mode,
                                        "color": color,
                                        "speed": speed,
                                        "count": count
                                    }),
                                )
                                .await?
                            }
                            BiokeyCommand::Enroll { port, baud, slot } => daemon_post(
                                &daemon_url,
                                &token,
                                "/v1/bio/biokey/enroll-finger",
                                json!({ "port_path": port, "baud_rate": baud, "slot_id": slot }),
                            )
                            .await?,
                            BiokeyCommand::Delete { port, baud, slot } => daemon_post(
                                &daemon_url,
                                &token,
                                "/v1/bio/biokey/delete-finger",
                                json!({ "port_path": port, "baud_rate": baud, "slot_id": slot }),
                            )
                            .await?,
                            BiokeyCommand::Bind {
                                port,
                                baud,
                                label,
                                serial,
                                mode,
                            } => {
                                daemon_post(
                                    &daemon_url,
                                    &token,
                                    "/v1/bio/biokey/bind",
                                    json!({
                                        "port_path": port,
                                        "baud_rate": baud,
                                        "label": label,
                                        "hid_serial": serial,
                                        "mode": mode
                                    }),
                                )
                                .await?
                            }
                            BiokeyCommand::Unlock {
                                slot_id,
                                port,
                                baud,
                                serial,
                                mode,
                                read_only,
                            } => {
                                daemon_post(
                                    &daemon_url,
                                    &token,
                                    "/v1/bio/biokey/unlock",
                                    json!({
                                        "slot_id": slot_id,
                                        "port_path": port,
                                        "baud_rate": baud,
                                        "hid_serial": serial,
                                        "mode": mode,
                                        "read_only": read_only
                                    }),
                                )
                                .await?
                            }
                            BiokeyCommand::Listen { .. } => unreachable!(),
                        };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
            }
        }
        Commands::Skill => {
            print!("{BUILTIN_SKILL_MD}");
            Ok(())
        }
        Commands::Nmh { .. } => {
            let token = read_token(cli.token_file.as_ref())?;
            run_nmh_loop(&daemon_url, &token).await
        }
    }
}
