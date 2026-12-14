use crate::mcp::run_mcp_stdio;
use crate::nmh::{build_nmh_manifest, run_nmh_loop};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use wire_pass_bio::platform::discover_all_biometric_devices;
use wire_pass_core::crypto::SecretKey;
use wire_pass_core::device::MobileEnrollmentRequest;
use wire_pass_core::kdbx::import_kdbx_bytes;
use wire_pass_core::schema::{
    AiPolicy, CompartmentId, EntryKind, EntryPayload, KdfParams, NewEntry, SecurityTier,
};
use wire_pass_core::storage::VaultStore;

#[derive(Debug, Parser)]
#[command(
    name = "wire-pass",
    version,
    about = "Zero-trust cross-platform password manager CLI"
)]
pub struct Cli {
    #[arg(long, default_value = "http://127.0.0.1:47891")]
    pub daemon: String,
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Init {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        device: String,
        #[arg(long)]
        master_password_env: Option<String>,
        #[arg(long)]
        secret_key_out: PathBuf,
        #[arg(long)]
        emergency_kit_out: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        fast_kdf: bool,
    },
    Status,
    Unlock {
        #[arg(long)]
        secret_key_file: PathBuf,
        #[arg(long)]
        master_password_env: Option<String>,
    },
    Lock,
    Bio {
        #[command(subcommand)]
        action: BioAction,
    },
    ImportKdbx {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        kdbx: PathBuf,
        #[arg(long)]
        secret_key_file: PathBuf,
        #[arg(long)]
        vault_password_env: Option<String>,
        #[arg(long)]
        kdbx_password_env: Option<String>,
        #[arg(long, default_value = "daily")]
        compartment: String,
    },
    Entry {
        #[command(subcommand)]
        action: EntryAction,
    },
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
    Run {
        #[arg(long = "env")]
        env_refs: Vec<String>,
        #[arg(long, default_value = "cli-agent")]
        caller: String,
        #[arg(long)]
        lease_id: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Proxy {
        #[arg(long)]
        handle: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long)]
        url: String,
        #[arg(long)]
        body: Option<String>,
        #[arg(long, default_value = "cli-agent")]
        caller: String,
        #[arg(long)]
        lease_id: Option<String>,
    },
    Mcp,
    Nmh,
    InstallNmh {
        #[arg(long)]
        browser: String,
        #[arg(long)]
        extension_id: String,
        #[arg(long)]
        binary_path: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum BioAction {
    List,
}

#[derive(Debug, Subcommand)]
pub enum EntryAction {
    Add {
        #[arg(long, default_value = "daily")]
        compartment: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        handle: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password_env: Option<String>,
        #[arg(long)]
        url: Vec<String>,
        #[arg(long, default_value_t = false)]
        allow_run_inject: bool,
        #[arg(long, default_value_t = false)]
        allow_proxy_inject: bool,
        #[arg(long)]
        allowed_host: Vec<String>,
        #[arg(long)]
        inject_header: Option<String>,
        #[arg(long)]
        allowed_cmd: Vec<String>,
    },
    List {
        #[arg(long, default_value = "daily")]
        compartment: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeviceAction {
    EnrollMobile {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        request_json: PathBuf,
        #[arg(long)]
        secret_key_file: PathBuf,
        #[arg(long)]
        master_password_env: Option<String>,
    },
}

fn read_secret_from_env_or_stdin(env_name: Option<&str>) -> Result<String, String> {
    if let Some(name) = env_name {
        return std::env::var(name).map_err(|_| format!("environment variable {name} is not set"));
    }
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn read_daemon_token(token_file: Option<&PathBuf>) -> Result<String, String> {
    let path = token_file.cloned().unwrap_or_else(|| {
        dirs::runtime_dir()
            .or_else(dirs::data_local_dir)
            .unwrap_or_else(std::env::temp_dir)
            .join("wire-pass")
            .join("daemon.token")
    });
    fs::read_to_string(&path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("failed to read daemon token {}: {e}", path.display()))
}

fn write_restricted(path: &PathBuf, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, content).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn local_daemon_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())
}

pub async fn execute(cli: Cli) -> Result<Value, String> {
    match cli.command {
        Commands::Init {
            vault,
            device,
            master_password_env,
            secret_key_out,
            emergency_kit_out,
            fast_kdf,
        } => {
            let pw = read_secret_from_env_or_stdin(master_password_env.as_deref())?;
            let params = if fast_kdf {
                KdfParams::fast_test()
            } else {
                KdfParams::standard()
            };
            let (_store, _session, kit) =
                VaultStore::init(&vault, &pw, &device, params, None).map_err(|e| e.to_string())?;
            write_restricted(&secret_key_out, &kit.secret_key_formatted)?;
            if let Some(kit_path) = emergency_kit_out {
                let kit_json = serde_json::to_string_pretty(&kit).map_err(|e| e.to_string())?;
                write_restricted(&kit_path, &kit_json)?;
            }
            Ok(json!({
                "initialized": true,
                "vault_id": kit.vault_id,
                "vault_dir": vault,
                "secret_key_file": secret_key_out
            }))
        }
        Commands::Status => {
            let token = read_daemon_token(cli.token_file.as_ref())?;
            let resp = local_daemon_client()?
                .get(format!("{}/v1/status", cli.daemon.trim_end_matches('/')))
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_json_response(resp).await
        }
        Commands::Unlock {
            secret_key_file,
            master_password_env,
        } => {
            let token = read_daemon_token(cli.token_file.as_ref())?;
            let pw = read_secret_from_env_or_stdin(master_password_env.as_deref())?;
            let sk = fs::read_to_string(&secret_key_file)
                .map_err(|e| e.to_string())?
                .trim()
                .to_string();
            let resp = local_daemon_client()?
                .post(format!("{}/v1/unlock", cli.daemon.trim_end_matches('/')))
                .bearer_auth(token)
                .json(&json!({ "master_password": pw, "secret_key": sk }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_json_response(resp).await
        }
        Commands::Lock => {
            let token = read_daemon_token(cli.token_file.as_ref())?;
            let resp = local_daemon_client()?
                .post(format!("{}/v1/lock", cli.daemon.trim_end_matches('/')))
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_json_response(resp).await
        }
        Commands::Bio {
            action: BioAction::List,
        } => {
            let devices = discover_all_biometric_devices();
            Ok(json!({
                "platform": std::env::consts::OS,
                "devices": devices
            }))
        }
        Commands::ImportKdbx {
            vault,
            kdbx,
            secret_key_file,
            vault_password_env,
            kdbx_password_env,
            compartment,
        } => {
            let comp: CompartmentId = compartment.parse()?;
            let vault_pw = read_secret_from_env_or_stdin(vault_password_env.as_deref())?;
            let kdbx_pw = read_secret_from_env_or_stdin(kdbx_password_env.as_deref())?;
            let sk_raw = fs::read_to_string(&secret_key_file).map_err(|e| e.to_string())?;
            let sk = SecretKey::parse_formatted(&sk_raw).map_err(|e| e.to_string())?;
            let store = VaultStore::open(&vault).map_err(|e| e.to_string())?;
            let session = store
                .unlock_with_root(&vault_pw, &sk, None)
                .map_err(|e| e.to_string())?;
            let kdbx_bytes = fs::read(&kdbx).map_err(|e| e.to_string())?;
            let imported =
                import_kdbx_bytes(&kdbx_bytes, &kdbx_pw, None).map_err(|e| e.to_string())?;
            let mut count = 0usize;
            for item in imported {
                let slug: String = item
                    .title
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect();
                store
                    .put_entry(
                        &session,
                        NewEntry {
                            id: None,
                            compartment: comp,
                            kind: EntryKind::Login,
                            title: item.title,
                            handle: format!("vault://{}/{slug}-{count}", comp.as_str()),
                            tags: if item.group.is_empty() {
                                vec!["kdbx-import".to_string()]
                            } else {
                                vec!["kdbx-import".to_string(), item.group]
                            },
                            tier: SecurityTier::Standard,
                            payload: EntryPayload {
                                username: Some(item.username),
                                password: Some(item.password),
                                totp_secret: item.totp_secret,
                                urls: if item.url.is_empty() {
                                    vec![]
                                } else {
                                    vec![item.url]
                                },
                                notes: if item.notes.is_empty() {
                                    None
                                } else {
                                    Some(item.notes)
                                },
                                custom_fields: BTreeMap::new(),
                                ssh_private_key: None,
                                ai_policy: AiPolicy::default(),
                            },
                        },
                    )
                    .map_err(|e| e.to_string())?;
                count += 1;
            }
            Ok(json!({ "imported": count, "compartment": comp }))
        }
        Commands::Entry { action } => match action {
            EntryAction::Add {
                compartment,
                title,
                handle,
                username,
                password_env,
                url,
                allow_run_inject,
                allow_proxy_inject,
                allowed_host,
                inject_header,
                allowed_cmd,
            } => {
                let comp: CompartmentId = compartment.parse()?;
                let token = read_daemon_token(cli.token_file.as_ref())?;
                let password = match password_env.as_deref() {
                    Some(env) => Some(read_secret_from_env_or_stdin(Some(env))?),
                    None => None,
                };
                let kind = if allow_proxy_inject || allow_run_inject {
                    EntryKind::ApiToken
                } else {
                    EntryKind::Login
                };
                let resp = local_daemon_client()?
                    .post(format!("{}/v1/entries", cli.daemon.trim_end_matches('/')))
                    .bearer_auth(token)
                    .json(&json!({
                        "compartment": comp,
                        "kind": kind,
                        "title": title,
                        "handle": handle,
                        "tags": [],
                        "tier": if comp == CompartmentId::Critical { "hardware_only" } else { "standard" },
                        "username": username,
                        "password": password,
                        "totp_secret": null,
                        "urls": url,
                        "notes": null,
                        "ai_policy": {
                            "allow_run_inject": allow_run_inject,
                            "allow_proxy_inject": allow_proxy_inject,
                            "allow_plaintext_read": false,
                            "allowed_hosts": allowed_host,
                            "inject_header": inject_header,
                            "allowed_commands": allowed_cmd
                        }
                    }))
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                parse_json_response(resp).await
            }
            EntryAction::List { compartment } => {
                let token = read_daemon_token(cli.token_file.as_ref())?;
                let resp = local_daemon_client()?
                    .get(format!(
                        "{}/v1/entries/{compartment}",
                        cli.daemon.trim_end_matches('/')
                    ))
                    .bearer_auth(token)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                parse_json_response(resp).await
            }
        },
        Commands::Device {
            action:
                DeviceAction::EnrollMobile {
                    vault,
                    request_json,
                    secret_key_file,
                    master_password_env,
                },
        } => {
            let pw = read_secret_from_env_or_stdin(master_password_env.as_deref())?;
            let sk_raw = fs::read_to_string(&secret_key_file).map_err(|e| e.to_string())?;
            let sk = SecretKey::parse_formatted(&sk_raw).map_err(|e| e.to_string())?;
            let req_raw = fs::read_to_string(&request_json).map_err(|e| e.to_string())?;
            let req: MobileEnrollmentRequest =
                serde_json::from_str(&req_raw).map_err(|e| e.to_string())?;
            let store = VaultStore::open(&vault).map_err(|e| e.to_string())?;
            let session = store
                .unlock_with_root(&pw, &sk, None)
                .map_err(|e| e.to_string())?;
            let slot = store
                .enroll_mobile_device(&session, &req)
                .map_err(|e| e.to_string())?;
            Ok(json!(slot))
        }
        Commands::Run {
            env_refs,
            caller,
            lease_id,
            command,
        } => {
            let token = read_daemon_token(cli.token_file.as_ref())?;
            let mut pairs = Vec::with_capacity(env_refs.len());
            for item in env_refs {
                let (k, v) = item
                    .split_once('=')
                    .ok_or_else(|| format!("--env must be NAME=vault://..., got {item}"))?;
                pairs.push((k.to_string(), v.to_string()));
            }
            let resp = local_daemon_client()?
                .post(format!("{}/v1/agent/run", cli.daemon.trim_end_matches('/')))
                .bearer_auth(token)
                .json(&json!({
                    "caller": caller,
                    "command": command,
                    "env_refs": pairs,
                    "lease_id": lease_id
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_json_response(resp).await
        }
        Commands::Proxy {
            handle,
            method,
            url,
            body,
            caller,
            lease_id,
        } => {
            let token = read_daemon_token(cli.token_file.as_ref())?;
            let resp = local_daemon_client()?
                .post(format!(
                    "{}/v1/agent/proxy",
                    cli.daemon.trim_end_matches('/')
                ))
                .bearer_auth(token)
                .json(&json!({
                    "caller": caller,
                    "handle": handle,
                    "method": method,
                    "url": url,
                    "headers": [],
                    "body": body,
                    "lease_id": lease_id
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_json_response(resp).await
        }
        Commands::Mcp => {
            let token = read_daemon_token(cli.token_file.as_ref())?;
            run_mcp_stdio(&cli.daemon, &token).await?;
            Ok(json!({ "mcp": "exited" }))
        }
        Commands::Nmh => {
            let token = read_daemon_token(cli.token_file.as_ref())?;
            run_nmh_loop(&cli.daemon, &token).await?;
            Ok(json!({ "nmh": "exited" }))
        }
        Commands::InstallNmh {
            browser,
            extension_id,
            binary_path,
            out,
        } => {
            let bin = binary_path
                .or_else(|| std::env::current_exe().ok())
                .unwrap_or_else(|| PathBuf::from("wire-pass"));
            let manifest = build_nmh_manifest(&browser, &bin.to_string_lossy(), &extension_id)?;
            if let Some(dest) = out {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
                fs::write(&dest, text).map_err(|e| e.to_string())?;
            }
            Ok(manifest)
        }
    }
}

async fn parse_json_response(resp: reqwest::Response) -> Result<Value, String> {
    let status = resp.status();
    let val: Value = resp.json().await.map_err(|e| e.to_string())?;
    if status.is_success() {
        Ok(val)
    } else {
        Err(val
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("daemon HTTP {status}")))
    }
}
