use crate::mcp::run_mcp_stdio;
use crate::nmh::{build_nmh_manifest, default_nmh_manifest_path, run_nmh_loop};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::{Parser, Subcommand};
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use wire_pass_bio::fido2::{Fido2BioProvider, HidCtap2Transport};
use wire_pass_bio::platform::{discover_all_biometric_devices, NativeOsBiometricProvider};
use wire_pass_bio::provider::{UnlockChallenge, UnlockProvider};
use wire_pass_bio::usb_serial_moc::{MocConfig, SerialMocTransport, UsbSerialMocProvider};
use wire_pass_core::crypto::SecretKey;
use wire_pass_core::device::MobileEnrollmentRequest;
use wire_pass_core::kdbx::import_kdbx_bytes;
use wire_pass_core::passgen::{generate_passphrase, generate_password, PasswordOptions};
use wire_pass_core::schema::{
    AiPolicy, CompartmentId, EntryKind, EntryPayload, KdfParams, NewEntry, SecurityTier,
};
use wire_pass_core::storage::{HardwareEnrollParams, VaultStore};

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
    Genpass {
        #[arg(long, default_value_t = false)]
        passphrase: bool,
        #[arg(long, default_value_t = 24)]
        length: usize,
        #[arg(long, default_value_t = 6)]
        words: usize,
        #[arg(long, default_value = "-")]
        separator: String,
        #[arg(long, default_value_t = false)]
        no_symbols: bool,
    },
    Sync {
        #[arg(long)]
        remote: PathBuf,
    },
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
        keyfile: Option<PathBuf>,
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
        #[arg(long, default_value_t = false)]
        auto: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum BioAction {
    List,
    Enroll {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long)]
        label: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        device_path: Option<String>,
        #[arg(long, default_value_t = 1)]
        moc_slot: u16,
        #[arg(long)]
        device_secret_file: PathBuf,
        #[arg(long)]
        secret_key_file: PathBuf,
        #[arg(long)]
        master_password_env: Option<String>,
    },
    Unlock {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        device_path: Option<String>,
        #[arg(long, default_value_t = 1)]
        moc_slot: u16,
        #[arg(long)]
        device_secret_file: PathBuf,
    },
}

#[derive(Debug, clap::Args)]
pub struct EntryAddArgs {
    #[arg(long, default_value = "daily")]
    pub compartment: String,
    #[arg(long)]
    pub title: String,
    #[arg(long)]
    pub handle: String,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub password_env: Option<String>,
    #[arg(long)]
    pub ssh_key_env: Option<String>,
    #[arg(long)]
    pub totp_secret: Option<String>,
    #[arg(long)]
    pub url: Vec<String>,
    #[arg(long, default_value_t = false)]
    pub allow_run_inject: bool,
    #[arg(long, default_value_t = false)]
    pub allow_proxy_inject: bool,
    #[arg(long)]
    pub allowed_host: Vec<String>,
    #[arg(long)]
    pub inject_header: Option<String>,
    #[arg(long)]
    pub allowed_cmd: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum EntryAction {
    Add(Box<EntryAddArgs>),
    List {
        #[arg(long, default_value = "daily")]
        compartment: String,
    },
    Delete {
        #[arg(long, default_value = "daily")]
        compartment: String,
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeviceAction {
    List,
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
    Revoke {
        #[arg(long)]
        device_id: String,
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

fn load_or_create_device_secret(path: &PathBuf) -> Result<[u8; 32], String> {
    if path.exists() {
        let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let bytes = hex::decode(raw.trim()).map_err(|e| e.to_string())?;
        bytes
            .try_into()
            .map_err(|_| "device secret must be 32 bytes".to_string())
    } else {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        write_restricted(path, &hex::encode(bytes))?;
        Ok(bytes)
    }
}

fn local_daemon_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())
}

fn run_bio_provider_auth(
    provider_kind: &str,
    device_path: Option<&str>,
    moc_slot: u16,
    device_secret: [u8; 32],
    challenge: &UnlockChallenge,
) -> Result<Vec<u8>, String> {
    match provider_kind {
        "native" | "macos-touchid" | "windows-hello" | "linux-fprintd" => {
            let p = NativeOsBiometricProvider::new(device_secret);
            let assertion = p.authenticate(challenge).map_err(|e| e.to_string())?;
            Ok(assertion.secret_material.to_vec())
        }
        "fido2-hid" => {
            let path =
                device_path.ok_or_else(|| "--device-path is required for fido2-hid".to_string())?;
            let transport = HidCtap2Transport::new(path.to_string());
            let p = Fido2BioProvider::with_transport("fido2-hid", "External FIDO2 Key", transport);
            let assertion = p.authenticate(challenge).map_err(|e| e.to_string())?;
            Ok(assertion.secret_material.to_vec())
        }
        "serial-moc" => {
            let path = device_path
                .ok_or_else(|| "--device-path is required for serial-moc".to_string())?;
            let cfg = MocConfig {
                port_path: path.to_string(),
                device_secret,
                allowed_slots: vec![moc_slot],
                min_confidence: 50,
            };
            let transport = SerialMocTransport::new(path.to_string(), 57_600);
            let p = UsbSerialMocProvider::with_transport(cfg, transport);
            let assertion = p.authenticate(challenge).map_err(|e| e.to_string())?;
            Ok(assertion.secret_material.to_vec())
        }
        other => Err(format!("unsupported bio provider: {other}")),
    }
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
        Commands::Genpass {
            passphrase,
            length,
            words,
            separator,
            no_symbols,
        } => {
            let value = if passphrase {
                generate_passphrase(words, &separator).map_err(|e| e.to_string())?
            } else {
                generate_password(&PasswordOptions {
                    length,
                    symbols: !no_symbols,
                    ..PasswordOptions::default()
                })
                .map_err(|e| e.to_string())?
            };
            Ok(json!({ "value": value }))
        }
        Commands::Sync { remote } => {
            let token = read_daemon_token(cli.token_file.as_ref())?;
            let resp = local_daemon_client()?
                .post(format!(
                    "{}/v1/sync/merge",
                    cli.daemon.trim_end_matches('/')
                ))
                .bearer_auth(token)
                .json(&json!({ "remote_dir": remote }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_json_response(resp).await
        }
        Commands::Bio { action } => match action {
            BioAction::List => {
                let devices = discover_all_biometric_devices();
                Ok(json!({
                    "platform": std::env::consts::OS,
                    "devices": devices
                }))
            }
            BioAction::Enroll {
                vault,
                slot_id,
                label,
                provider,
                device_path,
                moc_slot,
                device_secret_file,
                secret_key_file,
                master_password_env,
            } => {
                let pw = read_secret_from_env_or_stdin(master_password_env.as_deref())?;
                let sk_raw = fs::read_to_string(&secret_key_file).map_err(|e| e.to_string())?;
                let sk = SecretKey::parse_formatted(&sk_raw).map_err(|e| e.to_string())?;
                let store = VaultStore::open(&vault).map_err(|e| e.to_string())?;
                let manifest = store.verify_integrity(None).map_err(|e| e.to_string())?;
                let session = store
                    .unlock_with_root(&pw, &sk, None)
                    .map_err(|e| e.to_string())?;

                let mut salt = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut salt);
                let mut cred_id = Vec::new();
                if provider == "fido2-hid" {
                    let path = device_path
                        .as_deref()
                        .ok_or_else(|| "--device-path required for fido2-hid".to_string())?;
                    let transport = HidCtap2Transport::new(path.to_string());
                    cred_id = transport
                        .make_hmac_credential("wire-pass.local", manifest.vault_id.as_bytes())
                        .map_err(|e| e.to_string())?;
                }
                let dev_secret = load_or_create_device_secret(&device_secret_file)?;
                let challenge = UnlockChallenge {
                    challenge_id: format!("enroll-{slot_id}"),
                    vault_id: manifest.vault_id.to_string(),
                    slot_id: slot_id.clone(),
                    compartment: CompartmentId::Daily,
                    prompt: format!("Verify fingerprint to enroll {label}"),
                    salt: salt.to_vec(),
                    credential_id: cred_id.clone(),
                };
                let hw_secret = run_bio_provider_auth(
                    &provider,
                    device_path.as_deref(),
                    moc_slot,
                    dev_secret,
                    &challenge,
                )?;
                let slot = store
                    .enroll_hardware_slot(
                        &session,
                        &HardwareEnrollParams {
                            slot_id: &slot_id,
                            label: &label,
                            provider: &provider,
                            credential_id_b64: &B64.encode(&cred_id),
                            salt: &salt,
                            hardware_secret: &hw_secret,
                            compartments: &[CompartmentId::Daily, CompartmentId::Agent],
                        },
                    )
                    .map_err(|e| e.to_string())?;
                Ok(json!(slot))
            }
            BioAction::Unlock {
                vault,
                slot_id,
                provider,
                device_path,
                moc_slot,
                device_secret_file,
            } => {
                let token = read_daemon_token(cli.token_file.as_ref())?;
                let store = VaultStore::open(&vault).map_err(|e| e.to_string())?;
                let manifest = store.verify_integrity(None).map_err(|e| e.to_string())?;
                let slot = manifest
                    .hardware_slots
                    .iter()
                    .find(|s| s.slot_id == slot_id)
                    .ok_or_else(|| format!("hardware slot not found: {slot_id}"))?;
                let salt = B64.decode(&slot.salt_b64).map_err(|e| e.to_string())?;
                let cred_id = B64
                    .decode(&slot.credential_id_b64)
                    .map_err(|e| e.to_string())?;
                let dev_secret = load_or_create_device_secret(&device_secret_file)?;
                let challenge = UnlockChallenge {
                    challenge_id: format!("unlock-{slot_id}"),
                    vault_id: manifest.vault_id.to_string(),
                    slot_id: slot_id.clone(),
                    compartment: CompartmentId::Daily,
                    prompt: format!("Touch fingerprint to unlock wire-pass ({})", slot.label),
                    salt,
                    credential_id: cred_id,
                };
                let hw_secret = run_bio_provider_auth(
                    &provider,
                    device_path.as_deref(),
                    moc_slot,
                    dev_secret,
                    &challenge,
                )?;
                let resp = local_daemon_client()?
                    .post(format!(
                        "{}/v1/unlock/hardware",
                        cli.daemon.trim_end_matches('/')
                    ))
                    .bearer_auth(token)
                    .json(&json!({
                        "slot_id": slot_id,
                        "hardware_secret_hex": hex::encode(hw_secret)
                    }))
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                parse_json_response(resp).await
            }
        },
        Commands::ImportKdbx {
            vault,
            kdbx,
            keyfile,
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
            let keyfile_bytes = match keyfile {
                Some(kf_path) => Some(fs::read(&kf_path).map_err(|e| e.to_string())?),
                None => None,
            };
            let imported = import_kdbx_bytes(&kdbx_bytes, &kdbx_pw, keyfile_bytes.as_deref())
                .map_err(|e| e.to_string())?;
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
                            tier: if comp == CompartmentId::Critical {
                                SecurityTier::HardwareOnly
                            } else {
                                SecurityTier::Standard
                            },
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
            EntryAction::Add(add_args) => {
                let EntryAddArgs {
                    compartment,
                    title,
                    handle,
                    username,
                    password_env,
                    ssh_key_env,
                    totp_secret,
                    url,
                    allow_run_inject,
                    allow_proxy_inject,
                    allowed_host,
                    inject_header,
                    allowed_cmd,
                } = *add_args;
                let comp: CompartmentId = compartment.parse()?;
                let token = read_daemon_token(cli.token_file.as_ref())?;
                let password = match password_env.as_deref() {
                    Some(env) => Some(read_secret_from_env_or_stdin(Some(env))?),
                    None => None,
                };
                let ssh_private_key = match ssh_key_env.as_deref() {
                    Some(env) => Some(read_secret_from_env_or_stdin(Some(env))?),
                    None => None,
                };
                let kind = if ssh_private_key.is_some() {
                    EntryKind::SshKey
                } else if allow_proxy_inject || allow_run_inject {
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
                        "totp_secret": totp_secret,
                        "urls": url,
                        "notes": null,
                        "ssh_private_key": ssh_private_key,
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
            EntryAction::Delete { compartment, id } => {
                let token = read_daemon_token(cli.token_file.as_ref())?;
                let resp = local_daemon_client()?
                    .delete(format!(
                        "{}/v1/entries/{compartment}/{id}",
                        cli.daemon.trim_end_matches('/')
                    ))
                    .bearer_auth(token)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                if resp.status().is_success() {
                    Ok(json!({ "deleted": id }))
                } else {
                    parse_json_response(resp).await
                }
            }
        },
        Commands::Device { action } => match action {
            DeviceAction::List => {
                let token = read_daemon_token(cli.token_file.as_ref())?;
                let resp = local_daemon_client()?
                    .get(format!("{}/v1/devices", cli.daemon.trim_end_matches('/')))
                    .bearer_auth(token)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                parse_json_response(resp).await
            }
            DeviceAction::EnrollMobile {
                vault,
                request_json,
                secret_key_file,
                master_password_env,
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
            DeviceAction::Revoke {
                device_id,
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
                    .post(format!(
                        "{}/v1/devices/{device_id}/revoke",
                        cli.daemon.trim_end_matches('/')
                    ))
                    .bearer_auth(token)
                    .json(&json!({ "master_password": pw, "secret_key": sk }))
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                if resp.status().is_success() {
                    Ok(json!({ "revoked": device_id, "keys_rotated": true }))
                } else {
                    parse_json_response(resp).await
                }
            }
        },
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
            auto,
        } => {
            let bin = binary_path
                .or_else(|| std::env::current_exe().ok())
                .unwrap_or_else(|| PathBuf::from("wire-pass"));
            let manifest = build_nmh_manifest(&browser, &bin.to_string_lossy(), &extension_id)?;
            let target_path = if let Some(dest) = out {
                Some(dest)
            } else if auto {
                Some(default_nmh_manifest_path(&browser)?)
            } else {
                None
            };
            if let Some(dest) = target_path {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
                fs::write(&dest, text).map_err(|e| e.to_string())?;
                return Ok(json!({ "installed_path": dest, "manifest": manifest }));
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
