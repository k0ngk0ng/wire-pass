#![allow(clippy::unwrap_used)]

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::routing::{any, get};
use axum::Router;
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use wire_pass_core::kdbx::{open_kdbx_file, save_kdbx4_atomic};
use wire_pass_core::kdbx_model::{CompositeKey, KdbxDatabase, KdbxEntry, KdbxKdfParams};
use wire_pass_sync::backup::{
    format_backup_filename, is_matching_backup_file, run_multi_cloud_backup, BackupTargetConfig,
};
use wire_pass_sync::s3::sign_s3_headers;
use wire_pass_sync::updater::{
    check_for_update_with_base, current_platform_key, direct_release_download_asset,
    download_and_verify_update, download_and_verify_update_with_progress, is_newer_version,
    parse_macos_scutil_proxy, parse_release_tag_from_location, parse_semver, validate_download_url,
    verify_file_sha256, UpdateDownloadProgress,
};
use wire_pass_sync::{
    sync_database_with_remote, test_sync_connection, SyncAction, SyncError, SyncTarget,
};

#[derive(Default)]
struct MockDavState {
    blob: Option<Vec<u8>>,
    etag: String,
    version: u64,
    require_auth: String,
}

async fn dav_handler(
    State(st): State<Arc<Mutex<MockDavState>>>,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut out_headers = HeaderMap::new();
    let mut guard = st.lock().unwrap();
    if !guard.require_auth.is_empty() {
        let got = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if got != guard.require_auth {
            return (StatusCode::UNAUTHORIZED, out_headers, Vec::new());
        }
    }
    match method.as_str() {
        "HEAD" | "GET" => match &guard.blob {
            Some(data) => {
                out_headers.insert("etag", HeaderValue::from_str(&guard.etag).unwrap());
                let payload = if method.as_str() == "GET" {
                    data.clone()
                } else {
                    Vec::new()
                };
                (StatusCode::OK, out_headers, payload)
            }
            None => (StatusCode::NOT_FOUND, out_headers, Vec::new()),
        },
        "PUT" => {
            if let Some(if_match) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                if guard.blob.is_some() && if_match != guard.etag {
                    return (StatusCode::PRECONDITION_FAILED, out_headers, Vec::new());
                }
            }
            guard.version += 1;
            guard.etag = format!("\"v{}\"", guard.version);
            guard.blob = Some(body.to_vec());
            out_headers.insert("etag", HeaderValue::from_str(&guard.etag).unwrap());
            (StatusCode::CREATED, out_headers, Vec::new())
        }
        _ => (StatusCode::METHOD_NOT_ALLOWED, out_headers, Vec::new()),
    }
}

#[test]
fn validates_config_and_rejects_insecure_http_and_injection() {
    let bad_url = SyncTarget::WebDav {
        url: "http://example.com/vault.kdbx".to_string(),
        username: String::new(),
        password: String::new(),
        bearer_token: String::new(),
        allow_insecure_http: false,
    };
    assert!(matches!(
        bad_url.validate(),
        Err(SyncError::InvalidConfig(_))
    ));

    let bad_scheme = SyncTarget::WebDav {
        url: "ftp://example.com/vault.kdbx".to_string(),
        username: String::new(),
        password: String::new(),
        bearer_token: String::new(),
        allow_insecure_http: true,
    };
    assert!(matches!(
        bad_scheme.validate(),
        Err(SyncError::InvalidConfig(_))
    ));

    let bad_sftp = SyncTarget::Sftp {
        host: "-oProxyCommand=id".to_string(),
        port: 22,
        username: "user".to_string(),
        remote_path: "/vault.kdbx".to_string(),
        identity_file: String::new(),
    };
    assert!(matches!(
        bad_sftp.validate(),
        Err(SyncError::InvalidConfig(_))
    ));
}

#[test]
fn s3_sigv4_produces_valid_authorization_and_hashes() {
    let ts = chrono::DateTime::parse_from_rfc3339("2026-05-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let headers = sign_s3_headers(
        "PUT",
        "https://s3.us-east-1.amazonaws.com/my-bucket/WirePass.kdbx",
        "us-east-1",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "",
        b"encrypted-kdbx-bytes",
        ts,
    )
    .unwrap();
    let auth = headers.iter().find(|(k, _)| k == "authorization").unwrap();
    assert!(auth.1.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260501/us-east-1/s3/aws4_request"
    ));
    assert!(auth
        .1
        .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
    assert!(auth.1.contains("Signature="));
}

#[test]
fn local_mirror_sync_merges_two_diverged_kdbx_files() {
    let dir = tempdir().unwrap();
    let local_p = dir.path().join("local.kdbx");
    let remote_p = dir.path().join("nas-share.kdbx");
    let key = CompositeKey::from_credentials(Some("Sync-Test-2026!"), None).unwrap();

    let mut db_a = KdbxDatabase::new("WirePass", KdbxKdfParams::fast_for_tests());
    let gid = db_a.ensure_group_by_name("日常网站");
    db_a.root
        .find_group_mut(gid)
        .unwrap()
        .entries
        .push(KdbxEntry::new("FromDeviceA"));
    save_kdbx4_atomic(&local_p, &db_a, &key, false).unwrap();

    let mut db_b = KdbxDatabase::new("WirePass", KdbxKdfParams::fast_for_tests());
    let gid_b = db_b.ensure_group_by_name("日常网站");
    db_b.root
        .find_group_mut(gid_b)
        .unwrap()
        .entries
        .push(KdbxEntry::new("FromDeviceB"));
    save_kdbx4_atomic(&remote_p, &db_b, &key, false).unwrap();

    let target = SyncTarget::LocalMirror {
        path: remote_p.to_string_lossy().into_owned(),
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let res = rt
        .block_on(sync_database_with_remote(
            &local_p, &target, &key, None, false,
        ))
        .unwrap();
    assert_eq!(res.action, SyncAction::Merged);
    assert_eq!(res.entries_added, 1);

    let (merged_local, _) = open_kdbx_file(&local_p, &key).unwrap();
    let (merged_remote, _) = open_kdbx_file(&remote_p, &key).unwrap();
    assert_eq!(merged_local.all_entries(false).len(), 2);
    assert_eq!(merged_remote.all_entries(false).len(), 2);
}

#[test]
fn webdav_auth_failure_and_corrupt_remote_do_not_clobber_local() {
    let dir = tempdir().unwrap();
    let local_p = dir.path().join("local.kdbx");
    let key = CompositeKey::from_credentials(Some("Sync-Test-2026!"), None).unwrap();
    let db = KdbxDatabase::new("WirePass", KdbxKdfParams::fast_for_tests());
    save_kdbx4_atomic(&local_p, &db, &key, false).unwrap();
    let original_bytes = std::fs::read(&local_p).unwrap();

    let mock_state = Arc::new(Mutex::new(MockDavState {
        blob: Some(b"not-a-valid-kdbx".to_vec()),
        etag: "\"v1\"".to_string(),
        version: 1,
        require_auth: "Bearer secret-token".to_string(),
    }));

    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return,
    };
    let addr = listener.local_addr().unwrap();
    let probe_thread = std::thread::spawn(move || listener.accept());
    let can_connect =
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200)).is_ok();
    let _ = probe_thread;
    if !can_connect {
        return;
    }
    let listener = match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return,
    };
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    rt.block_on(async move {
        let tokio_listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let app = Router::new()
            .route("/dav/WirePass.kdbx", any(dav_handler))
            .with_state(Arc::clone(&mock_state));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(tokio_listener, app).await;
        });

        let wrong_auth = SyncTarget::WebDav {
            url: format!("http://{addr}/dav/WirePass.kdbx"),
            username: String::new(),
            password: String::new(),
            bearer_token: "wrong".to_string(),
            allow_insecure_http: true,
        };
        let err = test_sync_connection(&wrong_auth).await.unwrap_err();
        assert!(matches!(err, SyncError::AuthFailed(_)));

        let good_auth = SyncTarget::WebDav {
            url: format!("http://{addr}/dav/WirePass.kdbx"),
            username: String::new(),
            password: String::new(),
            bearer_token: "secret-token".to_string(),
            allow_insecure_http: true,
        };
        let corrupt_err = sync_database_with_remote(&local_p, &good_auth, &key, None, false)
            .await
            .unwrap_err();
        assert!(matches!(corrupt_err, SyncError::Core(_)));
        assert_eq!(std::fs::read(&local_p).unwrap(), original_bytes);

        mock_state.lock().unwrap().blob = None;
        let up = sync_database_with_remote(&local_p, &good_auth, &key, None, false)
            .await
            .unwrap();
        assert_eq!(up.action, SyncAction::Uploaded);
        assert_eq!(up.etag.as_deref(), Some("\"v2\""));

        let same = sync_database_with_remote(&local_p, &good_auth, &key, up.etag.as_deref(), false)
            .await
            .unwrap();
        assert_eq!(same.action, SyncAction::UpToDate);

        srv.abort();
    });
}

#[test]
fn updater_parses_semver_release_tags_validates_urls_and_verifies_sha256() {
    assert_eq!(parse_semver("0.2.3"), Some((0, 2, 3)));
    assert_eq!(parse_semver("v1.10.2-beta.1"), Some((1, 10, 2)));
    assert_eq!(parse_semver("not-a-version"), None);

    assert!(is_newer_version("0.2.2", "v0.2.3"));
    assert!(is_newer_version("0.2.9", "0.10.0"));
    assert!(!is_newer_version("0.2.3", "v0.2.3"));
    assert!(!is_newer_version("0.3.0", "0.2.9"));

    assert_eq!(
        parse_release_tag_from_location(
            "https://github.com/k0ngk0ng/wire-pass/releases/tag/v0.2.3"
        ),
        Some("v0.2.3".to_string())
    );
    assert_eq!(
        parse_release_tag_from_location(
            "https://github.com/k0ngk0ng/wire-pass/releases/tag/v0.2.3/"
        ),
        Some("v0.2.3".to_string())
    );
    assert_eq!(
        parse_release_tag_from_location("https://github.com/k0ngk0ng/wire-pass/releases"),
        None
    );

    assert!(validate_download_url(
        "https://github.com/k0ngk0ng/wire-pass/releases/download/v0.2.3/WirePass.dmg",
        false
    )
    .is_ok());
    assert!(validate_download_url(
        "https://objects.githubusercontent.com/github-production-release-asset/foo.dmg",
        false
    )
    .is_ok());
    assert!(validate_download_url(
        "https://api.github.com/repos/k0ngk0ng/wire-pass/releases/latest",
        false
    )
    .is_err());
    assert!(validate_download_url(
        "http://github.com/k0ngk0ng/wire-pass/releases/download/v0.2.3/WirePass.dmg",
        false
    )
    .is_err());
    assert!(validate_download_url("https://evil.example/WirePass.dmg", false).is_err());

    let dir = tempdir().unwrap();
    let p = dir.path().join("pkg.bin");
    std::fs::write(&p, b"wirepass-release-binary").unwrap();
    let expected = hex::encode(Sha256::digest(b"wirepass-release-binary"));
    assert!(verify_file_sha256(&p, &expected).is_ok());
    assert!(verify_file_sha256(&p, &expected.to_uppercase()).is_ok());
    assert!(verify_file_sha256(&p, &"0".repeat(64)).is_err());
    assert!(verify_file_sha256(&p, "short").is_err());
}

#[test]
fn updater_checks_manifest_falls_back_to_redirect_and_rejects_tampered_sha256() {
    let probe = match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return,
    };
    let probe_addr = probe.local_addr().unwrap();
    let _t = std::thread::spawn(move || probe.accept());
    if std::net::TcpStream::connect_timeout(&probe_addr, std::time::Duration::from_millis(200))
        .is_err()
    {
        return;
    }

    let listener = match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return,
    };
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{addr}/k0ngk0ng/wire-pass");

    let good_bytes = b"wirepass-installer-payload-v0.3.0".to_vec();
    let good_sha = hex::encode(Sha256::digest(&good_bytes));
    let plat = current_platform_key().to_string();
    let manifest_enabled = Arc::new(Mutex::new(true));
    let manifest_flag = Arc::clone(&manifest_enabled);
    let base_for_manifest = base.clone();
    let good_bytes_srv = good_bytes.clone();
    let good_sha_srv = good_sha.clone();
    let plat_srv = plat.clone();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async move {
        let tokio_listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let base_redirect = base_for_manifest.clone();
        let app = Router::new()
            .route(
                "/k0ngk0ng/wire-pass/releases/latest/download/latest.json",
                get(move || {
                    let enabled = *manifest_flag.lock().unwrap();
                    let body = serde_json::json!({
                        "version": "0.3.0",
                        "tag": "v0.3.0",
                        "notes": "Auto update test",
                        "assets": {
                            plat_srv.clone(): {
                                "name": "WirePass-test.pkg",
                                "url": format!("{base_for_manifest}/releases/download/v0.3.0/WirePass-test.pkg"),
                                "sha256": good_sha_srv.clone()
                            }
                        }
                    });
                    async move {
                        if enabled {
                            (StatusCode::OK, body.to_string())
                        } else {
                            (StatusCode::NOT_FOUND, "not found".to_string())
                        }
                    }
                }),
            )
            .route(
                "/k0ngk0ng/wire-pass/releases/latest",
                any(move || {
                    let loc = format!("{base_redirect}/releases/tag/v0.3.1");
                    async move {
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert("location", HeaderValue::from_str(&loc).unwrap());
                        (StatusCode::FOUND, hdrs, "")
                    }
                }),
            )
            .route(
                "/k0ngk0ng/wire-pass/releases/download/v0.3.0/WirePass-test.pkg",
                get(move || {
                    let data = good_bytes_srv.clone();
                    async move { (StatusCode::OK, data) }
                }),
            );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(tokio_listener, app).await;
        });

        let check = check_for_update_with_base("0.2.2", &base, true)
            .await
            .unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "0.3.0");
        assert_eq!(check.asset_sha256.as_deref(), Some(good_sha.as_str()));

        let dl_dir = tempdir().unwrap();
        let dl_path = dl_dir.path().join("WirePass-test.pkg");
        download_and_verify_update(
            check.download_url.as_deref().unwrap(),
            check.asset_sha256.as_deref(),
            &dl_path,
            true,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&dl_path).unwrap(), good_bytes);

        let bad_path = dl_dir.path().join("WirePass-bad.pkg");
        let err = download_and_verify_update(
            check.download_url.as_deref().unwrap(),
            Some(&"f".repeat(64)),
            &bad_path,
            true,
        )
        .await;
        assert!(err.is_err());
        assert!(!bad_path.exists());

        *manifest_enabled.lock().unwrap() = false;
        let fallback = check_for_update_with_base("0.3.0", &base, true)
            .await
            .unwrap();
        assert!(fallback.update_available);
        assert_eq!(fallback.latest_version, "0.3.1");
        assert_eq!(fallback.latest_tag, "v0.3.1");
        let fallback_url = fallback
            .download_url
            .as_deref()
            .expect("redirect fallback must construct direct GitHub release download URL");
        assert!(fallback_url.starts_with(&format!("{base}/releases/download/v0.3.1/")));
        assert!(!fallback_url.contains("api.github.com"));

        let mac_direct = direct_release_download_asset(
            "https://github.com/k0ngk0ng/wire-pass",
            "v0.2.23",
            "0.2.23",
            "macos-arm64",
        )
        .unwrap();
        assert_eq!(mac_direct.name, "WirePass_0.2.23_aarch64.dmg");
        assert_eq!(
            mac_direct.url,
            "https://github.com/k0ngk0ng/wire-pass/releases/download/v0.2.23/WirePass_0.2.23_aarch64.dmg"
        );
        let win_direct = direct_release_download_asset(
            "https://github.com/k0ngk0ng/wire-pass",
            "v0.2.23",
            "0.2.23",
            "windows-x64",
        )
        .unwrap();
        assert_eq!(win_direct.name, "WirePass_0.2.23_x64-setup.exe");

        let progress_events: Arc<Mutex<Vec<UpdateDownloadProgress>>> =
            Arc::new(Mutex::new(Vec::new()));
        let progress_sink = Arc::clone(&progress_events);
        let stream_path = dl_dir.path().join("WirePass-stream.pkg");
        let cancel_false = std::sync::atomic::AtomicBool::new(false);
        download_and_verify_update_with_progress(
            check.download_url.as_deref().unwrap(),
            check.asset_sha256.as_deref(),
            &stream_path,
            true,
            &cancel_false,
            move |p| {
                progress_sink.lock().unwrap().push(p);
            },
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&stream_path).unwrap(), good_bytes);
        let events = progress_events.lock().unwrap().clone();
        assert!(events.iter().any(|e| e.stage == "connecting"));
        assert!(events.iter().any(|e| e.stage == "downloading" && e.downloaded_bytes > 0));
        assert!(events.iter().any(|e| e.stage == "verifying"));
        let last_dl = events
            .iter()
            .rev()
            .find(|e| e.stage == "downloading")
            .unwrap();
        assert_eq!(last_dl.downloaded_bytes, good_bytes.len() as u64);
        assert_eq!(last_dl.total_bytes, Some(good_bytes.len() as u64));
        assert_eq!(last_dl.percent, Some(100));

        let cancelled_path = dl_dir.path().join("WirePass-cancelled.pkg");
        let cancel_true = std::sync::atomic::AtomicBool::new(true);
        let cancel_res = download_and_verify_update_with_progress(
            check.download_url.as_deref().unwrap(),
            check.asset_sha256.as_deref(),
            &cancelled_path,
            true,
            &cancel_true,
            |_| {},
        )
        .await;
        assert!(matches!(cancel_res, Err(SyncError::Cancelled)));
        assert!(!cancelled_path.exists());

        srv.abort();
    });
}

#[test]
fn parse_macos_scutil_proxy_extracts_https_and_http_proxy() {
    let sample = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n  HTTPSPort : 7891\n  HTTPSProxy : 127.0.0.1\n}\n";
    let parsed = parse_macos_scutil_proxy(sample);
    assert_eq!(parsed.http.as_deref(), Some("http://127.0.0.1:7890"));
    assert_eq!(parsed.https.as_deref(), Some("http://127.0.0.1:7891"));

    let disabled = "<dictionary> {\n  HTTPEnable : 0\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 0\n}\n";
    let parsed_off = parse_macos_scutil_proxy(disabled);
    assert_eq!(parsed_off.http, None);
    assert_eq!(parsed_off.https, None);
}

#[test]
fn multi_cloud_backup_uses_timestamp_naming_skips_unchanged_prunes_safely_and_handles_missing_volumes(
) {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("onedrive");
    let icloud_dir = dir.path().join("icloud");
    let gdrive_dir = dir.path().join("gdrive");
    let disabled_dir = dir.path().join("disabled");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&icloud_dir).unwrap();
    std::fs::create_dir_all(&gdrive_dir).unwrap();

    let src = src_dir.join("chenj.kdbx");
    std::fs::write(&src, b"kdbx-version-1-bytes").unwrap();
    std::fs::write(icloud_dir.join("unrelated.txt"), b"keep-me").unwrap();
    std::fs::write(icloud_dir.join("other_20260101_000000.kdbx"), b"other-db").unwrap();

    let name_sample = format_backup_filename(&src, chrono::Local::now());
    assert!(name_sample.starts_with("chenj_"));
    assert!(name_sample.ends_with(".kdbx"));
    assert!(is_matching_backup_file(&name_sample, "chenj", Some("kdbx")));
    assert!(!is_matching_backup_file(
        "unrelated.txt",
        "chenj",
        Some("kdbx")
    ));
    assert!(!is_matching_backup_file(
        "other_20260101_000000.kdbx",
        "chenj",
        Some("kdbx")
    ));

    let targets = vec![
        BackupTargetConfig {
            path: icloud_dir.to_string_lossy().into_owned(),
            enabled: true,
            label: "iCloud Drive".to_string(),
            max_keep: 2,
        },
        BackupTargetConfig {
            path: gdrive_dir.to_string_lossy().into_owned(),
            enabled: true,
            label: "Google Drive".to_string(),
            max_keep: 0,
        },
        BackupTargetConfig {
            path: disabled_dir.to_string_lossy().into_owned(),
            enabled: false,
            label: "Disabled".to_string(),
            max_keep: 0,
        },
        BackupTargetConfig {
            path: if cfg!(target_os = "windows") {
                "Q:\\__wirepass_nonexistent_test_vol__\\wirepass".to_string()
            } else if cfg!(target_os = "linux") {
                "/mnt/__wirepass_nonexistent_test_vol__/wirepass".to_string()
            } else {
                "/Volumes/__wirepass_nonexistent_test_vol__/wirepass".to_string()
            },
            enabled: true,
            label: "USB".to_string(),
            max_keep: 0,
        },
    ];

    let r1 = run_multi_cloud_backup(&src, &targets);
    assert_eq!(r1.copied, 2);
    assert_eq!(r1.unchanged, 0);
    assert_eq!(r1.failed, 1);
    assert!(!disabled_dir.exists());
    assert_eq!(
        r1.results.iter().find(|r| r.label == "USB").unwrap().status,
        "missing"
    );

    let icloud_name1 = r1
        .results
        .iter()
        .find(|r| r.label == "iCloud Drive")
        .unwrap()
        .backup_file
        .clone()
        .unwrap();
    assert_eq!(
        std::fs::read(icloud_dir.join(&icloud_name1)).unwrap(),
        b"kdbx-version-1-bytes"
    );

    let r2 = run_multi_cloud_backup(&src, &targets);
    assert_eq!(r2.copied, 0);
    assert_eq!(r2.unchanged, 2);

    std::fs::write(&src, b"kdbx-version-2-bytes").unwrap();
    let r3 = run_multi_cloud_backup(&src, &targets);
    assert_eq!(r3.copied, 2);

    std::fs::write(&src, b"kdbx-version-3-bytes").unwrap();
    let r4 = run_multi_cloud_backup(&src, &targets);
    assert_eq!(r4.copied, 2);

    let matching_in_icloud: Vec<String> = std::fs::read_dir(&icloud_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| is_matching_backup_file(n, "chenj", Some("kdbx")))
        .collect();
    assert_eq!(matching_in_icloud.len(), 2);
    assert!(icloud_dir.join("unrelated.txt").exists());
    assert!(icloud_dir.join("other_20260101_000000.kdbx").exists());

    let matching_in_gdrive: Vec<String> = std::fs::read_dir(&gdrive_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| is_matching_backup_file(n, "chenj", Some("kdbx")))
        .collect();
    assert_eq!(matching_in_gdrive.len(), 3);
    assert_eq!(std::fs::read(&src).unwrap(), b"kdbx-version-3-bytes");
}
