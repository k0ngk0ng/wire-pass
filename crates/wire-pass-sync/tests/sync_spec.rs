#![allow(clippy::unwrap_used)]

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::routing::any;
use axum::Router;
use chrono::Utc;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use wire_pass_core::kdbx::{open_kdbx_file, save_kdbx4_atomic};
use wire_pass_core::kdbx_model::{CompositeKey, KdbxDatabase, KdbxEntry, KdbxKdfParams};
use wire_pass_sync::s3::sign_s3_headers;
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
