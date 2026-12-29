use std::time::Duration;
use wire_pass_ipc::error::IpcError;
use wire_pass_ipc::limiter::DomainRateLimiter;
use wire_pass_ipc::protocol::{BrowserRequest, BrowserResponse, IpcChannel};
use wire_pass_ipc::session::EphemeralSession;
use wire_pass_ipc::transport::{read_frame, write_frame};

#[test]
fn ephemeral_ecdh_produces_matching_sas_and_blocks_replay_and_tamper() {
    let (client_init, client_pub) = EphemeralSession::initiate();
    let (server_init, server_pub) = EphemeralSession::initiate();

    let mut client = client_init.complete(&server_pub, true).unwrap();
    let mut server = server_init.complete(&client_pub, false).unwrap();

    assert_eq!(client.sas_code(), server.sas_code());
    assert_eq!(client.sas_code().len(), 6);

    let frame1 = client.seal(b"fill-github-credential").unwrap();
    let plain1 = server.open(&frame1).unwrap();
    assert_eq!(plain1, b"fill-github-credential");

    assert!(matches!(
        server.open(&frame1),
        Err(IpcError::ReplayDetected)
    ));

    let mut tampered = client.seal(b"second-request").unwrap();
    if let Some(byte) = tampered.ciphertext_b64.pop() {
        tampered
            .ciphertext_b64
            .push(if byte == 'A' { 'B' } else { 'A' });
    }
    assert!(server.open(&tampered).is_err());
}

#[test]
fn domain_rate_limiter_trips_circuit_breaker_on_harvesting() {
    let mut limiter = DomainRateLimiter::new(3, Duration::from_secs(5), 20);

    assert!(limiter.record("github.com").is_ok());
    assert!(limiter.record("github.com").is_ok());
    assert!(limiter.record("gitlab.com").is_ok());
    assert!(limiter.record("cloudflare.com").is_ok());

    assert!(matches!(
        limiter.record("bank.example.com"),
        Err(IpcError::CircuitTripped { .. })
    ));

    assert!(limiter.is_tripped());
    limiter.reset();
    assert!(!limiter.is_tripped());
    assert!(limiter.record("github.com").is_ok());
}

#[test]
fn browser_protocol_exposes_only_origin_scoped_requests() {
    let req = BrowserRequest::QueryOrigin {
        origin: "https://github.com".to_string(),
    };
    let json = serde_json::to_string(&req).unwrap();
    let parsed: BrowserRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, req);
    assert_eq!(IpcChannel::Browser.as_str(), "browser");

    let unlock_req = BrowserRequest::RequestUnlock;
    let unlock_json = serde_json::to_string(&unlock_req).unwrap();
    assert_eq!(unlock_json, r#"{"op":"request_unlock"}"#);
    assert_eq!(
        serde_json::from_str::<BrowserRequest>(&unlock_json).unwrap(),
        BrowserRequest::RequestUnlock
    );

    let unlock_resp = BrowserResponse::UnlockRequested {
        state: "locked".to_string(),
    };
    let resp_json = serde_json::to_string(&unlock_resp).unwrap();
    assert_eq!(
        serde_json::from_str::<BrowserResponse>(&resp_json).unwrap(),
        unlock_resp
    );
}

#[tokio::test]
async fn duplex_transport_roundtrip_and_oversized_frame_rejection() {
    let (mut server, mut client) = tokio::io::duplex(4096);

    let server_task = tokio::spawn(async move {
        let data = read_frame(&mut server).await.unwrap();
        write_frame(&mut server, &data).await.unwrap();
    });

    write_frame(&mut client, b"hello-wire-pass-ipc")
        .await
        .unwrap();
    let echo = read_frame(&mut client).await.unwrap();
    assert_eq!(echo, b"hello-wire-pass-ipc");
    server_task.await.unwrap();

    let oversized = vec![0u8; 5 * 1024 * 1024];
    let mut sink = Vec::new();
    assert!(matches!(
        write_frame(&mut sink, &oversized).await,
        Err(IpcError::FrameTooLarge(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_peer_verification_accepts_same_user() {
    let (mut server, mut client) = tokio::net::UnixStream::pair().unwrap();

    let server_task = tokio::spawn(async move {
        let peer = wire_pass_ipc::peer::inspect_unix_peer(&server).unwrap();
        wire_pass_ipc::peer::verify_same_user(&peer).unwrap();
        let data = read_frame(&mut server).await.unwrap();
        write_frame(&mut server, &data).await.unwrap();
    });

    write_frame(&mut client, b"unix-peer-ok").await.unwrap();
    let echo = read_frame(&mut client).await.unwrap();
    assert_eq!(echo, b"unix-peer-ok");
    server_task.await.unwrap();
}
