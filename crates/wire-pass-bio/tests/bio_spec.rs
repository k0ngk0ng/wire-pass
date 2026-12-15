use ed25519_dalek::{Signer, SigningKey};
use wire_pass_bio::error::BioError;
use wire_pass_bio::external_plugin::{SignedChallengeResponse, SignedPluginProvider};
use wire_pass_bio::fido2::{
    build_hmac_secret_request, cose_key_from_p256_public, decode_ctaphid_response,
    decrypt_hmac_secret_output, encode_ctaphid_packets, parse_cose_p256_public, parse_ctap2_status,
    parse_get_info_cbor, Ctap2MockTransport, Fido2BioProvider, CTAPHID_CBOR, CTAPHID_KEEPALIVE,
};
use wire_pass_bio::provider::{BiometricPolicy, TrustBoundary, UnlockChallenge, UnlockProvider};
use wire_pass_bio::usb_db::{classify_usb_device, DeviceDriverKind};
use wire_pass_bio::usb_serial_moc::{
    build_moc_packet, parse_moc_packet, MocConfig, MockMocTransport, UsbSerialMocProvider,
    MOC_ACK_OK, MOC_PID_ACK, MOC_PID_COMMAND,
};
use wire_pass_core::schema::CompartmentId;

fn sample_challenge(compartment: CompartmentId) -> UnlockChallenge {
    UnlockChallenge {
        challenge_id: "chg-1".to_string(),
        vault_id: "vault-abc".to_string(),
        slot_id: "slot-1".to_string(),
        compartment,
        prompt: "Touch external fingerprint sensor".to_string(),
        salt: vec![0xAA; 32],
        credential_id: vec![0xBB; 16],
    }
}

#[test]
fn usb_database_identifies_external_fido2_and_usb_fingerprint_readers() {
    let yubi_bio = classify_usb_device(0x1050, 0x0407).unwrap();
    assert_eq!(yubi_bio.driver, DeviceDriverKind::Fido2CtapBio);
    assert_eq!(yubi_bio.trust_boundary, TrustBoundary::HardwareCryptoBound);

    let feitian = classify_usb_device(0x096e, 0x085b).unwrap();
    assert_eq!(feitian.driver, DeviceDriverKind::Fido2CtapBio);

    let goodix = classify_usb_device(0x27c6, 0x538d).unwrap();
    assert_eq!(goodix.driver, DeviceDriverKind::UsbRawFingerprint);

    let ch340_moc = classify_usb_device(0x1a86, 0x7523).unwrap();
    assert_eq!(ch340_moc.driver, DeviceDriverKind::UsbSerialMatchOnChip);
    assert_eq!(
        ch340_moc.trust_boundary,
        TrustBoundary::ExternalBiometricGate
    );

    assert!(classify_usb_device(0xFFFF, 0xFFFF).is_none());
}

#[test]
fn ctaphid_fragmentation_reassembly_and_error_handling() {
    let cid = [0x11, 0x22, 0x33, 0x44];
    let payload: Vec<u8> = (0u8..180u8).collect();
    let frames = encode_ctaphid_packets(cid, CTAPHID_CBOR, &payload).unwrap();
    assert!(frames.len() >= 3);

    let mut stream = Vec::new();
    let keepalive = encode_ctaphid_packets(cid, CTAPHID_KEEPALIVE, &[0x02]).unwrap();
    stream.extend(keepalive);
    stream.extend(frames);

    let (cmd, decoded) = decode_ctaphid_response(cid, &stream).unwrap();
    assert_eq!(cmd, CTAPHID_CBOR);
    assert_eq!(decoded, payload);

    assert!(matches!(
        parse_ctap2_status(&[0x3F]),
        Err(BioError::VerificationFailed(_))
    ));
    assert!(matches!(
        parse_ctap2_status(&[0x27]),
        Err(BioError::UserCancelled)
    ));
    assert!(matches!(
        parse_ctap2_status(&[0x2E]),
        Err(BioError::DeviceNotFound(_))
    ));
}

#[test]
fn fido2_bio_provider_derives_deterministic_hmac_secret_and_handles_rejection() {
    let transport = Ctap2MockTransport::new([0x42u8; 32], true);
    let provider = Fido2BioProvider::with_transport("fido2-ext-1", "YubiKey Bio USB", transport);
    assert_eq!(
        provider.trust_boundary(),
        TrustBoundary::HardwareCryptoBound
    );

    let chg = sample_challenge(CompartmentId::Critical);
    let assertion_1 = provider.authenticate(&chg).unwrap();
    let assertion_2 = provider.authenticate(&chg).unwrap();
    assert_eq!(assertion_1.secret_material.len(), 32);
    assert_eq!(
        assertion_1.secret_material.as_slice(),
        assertion_2.secret_material.as_slice()
    );

    let failing_transport = Ctap2MockTransport::new([0x42u8; 32], false);
    let failing_provider =
        Fido2BioProvider::with_transport("fido2-ext-2", "Rejected Bio Key", failing_transport);
    assert!(matches!(
        failing_provider.authenticate(&chg),
        Err(BioError::VerificationFailed(_))
    ));
}

#[test]
fn usb_serial_moc_packet_checksum_and_matching_policy() {
    let pkt = build_moc_packet(0xFFFF_FFFF, MOC_PID_COMMAND, &[0x01]).unwrap();
    let parsed = parse_moc_packet(&pkt).unwrap();
    assert_eq!(parsed.pid, MOC_PID_COMMAND);
    assert_eq!(parsed.payload, vec![0x01]);

    let mut bad_checksum = pkt.clone();
    if let Some(last) = bad_checksum.last_mut() {
        *last ^= 0x01;
    }
    assert!(matches!(
        parse_moc_packet(&bad_checksum),
        Err(BioError::ProtocolError(_))
    ));

    let ack = build_moc_packet(
        0xFFFF_FFFF,
        MOC_PID_ACK,
        &[MOC_ACK_OK, 0x00, 0x03, 0x00, 0x78],
    )
    .unwrap();
    let parsed_ack = parse_moc_packet(&ack).unwrap();
    assert_eq!(parsed_ack.payload[0], MOC_ACK_OK);

    let config = MocConfig {
        port_path: "/dev/cu.wchusbserial-mock".to_string(),
        device_secret: [0x77u8; 32],
        allowed_slots: vec![3],
        min_confidence: 60,
    };

    let ok_transport = MockMocTransport::matching(3, 120);
    let provider = UsbSerialMocProvider::with_transport(config.clone(), ok_transport);
    let assertion = provider
        .authenticate(&sample_challenge(CompartmentId::Daily))
        .unwrap();
    assert_eq!(assertion.verified_slot, Some(3));
    assert_eq!(assertion.confidence, Some(120));
    assert_eq!(assertion.secret_material.len(), 32);

    let low_conf =
        UsbSerialMocProvider::with_transport(config.clone(), MockMocTransport::matching(3, 30));
    assert!(matches!(
        low_conf.authenticate(&sample_challenge(CompartmentId::Daily)),
        Err(BioError::VerificationFailed(_))
    ));

    let wrong_slot =
        UsbSerialMocProvider::with_transport(config.clone(), MockMocTransport::matching(9, 150));
    assert!(matches!(
        wrong_slot.authenticate(&sample_challenge(CompartmentId::Daily)),
        Err(BioError::VerificationFailed(_))
    ));

    let no_match = UsbSerialMocProvider::with_transport(config, MockMocTransport::no_match());
    assert!(matches!(
        no_match.authenticate(&sample_challenge(CompartmentId::Daily)),
        Err(BioError::VerificationFailed(_))
    ));
}

#[test]
fn signed_external_plugin_blocks_forged_expired_and_replayed_assertions() {
    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let provider = SignedPluginProvider::new(
        "ext-plugin-1",
        "External Fingerprint Bridge",
        verifying_key,
        [0x99u8; 32],
        TrustBoundary::ExternalBiometricGate,
    );

    let chg = sample_challenge(CompartmentId::Daily);
    let now_ms = chrono::Utc::now().timestamp_millis();
    let msg = SignedPluginProvider::canonical_message(&chg, now_ms, "nonce-1");
    let sig = signing_key.sign(msg.as_bytes());
    let valid_resp = SignedChallengeResponse {
        challenge_id: chg.challenge_id.clone(),
        nonce: "nonce-1".to_string(),
        timestamp_ms: now_ms,
        signature_b64: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            sig.to_bytes(),
        ),
    };

    assert!(provider.verify_response(&chg, &valid_resp).is_ok());

    assert!(matches!(
        provider.verify_response(&chg, &valid_resp),
        Err(BioError::ReplayDetected)
    ));

    let expired_ms = now_ms - 60_000;
    let expired_msg = SignedPluginProvider::canonical_message(&chg, expired_ms, "nonce-2");
    let expired_sig = signing_key.sign(expired_msg.as_bytes());
    let expired_resp = SignedChallengeResponse {
        challenge_id: chg.challenge_id.clone(),
        nonce: "nonce-2".to_string(),
        timestamp_ms: expired_ms,
        signature_b64: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            expired_sig.to_bytes(),
        ),
    };
    assert!(matches!(
        provider.verify_response(&chg, &expired_resp),
        Err(BioError::ExpiredChallenge)
    ));

    let wrong_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let forged_msg = SignedPluginProvider::canonical_message(&chg, now_ms, "nonce-3");
    let forged_sig = wrong_key.sign(forged_msg.as_bytes());
    let forged_resp = SignedChallengeResponse {
        challenge_id: chg.challenge_id.clone(),
        nonce: "nonce-3".to_string(),
        timestamp_ms: now_ms,
        signature_b64: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            forged_sig.to_bytes(),
        ),
    };
    assert!(matches!(
        provider.verify_response(&chg, &forged_resp),
        Err(BioError::VerificationFailed(_))
    ));
}

#[test]
fn ctap2_ecdh_hmac_secret_cose_and_get_info_protocol_roundtrip() {
    let auth_secret = p256::ecdh::EphemeralSecret::random(&mut rand::thread_rng());
    let auth_pub = p256::PublicKey::from(&auth_secret);
    let auth_cose = cose_key_from_p256_public(&auth_pub).unwrap();
    let parsed_auth_pub = parse_cose_p256_public(&auth_cose).unwrap();
    assert_eq!(parsed_auth_pub, auth_pub);

    let salt = [0xABu8; 32];
    let (ext_req, shared_secret) = build_hmac_secret_request(&parsed_auth_pub, &salt).unwrap();
    assert_eq!(ext_req.salt_enc.len(), 32);
    assert_eq!(ext_req.salt_auth.len(), 16);

    let plat_pub = parse_cose_p256_public(&ext_req.key_agreement_cose).unwrap();
    let auth_shared = auth_secret.diffie_hellman(&plat_pub);
    let auth_shared_hash = <sha2::Sha256 as sha2::Digest>::digest(auth_shared.raw_secret_bytes());
    assert_eq!(auth_shared_hash.as_slice(), shared_secret.as_slice());

    let raw_output = [0x5Cu8; 32];
    let enc_output =
        wire_pass_bio::fido2::aes256_cbc_encrypt_zero_iv(&shared_secret, &raw_output).unwrap();
    let decrypted = decrypt_hmac_secret_output(&shared_secret, &enc_output).unwrap();
    assert_eq!(decrypted.as_slice(), &raw_output);
    assert!(decrypt_hmac_secret_output(&shared_secret, &[0u8; 15]).is_err());

    let info_val = ciborium::Value::Map(vec![
        (
            ciborium::Value::Integer(1.into()),
            ciborium::Value::Array(vec![ciborium::Value::Text("FIDO_2_1".to_string())]),
        ),
        (
            ciborium::Value::Integer(2.into()),
            ciborium::Value::Array(vec![ciborium::Value::Text("hmac-secret".to_string())]),
        ),
        (
            ciborium::Value::Integer(4.into()),
            ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("uv".to_string()),
                    ciborium::Value::Bool(true),
                ),
                (
                    ciborium::Value::Text("bioEnroll".to_string()),
                    ciborium::Value::Bool(true),
                ),
            ]),
        ),
    ]);
    let mut cbor = Vec::new();
    ciborium::into_writer(&info_val, &mut cbor).unwrap();
    let info = parse_get_info_cbor(&cbor).unwrap();
    assert!(info.supports_hmac_secret);
    assert!(info.supports_uv);
    assert!(info.supports_bio_enroll);
}

#[test]
fn usb_serial_moc_supports_on_chip_enrollment_and_deletion() {
    let config = MocConfig {
        port_path: "/dev/cu.wchusbserial-mock".to_string(),
        device_secret: [0x77u8; 32],
        allowed_slots: vec![1, 2],
        min_confidence: 60,
    };
    let ok_provider =
        UsbSerialMocProvider::with_transport(config.clone(), MockMocTransport::matching(1, 130));
    assert!(ok_provider.enroll_slot(1).is_ok());
    assert!(ok_provider.delete_slot(1).is_ok());

    let bad_provider = UsbSerialMocProvider::with_transport(config, MockMocTransport::no_match());
    assert!(bad_provider.enroll_slot(1).is_err());
}

#[test]
fn policy_enforces_trust_boundary_for_critical_compartment() {
    let strict = BiometricPolicy {
        allow_gate_for_critical: false,
    };
    assert!(strict
        .check(CompartmentId::Critical, TrustBoundary::HardwareCryptoBound)
        .is_ok());
    assert!(strict
        .check(
            CompartmentId::Critical,
            TrustBoundary::ExternalBiometricGate
        )
        .is_err());
    assert!(strict
        .check(CompartmentId::Daily, TrustBoundary::ExternalBiometricGate)
        .is_ok());

    let permissive = BiometricPolicy {
        allow_gate_for_critical: true,
    };
    assert!(permissive
        .check(
            CompartmentId::Critical,
            TrustBoundary::ExternalBiometricGate
        )
        .is_ok());
}
