use biokey_r503::frame;
use ed25519_dalek::{Signer, SigningKey};
use std::collections::{BTreeSet, VecDeque};
use std::io::{self, Read, Write};
use std::sync::atomic::AtomicBool;
use wire_pass_bio::biokey::{
    deduplicate_serial_port_names, select_active_biokey_port, BioKeyConfig, BioKeyLedColor,
    BioKeyLedMode, BioKeyProvider, BioKeySession, MockBioKeyTransport, BIOKEY_DEFAULT_ADDRESS,
    BIOKEY_DEFAULT_BAUD, BIOKEY_DEFAULT_PASSWORD, BIOKEY_USB_PID, BIOKEY_USB_VID,
};
use wire_pass_bio::error::BioError;
use wire_pass_bio::external_plugin::{SignedChallengeResponse, SignedPluginProvider};
use wire_pass_bio::fido2::{
    build_hmac_secret_request, cose_key_from_p256_public, decode_ctaphid_response,
    decrypt_hmac_secret_output, encode_ctaphid_packets, parse_cose_p256_public, parse_ctap2_status,
    parse_get_info_cbor, Ctap2MockTransport, Fido2BioProvider, CTAPHID_CBOR, CTAPHID_KEEPALIVE,
};
use wire_pass_bio::provider::{
    BiometricPolicy, DeviceTransport, TrustBoundary, UnlockChallenge, UnlockProvider,
};
use wire_pass_bio::usb_db::{classify_usb_device, DeviceDriverKind};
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
fn usb_database_identifies_external_fido2_biokey_cdc_and_raw_readers() {
    let yubi_bio = classify_usb_device(0x1050, 0x0407).unwrap();
    assert_eq!(yubi_bio.driver, DeviceDriverKind::Fido2CtapBio);
    assert_eq!(yubi_bio.trust_boundary, TrustBoundary::HardwareCryptoBound);

    let feitian = classify_usb_device(0x096e, 0x085b).unwrap();
    assert_eq!(feitian.driver, DeviceDriverKind::Fido2CtapBio);

    let goodix = classify_usb_device(0x27c6, 0x538d).unwrap();
    assert_eq!(goodix.driver, DeviceDriverKind::UsbRawFingerprint);

    let biokey = classify_usb_device(BIOKEY_USB_VID, BIOKEY_USB_PID).unwrap();
    assert_eq!(biokey.driver, DeviceDriverKind::BioKeyCdc);
    assert_eq!(biokey.trust_boundary, TrustBoundary::ExternalBiometricGate);
    assert!(biokey.supports_on_chip_enroll);
    assert_eq!(
        serde_json::to_value(DeviceDriverKind::BioKeyCdc).unwrap(),
        serde_json::json!("biokey_cdc")
    );
    assert_eq!(
        serde_json::to_value(DeviceTransport::BioKeyCdc).unwrap(),
        serde_json::json!("biokey_cdc")
    );

    assert_eq!(
        select_active_biokey_port(
            "/dev/cu.usbmodem3101",
            &["/dev/cu.usbmodem3101".to_string()],
            &["/dev/cu.usbmodem9999".to_string()]
        ),
        "/dev/cu.usbmodem3101"
    );
    assert_eq!(
        select_active_biokey_port(
            "/dev/cu.usbmodem3101",
            &["/dev/cu.usbmodem2101".to_string()],
            &["/dev/cu.usbmodem2101".to_string()]
        ),
        "/dev/cu.usbmodem2101"
    );
    assert_eq!(
        select_active_biokey_port("/dev/cu.usbmodem3101", &[], &[]),
        "/dev/cu.usbmodem3101"
    );

    assert!(classify_usb_device(0x1a86, 0x7523).is_none());
    assert!(classify_usb_device(0x0403, 0x6001).is_none());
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
fn biokey_provider_enforces_allowed_slots_score_and_lifecycle() {
    let config = BioKeyConfig {
        port_path: "/dev/cu.usbmodem1101".to_string(),
        device_secret: [0x77u8; 32],
        allowed_slots: vec![3],
        min_score: 60,
    };

    let ok_transport = MockBioKeyTransport::matching(3, 120);
    let provider = BioKeyProvider::with_transport(config.clone(), ok_transport);
    let assertion = provider
        .authenticate(&sample_challenge(CompartmentId::Daily))
        .unwrap();
    assert_eq!(assertion.verified_slot, Some(3));
    assert_eq!(assertion.confidence, Some(120));
    assert_eq!(assertion.secret_material.len(), 32);
    assert!(provider.enroll_slot(Some(1)).is_ok());
    assert!(provider.delete_slot(1).is_ok());

    let low_score =
        BioKeyProvider::with_transport(config.clone(), MockBioKeyTransport::matching(3, 30));
    assert!(matches!(
        low_score.authenticate(&sample_challenge(CompartmentId::Daily)),
        Err(BioError::VerificationFailed(_))
    ));

    let wrong_slot =
        BioKeyProvider::with_transport(config.clone(), MockBioKeyTransport::matching(9, 150));
    assert!(matches!(
        wrong_slot.authenticate(&sample_challenge(CompartmentId::Daily)),
        Err(BioError::VerificationFailed(_))
    ));

    let no_match = BioKeyProvider::with_transport(config, MockBioKeyTransport::no_match());
    assert!(matches!(
        no_match.authenticate(&sample_challenge(CompartmentId::Daily)),
        Err(BioError::VerificationFailed(_))
    ));
    assert!(no_match.enroll_slot(Some(1)).is_err());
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
    let forged_msg = SignedChallengeResponse {
        challenge_id: chg.challenge_id.clone(),
        nonce: "nonce-3".to_string(),
        timestamp_ms: now_ms,
        signature_b64: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            wrong_key
                .sign(SignedPluginProvider::canonical_message(&chg, now_ms, "nonce-3").as_bytes())
                .to_bytes(),
        ),
    };
    assert!(matches!(
        provider.verify_response(&chg, &forged_msg),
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

#[test]
fn biokey_sdk_session_runs_inventory_auto_enroll_identify_notepad_led_and_delete() {
    let deduped = deduplicate_serial_port_names(vec![
        "/dev/tty.usbmodem1101".to_string(),
        "/dev/cu.usbmodem1101".to_string(),
        "/dev/ttyACM0".to_string(),
    ]);
    assert_eq!(
        deduped,
        vec![
            "/dev/cu.usbmodem1101".to_string(),
            "/dev/ttyACM0".to_string()
        ]
    );

    struct FakeBioKeyWire {
        tx_buf: Vec<u8>,
        rx_buf: VecDeque<u8>,
        get_image_ex_script: VecDeque<u8>,
        templates: BTreeSet<u16>,
        notepad: [[u8; 32]; 16],
        led_calls: Vec<[u8; 4]>,
        search_target: Option<(u16, u16)>,
        password: u32,
    }

    impl FakeBioKeyWire {
        fn push_ack(&mut self, code: u8, payload: &[u8]) {
            let mut body = Vec::with_capacity(1 + payload.len());
            body.push(code);
            body.extend_from_slice(payload);
            let pkt = frame(7, &body, BIOKEY_DEFAULT_ADDRESS).unwrap();
            self.rx_buf.extend(pkt);
        }

        fn process_command(&mut self, payload: &[u8]) {
            match payload.first().copied() {
                Some(0x13) if payload.len() == 5 => {
                    let pwd = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                    if pwd == self.password {
                        self.push_ack(0, &[]);
                    } else {
                        self.push_ack(0x13, &[]);
                    }
                }
                Some(0x0F) => {
                    self.push_ack(
                        0,
                        &[
                            0x00, 0x00, 0x00, 0x09, 0x00, 0xC8, 0x00, 0x03, 0xFF, 0xFF, 0xFF, 0xFF,
                            0x00, 0x02, 0x00, 0x06,
                        ],
                    );
                }
                Some(0x1D) => {
                    let [hi, lo] = (self.templates.len() as u16).to_be_bytes();
                    self.push_ack(0, &[hi, lo]);
                }
                Some(0x1F) if payload.len() == 2 => {
                    let page = u16::from(payload[1]);
                    let mut bits = [0u8; 32];
                    for &slot in &self.templates {
                        if slot / 256 == page {
                            let idx = usize::from(slot % 256);
                            bits[idx / 8] |= 1u8 << (idx % 8);
                        }
                    }
                    self.push_ack(0, &bits);
                }
                Some(0x36) => {
                    self.push_ack(0, &[]);
                }
                Some(0x35) if payload.len() == 5 => {
                    self.led_calls
                        .push([payload[1], payload[2], payload[3], payload[4]]);
                    self.push_ack(0, &[]);
                }
                Some(0x28) => {
                    let code = self.get_image_ex_script.pop_front().unwrap_or(0);
                    self.push_ack(code, &[]);
                }
                Some(0x02) if payload.len() == 2 => {
                    self.push_ack(0, &[]);
                }
                Some(0x04) if payload.len() == 6 => {
                    let count = u16::from_be_bytes([payload[4], payload[5]]);
                    assert_eq!(count, 200);
                    match self.search_target {
                        Some((slot, score)) if self.templates.contains(&slot) => {
                            let [sh, sl] = slot.to_be_bytes();
                            let [ch, cl] = score.to_be_bytes();
                            self.push_ack(0, &[sh, sl, ch, cl]);
                        }
                        _ => self.push_ack(9, &[]),
                    }
                }
                Some(0x31) if payload.len() == 6 => {
                    let req_slot = payload[1];
                    let chosen = if req_slot < 200 {
                        req_slot
                    } else {
                        (0u8..200u8)
                            .find(|s| !self.templates.contains(&u16::from(*s)))
                            .unwrap_or(0)
                    };
                    self.templates.insert(u16::from(chosen));
                    for step in 1u8..=14u8 {
                        self.push_ack(0, &[step, 0]);
                    }
                    self.push_ack(0, &[15, chosen]);
                }
                Some(0x0C) if payload.len() == 5 => {
                    let start = u16::from_be_bytes([payload[1], payload[2]]);
                    let count = u16::from_be_bytes([payload[3], payload[4]]);
                    for s in start..start.saturating_add(count) {
                        self.templates.remove(&s);
                    }
                    self.push_ack(0, &[]);
                }
                Some(0x18) if payload.len() == 34 => {
                    let page = usize::from(payload[1]);
                    if page < 16 {
                        self.notepad[page].copy_from_slice(&payload[2..34]);
                        self.push_ack(0, &[]);
                    } else {
                        self.push_ack(0x18, &[]);
                    }
                }
                Some(0x19) if payload.len() == 2 => {
                    let page = usize::from(payload[1]);
                    if page < 16 {
                        let page_bytes = self.notepad[page];
                        self.push_ack(0, &page_bytes);
                    } else {
                        self.push_ack(0x18, &[]);
                    }
                }
                _ => self.push_ack(1, &[]),
            }
        }
    }

    impl Write for FakeBioKeyWire {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx_buf.extend_from_slice(buf);
            while self.tx_buf.len() >= 9 {
                let len = usize::from(u16::from_be_bytes([self.tx_buf[7], self.tx_buf[8]]));
                if self.tx_buf.len() < 9 + len {
                    break;
                }
                let payload = self.tx_buf[9..9 + len - 2].to_vec();
                self.tx_buf.drain(..9 + len);
                self.process_command(&payload);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Read for FakeBioKeyWire {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.rx_buf.len());
            for b in buf.iter_mut().take(n) {
                *b = self.rx_buf.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    let wire = FakeBioKeyWire {
        tx_buf: Vec::new(),
        rx_buf: VecDeque::new(),
        get_image_ex_script: VecDeque::from(vec![2, 2, 2, 0, 2, 2, 2, 0]),
        templates: BTreeSet::new(),
        notepad: [[0u8; 32]; 16],
        led_calls: Vec::new(),
        search_target: Some((3, 165)),
        password: BIOKEY_DEFAULT_PASSWORD,
    };

    let mut session = BioKeySession::new(wire, BIOKEY_DEFAULT_ADDRESS, BIOKEY_DEFAULT_PASSWORD);
    let info = session
        .probe("/dev/cu.usbmodem1101", BIOKEY_DEFAULT_BAUD)
        .unwrap();
    assert_eq!(info.capacity, 200);
    assert_eq!(info.template_count, 0);
    assert!(info.slots.is_empty());
    assert!(info.sensor_ok);

    assert!(matches!(
        session.identify(),
        Err(BioError::VerificationFailed(_))
    ));

    let secret = [0xABu8; 32];
    session.write_notepad(0, &secret).unwrap();
    assert_eq!(session.read_notepad(0).unwrap(), secret);

    session
        .set_aura_led(BioKeyLedMode::Breathing, 0x60, BioKeyLedColor::Cyan, 2)
        .unwrap();

    let enrolled_3 = session
        .auto_enroll(Some(3), "/dev/cu.usbmodem1101", BIOKEY_DEFAULT_BAUD)
        .unwrap();
    assert_eq!(enrolled_3.enrolled_slot, Some(3));
    assert_eq!(enrolled_3.device.slots, vec![3]);
    assert_eq!(enrolled_3.device.template_count, 1);

    assert!(session
        .auto_enroll(Some(3), "/dev/cu.usbmodem1101", BIOKEY_DEFAULT_BAUD)
        .is_err());

    let enrolled_auto = session
        .auto_enroll(None, "/dev/cu.usbmodem1101", BIOKEY_DEFAULT_BAUD)
        .unwrap();
    assert_eq!(enrolled_auto.enrolled_slot, Some(0));
    assert_eq!(enrolled_auto.device.slots, vec![0, 3]);

    let matched = session.identify().unwrap();
    assert_eq!(matched.slot_id, 3);
    assert_eq!(matched.score, 165);

    let after_delete = session
        .delete_slot(3, "/dev/cu.usbmodem1101", BIOKEY_DEFAULT_BAUD)
        .unwrap();
    assert_eq!(after_delete.slots, vec![0]);
    assert_eq!(after_delete.template_count, 1);

    assert!(matches!(
        session.identify(),
        Err(BioError::VerificationFailed(_))
    ));

    let cancel_now = AtomicBool::new(true);
    assert!(matches!(
        session.identify_cancellable(&cancel_now),
        Err(BioError::UserCancelled)
    ));

    let inner = session.into_inner();
    assert!(!inner.led_calls.is_empty());
    assert_eq!(inner.led_calls.last().copied().map(|c| c[0]), Some(4));
}

#[test]
fn biokey_hid_smart_protocol_validates_frames_state_machine_heartbeats_and_fail_closed() {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use wire_pass_bio::biokey_hid::{
        choose_biokey_hid_endpoint, crc32_ieee, pack_control_report, pack_event_report,
        resolve_biokey_unlock_mode, BioKeyHidEndpoint, BioKeyHidPort, BioKeyMode, BioKeySmartEvent,
        BioKeySmartSessionConfig, MockBioKeyHidPort, BK_BUSY, BK_DOWN, BK_FAULT, BK_MATCH, BK_MISS,
        BK_PING, BK_PONG, BK_QUALITY, BK_READY, BK_START, BK_STOP, BK_UP,
    };
    use wire_pass_bio::error::BioError;
    use wire_pass_bio::provider::DeviceTransport;
    use wire_pass_bio::usb_db::DeviceDriverKind;

    assert_eq!(
        serde_json::to_value(DeviceDriverKind::BioKeyHid).unwrap(),
        serde_json::json!("biokey_hid")
    );
    assert_eq!(
        serde_json::to_value(DeviceTransport::BioKeyHid).unwrap(),
        serde_json::json!("biokey_hid")
    );

    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    let token = 0x0102_0304u32;
    let start_pkt = pack_control_report(BK_START, token);
    assert_eq!(start_pkt[0], 0);
    assert_eq!(&start_pkt[1..5], b"BKZ1");
    assert_eq!(start_pkt[5], BK_START);
    assert_eq!(
        u32::from_be_bytes([start_pkt[9], start_pkt[10], start_pkt[11], start_pkt[12]]),
        token
    );
    assert_eq!(
        u32::from_be_bytes([start_pkt[61], start_pkt[62], start_pkt[63], start_pkt[64]]),
        crc32_ieee(&start_pkt[1..61])
    );

    let endpoints = vec![
        BioKeyHidEndpoint {
            path: "hid://one".to_string(),
            serial: "BOARD-A".to_string(),
            product: "BioKey".to_string(),
            release_number: 0x0121,
            firmware_version: "1.2.1".to_string(),
            supports_smart_ring_led: true,
        },
        BioKeyHidEndpoint {
            path: "hid://two".to_string(),
            serial: "BOARD-B".to_string(),
            product: "BioKey".to_string(),
            release_number: 0x0121,
            firmware_version: "1.2.1".to_string(),
            supports_smart_ring_led: true,
        },
    ];
    assert!(choose_biokey_hid_endpoint(&endpoints, None).is_err());
    assert!(choose_biokey_hid_endpoint(&endpoints, Some("MISSING")).is_err());
    let picked = choose_biokey_hid_endpoint(&endpoints, Some("BOARD-B")).unwrap();
    assert_eq!(picked.path, "hid://two");

    assert_eq!(
        resolve_biokey_unlock_mode(BioKeyMode::Auto, true, true, false, false),
        BioKeyMode::Hid
    );
    assert_eq!(
        resolve_biokey_unlock_mode(BioKeyMode::Auto, false, true, false, false),
        BioKeyMode::Cdc
    );
    assert_eq!(
        resolve_biokey_unlock_mode(BioKeyMode::Auto, true, true, true, false),
        BioKeyMode::Cdc
    );
    assert_eq!(
        resolve_biokey_unlock_mode(BioKeyMode::Cdc, true, true, false, false),
        BioKeyMode::Cdc
    );
    assert_eq!(
        resolve_biokey_unlock_mode(BioKeyMode::Hid, true, true, false, false),
        BioKeyMode::Hid
    );

    let stale = pack_event_report(BK_MATCH, 0, 0, token ^ 1, 1, 0, 99);
    let frames = VecDeque::from(vec![
        stale.to_vec(),
        pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec(),
        pack_event_report(BK_PONG, 0, 0, token, 0, 0, 0).to_vec(),
        pack_event_report(BK_DOWN, 0, 0, token, 2, 0, 0).to_vec(),
        pack_event_report(BK_MISS, 0, 0, token, 3, 0, 0).to_vec(),
        pack_event_report(BK_UP, 0, 0, token, 4, 0, 0).to_vec(),
        pack_event_report(BK_DOWN, 0, 0, token, 5, 0, 0).to_vec(),
        pack_event_report(BK_QUALITY, 40, 3, token, 6, 0, 0).to_vec(),
        pack_event_report(BK_UP, 0, 0, token, 7, 0, 0).to_vec(),
        pack_event_report(BK_DOWN, 0, 0, token, 8, 0, 0).to_vec(),
        pack_event_report(BK_MATCH, 0, 0, token, 9, 0, 88).to_vec(),
    ]);
    let mut mock = MockBioKeyHidPort::new("BOARD-A", frames);
    let cancel = AtomicBool::new(false);
    let mut seen = Vec::new();
    let cfg = BioKeySmartSessionConfig {
        token,
        heartbeat: Duration::from_millis(20),
        lease_timeout: Duration::from_millis(400),
        max_wait: Duration::from_secs(2),
        busy_retries: 0,
        post_match_led_grace: Duration::ZERO,
    };
    let hit =
        wire_pass_bio::biokey_hid::wait_for_match_with_config(&mut mock, &cancel, &cfg, |ev| {
            seen.push(ev.clone())
        })
        .unwrap();
    assert_eq!(hit.slot_id, 0);
    assert_eq!(hit.score, 88);
    assert!(seen.contains(&BioKeySmartEvent::Ready));
    assert!(seen.contains(&BioKeySmartEvent::Unmatched));
    assert!(seen.contains(&BioKeySmartEvent::PoorImage {
        command: 40,
        ack: 3
    }));
    assert!(seen.contains(&BioKeySmartEvent::FingerUp));
    assert_eq!(mock.sent_ops().first().copied(), Some(BK_START));
    assert_eq!(mock.sent_ops().last().copied(), Some(BK_STOP));

    let mut bad_crc = pack_event_report(BK_MATCH, 0, 0, token, 2, 1, 90);
    bad_crc[60] ^= 1;
    let invalid_cases = vec![
        vec![
            pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec(),
            bad_crc.to_vec(),
        ],
        vec![
            pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec(),
            pack_event_report(BK_MATCH, 0, 0, token, 2, 1, 90).to_vec(),
        ],
        vec![
            pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec(),
            pack_event_report(BK_READY, 0, 0, token, 2, 0, 0).to_vec(),
        ],
        vec![
            pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec(),
            pack_event_report(BK_DOWN, 0, 0, token, 3, 0, 0).to_vec(),
        ],
        vec![
            pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec(),
            vec![1, 2, 3],
        ],
        vec![
            pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec(),
            pack_event_report(BK_FAULT, 19, 254, token, 2, 0, 0).to_vec(),
        ],
    ];
    for case in invalid_cases {
        let mut p = MockBioKeyHidPort::new("BOARD-A", VecDeque::from(case));
        let err =
            wire_pass_bio::biokey_hid::wait_for_match_with_config(&mut p, &cancel, &cfg, |_| {});
        assert!(matches!(err, Err(BioError::ProtocolError(_))));
    }

    let mut busy_port = MockBioKeyHidPort::new(
        "BOARD-A",
        VecDeque::from(vec![
            pack_event_report(BK_BUSY, 0, 0, token, 0, 0, 0).to_vec()
        ]),
    );
    let busy_err = wire_pass_bio::biokey_hid::wait_for_match_with_config(
        &mut busy_port,
        &cancel,
        &cfg,
        |_| {},
    );
    assert!(matches!(busy_err, Err(BioError::DeviceBusy(_))));

    let mut cancel_port = MockBioKeyHidPort::new(
        "BOARD-A",
        VecDeque::from(vec![
            pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec()
        ]),
    );
    let cancel_flag = AtomicBool::new(false);
    let cancel_cfg = BioKeySmartSessionConfig {
        token,
        heartbeat: Duration::from_millis(1),
        lease_timeout: Duration::from_millis(300),
        max_wait: Duration::from_millis(200),
        busy_retries: 0,
        post_match_led_grace: Duration::ZERO,
    };
    let cancel_err = wire_pass_bio::biokey_hid::wait_for_match_with_config(
        &mut cancel_port,
        &cancel_flag,
        &cancel_cfg,
        |ev| {
            if matches!(ev, BioKeySmartEvent::Ready) {
                std::thread::sleep(Duration::from_millis(5));
                cancel_flag.store(true, Ordering::Release);
            }
        },
    );
    assert!(matches!(cancel_err, Err(BioError::UserCancelled)));
    assert!(cancel_port.sent_ops().contains(&BK_PING) || cancel_port.sent_ops().contains(&BK_STOP));
    assert_eq!(cancel_port.sent_ops().last().copied(), Some(BK_STOP));
    let _serial_check = cancel_port.serial();
}

#[test]
fn biokey_hid_waits_post_match_led_grace_before_sending_stop() {
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};
    use wire_pass_bio::biokey_hid::{
        format_bcd_version, pack_event_report, BioKeySmartSessionConfig, MockBioKeyHidPort,
        BIOKEY_HID_RING_LED_MIN_BCD, BK_DOWN, BK_MATCH, BK_READY, BK_STOP,
    };

    assert_eq!(format_bcd_version(0x0120), "1.2.0");
    assert_eq!(format_bcd_version(0x0121), "1.2.1");
    assert_eq!(BIOKEY_HID_RING_LED_MIN_BCD, 0x0121);
    assert!(BioKeySmartSessionConfig::default().post_match_led_grace >= Duration::from_millis(600));
    let token = 0xCAFE_1234;
    let frames = VecDeque::from(vec![
        pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec(),
        pack_event_report(BK_DOWN, 0, 0, token, 2, 0, 0).to_vec(),
        pack_event_report(BK_MATCH, 0, 0, token, 3, 2, 110).to_vec(),
    ]);
    let mut port = MockBioKeyHidPort::new("BOARD-LED", frames);
    let cancel = AtomicBool::new(false);
    let cfg = BioKeySmartSessionConfig {
        token,
        heartbeat: Duration::from_secs(2),
        lease_timeout: Duration::from_secs(6),
        max_wait: Duration::from_secs(2),
        busy_retries: 0,
        post_match_led_grace: Duration::from_millis(40),
    };
    let started = Instant::now();
    let hit =
        wire_pass_bio::biokey_hid::wait_for_match_with_config(&mut port, &cancel, &cfg, |_| {})
            .unwrap();
    assert_eq!(hit.slot_id, 2);
    assert!(started.elapsed() >= Duration::from_millis(35));
    assert_eq!(port.sent_ops().last().copied(), Some(BK_STOP));
}

#[test]
fn biokey_hid_post_match_led_grace_exits_early_on_cancel() {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use wire_pass_bio::biokey_hid::{
        pack_event_report, BioKeySmartEvent, BioKeySmartSessionConfig, MockBioKeyHidPort, BK_DOWN,
        BK_MATCH, BK_READY, BK_STOP,
    };

    let token = 0xBEEF_4321;
    let frames = VecDeque::from(vec![
        pack_event_report(BK_READY, 0, 0, token, 1, 0, 0).to_vec(),
        pack_event_report(BK_DOWN, 0, 0, token, 2, 0, 0).to_vec(),
        pack_event_report(BK_MATCH, 0, 0, token, 3, 4, 125).to_vec(),
    ]);
    let mut port = MockBioKeyHidPort::new("BOARD-LED-CANCEL", frames);
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let cfg = BioKeySmartSessionConfig {
        token,
        heartbeat: Duration::from_secs(2),
        lease_timeout: Duration::from_secs(6),
        max_wait: Duration::from_secs(2),
        busy_retries: 0,
        post_match_led_grace: Duration::from_secs(2),
    };
    let started = Instant::now();
    let hit =
        wire_pass_bio::biokey_hid::wait_for_match_with_config(&mut port, &cancel, &cfg, |ev| {
            if matches!(ev, BioKeySmartEvent::Matched { .. }) {
                let flag = Arc::clone(&cancel_trigger);
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(35));
                    flag.store(true, Ordering::Release);
                });
            }
        })
        .unwrap();
    assert_eq!(hit.slot_id, 4);
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(port.sent_ops().last().copied(), Some(BK_STOP));
}
