use crate::error::IpcError;
use crate::protocol::SealedFrame;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub struct PendingSession {
    secret: StaticSecret,
    pub_bytes: [u8; 32],
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SessionKeys {
    c2s: [u8; 32],
    s2c: [u8; 32],
}

pub struct EphemeralSession {
    session_id: String,
    sas_code: String,
    is_client: bool,
    keys: SessionKeys,
    send_seq: u64,
    recv_high_water: u64,
}

impl EphemeralSession {
    pub fn initiate() -> (PendingSession, String) {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let secret = StaticSecret::from(raw);
        raw.zeroize();
        let pub_key = PublicKey::from(&secret);
        let pub_bytes = *pub_key.as_bytes();
        (PendingSession { secret, pub_bytes }, B64.encode(pub_bytes))
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn sas_code(&self) -> &str {
        &self.sas_code
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<SealedFrame, IpcError> {
        self.send_seq = self.send_seq.saturating_add(1);
        let key = if self.is_client {
            &self.keys.c2s
        } else {
            &self.keys.s2c
        };
        let cipher = XChaCha20Poly1305::new(key.into());
        let mut nonce_bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let aad = format!("{}:{}", self.session_id, self.send_seq);
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| IpcError::CryptoFailed)?;
        let mut blob = Vec::with_capacity(24 + ct.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ct);
        Ok(SealedFrame {
            session_id: self.session_id.clone(),
            seq: self.send_seq,
            ciphertext_b64: B64.encode(blob),
        })
    }

    pub fn open(&mut self, frame: &SealedFrame) -> Result<Vec<u8>, IpcError> {
        if frame.seq <= self.recv_high_water {
            return Err(IpcError::ReplayDetected);
        }
        let blob = B64
            .decode(&frame.ciphertext_b64)
            .map_err(|_| IpcError::CryptoFailed)?;
        if blob.len() < 40 {
            return Err(IpcError::CryptoFailed);
        }
        let key = if self.is_client {
            &self.keys.s2c
        } else {
            &self.keys.c2s
        };
        let cipher = XChaCha20Poly1305::new(key.into());
        let aad = format!("{}:{}", frame.session_id, frame.seq);
        let plain = cipher
            .decrypt(
                XNonce::from_slice(&blob[..24]),
                Payload {
                    msg: &blob[24..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| IpcError::CryptoFailed)?;
        self.recv_high_water = frame.seq;
        Ok(plain)
    }
}

impl PendingSession {
    pub fn complete(
        self,
        peer_pub_b64: &str,
        is_client: bool,
    ) -> Result<EphemeralSession, IpcError> {
        let peer_raw = B64
            .decode(peer_pub_b64)
            .map_err(|_| IpcError::InvalidMessage("invalid peer public key".to_string()))?;
        let peer_arr: [u8; 32] = peer_raw.try_into().map_err(|_| {
            IpcError::InvalidMessage("peer public key must be 32 bytes".to_string())
        })?;
        let peer_pub = PublicKey::from(peer_arr);
        let shared = self.secret.diffie_hellman(&peer_pub);

        let (client_pub, server_pub) = if is_client {
            (self.pub_bytes, peer_arr)
        } else {
            (peer_arr, self.pub_bytes)
        };

        let mut salt = Vec::with_capacity(64);
        salt.extend_from_slice(&client_pub);
        salt.extend_from_slice(&server_pub);

        let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
        let mut c2s = [0u8; 32];
        let mut s2c = [0u8; 32];
        hk.expand(b"wire-pass-ipc-c2s-v1", &mut c2s)
            .map_err(|_| IpcError::CryptoFailed)?;
        hk.expand(b"wire-pass-ipc-s2c-v1", &mut s2c)
            .map_err(|_| IpcError::CryptoFailed)?;

        let mut sas_hasher = Sha256::new();
        sas_hasher.update(b"wire-pass-sas-v1:");
        sas_hasher.update(shared.as_bytes());
        sas_hasher.update(client_pub);
        sas_hasher.update(server_pub);
        let digest = sas_hasher.finalize();
        let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
        let sas_code = format!("{num:06}");

        Ok(EphemeralSession {
            session_id: format!("sess-{}", Uuid::new_v4()),
            sas_code,
            is_client,
            keys: SessionKeys { c2s, s2c },
            send_seq: 0,
            recv_high_water: 0,
        })
    }
}
