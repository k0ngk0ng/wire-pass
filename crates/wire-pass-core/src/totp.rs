use crate::error::CoreError;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

pub fn generate_totp(
    secret_base32: &str,
    unix_secs: u64,
    digits: u32,
    period: u64,
    algo: TotpAlgorithm,
) -> Result<String, CoreError> {
    if period == 0 || digits == 0 || digits > 10 {
        return Err(CoreError::TotpError("invalid totp parameters".to_string()));
    }
    let cleaned: String = secret_base32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let key = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| CoreError::TotpError("invalid base32 secret".to_string()))?;

    let counter = (unix_secs / period).to_be_bytes();
    let hash_bytes: Vec<u8> = match algo {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(&key)
                .map_err(|_| CoreError::TotpError("hmac init failed".to_string()))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(&key)
                .map_err(|_| CoreError::TotpError("hmac init failed".to_string()))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(&key)
                .map_err(|_| CoreError::TotpError("hmac init failed".to_string()))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let last = *hash_bytes
        .last()
        .ok_or_else(|| CoreError::TotpError("empty hmac output".to_string()))?;
    let offset = (last & 0x0f) as usize;
    if offset + 4 > hash_bytes.len() {
        return Err(CoreError::TotpError("invalid hmac offset".to_string()));
    }
    let binary = ((u32::from(hash_bytes[offset] & 0x7f)) << 24)
        | (u32::from(hash_bytes[offset + 1]) << 16)
        | (u32::from(hash_bytes[offset + 2]) << 8)
        | u32::from(hash_bytes[offset + 3]);

    let modulo = 10u64.pow(digits);
    let code = u64::from(binary) % modulo;
    Ok(format!("{code:0width$}", width = digits as usize))
}
