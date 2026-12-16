use crate::error::CoreError;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use quick_xml::events::Event;
use quick_xml::Reader;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub fn generate_keyfile_v2_xml() -> String {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut raw[..]);
    let hash_prefix = Sha256::digest(&raw[..]);
    let hash_hex = hex::encode_upper(&hash_prefix[..4]);
    let key_hex = Zeroizing::new(hex::encode_upper(&raw[..]));

    let mut formatted = String::with_capacity(96);
    for (idx, chunk) in key_hex.as_bytes().chunks(8).enumerate() {
        if idx % 4 == 0 {
            formatted.push_str("\n            ");
        } else {
            formatted.push(' ');
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            formatted.push_str(s);
        }
    }
    formatted.push_str("\n        ");

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile>\n    <Meta>\n        <Version>2.0</Version>\n    </Meta>\n    <Key>\n        <Data Hash=\"{hash_hex}\">{formatted}</Data>\n    </Key>\n</KeyFile>\n"
    )
}

pub fn write_keyfile_v2(path: &Path) -> Result<String, CoreError> {
    let xml = generate_keyfile_v2_xml();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, xml.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(xml)
}

pub fn parse_keyfile_bytes(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if bytes.is_empty() {
        return Err(CoreError::InvalidFormat("empty key file".to_string()));
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains("<KeyFile") {
            return parse_xml_keyfile(text);
        }
    }
    if bytes.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(bytes);
        return Ok(out);
    }
    if bytes.len() == 64 {
        if let Ok(text) = std::str::from_utf8(bytes) {
            if let Ok(decoded) = hex::decode(text) {
                if decoded.len() == 32 {
                    let mut out = Zeroizing::new([0u8; 32]);
                    out.copy_from_slice(&decoded);
                    return Ok(out);
                }
            }
        }
    }
    let digest = Sha256::digest(bytes);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    Ok(out)
}

pub fn load_keyfile(path: &Path) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let bytes = Zeroizing::new(fs::read(path)?);
    parse_keyfile_bytes(&bytes)
}

fn parse_xml_keyfile(xml: &str) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut in_version = false;
    let mut in_data = false;
    let mut version = String::new();
    let mut data_hash_attr: Option<String> = None;
    let mut data_text = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                b"Version" => in_version = true,
                b"Data" => {
                    in_data = true;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"Hash" {
                            if let Ok(val) = attr.unescape_value() {
                                data_hash_attr = Some(val.into_owned());
                            }
                        }
                    }
                }
                _ => {}
            },
            Ok(Event::End(e)) => match e.name().as_ref() {
                b"Version" => in_version = false,
                b"Data" => in_data = false,
                _ => {}
            },
            Ok(Event::Text(t)) => {
                if let Ok(s) = t.unescape() {
                    if in_version {
                        version.push_str(s.trim());
                    } else if in_data {
                        data_text.push_str(s.as_ref());
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(CoreError::InvalidFormat(format!(
                    "invalid xml keyfile: {e}"
                )));
            }
            _ => {}
        }
        buf.clear();
    }

    if version.starts_with("2.") {
        let compact: String = data_text.chars().filter(|c| !c.is_whitespace()).collect();
        let raw = Zeroizing::new(
            hex::decode(&compact)
                .map_err(|_| CoreError::InvalidFormat("invalid v2 keyfile hex".to_string()))?,
        );
        if raw.is_empty() {
            return Err(CoreError::InvalidFormat(
                "empty v2 keyfile data".to_string(),
            ));
        }
        if let Some(expected_hex) = data_hash_attr {
            let expected = hex::decode(expected_hex.trim()).map_err(|_| {
                CoreError::InvalidFormat("invalid v2 keyfile hash attribute".to_string())
            })?;
            let actual = Sha256::digest(&raw[..]);
            if expected.len() != 4 || !bool::from(actual[..4].ct_eq(&expected)) {
                return Err(CoreError::IntegrityError(
                    "keyfile v2 sha256 checksum mismatch".to_string(),
                ));
            }
        }
        let mut out = Zeroizing::new([0u8; 32]);
        if raw.len() == 32 {
            out.copy_from_slice(&raw);
        } else {
            out.copy_from_slice(&Sha256::digest(&raw[..]));
        }
        Ok(out)
    } else {
        let compact: String = data_text.chars().filter(|c| !c.is_whitespace()).collect();
        let raw = Zeroizing::new(
            B64.decode(compact.as_bytes())
                .map_err(|_| CoreError::InvalidFormat("invalid v1 keyfile base64".to_string()))?,
        );
        if raw.len() != 32 {
            return Err(CoreError::InvalidFormat(
                "v1 keyfile must decode to 32 bytes".to_string(),
            ));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        Ok(out)
    }
}
