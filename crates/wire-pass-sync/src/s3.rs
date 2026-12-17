use crate::SyncError;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, SyncError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| SyncError::InvalidConfig("hmac init failed".to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn uri_encode_path(path: &str) -> String {
    let mut out = String::new();
    for b in path.as_bytes() {
        let ch = *b as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~' | '/') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}

pub fn build_s3_object_url(
    endpoint: &str,
    bucket: &str,
    key: &str,
    path_style: bool,
) -> Result<String, SyncError> {
    let base = Url::parse(endpoint.trim())
        .map_err(|e| SyncError::InvalidConfig(format!("invalid s3 endpoint: {e}")))?;
    let clean_key = key.trim().trim_start_matches('/');
    let clean_bucket = bucket.trim().trim_matches('/');
    let scheme = base.scheme();
    let host = base
        .host_str()
        .ok_or_else(|| SyncError::InvalidConfig("s3 endpoint missing host".to_string()))?;
    let port_suffix = base.port().map(|p| format!(":{p}")).unwrap_or_default();
    if path_style {
        Ok(format!(
            "{scheme}://{host}{port_suffix}/{clean_bucket}/{clean_key}"
        ))
    } else {
        Ok(format!(
            "{scheme}://{clean_bucket}.{host}{port_suffix}/{clean_key}"
        ))
    }
}

#[allow(clippy::too_many_arguments)]
pub fn sign_s3_headers(
    method: &str,
    object_url: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: &str,
    payload: &[u8],
    now: DateTime<Utc>,
) -> Result<Vec<(String, String)>, SyncError> {
    let parsed = Url::parse(object_url)
        .map_err(|e| SyncError::InvalidConfig(format!("invalid s3 url: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| SyncError::InvalidConfig("missing host".to_string()))?;
    let host_header = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let canonical_uri = uri_encode_path(parsed.path());
    let mut query_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    query_pairs.sort();
    let canonical_query = query_pairs
        .into_iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                url::form_urlencoded::byte_serialize(k.as_bytes()).collect::<String>(),
                url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join("&");

    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);

    let mut header_list = vec![
        ("host".to_string(), host_header),
        ("x-amz-content-sha256".to_string(), payload_hash.clone()),
        ("x-amz-date".to_string(), amz_date.clone()),
    ];
    if !session_token.trim().is_empty() {
        header_list.push((
            "x-amz-security-token".to_string(),
            session_token.trim().to_string(),
        ));
    }
    header_list.sort_by(|a, b| a.0.cmp(&b.0));

    let canonical_headers: String = header_list
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let signed_headers: String = header_list
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let scope = format!("{date_stamp}/{}/s3/aws4_request", region.trim());
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", secret_access_key.trim()).as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, region.trim().as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        access_key_id.trim()
    );

    let mut out = vec![
        ("x-amz-content-sha256".to_string(), payload_hash),
        ("x-amz-date".to_string(), amz_date),
        ("authorization".to_string(), auth),
    ];
    if !session_token.trim().is_empty() {
        out.push((
            "x-amz-security-token".to_string(),
            session_token.trim().to_string(),
        ));
    }
    Ok(out)
}
