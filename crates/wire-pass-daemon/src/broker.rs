use crate::error::DaemonError;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::process::Command;
use url::Url;
use zeroize::Zeroizing;

pub const REDACTED_MARKER: &str = "[REDACTED:wire-pass]";

#[derive(Debug, Clone)]
pub struct InjectedEnvSecret {
    pub env_name: String,
    pub handle: String,
    pub secret_value: Zeroizing<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub redacted_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCallResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub fn redact_secrets(input: &str, secrets: &[String]) -> String {
    let mut output = input.to_string();
    for secret in secrets {
        if secret.len() < 4 {
            continue;
        }
        let b64 = B64.encode(secret.as_bytes());
        let b64_url = B64_URL.encode(secret.as_bytes());
        let url_encoded: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
        for variant in [
            secret.as_str(),
            b64.as_str(),
            b64_url.as_str(),
            url_encoded.as_str(),
        ] {
            if variant.len() >= 4 && output.contains(variant) {
                output = output.replace(variant, REDACTED_MARKER);
            }
        }
    }
    output
}

pub fn run_with_injected_secrets(
    command: &[String],
    injected: &[InjectedEnvSecret],
) -> Result<BrokerExecResult, DaemonError> {
    let program = command
        .first()
        .ok_or_else(|| DaemonError::ExecFailed("empty command".to_string()))?;
    let mut cmd = Command::new(program);
    if command.len() > 1 {
        cmd.args(&command[1..]);
    }
    let mut secrets = Vec::with_capacity(injected.len());
    for item in injected {
        cmd.env(&item.env_name, item.secret_value.as_str());
        secrets.push(item.secret_value.as_str().to_string());
    }

    let output = cmd
        .output()
        .map_err(|err| DaemonError::ExecFailed(format!("failed to spawn {program}: {err}")))?;
    let raw_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let raw_stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    let stdout = redact_secrets(&raw_stdout, &secrets);
    let stderr = redact_secrets(&raw_stderr, &secrets);
    let redacted_count =
        stdout.matches(REDACTED_MARKER).count() + stderr.matches(REDACTED_MARKER).count();

    Ok(BrokerExecResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
        redacted_count,
    })
}

pub fn validate_proxy_target(
    target_url: &str,
    allowed_hosts: &[String],
) -> Result<Url, DaemonError> {
    if allowed_hosts.is_empty() {
        return Err(DaemonError::HostNotAllowed(
            "entry has empty allowed_hosts allowlist".to_string(),
        ));
    }
    let parsed = Url::parse(target_url)
        .map_err(|err| DaemonError::ProxyFailed(format!("invalid url: {err}")))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(DaemonError::HostNotAllowed(format!(
            "unsupported scheme {scheme}"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| DaemonError::HostNotAllowed("missing host".to_string()))?
        .to_ascii_lowercase();

    let permitted = allowed_hosts.iter().any(|pattern| {
        let norm = pattern.trim().to_ascii_lowercase();
        if let Some(suffix) = norm.strip_prefix("*.") {
            host == suffix || host.ends_with(&format!(".{suffix}"))
        } else {
            host == norm
        }
    });
    if !permitted {
        return Err(DaemonError::HostNotAllowed(host));
    }
    Ok(parsed)
}

pub fn sanitize_url_for_audit(raw_url: &str) -> String {
    match Url::parse(raw_url) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

pub fn is_sensitive_proxy_response_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "set-cookie" | "location" | "www-authenticate" | "proxy-authenticate" | "authorization"
    )
}

pub fn filter_proxy_response_headers(
    headers: &[(String, String)],
    secrets: &[String],
) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| !is_sensitive_proxy_response_header(name))
        .map(|(name, val)| (name.clone(), redact_secrets(val, secrets)))
        .collect()
}

pub async fn execute_proxy_http_request(
    method: &str,
    target_url: &str,
    allowed_hosts: &[String],
    inject_header_template: &str,
    secret_value: &str,
    extra_headers: &[(String, String)],
    body: Option<String>,
) -> Result<ProxyCallResult, DaemonError> {
    let parsed = validate_proxy_target(target_url, allowed_hosts)?;
    let http_method = Method::from_bytes(method.as_bytes())
        .map_err(|_| DaemonError::ProxyFailed(format!("invalid http method {method}")))?;

    let (hdr_name, hdr_val_tpl) = inject_header_template.split_once(':').ok_or_else(|| {
        DaemonError::ProxyFailed("inject_header must use 'Name: Value' format".to_string())
    })?;
    let hdr_val = hdr_val_tpl.trim().replace("{{secret}}", secret_value);

    let is_loopback = parsed
        .host_str()
        .is_some_and(|h| h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]");
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15));
    if is_loopback {
        builder = builder.no_proxy();
    }
    let client = builder
        .build()
        .map_err(|err| DaemonError::ProxyFailed(err.to_string()))?;

    let mut req = client.request(http_method, parsed);
    for (k, v) in extra_headers {
        if !k.eq_ignore_ascii_case(hdr_name.trim()) {
            req = req.header(k, v);
        }
    }
    req = req.header(hdr_name.trim(), hdr_val);
    if let Some(payload) = body {
        req = req.body(payload);
    }

    let resp = req
        .send()
        .await
        .map_err(|err| DaemonError::ProxyFailed(err.to_string()))?;
    let status = resp.status().as_u16();
    let secrets = vec![secret_value.to_string()];
    let raw_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(name, val)| (name.to_string(), val.to_str().unwrap_or("").to_string()))
        .collect();
    let resp_headers = filter_proxy_response_headers(&raw_headers, &secrets);
    let raw_body = resp
        .text()
        .await
        .map_err(|err| DaemonError::ProxyFailed(err.to_string()))?;
    let safe_body = redact_secrets(&raw_body, &secrets);

    Ok(ProxyCallResult {
        status,
        headers: resp_headers,
        body: safe_body,
    })
}
