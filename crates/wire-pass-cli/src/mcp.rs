use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub struct McpToolCatalog;

impl McpToolCatalog {
    pub fn names() -> [&'static str; 4] {
        [
            "list_credential_handles",
            "run_command_with_credential",
            "http_request_with_credential",
            "list_active_leases",
        ]
    }

    pub fn descriptors() -> Value {
        json!([
            {
                "name": "list_credential_handles",
                "description": "List available non-secret credential handles and allowed hosts for AI Secret Broker.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            },
            {
                "name": "run_command_with_credential",
                "description": "Execute a subprocess with credentials injected directly into env vars by wire-passd; stdout and stderr are automatically scrubbed of secret bytes.",
                "inputSchema": {
                    "type": "object",
                    "required": ["command", "env_refs"],
                    "properties": {
                        "caller": { "type": "string" },
                        "command": { "type": "array", "items": { "type": "string" } },
                        "env_refs": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["env", "handle"],
                                "properties": {
                                    "env": { "type": "string" },
                                    "handle": { "type": "string" }
                                }
                            }
                        },
                        "lease_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "http_request_with_credential",
                "description": "Send an HTTP request through wire-passd proxy which injects the secret header only if the target host matches the credential allowlist.",
                "inputSchema": {
                    "type": "object",
                    "required": ["handle", "method", "url"],
                    "properties": {
                        "caller": { "type": "string" },
                        "handle": { "type": "string" },
                        "method": { "type": "string" },
                        "url": { "type": "string" },
                        "body": { "type": "string" },
                        "lease_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "list_active_leases",
                "description": "List currently active time-boxed AI credential leases.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }
        ])
    }
}

pub async fn handle_mcp_message(msg: Value, daemon_url: &str, bearer_token: &str) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    if method == "notifications/initialized" {
        return None;
    }

    let id_val = id.unwrap_or(Value::Null);
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "wire-pass-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": { "tools": McpToolCatalog::descriptors() }
        })),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let res = dispatch_tool(tool_name, args, daemon_url, bearer_token).await;
            match res {
                Ok(data) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&data).unwrap_or_default() }],
                        "isError": false
                    }
                })),
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "content": [{ "type": "text", "text": err }],
                        "isError": true
                    }
                })),
            }
        }
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": { "code": -32601, "message": format!("method not found: {other}") }
        })),
    }
}

async fn dispatch_tool(
    name: &str,
    args: Value,
    daemon_url: &str,
    bearer_token: &str,
) -> Result<Value, String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let base = daemon_url.trim_end_matches('/');
    match name {
        "list_credential_handles" => {
            let resp = client
                .get(format!("{base}/v1/agent/handles"))
                .bearer_auth(bearer_token)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_daemon_resp(resp).await
        }
        "list_active_leases" => {
            let resp = client
                .get(format!("{base}/v1/agent/leases"))
                .bearer_auth(bearer_token)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_daemon_resp(resp).await
        }
        "run_command_with_credential" => {
            let caller = args
                .get("caller")
                .and_then(Value::as_str)
                .unwrap_or("mcp-agent");
            let command: Vec<String> = args
                .get("command")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let env_refs: Vec<(String, String)> = args
                .get("env_refs")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let env = item.get("env")?.as_str()?.to_string();
                            let handle = item.get("handle")?.as_str()?.to_string();
                            Some((env, handle))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let lease_id = args.get("lease_id").and_then(Value::as_str);
            let resp = client
                .post(format!("{base}/v1/agent/run"))
                .bearer_auth(bearer_token)
                .json(&json!({
                    "caller": caller,
                    "command": command,
                    "env_refs": env_refs,
                    "lease_id": lease_id
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_daemon_resp(resp).await
        }
        "http_request_with_credential" => {
            let caller = args
                .get("caller")
                .and_then(Value::as_str)
                .unwrap_or("mcp-agent");
            let handle = args
                .get("handle")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing handle".to_string())?;
            let method = args.get("method").and_then(Value::as_str).unwrap_or("GET");
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing url".to_string())?;
            let body = args.get("body").and_then(Value::as_str);
            let lease_id = args.get("lease_id").and_then(Value::as_str);
            let resp = client
                .post(format!("{base}/v1/agent/proxy"))
                .bearer_auth(bearer_token)
                .json(&json!({
                    "caller": caller,
                    "handle": handle,
                    "method": method,
                    "url": url,
                    "headers": [],
                    "body": body,
                    "lease_id": lease_id
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            parse_daemon_resp(resp).await
        }
        other => Err(format!("unknown mcp tool: {other}")),
    }
}

async fn parse_daemon_resp(resp: reqwest::Response) -> Result<Value, String> {
    let status = resp.status();
    let body: Value = resp.json().await.map_err(|e| e.to_string())?;
    if status.is_success() {
        Ok(body)
    } else {
        Err(body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("daemon request failed")
            .to_string())
    }
}

pub async fn run_mcp_stdio(daemon_url: &str, bearer_token: &str) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(err) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": err.to_string() }
                });
                writeln!(writer, "{err_resp}").map_err(|e| e.to_string())?;
                writer.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };
        if let Some(reply) = handle_mcp_message(msg, daemon_url, bearer_token).await {
            writeln!(writer, "{reply}").map_err(|e| e.to_string())?;
            writer.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
