use std::fmt;
use std::io::Read;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::error::RpcError;

pub const DEFAULT_RPC_TIMEOUT_MS: u64 = 5_000;
pub const MAX_RPC_TIMEOUT_MS: u64 = 30_000;
pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_LEDGER_KEYS_PER_CALL: usize = 25;

/// Strict read-only JSON-RPC method allowlist.
/// It is structurally impossible for `signcheck-rpc` to invoke `sendTransaction` or `simulateTransaction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
enum RpcMethod {
    GetNetwork,
    GetLatestLedger,
    GetLedgerEntries,
}

impl RpcMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::GetNetwork => "getNetwork",
            Self::GetLatestLedger => "getLatestLedger",
            Self::GetLedgerEntries => "getLedgerEntries",
        }
    }
}

#[derive(Clone)]
pub struct RpcConfig {
    pub url: String,
    pub timeout_ms: u64,
    pub headers: Vec<(String, String)>,
    pub allow_insecure_http: bool,
}

impl fmt::Debug for RpcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, _)| (k.as_str(), "<REDACTED>"))
            .collect();
        f.debug_struct("RpcConfig")
            .field("url", &sanitize_url(&self.url))
            .field("timeout_ms", &self.timeout_ms)
            .field("headers", &redacted)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

impl RpcConfig {
    pub fn parse_header(raw: &str) -> Result<(String, String), RpcError> {
        let Some((name, value)) = raw.split_once(':') else {
            return Err(RpcError::InvalidConfig {
                detail: "RPC header must be formatted as 'Name: Value'".to_string(),
            });
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty()
            || value.is_empty()
            || name.contains('\r')
            || name.contains('\n')
            || value.contains('\r')
            || value.contains('\n')
        {
            return Err(RpcError::InvalidConfig {
                detail: "RPC header name or value is empty or contains invalid control characters"
                    .to_string(),
            });
        }
        Ok((name.to_string(), value.to_string()))
    }

    pub fn validate(&self) -> Result<String, RpcError> {
        if self.timeout_ms == 0 || self.timeout_ms > MAX_RPC_TIMEOUT_MS {
            return Err(RpcError::InvalidConfig {
                detail: format!(
                    "rpc-timeout-ms must be between 1 and {MAX_RPC_TIMEOUT_MS}, got {}",
                    self.timeout_ms
                ),
            });
        }

        let trimmed = self.url.trim();
        let (scheme, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| RpcError::InvalidConfig {
                detail: "RPC URL must include an explicit scheme (https://)".to_string(),
            })?;

        let scheme_lower = scheme.to_ascii_lowercase();
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or("");
        let host = if host_port.starts_with('[') {
            host_port
                .split(']')
                .next()
                .map(|s| format!("{s}]"))
                .unwrap_or_default()
        } else {
            host_port.split(':').next().unwrap_or("").to_string()
        };

        if host.is_empty() {
            return Err(RpcError::InvalidConfig {
                detail: "RPC URL must include a non-empty host".to_string(),
            });
        }

        match scheme_lower.as_str() {
            "https" => {}
            "http" => {
                let is_loopback = matches!(
                    host.to_ascii_lowercase().as_str(),
                    "127.0.0.1" | "localhost" | "[::1]"
                );
                if !self.allow_insecure_http || !is_loopback {
                    return Err(RpcError::InvalidConfig {
                        detail: "plain http:// is only permitted for loopback hosts (127.0.0.1, ::1, localhost) with --allow-insecure-http".to_string(),
                    });
                }
            }
            _ => {
                return Err(RpcError::InvalidConfig {
                    detail: format!("unsupported RPC URL scheme '{scheme_lower}'"),
                });
            }
        }

        Ok(sanitize_url(trimmed))
    }
}

pub fn sanitize_url(url: &str) -> String {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    if let Some((scheme, rest)) = without_query.split_once("://") {
        let mut parts = rest.splitn(2, '/');
        let authority = parts.next().unwrap_or("");
        let path = parts.next();
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        match path {
            Some(p) if !p.is_empty() => format!("{scheme}://{host_port}/{p}"),
            _ => format!("{scheme}://{host_port}"),
        }
    } else {
        without_query.to_string()
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse<T> {
    result: Option<T>,
    error: Option<JsonRpcErrorObj>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetNetworkResponse {
    pub passphrase: String,
    #[serde(default)]
    pub protocol_version: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetLatestLedgerResponse {
    pub id: String,
    pub sequence: u32,
    #[serde(default)]
    pub protocol_version: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerEntryResult {
    pub key: String,
    pub xdr: String,
    #[serde(default)]
    pub live_until_ledger_seq: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetLedgerEntriesResponse {
    #[serde(default)]
    pub entries: Option<Vec<LedgerEntryResult>>,
    #[serde(default)]
    pub latest_ledger: u32,
}

pub struct RpcClient {
    config: RpcConfig,
    sanitized_url: String,
    agent: ureq::Agent,
}

impl fmt::Debug for RpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcClient")
            .field("config", &self.config)
            .field("sanitized_url", &self.sanitized_url)
            .finish()
    }
}

impl RpcClient {
    pub fn new(config: RpcConfig) -> Result<Self, RpcError> {
        let sanitized_url = config.validate()?;
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(config.timeout_ms))
            .redirects(0)
            .build();
        Ok(Self {
            config,
            sanitized_url,
            agent,
        })
    }

    pub fn sanitized_url(&self) -> &str {
        &self.sanitized_url
    }

    fn call<T: for<'de> Deserialize<'de>>(
        &self,
        method: RpcMethod,
        params: Option<Value>,
    ) -> Result<T, RpcError> {
        let mut body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method.as_str(),
        });
        if let Some(p) = params {
            body["params"] = p;
        }

        let mut req = self
            .agent
            .post(&self.config.url)
            .set("Content-Type", "application/json");
        for (name, val) in &self.config.headers {
            req = req.set(name, val);
        }

        let resp = match req.send_json(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => {
                return Err(RpcError::Transport {
                    detail: format!(
                        "RPC endpoint {} returned HTTP status {code}",
                        self.sanitized_url
                    ),
                });
            }
            Err(ureq::Error::Transport(t)) => {
                return Err(RpcError::Transport {
                    detail: format!(
                        "RPC transport failure talking to {}: {}",
                        self.sanitized_url,
                        t.kind()
                    ),
                });
            }
        };

        let status = resp.status();
        if (300..400).contains(&status) {
            return Err(RpcError::Transport {
                detail: format!("RPC redirect (HTTP {status}) refused"),
            });
        }

        let mut buf = Vec::new();
        resp.into_reader()
            .take((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| RpcError::Transport {
                detail: format!("failed reading RPC response body: {e}"),
            })?;

        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(RpcError::Protocol {
                detail: format!("RPC response exceeded maximum {MAX_RESPONSE_BYTES} bytes"),
            });
        }

        let parsed: JsonRpcResponse<T> =
            serde_json::from_slice(&buf).map_err(|e| RpcError::Protocol {
                detail: format!("invalid JSON-RPC response: {e}"),
            })?;

        if let Some(err) = parsed.error {
            return Err(RpcError::Protocol {
                detail: format!("JSON-RPC error {}: {}", err.code, err.message),
            });
        }

        parsed.result.ok_or_else(|| RpcError::Protocol {
            detail: "JSON-RPC response missing result field".to_string(),
        })
    }

    pub fn get_network(&self) -> Result<GetNetworkResponse, RpcError> {
        self.call(RpcMethod::GetNetwork, None)
    }

    pub fn get_latest_ledger(&self) -> Result<GetLatestLedgerResponse, RpcError> {
        self.call(RpcMethod::GetLatestLedger, None)
    }

    pub fn get_ledger_entries(&self, keys: &[String]) -> Result<Vec<LedgerEntryResult>, RpcError> {
        let mut all = Vec::new();
        for chunk in keys.chunks(MAX_LEDGER_KEYS_PER_CALL) {
            let resp: GetLedgerEntriesResponse =
                self.call(RpcMethod::GetLedgerEntries, Some(json!({ "keys": chunk })))?;
            if let Some(entries) = resp.entries {
                all.extend(entries);
            }
        }
        Ok(all)
    }
}
