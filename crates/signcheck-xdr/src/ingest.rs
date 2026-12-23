use std::io::{Cursor, Read};

use base64::Engine;
use stellar_xdr::{
    Error as XdrError, Limited, Limits, ReadXdr, SorobanAuthorizationEntry, TransactionEnvelope,
};

use crate::error::SigncheckXdrError;

/// Hard limit for raw base64 input bytes (~1 MiB decoded).
pub const MAX_BASE64_INPUT_BYTES: usize = 1_398_102;
/// Hard limit for decoded binary XDR bytes (1 MiB).
pub const MAX_BINARY_INPUT_BYTES: usize = 1_048_576;
/// Hard `stellar-xdr` recursive decode depth limit.
pub const MAX_XDR_DEPTH: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFormat {
    Auto,
    Base64,
    Binary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadType {
    Auto,
    Envelope,
    AuthEntry,
}

#[derive(Debug, Clone)]
pub enum DecodedPayload {
    TransactionEnvelope(Box<TransactionEnvelope>),
    SorobanAuthEntry(Box<SorobanAuthorizationEntry>),
}

/// Read raw bytes from any `Read` source with a strict pre-allocation upper bound.
/// Aborts immediately if the stream contains more than `max_bytes` bytes.
pub fn read_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, SigncheckXdrError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > max_bytes {
            return Err(SigncheckXdrError::InputTooLarge { limit: max_bytes });
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

/// Read and decode raw bytes into binary XDR bytes, enforcing size limits before unrestricted allocation.
pub fn ingest_raw_bytes(raw: &[u8], format: InputFormat) -> Result<Vec<u8>, SigncheckXdrError> {
    match format {
        InputFormat::Binary => {
            if raw.len() > MAX_BINARY_INPUT_BYTES {
                return Err(SigncheckXdrError::InputTooLarge {
                    limit: MAX_BINARY_INPUT_BYTES,
                });
            }
            if raw.is_empty() {
                return Err(SigncheckXdrError::InvalidInput {
                    detail: "empty binary XDR input".to_string(),
                });
            }
            Ok(raw.to_vec())
        }
        InputFormat::Base64 => decode_base64_bounded(raw),
        InputFormat::Auto => {
            if raw.len() > MAX_BASE64_INPUT_BYTES {
                return Err(SigncheckXdrError::InputTooLarge {
                    limit: MAX_BASE64_INPUT_BYTES,
                });
            }
            if raw.is_empty() {
                return Err(SigncheckXdrError::InvalidInput {
                    detail: "empty input".to_string(),
                });
            }
            // If it looks like ASCII base64 (ignoring whitespace), try base64 first.
            if looks_like_base64(raw) {
                if let Ok(decoded) = decode_base64_bounded(raw) {
                    return Ok(decoded);
                }
            }
            if raw.len() > MAX_BINARY_INPUT_BYTES {
                return Err(SigncheckXdrError::InputTooLarge {
                    limit: MAX_BINARY_INPUT_BYTES,
                });
            }
            Ok(raw.to_vec())
        }
    }
}

fn looks_like_base64(raw: &[u8]) -> bool {
    let mut saw_non_ws = false;
    for &b in raw {
        if b.is_ascii_whitespace() {
            continue;
        }
        saw_non_ws = true;
        if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=') {
            return false;
        }
    }
    saw_non_ws
}

fn decode_base64_bounded(raw: &[u8]) -> Result<Vec<u8>, SigncheckXdrError> {
    if raw.len() > MAX_BASE64_INPUT_BYTES {
        return Err(SigncheckXdrError::InputTooLarge {
            limit: MAX_BASE64_INPUT_BYTES,
        });
    }
    let cleaned: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Err(SigncheckXdrError::InvalidInput {
            detail: "empty base64 input".to_string(),
        });
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .map_err(|e| SigncheckXdrError::InvalidInput {
            detail: format!("invalid base64: {e}"),
        })?;
    if decoded.len() > MAX_BINARY_INPUT_BYTES {
        return Err(SigncheckXdrError::XdrTooLarge {
            limit: MAX_BINARY_INPUT_BYTES,
        });
    }
    Ok(decoded)
}

/// Decode a single XDR type under strict `Limits { depth: 32, len: 1_048_576 }`
/// and reject any trailing unconsumed bytes.
fn decode_xdr_exact<T: ReadXdr>(bytes: &[u8]) -> Result<T, SigncheckXdrError> {
    if bytes.len() > MAX_BINARY_INPUT_BYTES {
        return Err(SigncheckXdrError::XdrTooLarge {
            limit: MAX_BINARY_INPUT_BYTES,
        });
    }
    let limits = Limits {
        depth: MAX_XDR_DEPTH,
        len: MAX_BINARY_INPUT_BYTES,
    };
    let mut limited = Limited::new(Cursor::new(bytes), limits);
    let value = T::read_xdr(&mut limited).map_err(map_xdr_error)?;
    let consumed = limited.inner.position() as usize;
    if consumed < bytes.len() {
        return Err(SigncheckXdrError::XdrTrailingBytes {
            remaining: bytes.len() - consumed,
        });
    }
    Ok(value)
}

fn map_xdr_error(err: XdrError) -> SigncheckXdrError {
    match err {
        XdrError::DepthLimitExceeded | XdrError::LengthLimitExceeded => {
            SigncheckXdrError::XdrLimitExceeded {
                detail: err.to_string(),
            }
        }
        other => SigncheckXdrError::InvalidInput {
            detail: format!("XDR decode failed: {other}"),
        },
    }
}

/// Decode binary XDR bytes into either a `TransactionEnvelope` or standalone `SorobanAuthorizationEntry`.
pub fn decode_payload(
    xdr_bytes: &[u8],
    payload_type: PayloadType,
) -> Result<DecodedPayload, SigncheckXdrError> {
    match payload_type {
        PayloadType::Envelope => {
            let env = decode_xdr_exact::<TransactionEnvelope>(xdr_bytes)?;
            Ok(DecodedPayload::TransactionEnvelope(Box::new(env)))
        }
        PayloadType::AuthEntry => {
            let entry = decode_xdr_exact::<SorobanAuthorizationEntry>(xdr_bytes)?;
            Ok(DecodedPayload::SorobanAuthEntry(Box::new(entry)))
        }
        PayloadType::Auto => match decode_xdr_exact::<TransactionEnvelope>(xdr_bytes) {
            Ok(env) => Ok(DecodedPayload::TransactionEnvelope(Box::new(env))),
            Err(env_err) => {
                // If trailing bytes or limit exceeded on a valid envelope prefix, surface that immediately.
                if matches!(
                    env_err,
                    SigncheckXdrError::XdrTrailingBytes { .. }
                        | SigncheckXdrError::XdrLimitExceeded { .. }
                        | SigncheckXdrError::XdrTooLarge { .. }
                ) {
                    return Err(env_err);
                }
                match decode_xdr_exact::<SorobanAuthorizationEntry>(xdr_bytes) {
                    Ok(entry) => Ok(DecodedPayload::SorobanAuthEntry(Box::new(entry))),
                    Err(auth_err) => {
                        if matches!(
                            auth_err,
                            SigncheckXdrError::XdrTrailingBytes { .. }
                                | SigncheckXdrError::XdrLimitExceeded { .. }
                                | SigncheckXdrError::XdrTooLarge { .. }
                        ) {
                            return Err(auth_err);
                        }
                        Err(SigncheckXdrError::InvalidInput {
                            detail: format!(
                                "failed to decode as TransactionEnvelope ({env_err}) or SorobanAuthorizationEntry ({auth_err})"
                            ),
                        })
                    }
                }
            }
        },
    }
}
