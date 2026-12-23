use thiserror::Error;

/// Structured errors for bounded XDR ingestion, decoding, network context, and IR extraction.
#[derive(Debug, Error)]
pub enum SigncheckXdrError {
    #[error("input exceeds maximum allowed size ({limit} bytes)")]
    InputTooLarge { limit: usize },

    #[error("decoded XDR exceeds maximum allowed size ({limit} bytes)")]
    XdrTooLarge { limit: usize },

    #[error("XDR decode limit exceeded: {detail}")]
    XdrLimitExceeded { detail: String },

    #[error("trailing unconsumed bytes after XDR payload ({remaining} bytes)")]
    XdrTrailingBytes { remaining: usize },

    #[error("semantic SCVal node budget exceeded (max {limit} nodes)")]
    ScValBudgetExceeded { limit: usize },

    #[error("recursive Soroban auth invocation depth exceeded (max {limit} levels)")]
    AuthDepthExceeded { limit: usize },

    #[error("conflicting network alias '{alias}' and custom network passphrase")]
    NetworkConflict { alias: String },

    #[error("invalid input: {detail}")]
    InvalidInput { detail: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl SigncheckXdrError {
    /// Stable machine-readable error code matching the Phase 8 Frozen Specification.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InputTooLarge { .. } => "ERR_INPUT_TOO_LARGE",
            Self::XdrTooLarge { .. } => "ERR_XDR_TOO_LARGE",
            Self::XdrLimitExceeded { .. } => "ERR_XDR_LIMIT_EXCEEDED",
            Self::XdrTrailingBytes { .. } => "ERR_XDR_TRAILING_BYTES",
            Self::ScValBudgetExceeded { .. } => "ERR_SCVAL_BUDGET_EXCEEDED",
            Self::AuthDepthExceeded { .. } => "ERR_AUTH_DEPTH_EXCEEDED",
            Self::NetworkConflict { .. } => "ERR_NETWORK_CONFLICT",
            Self::InvalidInput { .. } => "ERR_INVALID_INPUT",
            Self::Io(_) => "ERR_IO",
        }
    }

    /// Exit code per the shared exit-code contract.
    /// `1` for I/O errors; `3` for invalid input, limits, or configuration conflicts.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Io(_) => 1,
            _ => 3,
        }
    }
}
