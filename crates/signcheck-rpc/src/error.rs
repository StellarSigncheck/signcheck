use thiserror::Error;

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("invalid RPC configuration: {detail}")]
    InvalidConfig { detail: String },

    #[error("RPC network mismatch: expected network_id {expected}, RPC returned {actual}")]
    NetworkMismatch { expected: String, actual: String },

    #[error("RPC transport error: {detail}")]
    Transport { detail: String },

    #[error("RPC protocol error: {detail}")]
    Protocol { detail: String },
}

impl RpcError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "ERR_RPC_CONFIG",
            Self::NetworkMismatch { .. } => "ERR_RPC_NETWORK_MISMATCH",
            Self::Transport { .. } => "ERR_RPC_TRANSPORT",
            Self::Protocol { .. } => "ERR_RPC_PROTOCOL",
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self {
            Self::InvalidConfig { .. } | Self::NetworkMismatch { .. } => 3,
            Self::Transport { .. } | Self::Protocol { .. } => 1,
        }
    }
}
