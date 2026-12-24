use thiserror::Error;

/// Errors returned when loading or validating a `policy.toml` v1 file.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("policy file exceeds maximum allowed size ({limit} bytes)")]
    FileTooLarge { limit: usize },

    #[error("I/O error reading policy: {0}")]
    Io(#[from] std::io::Error),

    #[error("TOML parse error: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("unsupported policy schema_version '{found}' (expected '1')")]
    UnsupportedSchemaVersion { found: String },

    #[error("invalid expected_network_id '{value}': must be 64 lowercase hex characters")]
    InvalidNetworkId { value: String },

    #[error("conflicting expected_network '{alias}' and expected_network_id '{network_id}'")]
    ConflictingNetworkPin { alias: String, network_id: String },

    #[error("invalid Stellar strkey '{value}' in field '{field}'")]
    InvalidStrkey { field: String, value: String },

    #[error("invalid policy value for '{field}': {detail}")]
    InvalidValue { field: String, detail: String },
}

impl PolicyError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::FileTooLarge { .. } => "ERR_POLICY_TOO_LARGE",
            Self::Io(_) => "ERR_IO",
            Self::TomlParse(_) => "ERR_POLICY_PARSE",
            Self::UnsupportedSchemaVersion { .. } => "ERR_POLICY_SCHEMA_VERSION",
            Self::InvalidNetworkId { .. } => "ERR_POLICY_INVALID_NETWORK_ID",
            Self::ConflictingNetworkPin { .. } => "ERR_POLICY_NETWORK_PIN_CONFLICT",
            Self::InvalidStrkey { .. } => "ERR_POLICY_INVALID_STRKEY",
            Self::InvalidValue { .. } => "ERR_POLICY_INVALID_VALUE",
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Io(_) => 1,
            _ => 3,
        }
    }
}

/// Errors returned when policy evaluation cannot proceed due to missing invocation context.
#[derive(Debug, Error)]
pub enum EvalError {
    #[error("policy pins network_id '{expected_network_id}' but no network context was supplied")]
    MissingRequiredNetworkContext { expected_network_id: String },
}

impl EvalError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingRequiredNetworkContext { .. } => "ERR_NETWORK_CONTEXT_REQUIRED",
        }
    }

    pub fn exit_code(&self) -> i32 {
        3
    }
}
