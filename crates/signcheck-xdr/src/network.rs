use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::SigncheckXdrError;

pub const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
pub const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
pub const FUTURENET_PASSPHRASE: &str = "Test SDF Future Network ; October 2022";

/// Operator-declared network alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkAlias {
    Mainnet,
    Testnet,
    /// Conditional support pending protocol compatibility check.
    Futurenet,
}

impl NetworkAlias {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Futurenet => "futurenet",
        }
    }

    pub fn canonical_passphrase(self) -> &'static str {
        match self {
            Self::Mainnet => MAINNET_PASSPHRASE,
            Self::Testnet => TESTNET_PASSPHRASE,
            Self::Futurenet => FUTURENET_PASSPHRASE,
        }
    }
}

/// Network context declaration (strictly offline analysis context, never network connectivity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkContext {
    pub alias: Option<NetworkAlias>,
    pub passphrase: Option<String>,
    pub network_id: Option<[u8; 32]>,
}

/// Serializable representation of `network_context` in JSON reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkContextReport {
    pub alias: Option<String>,
    pub network_id: Option<String>,
    pub source: &'static str,
}

impl NetworkContext {
    /// Level A (network-independent) context: no network declared.
    pub fn none() -> Self {
        Self {
            alias: None,
            passphrase: None,
            network_id: None,
        }
    }

    /// Construct a network context from optional alias and optional custom passphrase.
    /// Fails closed with `ERR_NETWORK_CONFLICT` if both are provided and disagree.
    pub fn resolve(
        alias: Option<NetworkAlias>,
        passphrase: Option<String>,
    ) -> Result<Self, SigncheckXdrError> {
        match (alias, passphrase) {
            (None, None) => Ok(Self::none()),
            (Some(a), None) => {
                let pp = a.canonical_passphrase().to_string();
                let id = derive_network_id(&pp);
                Ok(Self {
                    alias: Some(a),
                    passphrase: Some(pp),
                    network_id: Some(id),
                })
            }
            (None, Some(pp)) => {
                if pp.is_empty() {
                    return Err(SigncheckXdrError::InvalidInput {
                        detail: "network passphrase must not be empty".to_string(),
                    });
                }
                let id = derive_network_id(&pp);
                Ok(Self {
                    alias: None,
                    passphrase: Some(pp),
                    network_id: Some(id),
                })
            }
            (Some(a), Some(pp)) => {
                if pp != a.canonical_passphrase() {
                    return Err(SigncheckXdrError::NetworkConflict {
                        alias: a.as_str().to_string(),
                    });
                }
                let id = derive_network_id(&pp);
                Ok(Self {
                    alias: Some(a),
                    passphrase: Some(pp),
                    network_id: Some(id),
                })
            }
        }
    }

    pub fn is_network_aware(&self) -> bool {
        self.network_id.is_some()
    }

    pub fn network_id_hex(&self) -> Option<String> {
        self.network_id.map(hex::encode)
    }

    pub fn to_report(&self) -> NetworkContextReport {
        NetworkContextReport {
            alias: self.alias.map(|a| a.as_str().to_string()),
            network_id: self.network_id_hex(),
            source: if self.is_network_aware() {
                "operator_declared"
            } else {
                "none"
            },
        }
    }
}

/// Deterministic network ID: SHA-256 of the UTF-8 passphrase bytes.
pub fn derive_network_id(passphrase: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(passphrase.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
