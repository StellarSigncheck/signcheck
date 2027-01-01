use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use signcheck_xdr::{derive_network_id, NetworkAlias};
use stellar_strkey::Strkey;

use crate::error::PolicyError;

/// Hard pre-allocation file read ceiling for policy files (256 KiB).
pub const MAX_POLICY_FILE_BYTES: usize = 262_144;
pub const SUPPORTED_SCHEMA_VERSION: &str = "1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Block,
    Warn,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IndeterminateAction {
    Block,
    Warn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyNetworkAlias {
    Mainnet,
    Testnet,
    Futurenet,
}

impl PolicyNetworkAlias {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Futurenet => "futurenet",
        }
    }

    pub fn to_network_alias(self) -> NetworkAlias {
        match self {
            Self::Mainnet => NetworkAlias::Mainnet,
            Self::Testnet => NetworkAlias::Testnet,
            Self::Futurenet => NetworkAlias::Futurenet,
        }
    }

    pub fn derived_network_id_hex(self) -> String {
        hex::encode(derive_network_id(
            self.to_network_alias().canonical_passphrase(),
        ))
    }
}

fn default_true() -> bool {
    true
}

fn default_block_severity() -> Severity {
    Severity::Block
}

fn default_warn_severity() -> Severity {
    Severity::Warn
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub schema_version: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub expected_network: Option<PolicyNetworkAlias>,
    #[serde(default)]
    pub expected_network_id: Option<String>,
    #[serde(default)]
    pub rules: RulesConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesConfig {
    /// SC-CLASSIC-001: AccountMerge operation present.
    #[serde(default)]
    pub classic_account_merge: Option<SimpleRuleConfig>,
    /// SC-CLASSIC-002: SetOptions mutates master weight, thresholds, or signers.
    #[serde(default)]
    pub classic_set_options_signers: Option<SimpleRuleConfig>,
    /// SC-CLASSIC-003: SetOptions mutates account authorization flags.
    #[serde(default)]
    pub classic_set_options_flags: Option<SimpleRuleConfig>,
    /// SC-CLASSIC-004: ChangeTrust uses i64::MAX or exceeds ceiling.
    #[serde(default)]
    pub classic_change_trust: Option<ChangeTrustRuleConfig>,
    /// SC-CLASSIC-005: Clawback or ClawbackClaimableBalance present.
    #[serde(default)]
    pub classic_clawback: Option<SimpleRuleConfig>,
    /// SC-CLASSIC-006: Fee exceeds configured stroop ceiling.
    #[serde(default)]
    pub classic_max_fee: Option<MaxFeeRuleConfig>,
    /// SC-CLASSIC-007: Missing TimeBounds or excessive validity window.
    #[serde(default)]
    pub classic_time_bounds: Option<TimeBoundsRuleConfig>,
    /// SC-SOROBAN-001: Nested sub-invocation depth or disallowed sub-contract.
    #[serde(default)]
    pub soroban_sub_invocations: Option<SubInvocationRuleConfig>,
    /// SC-SOROBAN-002: Disallowed contract ID or (contract_id, function_name).
    #[serde(default)]
    pub soroban_contracts: Option<SorobanContractsRuleConfig>,
    /// SC-SOROBAN-003: SorobanAuthorizationEntry expiration ledger bounds.
    #[serde(default)]
    pub soroban_auth_expiration: Option<AuthExpirationRuleConfig>,
    /// SC-SOROBAN-004: Contract deployment or Wasm upload.
    #[serde(default)]
    pub soroban_deployments: Option<SimpleRuleConfig>,
    /// SC-SOROBAN-005: Footprint read-write set restrictions.
    #[serde(default)]
    pub soroban_footprint_writes: Option<FootprintWriteRuleConfig>,
    /// SC-CAP84-001: Muxed contract address (W...) present.
    #[serde(default)]
    pub cap84_muxed_contracts: Option<Cap84RuleConfig>,
    /// SC-CAP85-001: Externally managed executable reference (owner + tag).
    #[serde(default)]
    pub cap85_external_executables: Option<Cap85RuleConfig>,
    /// SC-SOROBAN-RES-001..004: Soroban transaction resource ceilings.
    #[serde(default)]
    pub soroban_resources: Option<SorobanResourcesRuleConfig>,
    /// SC-SOROBAN-TTL-001..003: Soroban state lifecycle (RestoreFootprint / ExtendFootprintTtl).
    #[serde(default)]
    pub soroban_state_lifecycle: Option<SorobanStateLifecycleRuleConfig>,
    /// SC-CLASSIC-ISSUER-001..004: Classic issuer clawback and trustline/account flag controls.
    #[serde(default)]
    pub classic_issuer_controls: Option<ClassicIssuerControlsRuleConfig>,
    /// SC-SOROBAN-WASM-001..004: Opt-in RPC contract-instance Wasm hash allowlist/denylist.
    #[serde(default)]
    pub soroban_contract_wasm: Option<SorobanContractWasmRuleConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SorobanContractWasmRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default = "default_true")]
    pub allow_stellar_asset_contract: bool,
    #[serde(default)]
    pub allowed_wasm_hashes: Vec<String>,
    #[serde(default)]
    pub blocked_wasm_hashes: Vec<String>,
}

impl SorobanContractWasmRuleConfig {
    pub fn effective_indeterminate_action(&self) -> IndeterminateAction {
        self.on_indeterminate.unwrap_or(match self.severity {
            Severity::Block => IndeterminateAction::Block,
            Severity::Warn | Severity::Info => IndeterminateAction::Warn,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Cap85OnResolved {
    Allow,
    Warn,
    #[default]
    Block,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cap85RuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default)]
    pub on_resolved: Cap85OnResolved,
    #[serde(default)]
    pub allowed_owners: Vec<String>,
    #[serde(default)]
    pub allowed_wasm_hashes: Vec<String>,
    #[serde(default)]
    pub blocked_wasm_hashes: Vec<String>,
}

impl Cap85RuleConfig {
    pub fn effective_indeterminate_action(&self) -> IndeterminateAction {
        self.on_indeterminate.unwrap_or(match self.severity {
            Severity::Block => IndeterminateAction::Block,
            Severity::Warn | Severity::Info => IndeterminateAction::Warn,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimpleRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
}

impl SimpleRuleConfig {
    pub fn effective_indeterminate_action(&self) -> IndeterminateAction {
        self.on_indeterminate.unwrap_or(match self.severity {
            Severity::Block => IndeterminateAction::Block,
            Severity::Warn | Severity::Info => IndeterminateAction::Warn,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeTrustRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default = "default_true")]
    pub disallow_max_limit: bool,
    #[serde(default)]
    pub max_limit_stroops: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaxFeeRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    pub max_fee_stroops: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeBoundsRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default = "default_true")]
    pub require_time_bounds: bool,
    #[serde(default = "default_true")]
    pub disallow_open_max_time: bool,
    #[serde(default)]
    pub max_validity_window_secs: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubInvocationRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub disallowed_sub_contracts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractFunctionAllow {
    pub contract_id: String,
    #[serde(default)]
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SorobanContractsRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    /// If non-empty, fail-closed allowlist of contract IDs (C...) or (contract_id, functions).
    #[serde(default)]
    pub allowlist: Vec<ContractFunctionAllow>,
    /// Denylist of contract IDs (C...).
    #[serde(default)]
    pub denylist: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthExpirationRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default)]
    pub max_expiration_ledger: Option<u32>,
    #[serde(default)]
    pub max_relative_ledgers: Option<u32>,
}

impl AuthExpirationRuleConfig {
    pub fn effective_indeterminate_action(&self) -> IndeterminateAction {
        self.on_indeterminate.unwrap_or(match self.severity {
            Severity::Block => IndeterminateAction::Block,
            Severity::Warn | Severity::Info => IndeterminateAction::Warn,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FootprintWriteRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default)]
    pub disallow_contract_instance_writes: bool,
    #[serde(default)]
    pub disallow_contract_code_writes: bool,
    #[serde(default)]
    pub disallowed_key_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cap84RuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_warn_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    /// Optional allowlist of underlying C... contract IDs permitted to appear as W... muxed addresses.
    #[serde(default)]
    pub allow_underlying_contracts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SorobanResourcesRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default)]
    pub max_resource_fee_stroops: Option<i64>,
    #[serde(default)]
    pub max_instructions: Option<u32>,
    #[serde(default)]
    pub max_read_only_keys: Option<usize>,
    #[serde(default)]
    pub max_read_write_keys: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SorobanStateLifecycleRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default = "default_true")]
    pub allow_restore_footprint: bool,
    #[serde(default = "default_true")]
    pub allow_extend_ttl: bool,
    #[serde(default)]
    pub max_extend_to_ledgers_ahead: Option<u32>,
}

impl SorobanStateLifecycleRuleConfig {
    pub fn effective_indeterminate_action(&self) -> IndeterminateAction {
        self.on_indeterminate.unwrap_or(match self.severity {
            Severity::Block => IndeterminateAction::Block,
            Severity::Warn | Severity::Info => IndeterminateAction::Warn,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassicIssuerControlsRuleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_block_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub on_indeterminate: Option<IndeterminateAction>,
    #[serde(default = "default_true")]
    pub allow_clawback: bool,
    #[serde(default = "default_true")]
    pub allow_clawback_claimable_balance: bool,
    #[serde(default = "default_true")]
    pub allow_set_trust_line_flags: bool,
    #[serde(default)]
    pub forbid_enabling_revocable_or_clawback_flags: bool,
}

/// Validated, immutable policy ready for deterministic evaluation.
#[derive(Debug, Clone)]
pub struct Policy {
    pub schema_version: String,
    pub policy_sha256: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub expected_network_alias: Option<PolicyNetworkAlias>,
    /// Authoritative 64-char lowercase hex network ID derived from `expected_network` and/or `expected_network_id`.
    pub expected_network_id: Option<String>,
    pub rules: RulesConfig,
}

impl Policy {
    /// Load and validate a `policy.toml` file from disk with a strict 256 KiB read ceiling.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let mut file = File::open(path)?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = file.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_POLICY_FILE_BYTES {
                return Err(PolicyError::FileTooLarge {
                    limit: MAX_POLICY_FILE_BYTES,
                });
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let text = String::from_utf8(buf).map_err(|e| PolicyError::InvalidValue {
            field: "policy_file".to_string(),
            detail: format!("policy file is not valid UTF-8: {e}"),
        })?;
        Self::from_toml_str(&text)
    }

    /// Parse and validate a `policy.toml` v1 string.
    pub fn from_toml_str(raw: &str) -> Result<Self, PolicyError> {
        if raw.len() > MAX_POLICY_FILE_BYTES {
            return Err(PolicyError::FileTooLarge {
                limit: MAX_POLICY_FILE_BYTES,
            });
        }
        let policy_sha256 = hex::encode(Sha256::digest(raw.as_bytes()));
        let parsed: PolicyFile = toml::from_str(raw)?;

        if parsed.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(PolicyError::UnsupportedSchemaVersion {
                found: parsed.schema_version,
            });
        }

        // Validate network pin
        let resolved_network_id = match (&parsed.expected_network, &parsed.expected_network_id) {
            (None, None) => None,
            (Some(alias), None) => Some(alias.derived_network_id_hex()),
            (None, Some(id)) => {
                validate_network_id_hex(id)?;
                Some(id.clone())
            }
            (Some(alias), Some(id)) => {
                validate_network_id_hex(id)?;
                let derived = alias.derived_network_id_hex();
                if id != &derived {
                    return Err(PolicyError::ConflictingNetworkPin {
                        alias: alias.as_str().to_string(),
                        network_id: id.clone(),
                    });
                }
                Some(derived)
            }
        };

        // Validate numeric bounds & strkeys across rules
        validate_rules(&parsed.rules)?;

        Ok(Self {
            schema_version: parsed.schema_version,
            policy_sha256,
            name: parsed.name,
            description: parsed.description,
            expected_network_alias: parsed.expected_network,
            expected_network_id: resolved_network_id,
            rules: parsed.rules,
        })
    }
}

fn validate_network_id_hex(id: &str) -> Result<(), PolicyError> {
    let valid = id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return Err(PolicyError::InvalidNetworkId {
            value: id.to_string(),
        });
    }
    Ok(())
}

fn validate_contract_strkey(field: &str, value: &str) -> Result<(), PolicyError> {
    if value.starts_with('S') && value.len() == 56 {
        return Err(PolicyError::InvalidValue {
            field: field.to_string(),
            detail: "secret keys (S...) are strictly forbidden in policies".to_string(),
        });
    }
    let parsed = Strkey::from_string(value).map_err(|_| PolicyError::InvalidStrkey {
        field: field.to_string(),
        value: value.to_string(),
    })?;
    match parsed {
        Strkey::Contract(_) => Ok(()),
        _ => Err(PolicyError::InvalidValue {
            field: field.to_string(),
            detail: format!("expected a C... contract strkey, got '{value}'"),
        }),
    }
}

fn validate_rules(rules: &RulesConfig) -> Result<(), PolicyError> {
    if let Some(ct) = &rules.classic_change_trust {
        if let Some(limit) = ct.max_limit_stroops {
            if limit < 0 {
                return Err(PolicyError::InvalidValue {
                    field: "rules.classic_change_trust.max_limit_stroops".to_string(),
                    detail: "must be non-negative".to_string(),
                });
            }
        }
    }

    if let Some(fee) = &rules.classic_max_fee {
        if fee.max_fee_stroops < 0 {
            return Err(PolicyError::InvalidValue {
                field: "rules.classic_max_fee.max_fee_stroops".to_string(),
                detail: "must be non-negative".to_string(),
            });
        }
    }

    if let Some(sub) = &rules.soroban_sub_invocations {
        if sub.max_depth == Some(0) {
            return Err(PolicyError::InvalidValue {
                field: "rules.soroban_sub_invocations.max_depth".to_string(),
                detail: "must be >= 1".to_string(),
            });
        }
        for cid in &sub.disallowed_sub_contracts {
            validate_contract_strkey(
                "rules.soroban_sub_invocations.disallowed_sub_contracts",
                cid,
            )?;
        }
    }

    if let Some(sc) = &rules.soroban_contracts {
        let mut allowed_ids = std::collections::BTreeSet::new();
        for entry in &sc.allowlist {
            validate_contract_strkey(
                "rules.soroban_contracts.allowlist.contract_id",
                &entry.contract_id,
            )?;
            allowed_ids.insert(entry.contract_id.as_str());
        }
        for cid in &sc.denylist {
            validate_contract_strkey("rules.soroban_contracts.denylist", cid)?;
            if allowed_ids.contains(cid.as_str()) {
                return Err(PolicyError::InvalidValue {
                    field: "rules.soroban_contracts".to_string(),
                    detail: format!(
                        "contract '{cid}' cannot appear in both allowlist and denylist"
                    ),
                });
            }
        }
    }

    if let Some(cap84) = &rules.cap84_muxed_contracts {
        for cid in &cap84.allow_underlying_contracts {
            validate_contract_strkey(
                "rules.cap84_muxed_contracts.allow_underlying_contracts",
                cid,
            )?;
        }
    }

    if let Some(cap85) = &rules.cap85_external_executables {
        for owner in &cap85.allowed_owners {
            validate_owner_strkey("rules.cap85_external_executables.allowed_owners", owner)?;
        }
        for h in &cap85.allowed_wasm_hashes {
            validate_wasm_hash_hex("rules.cap85_external_executables.allowed_wasm_hashes", h)?;
        }
        for h in &cap85.blocked_wasm_hashes {
            validate_wasm_hash_hex("rules.cap85_external_executables.blocked_wasm_hashes", h)?;
        }
    }

    if let Some(res) = &rules.soroban_resources {
        if let Some(fee) = res.max_resource_fee_stroops {
            if fee < 0 {
                return Err(PolicyError::InvalidValue {
                    field: "rules.soroban_resources.max_resource_fee_stroops".to_string(),
                    detail: "must be non-negative".to_string(),
                });
            }
        }
    }

    if let Some(wasm) = &rules.soroban_contract_wasm {
        for h in &wasm.allowed_wasm_hashes {
            validate_wasm_hash_hex("rules.soroban_contract_wasm.allowed_wasm_hashes", h)?;
        }
        for h in &wasm.blocked_wasm_hashes {
            validate_wasm_hash_hex("rules.soroban_contract_wasm.blocked_wasm_hashes", h)?;
        }
        for h in &wasm.allowed_wasm_hashes {
            if wasm.blocked_wasm_hashes.iter().any(|b| b == h) {
                return Err(PolicyError::InvalidValue {
                    field: "rules.soroban_contract_wasm".to_string(),
                    detail: format!(
                        "Wasm hash '{h}' cannot appear in both allowed_wasm_hashes and blocked_wasm_hashes"
                    ),
                });
            }
        }
    }

    Ok(())
}

fn validate_owner_strkey(field: &str, value: &str) -> Result<(), PolicyError> {
    if value.starts_with('S') && value.len() == 56 {
        return Err(PolicyError::InvalidValue {
            field: field.to_string(),
            detail: "secret keys (S...) are strictly forbidden in policies".to_string(),
        });
    }
    let parsed = Strkey::from_string(value).map_err(|_| PolicyError::InvalidStrkey {
        field: field.to_string(),
        value: value.to_string(),
    })?;
    match parsed {
        Strkey::PublicKeyEd25519(_) | Strkey::Contract(_) => Ok(()),
        _ => Err(PolicyError::InvalidValue {
            field: field.to_string(),
            detail: format!("expected a G... account or C... contract strkey, got '{value}'"),
        }),
    }
}

fn validate_wasm_hash_hex(field: &str, value: &str) -> Result<(), PolicyError> {
    let valid = value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return Err(PolicyError::InvalidValue {
            field: field.to_string(),
            detail: format!("expected 64-character lowercase hex Wasm hash, got '{value}'"),
        });
    }
    Ok(())
}

/// Deterministic summary of a single enabled rule in a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyRuleExplanation {
    pub rule_key: String,
    pub severity: Severity,
    pub summary: String,
}

/// Deterministic explanation of a validated TOML v1 policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyExplanation {
    pub name: Option<String>,
    pub description: Option<String>,
    pub schema_version: String,
    pub policy_sha256: String,
    pub expected_network: Option<String>,
    pub expected_network_id: Option<String>,
    pub enabled_rules: Vec<PolicyRuleExplanation>,
    pub disabled_rules: Vec<String>,
}

impl Policy {
    /// Produce a deterministic explanation of enabled and disabled rules.
    pub fn explain(&self) -> PolicyExplanation {
        let mut enabled_rules = Vec::new();
        let mut disabled_rules = Vec::new();
        let r = &self.rules;

        if let Some(net_id) = &self.expected_network_id {
            let alias = self
                .expected_network_alias
                .map(|a| a.as_str().to_string())
                .unwrap_or_else(|| "custom".to_string());
            enabled_rules.push(PolicyRuleExplanation {
                rule_key: "expected_network".to_string(),
                severity: Severity::Block,
                summary: format!("alias={alias}, network_id={net_id}"),
            });
        } else {
            disabled_rules.push("expected_network".to_string());
        }

        macro_rules! push_simple {
            ($opt:expr, $key:expr, $desc:expr) => {
                match $opt {
                    Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                        rule_key: $key.to_string(),
                        severity: cfg.severity,
                        summary: $desc.to_string(),
                    }),
                    _ => disabled_rules.push($key.to_string()),
                }
            };
        }

        push_simple!(
            &r.classic_account_merge,
            "classic_account_merge",
            "disallow AccountMerge"
        );
        push_simple!(
            &r.classic_set_options_signers,
            "classic_set_options_signers",
            "flag SetOptions signer/weight/threshold mutations"
        );
        push_simple!(
            &r.classic_set_options_flags,
            "classic_set_options_flags",
            "flag SetOptions account flag mutations"
        );

        match &r.classic_change_trust {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "classic_change_trust".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "disallow_max_limit={}, max_limit_stroops={}",
                    cfg.disallow_max_limit,
                    cfg.max_limit_stroops
                        .map_or_else(|| "none".to_string(), |v| v.to_string())
                ),
            }),
            _ => disabled_rules.push("classic_change_trust".to_string()),
        }

        push_simple!(
            &r.classic_clawback,
            "classic_clawback",
            "disallow Clawback and ClawbackClaimableBalance"
        );

        match &r.classic_max_fee {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "classic_max_fee".to_string(),
                severity: cfg.severity,
                summary: format!("max_fee_stroops={}", cfg.max_fee_stroops),
            }),
            _ => disabled_rules.push("classic_max_fee".to_string()),
        }

        match &r.classic_time_bounds {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "classic_time_bounds".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "require={}, disallow_open_max={}, max_window_secs={}",
                    cfg.require_time_bounds,
                    cfg.disallow_open_max_time,
                    cfg.max_validity_window_secs
                        .map_or_else(|| "none".to_string(), |v| v.to_string())
                ),
            }),
            _ => disabled_rules.push("classic_time_bounds".to_string()),
        }

        match &r.soroban_sub_invocations {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "soroban_sub_invocations".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "max_depth={}, disallowed_sub_contracts={}",
                    cfg.max_depth
                        .map_or_else(|| "none".to_string(), |v| v.to_string()),
                    cfg.disallowed_sub_contracts.len()
                ),
            }),
            _ => disabled_rules.push("soroban_sub_invocations".to_string()),
        }

        match &r.soroban_contracts {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "soroban_contracts".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "allowlist={}, denylist={}",
                    cfg.allowlist.len(),
                    cfg.denylist.len()
                ),
            }),
            _ => disabled_rules.push("soroban_contracts".to_string()),
        }

        match &r.soroban_auth_expiration {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "soroban_auth_expiration".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "max_expiration_ledger={}, max_relative_ledgers={}",
                    cfg.max_expiration_ledger
                        .map_or_else(|| "none".to_string(), |v| v.to_string()),
                    cfg.max_relative_ledgers
                        .map_or_else(|| "none".to_string(), |v| v.to_string())
                ),
            }),
            _ => disabled_rules.push("soroban_auth_expiration".to_string()),
        }

        push_simple!(
            &r.soroban_deployments,
            "soroban_deployments",
            "disallow contract deployment and Wasm upload"
        );

        match &r.soroban_footprint_writes {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "soroban_footprint_writes".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "disallow_instance={}, disallow_code={}, disallowed_prefixes={}",
                    cfg.disallow_contract_instance_writes,
                    cfg.disallow_contract_code_writes,
                    cfg.disallowed_key_prefixes.len()
                ),
            }),
            _ => disabled_rules.push("soroban_footprint_writes".to_string()),
        }

        match &r.cap84_muxed_contracts {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "cap84_muxed_contracts".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "allow_underlying_contracts={}",
                    cfg.allow_underlying_contracts.len()
                ),
            }),
            _ => disabled_rules.push("cap84_muxed_contracts".to_string()),
        }

        match &r.cap85_external_executables {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "cap85_external_executables".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "on_resolved={:?}, allowed_owners={}, allowed_hashes={}, blocked_hashes={}",
                    cfg.on_resolved,
                    cfg.allowed_owners.len(),
                    cfg.allowed_wasm_hashes.len(),
                    cfg.blocked_wasm_hashes.len()
                ),
            }),
            _ => disabled_rules.push("cap85_external_executables".to_string()),
        }

        match &r.soroban_resources {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "soroban_resources".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "max_fee={}, max_instructions={}, max_ro={}, max_rw={}",
                    cfg.max_resource_fee_stroops
                        .map_or_else(|| "none".to_string(), |v| v.to_string()),
                    cfg.max_instructions
                        .map_or_else(|| "none".to_string(), |v| v.to_string()),
                    cfg.max_read_only_keys
                        .map_or_else(|| "none".to_string(), |v| v.to_string()),
                    cfg.max_read_write_keys
                        .map_or_else(|| "none".to_string(), |v| v.to_string())
                ),
            }),
            _ => disabled_rules.push("soroban_resources".to_string()),
        }

        match &r.soroban_state_lifecycle {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "soroban_state_lifecycle".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "allow_restore={}, allow_extend_ttl={}, max_extend_ahead={}",
                    cfg.allow_restore_footprint,
                    cfg.allow_extend_ttl,
                    cfg.max_extend_to_ledgers_ahead
                        .map_or_else(|| "none".to_string(), |v| v.to_string())
                ),
            }),
            _ => disabled_rules.push("soroban_state_lifecycle".to_string()),
        }

        match &r.classic_issuer_controls {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "classic_issuer_controls".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "allow_clawback={}, allow_clawback_cb={}, allow_set_tl_flags={}, forbid_revocable_or_clawback_flags={}",
                    cfg.allow_clawback,
                    cfg.allow_clawback_claimable_balance,
                    cfg.allow_set_trust_line_flags,
                    cfg.forbid_enabling_revocable_or_clawback_flags
                ),
            }),
            _ => disabled_rules.push("classic_issuer_controls".to_string()),
        }

        match &r.soroban_contract_wasm {
            Some(cfg) if cfg.enabled => enabled_rules.push(PolicyRuleExplanation {
                rule_key: "soroban_contract_wasm".to_string(),
                severity: cfg.severity,
                summary: format!(
                    "allow_sac={}, allowed_hashes={}, blocked_hashes={}",
                    cfg.allow_stellar_asset_contract,
                    cfg.allowed_wasm_hashes.len(),
                    cfg.blocked_wasm_hashes.len()
                ),
            }),
            _ => disabled_rules.push("soroban_contract_wasm".to_string()),
        }

        PolicyExplanation {
            name: self.name.clone(),
            description: self.description.clone(),
            schema_version: self.schema_version.clone(),
            policy_sha256: self.policy_sha256.clone(),
            expected_network: self.expected_network_alias.map(|a| a.as_str().to_string()),
            expected_network_id: self.expected_network_id.clone(),
            enabled_rules,
            disabled_rules,
        }
    }
}
