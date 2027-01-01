use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use serde::Serialize;
use signcheck_policy::{Cap85ResolutionResult, Cap85ResolutionStatus};
use signcheck_xdr::{
    derive_network_id, AuthInvocationNode, InspectionReport, NetworkContext, OperationDetail,
};
use stellar_strkey::Strkey;
use stellar_xdr::{
    AccountId, ContractDataDurability, ContractExecutable, ContractId, Hash, LedgerEntryData,
    LedgerKey, LedgerKeyAccount, LedgerKeyContractCode, LedgerKeyContractData, Limits, PublicKey,
    ReadXdr, ScAddress, ScString, ScVal, Uint256, WriteXdr,
};

use crate::client::RpcClient;
use crate::error::RpcError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceAccountContext {
    pub account_id: String,
    pub master_weight: u8,
    pub low_threshold: u8,
    pub med_threshold: u8,
    pub high_threshold: u8,
    pub signer_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContractWasmResolutionStatus {
    ResolvedWasm,
    ResolvedStellarAsset,
    NotFound,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContractWasmResolution {
    pub contract_id: String,
    pub status: ContractWasmResolutionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_wasm_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_until_ledger_seq: Option<u32>,
    pub resolved_at_ledger: u32,
    pub instance_mutable_toctou: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RpcEnrichmentReport {
    pub rpc_url_sanitized: String,
    pub rpc_protocol_version: u32,
    pub network_id: String,
    #[serde(skip_serializing)]
    pub passphrase: String,
    pub ledger_sequence: u32,
    pub ledger_hash: String,
    pub cap85_resolutions: Vec<Cap85ResolutionResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contract_wasm_resolutions: Vec<ContractWasmResolution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_account_context: Option<SourceAccountContext>,
}

/// Perform strictly read-only Soroban RPC enrichment (network verification, latest ledger,
/// two-pass CAP-85 external executable Wasm hash resolution, and optional SetOptions account info).
pub fn enrich_inspection(
    client: &RpcClient,
    report: &InspectionReport,
    local_network: &NetworkContext,
) -> Result<RpcEnrichmentReport, RpcError> {
    let net = client.get_network()?;
    let rpc_network_id = hex::encode(derive_network_id(&net.passphrase));

    if let Some(expected) = local_network.network_id_hex() {
        if expected != rpc_network_id {
            return Err(RpcError::NetworkMismatch {
                expected,
                actual: rpc_network_id,
            });
        }
    }

    let latest = client.get_latest_ledger()?;
    let protocol_version = if latest.protocol_version > 0 {
        latest.protocol_version
    } else {
        net.protocol_version
    };

    let cap85_resolutions = resolve_cap85_executables(client, report, latest.sequence)?;
    let contract_wasm_resolutions = resolve_contract_wasm_hashes(client, report, latest.sequence)?;
    let source_account_context = hydrate_set_options_account(client, report)?;

    Ok(RpcEnrichmentReport {
        rpc_url_sanitized: client.sanitized_url().to_string(),
        rpc_protocol_version: protocol_version,
        network_id: rpc_network_id,
        passphrase: net.passphrase,
        ledger_sequence: latest.sequence,
        ledger_hash: latest.id,
        cap85_resolutions,
        contract_wasm_resolutions,
        source_account_context,
    })
}

fn strkey_to_sc_address(s: &str) -> Result<ScAddress, RpcError> {
    let parsed = Strkey::from_string(s).map_err(|_| RpcError::Protocol {
        detail: format!("invalid owner StrKey '{s}' in CAP-85 reference"),
    })?;
    match parsed {
        Strkey::PublicKeyEd25519(pk) => Ok(ScAddress::Account(AccountId(
            PublicKey::PublicKeyTypeEd25519(Uint256(pk.0)),
        ))),
        Strkey::Contract(c) => Ok(ScAddress::Contract(ContractId(Hash(c.0)))),
        _ => Err(RpcError::Protocol {
            detail: format!("unsupported CAP-85 owner StrKey variant '{s}'"),
        }),
    }
}

fn resolve_cap85_executables(
    client: &RpcClient,
    report: &InspectionReport,
    latest_ledger: u32,
) -> Result<Vec<Cap85ResolutionResult>, RpcError> {
    if report.observations.cap85_executables.is_empty() {
        return Ok(Vec::new());
    }

    // Deduplicate (owner, tag) pairs deterministically
    let mut unique_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for item in &report.observations.cap85_executables {
        unique_pairs.insert((item.executable_owner.clone(), item.tag.clone()));
    }

    // Pass 1: query LedgerKey::ContractData with ScVal::ExecutableTag(tag)
    let mut key_to_expected: BTreeMap<String, (String, String, ScAddress, ScString)> =
        BTreeMap::new();
    let mut pass1_keys: Vec<String> = Vec::new();
    for (owner, tag) in &unique_pairs {
        let contract = strkey_to_sc_address(owner)?;
        let sc_tag =
            ScString::try_from(tag.as_bytes().to_vec()).map_err(|_| RpcError::Protocol {
                detail: format!("CAP-85 tag '{tag}' exceeds ScString XDR limit"),
            })?;
        let lk = LedgerKey::ContractData(LedgerKeyContractData {
            contract: contract.clone(),
            key: ScVal::ExecutableTag(sc_tag.clone()),
            durability: ContractDataDurability::Persistent,
        });
        let lk_bytes = lk.to_xdr(Limits::none()).map_err(|e| RpcError::Protocol {
            detail: format!("failed encoding CAP-85 LedgerKey: {e}"),
        })?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(lk_bytes);
        key_to_expected.insert(b64.clone(), (owner.clone(), tag.clone(), contract, sc_tag));
        pass1_keys.push(b64);
    }

    let pass1_entries = client.get_ledger_entries(&pass1_keys)?;
    let mut pass1_by_key: BTreeMap<String, _> = BTreeMap::new();
    for entry in pass1_entries {
        pass1_by_key.insert(entry.key.clone(), entry);
    }

    // Intermediate state per (owner, tag)
    enum Pass1Outcome {
        MissingEntry,
        InvalidValue,
        HashBytes([u8; 32], String),
    }

    let mut pair_outcomes: BTreeMap<(String, String), Pass1Outcome> = BTreeMap::new();
    let mut code_hashes_to_check: BTreeSet<[u8; 32]> = BTreeSet::new();

    for (b64_key, (owner, tag, expected_contract, expected_tag)) in &key_to_expected {
        let pair = (owner.clone(), tag.clone());
        let Some(entry) = pass1_by_key.get(b64_key) else {
            pair_outcomes.insert(pair, Pass1Outcome::MissingEntry);
            continue;
        };
        if let Some(live_until) = entry.live_until_ledger_seq {
            if live_until < latest_ledger {
                pair_outcomes.insert(pair, Pass1Outcome::MissingEntry);
                continue;
            }
        }
        let raw_data = base64::engine::general_purpose::STANDARD
            .decode(&entry.xdr)
            .map_err(|e| RpcError::Protocol {
                detail: format!("invalid base64 in getLedgerEntries xdr: {e}"),
            })?;
        let Ok(LedgerEntryData::ContractData(cd)) =
            LedgerEntryData::from_xdr(&raw_data, Limits::none())
        else {
            pair_outcomes.insert(pair, Pass1Outcome::InvalidValue);
            continue;
        };
        if cd.contract != *expected_contract
            || cd.key != ScVal::ExecutableTag(expected_tag.clone())
            || cd.durability != ContractDataDurability::Persistent
        {
            pair_outcomes.insert(pair, Pass1Outcome::InvalidValue);
            continue;
        }
        match cd.val {
            ScVal::Bytes(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(b.as_slice());
                let hex_hash = hex::encode(arr);
                code_hashes_to_check.insert(arr);
                pair_outcomes.insert(pair, Pass1Outcome::HashBytes(arr, hex_hash));
            }
            _ => {
                pair_outcomes.insert(pair, Pass1Outcome::InvalidValue);
            }
        }
    }

    // Pass 2: verify LedgerKey::ContractCode existence for every resolved 32-byte hash
    let mut code_key_to_hash: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut pass2_keys: Vec<String> = Vec::new();
    for hash_bytes in &code_hashes_to_check {
        let lk = LedgerKey::ContractCode(LedgerKeyContractCode {
            hash: Hash(*hash_bytes),
        });
        let lk_bytes = lk.to_xdr(Limits::none()).map_err(|e| RpcError::Protocol {
            detail: format!("failed encoding ContractCode LedgerKey: {e}"),
        })?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(lk_bytes);
        code_key_to_hash.insert(b64.clone(), *hash_bytes);
        pass2_keys.push(b64);
    }

    let mut live_code_by_hash: BTreeMap<[u8; 32], Option<u32>> = BTreeMap::new();
    if !pass2_keys.is_empty() {
        let pass2_entries = client.get_ledger_entries(&pass2_keys)?;
        for entry in pass2_entries {
            if let Some(hash_bytes) = code_key_to_hash.get(&entry.key) {
                let expired = entry
                    .live_until_ledger_seq
                    .is_some_and(|lu| lu < latest_ledger);
                if expired {
                    continue;
                }
                let Ok(raw_code) = base64::engine::general_purpose::STANDARD.decode(&entry.xdr)
                else {
                    continue;
                };
                let Ok(LedgerEntryData::ContractCode(cc)) =
                    LedgerEntryData::from_xdr(&raw_code, Limits::none())
                else {
                    continue;
                };
                if cc.hash.0 == *hash_bytes && !cc.code.is_empty() {
                    live_code_by_hash.insert(*hash_bytes, entry.live_until_ledger_seq);
                }
            }
        }
    }

    // Map results back to every original Cap85ExecutableRef in deterministic order
    let mut results = Vec::with_capacity(report.observations.cap85_executables.len());
    for item in &report.observations.cap85_executables {
        let pair = (item.executable_owner.clone(), item.tag.clone());
        let res = match pair_outcomes.get(&pair) {
            Some(Pass1Outcome::HashBytes(arr, hex_hash)) => {
                if let Some(live_until) = live_code_by_hash.get(arr) {
                    Cap85ResolutionResult {
                        xdr_path: item.xdr_path.clone(),
                        owner: item.executable_owner.clone(),
                        tag: item.tag.clone(),
                        status: Cap85ResolutionStatus::Resolved,
                        resolved_wasm_hash: Some(hex_hash.clone()),
                        code_exists: true,
                        code_live_until_ledger: *live_until,
                        resolved_at_ledger: latest_ledger,
                        external_ref_mutable: true,
                    }
                } else {
                    Cap85ResolutionResult {
                        xdr_path: item.xdr_path.clone(),
                        owner: item.executable_owner.clone(),
                        tag: item.tag.clone(),
                        status: Cap85ResolutionStatus::IndeterminateMissingCode,
                        resolved_wasm_hash: Some(hex_hash.clone()),
                        code_exists: false,
                        code_live_until_ledger: None,
                        resolved_at_ledger: latest_ledger,
                        external_ref_mutable: true,
                    }
                }
            }
            Some(Pass1Outcome::InvalidValue) => Cap85ResolutionResult {
                xdr_path: item.xdr_path.clone(),
                owner: item.executable_owner.clone(),
                tag: item.tag.clone(),
                status: Cap85ResolutionStatus::IndeterminateInvalidValue,
                resolved_wasm_hash: None,
                code_exists: false,
                code_live_until_ledger: None,
                resolved_at_ledger: latest_ledger,
                external_ref_mutable: true,
            },
            _ => Cap85ResolutionResult {
                xdr_path: item.xdr_path.clone(),
                owner: item.executable_owner.clone(),
                tag: item.tag.clone(),
                status: Cap85ResolutionStatus::IndeterminateMissingEntry,
                resolved_wasm_hash: None,
                code_exists: false,
                code_live_until_ledger: None,
                resolved_at_ledger: latest_ledger,
                external_ref_mutable: true,
            },
        };
        results.push(res);
    }

    Ok(results)
}

fn hydrate_set_options_account(
    client: &RpcClient,
    report: &InspectionReport,
) -> Result<Option<SourceAccountContext>, RpcError> {
    let Some(tx) = &report.observations.transaction else {
        return Ok(None);
    };
    let has_set_options = tx
        .operations
        .iter()
        .any(|op| matches!(op.detail, OperationDetail::SetOptions { .. }));
    if !has_set_options {
        return Ok(None);
    }

    let Ok(Strkey::PublicKeyEd25519(pk)) = Strkey::from_string(&tx.source_account) else {
        return Ok(None);
    };
    let lk = LedgerKey::Account(LedgerKeyAccount {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk.0))),
    });
    let Ok(lk_bytes) = lk.to_xdr(Limits::none()) else {
        return Ok(None);
    };
    let b64 = base64::engine::general_purpose::STANDARD.encode(lk_bytes);
    let entries = client.get_ledger_entries(&[b64])?;
    let Some(entry) = entries.first() else {
        return Ok(None);
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&entry.xdr) else {
        return Ok(None);
    };
    let Ok(LedgerEntryData::Account(acc)) = LedgerEntryData::from_xdr(&raw, Limits::none()) else {
        return Ok(None);
    };
    let t = acc.thresholds.0;
    Ok(Some(SourceAccountContext {
        account_id: tx.source_account.clone(),
        master_weight: t[0],
        low_threshold: t[1],
        med_threshold: t[2],
        high_threshold: t[3],
        signer_count: acc.signers.len(),
    }))
}

fn insert_if_contract_strkey(set: &mut BTreeSet<String>, id: &str) {
    if matches!(Strkey::from_string(id), Ok(Strkey::Contract(_))) {
        set.insert(id.to_string());
    }
}

fn collect_auth_node_contracts(set: &mut BTreeSet<String>, node: &AuthInvocationNode) {
    if let Some(cid) = &node.contract_id {
        insert_if_contract_strkey(set, cid);
    }
    for sub in &node.sub_invocations {
        collect_auth_node_contracts(set, sub);
    }
}

fn collect_unique_contract_ids(report: &InspectionReport) -> BTreeSet<String> {
    let mut contracts = BTreeSet::new();
    if let Some(tx) = &report.observations.transaction {
        for op in &tx.operations {
            if let OperationDetail::InvokeHostFunction {
                contract_id,
                auth_entries,
                ..
            } = &op.detail
            {
                if let Some(cid) = contract_id {
                    insert_if_contract_strkey(&mut contracts, cid);
                }
                for ae in auth_entries {
                    collect_auth_node_contracts(&mut contracts, &ae.root_invocation);
                }
            }
        }
    }
    if let Some(ae) = &report.observations.standalone_auth_entry {
        collect_auth_node_contracts(&mut contracts, &ae.root_invocation);
    }
    for cap84 in &report.observations.cap84_addresses {
        insert_if_contract_strkey(&mut contracts, &cap84.contract_id);
    }
    contracts
}

fn resolve_contract_wasm_hashes(
    client: &RpcClient,
    report: &InspectionReport,
    latest_ledger: u32,
) -> Result<Vec<ContractWasmResolution>, RpcError> {
    let unique_contracts = collect_unique_contract_ids(report);
    if unique_contracts.is_empty() {
        return Ok(Vec::new());
    }

    let mut ordered_requests: Vec<(String, String, ScAddress)> =
        Vec::with_capacity(unique_contracts.len());
    let mut keys: Vec<String> = Vec::with_capacity(unique_contracts.len());

    for contract_id in &unique_contracts {
        let Ok(Strkey::Contract(c)) = Strkey::from_string(contract_id) else {
            continue;
        };
        let sc_addr = ScAddress::Contract(ContractId(Hash(c.0)));
        let lk = LedgerKey::ContractData(LedgerKeyContractData {
            contract: sc_addr.clone(),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
        });
        let lk_bytes = lk.to_xdr(Limits::none()).map_err(|e| RpcError::Protocol {
            detail: format!("failed encoding ContractInstance LedgerKey: {e}"),
        })?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(lk_bytes);
        ordered_requests.push((contract_id.clone(), b64.clone(), sc_addr));
        keys.push(b64);
    }

    let entries = client.get_ledger_entries(&keys)?;
    let mut entries_by_key: BTreeMap<String, _> = BTreeMap::new();
    for entry in entries {
        entries_by_key.insert(entry.key.clone(), entry);
    }

    let mut results = Vec::with_capacity(ordered_requests.len());
    for (contract_id, b64_key, expected_addr) in ordered_requests {
        let Some(entry) = entries_by_key.get(&b64_key) else {
            results.push(ContractWasmResolution {
                contract_id,
                status: ContractWasmResolutionStatus::NotFound,
                resolved_wasm_hash: None,
                live_until_ledger_seq: None,
                resolved_at_ledger: latest_ledger,
                instance_mutable_toctou: true,
            });
            continue;
        };

        if entry
            .live_until_ledger_seq
            .is_some_and(|lu| lu < latest_ledger)
        {
            results.push(ContractWasmResolution {
                contract_id,
                status: ContractWasmResolutionStatus::NotFound,
                resolved_wasm_hash: None,
                live_until_ledger_seq: None,
                resolved_at_ledger: latest_ledger,
                instance_mutable_toctou: true,
            });
            continue;
        }

        let Ok(raw_data) = base64::engine::general_purpose::STANDARD.decode(&entry.xdr) else {
            results.push(ContractWasmResolution {
                contract_id,
                status: ContractWasmResolutionStatus::Unresolved,
                resolved_wasm_hash: None,
                live_until_ledger_seq: entry.live_until_ledger_seq,
                resolved_at_ledger: latest_ledger,
                instance_mutable_toctou: true,
            });
            continue;
        };

        let Ok(LedgerEntryData::ContractData(cd)) =
            LedgerEntryData::from_xdr(&raw_data, Limits::none())
        else {
            results.push(ContractWasmResolution {
                contract_id,
                status: ContractWasmResolutionStatus::Unresolved,
                resolved_wasm_hash: None,
                live_until_ledger_seq: entry.live_until_ledger_seq,
                resolved_at_ledger: latest_ledger,
                instance_mutable_toctou: true,
            });
            continue;
        };

        if cd.contract != expected_addr
            || cd.key != ScVal::LedgerKeyContractInstance
            || cd.durability != ContractDataDurability::Persistent
        {
            results.push(ContractWasmResolution {
                contract_id,
                status: ContractWasmResolutionStatus::Unresolved,
                resolved_wasm_hash: None,
                live_until_ledger_seq: entry.live_until_ledger_seq,
                resolved_at_ledger: latest_ledger,
                instance_mutable_toctou: true,
            });
            continue;
        }

        match cd.val {
            ScVal::ContractInstance(inst) => match inst.executable {
                ContractExecutable::Wasm(hash) => results.push(ContractWasmResolution {
                    contract_id,
                    status: ContractWasmResolutionStatus::ResolvedWasm,
                    resolved_wasm_hash: Some(hex::encode(hash.0)),
                    live_until_ledger_seq: entry.live_until_ledger_seq,
                    resolved_at_ledger: latest_ledger,
                    instance_mutable_toctou: true,
                }),
                ContractExecutable::StellarAsset => results.push(ContractWasmResolution {
                    contract_id,
                    status: ContractWasmResolutionStatus::ResolvedStellarAsset,
                    resolved_wasm_hash: None,
                    live_until_ledger_seq: entry.live_until_ledger_seq,
                    resolved_at_ledger: latest_ledger,
                    instance_mutable_toctou: true,
                }),
                ContractExecutable::ExternalRef(_) => results.push(ContractWasmResolution {
                    contract_id,
                    status: ContractWasmResolutionStatus::Unresolved,
                    resolved_wasm_hash: None,
                    live_until_ledger_seq: entry.live_until_ledger_seq,
                    resolved_at_ledger: latest_ledger,
                    instance_mutable_toctou: true,
                }),
            },
            _ => results.push(ContractWasmResolution {
                contract_id,
                status: ContractWasmResolutionStatus::Unresolved,
                resolved_wasm_hash: None,
                live_until_ledger_seq: entry.live_until_ledger_seq,
                resolved_at_ledger: latest_ledger,
                instance_mutable_toctou: true,
            }),
        }
    }

    Ok(results)
}
