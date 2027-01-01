use serde::Serialize;
use sha2::{Digest, Sha256};
use stellar_strkey::{Contract, MuxedContract as StrkeyMuxedContract, Strkey};
use stellar_xdr::{
    AccountId, Asset, ChangeTrustAsset, ContractExecutable, ContractIdPreimage, CreateContractArgs,
    CreateContractArgsV2, DecoratedSignature, FeeBumpTransactionInnerTx, Hash, HashIdPreimage,
    HashIdPreimageSorobanAuthorization, HashIdPreimageSorobanAuthorizationWithAddress,
    HostFunction, LedgerKey, Limits, MuxedAccount, Operation, OperationBody, Preconditions,
    PublicKey, ScAddress, ScVal, SignerKey, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, SorobanDelegateSignature, Transaction,
    TransactionEnvelope, TransactionExt, TransactionV0, WriteXdr,
};

use crate::error::SigncheckXdrError;
use crate::ingest::DecodedPayload;
use crate::network::{NetworkContext, NetworkContextReport};

pub const REPORT_SCHEMA_VERSION: &str = "1";
pub const MAX_SCVAL_NODES: usize = 10_000;
pub const MAX_AUTH_DEPTH: usize = 32;

/// Runtime evidence classes (strictly runtime).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceClass {
    DecodedXdr,
    Inferred,
    Unknown,
    PolicyConfig,
    OperatorDeclared,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectionReport {
    pub report_schema_version: &'static str,
    pub tool_version: String,
    pub analysis_mode: &'static str,
    pub network_context: NetworkContextReport,
    pub input: InputSummary,
    pub policy: Option<serde_json::Value>,
    pub verdict: &'static str,
    pub observations: Observations,
    pub coverage: CoverageSummary,
    pub findings: Vec<serde_json::Value>,
    pub rule_results: Vec<serde_json::Value>,
    pub unresolved_items: Vec<UnresolvedItem>,
    pub evidence_sources: Vec<EvidenceSource>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InputSummary {
    pub payload_type: &'static str,
    pub envelope_variant: Option<String>,
    pub tx_hash: Option<String>,
    pub signature_count: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoverageSummary {
    pub network_aware: bool,
    pub rpc_enriched: bool,
    pub auth_tree_is_not_execution_trace: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnresolvedItem {
    pub kind: String,
    pub xdr_path: String,
    pub reason: String,
    pub evidence_class: EvidenceClass,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceSource {
    pub source_type: &'static str,
    pub description: String,
    pub evidence_class: EvidenceClass,
}

#[derive(Debug, Clone, Serialize)]
pub struct Observations {
    pub transaction: Option<TxSummary>,
    pub standalone_auth_entry: Option<AuthEntrySummary>,
    pub cap84_addresses: Vec<Cap84AddressRef>,
    pub cap85_executables: Vec<Cap85ExecutableRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignaturePresence {
    pub signature_count: usize,
    pub signature_hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TxSummary {
    pub envelope_variant: String,
    pub source_account: String,
    pub fee_stroops: i64,
    pub outer_fee_stroops: Option<i64>,
    pub outer_fee_source: Option<String>,
    pub sequence_number: i64,
    pub preconditions: PreconditionsSummary,
    pub signatures: SignaturePresence,
    pub inner_signatures: Option<SignaturePresence>,
    pub operations: Vec<OperationSummary>,
    pub soroban: Option<SorobanSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreconditionsSummary {
    pub kind: String,
    pub min_time: Option<u64>,
    pub max_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationSummary {
    pub index: usize,
    pub xdr_path: String,
    pub op_type: String,
    pub source_account: Option<String>,
    pub detail: OperationDetail,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OperationDetail {
    AccountMerge {
        destination: String,
    },
    SetOptions {
        mutated_fields: Vec<String>,
        master_weight: Option<u32>,
        low_threshold: Option<u32>,
        med_threshold: Option<u32>,
        high_threshold: Option<u32>,
        set_flags: Option<u32>,
        clear_flags: Option<u32>,
        home_domain: Option<String>,
        inflation_dest: Option<String>,
        signer_key: Option<String>,
        signer_weight: Option<u32>,
    },
    ChangeTrust {
        asset: String,
        limit_stroops: i64,
        is_max_representable_limit: bool,
        limit_classification: &'static str,
    },
    Clawback {
        asset: String,
        from: String,
        amount_stroops: i64,
    },
    ClawbackClaimableBalance {
        balance_id: String,
    },
    SetTrustLineFlags {
        trustor: String,
        asset: String,
        set_flags: u32,
        clear_flags: u32,
    },
    RestoreFootprint {},
    ExtendFootprintTtl {
        extend_to: u32,
    },
    InvokeHostFunction {
        host_function_type: String,
        contract_id: Option<String>,
        function_name: Option<String>,
        auth_entries: Vec<AuthEntrySummary>,
    },
    Other {
        summary: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct SorobanSummary {
    pub resource_fee_stroops: i64,
    pub instructions: u32,
    pub read_bytes: u32,
    pub write_bytes: u32,
    pub footprint: FootprintSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct FootprintSummary {
    pub read_only: Vec<String>,
    pub read_write: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthEntrySummary {
    pub xdr_path: String,
    pub credentials_type: String,
    pub address: Option<String>,
    pub nonce: Option<i64>,
    pub signature_expiration_ledger: Option<u32>,
    pub auth_payload_hash: Option<String>,
    pub root_invocation: AuthInvocationNode,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthInvocationNode {
    pub xdr_path: String,
    pub depth: usize,
    pub function_type: String,
    pub contract_id: Option<String>,
    pub function_name: Option<String>,
    pub sub_invocations: Vec<AuthInvocationNode>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Cap84AddressRef {
    pub xdr_path: String,
    pub muxed_contract_strkey: String,
    pub contract_id: String,
    pub mux_id: u64,
    pub evidence_class: EvidenceClass,
}

#[derive(Debug, Clone, Serialize)]
pub struct Cap85ExecutableRef {
    pub xdr_path: String,
    pub executable_owner: String,
    pub tag: String,
    pub resolved_wasm_hash: Option<String>,
    pub resolution_status: &'static str,
    pub evidence_class: EvidenceClass,
}

struct ExtractionState {
    scval_nodes: usize,
    cap84_addresses: Vec<Cap84AddressRef>,
    cap85_executables: Vec<Cap85ExecutableRef>,
    unresolved_items: Vec<UnresolvedItem>,
}

impl ExtractionState {
    fn new() -> Self {
        Self {
            scval_nodes: 0,
            cap84_addresses: Vec::new(),
            cap85_executables: Vec::new(),
            unresolved_items: Vec::new(),
        }
    }

    fn count_scval_node(&mut self) -> Result<(), SigncheckXdrError> {
        self.scval_nodes += 1;
        if self.scval_nodes > MAX_SCVAL_NODES {
            return Err(SigncheckXdrError::ScValBudgetExceeded {
                limit: MAX_SCVAL_NODES,
            });
        }
        Ok(())
    }

    fn inspect_sc_address(&mut self, addr: &ScAddress, path: &str) -> String {
        match addr {
            ScAddress::Account(acc) => format_account_id(acc),
            ScAddress::Contract(cid) => strkey_to_string(Strkey::Contract(Contract(cid.0 .0))),
            ScAddress::MuxedAccount(m) => strkey_to_string(Strkey::MuxedAccountEd25519(
                stellar_strkey::ed25519::MuxedAccount {
                    ed25519: m.ed25519.0,
                    id: m.id,
                },
            )),
            ScAddress::ClaimableBalance(cb) => format!("claimable_balance:{cb:?}"),
            ScAddress::LiquidityPool(lp) => strkey_to_string(Strkey::LiquidityPool(
                stellar_strkey::LiquidityPool(lp.0 .0),
            )),
            ScAddress::MuxedContract(mc) => {
                let contract_strkey =
                    strkey_to_string(Strkey::Contract(Contract(mc.contract_id.0 .0)));
                let muxed_strkey = strkey_to_string(Strkey::MuxedContract(StrkeyMuxedContract {
                    contract_id: mc.contract_id.0 .0,
                    id: mc.id,
                }));
                self.cap84_addresses.push(Cap84AddressRef {
                    xdr_path: path.to_string(),
                    muxed_contract_strkey: muxed_strkey.clone(),
                    contract_id: contract_strkey,
                    mux_id: mc.id,
                    evidence_class: EvidenceClass::DecodedXdr,
                });
                muxed_strkey
            }
        }
    }

    fn inspect_contract_executable(&mut self, exec: &ContractExecutable, path: &str) {
        if let ContractExecutable::ExternalRef(ext) = exec {
            let owner_path = format!("{path}.executable_owner");
            let owner = self.inspect_sc_address(&ext.executable_owner, &owner_path);
            let tag = ext.tag.to_utf8_string_lossy();
            self.cap85_executables.push(Cap85ExecutableRef {
                xdr_path: path.to_string(),
                executable_owner: owner.clone(),
                tag: tag.clone(),
                resolved_wasm_hash: None,
                resolution_status: "UNKNOWN",
                evidence_class: EvidenceClass::Unknown,
            });
            self.unresolved_items.push(UnresolvedItem {
                kind: "cap85_external_executable".to_string(),
                xdr_path: path.to_string(),
                reason: format!(
                    "Externally managed executable owned by {owner} with tag '{tag}' cannot be resolved to a Wasm hash offline"
                ),
                evidence_class: EvidenceClass::Unknown,
            });
        }
    }

    fn visit_delegate_signatures(
        &mut self,
        delegates: &[SorobanDelegateSignature],
        path: &str,
        depth: usize,
    ) -> Result<(), SigncheckXdrError> {
        if depth > MAX_AUTH_DEPTH {
            return Err(SigncheckXdrError::AuthDepthExceeded {
                limit: MAX_AUTH_DEPTH,
            });
        }
        for (i, d) in delegates.iter().enumerate() {
            let dpath = format!("{path}[{i}]");
            let _ = self.inspect_sc_address(&d.address, &format!("{dpath}.address"));
            self.visit_scval(&d.signature, &format!("{dpath}.signature"))?;
            self.visit_delegate_signatures(
                &d.nested_delegates,
                &format!("{dpath}.nested_delegates"),
                depth + 1,
            )?;
        }
        Ok(())
    }

    fn visit_scval(&mut self, val: &ScVal, path: &str) -> Result<(), SigncheckXdrError> {
        self.count_scval_node()?;
        match val {
            ScVal::Address(addr) => {
                let _ = self.inspect_sc_address(addr, path);
            }
            ScVal::Vec(Some(vec)) => {
                for (i, item) in vec.iter().enumerate() {
                    self.visit_scval(item, &format!("{path}[{i}]"))?;
                }
            }
            ScVal::Map(Some(map)) => {
                for (i, entry) in map.iter().enumerate() {
                    self.visit_scval(&entry.key, &format!("{path}.map[{i}].key"))?;
                    self.visit_scval(&entry.val, &format!("{path}.map[{i}].val"))?;
                }
            }
            ScVal::ContractInstance(inst) => {
                self.inspect_contract_executable(&inst.executable, &format!("{path}.executable"));
                if let Some(storage) = &inst.storage {
                    for (i, entry) in storage.iter().enumerate() {
                        self.visit_scval(&entry.key, &format!("{path}.storage[{i}].key"))?;
                        self.visit_scval(&entry.val, &format!("{path}.storage[{i}].val"))?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Build a canonical offline `InspectionReport` from a decoded payload and network context.
pub fn build_inspection_report(
    payload: &DecodedPayload,
    raw_xdr_bytes: &[u8],
    network: &NetworkContext,
    tool_version: &str,
) -> Result<InspectionReport, SigncheckXdrError> {
    let sha256 = hex::encode(Sha256::digest(raw_xdr_bytes));
    let mut state = ExtractionState::new();

    match payload {
        DecodedPayload::TransactionEnvelope(env) => {
            let tx_hash = match network.network_id {
                Some(net_id) => {
                    let h = env
                        .hash(net_id)
                        .map_err(|e| SigncheckXdrError::InvalidInput {
                            detail: format!("failed to compute transaction hash: {e}"),
                        })?;
                    Some(hex::encode(h))
                }
                None => None,
            };

            let tx_summary = extract_tx_summary(env, network, &mut state)?;
            let sig_count = tx_summary.signatures.signature_count;
            let variant = tx_summary.envelope_variant.clone();

            state.unresolved_items.push(UnresolvedItem {
                kind: "signature_threshold_verification".to_string(),
                xdr_path: "envelope.signatures".to_string(),
                reason: "Account signers, weights, and thresholds cannot be verified offline from XDR alone".to_string(),
                evidence_class: EvidenceClass::Unknown,
            });

            Ok(InspectionReport {
                report_schema_version: REPORT_SCHEMA_VERSION,
                tool_version: tool_version.to_string(),
                analysis_mode: "offline",
                network_context: network.to_report(),
                input: InputSummary {
                    payload_type: "transaction_envelope",
                    envelope_variant: Some(variant),
                    tx_hash,
                    signature_count: sig_count,
                    sha256,
                },
                policy: None,
                verdict: "INSPECT_ONLY",
                observations: Observations {
                    transaction: Some(tx_summary),
                    standalone_auth_entry: None,
                    cap84_addresses: state.cap84_addresses,
                    cap85_executables: state.cap85_executables,
                },
                coverage: CoverageSummary {
                    network_aware: network.is_network_aware(),
                    rpc_enriched: false,
                    auth_tree_is_not_execution_trace: true,
                },
                findings: Vec::new(),
                rule_results: Vec::new(),
                unresolved_items: state.unresolved_items,
                evidence_sources: vec![EvidenceSource {
                    source_type: "xdr_input",
                    description: "Decoded offline XDR TransactionEnvelope".to_string(),
                    evidence_class: EvidenceClass::DecodedXdr,
                }],
            })
        }
        DecodedPayload::SorobanAuthEntry(entry) => {
            let auth_summary = extract_auth_entry(entry, "auth_entry", network, &mut state)?;
            Ok(InspectionReport {
                report_schema_version: REPORT_SCHEMA_VERSION,
                tool_version: tool_version.to_string(),
                analysis_mode: "offline",
                network_context: network.to_report(),
                input: InputSummary {
                    payload_type: "soroban_auth_entry",
                    envelope_variant: None,
                    tx_hash: None,
                    signature_count: 0,
                    sha256,
                },
                policy: None,
                verdict: "INSPECT_ONLY",
                observations: Observations {
                    transaction: None,
                    standalone_auth_entry: Some(auth_summary),
                    cap84_addresses: state.cap84_addresses,
                    cap85_executables: state.cap85_executables,
                },
                coverage: CoverageSummary {
                    network_aware: network.is_network_aware(),
                    rpc_enriched: false,
                    auth_tree_is_not_execution_trace: true,
                },
                findings: Vec::new(),
                rule_results: Vec::new(),
                unresolved_items: state.unresolved_items,
                evidence_sources: vec![EvidenceSource {
                    source_type: "xdr_input",
                    description: "Decoded offline XDR SorobanAuthorizationEntry".to_string(),
                    evidence_class: EvidenceClass::DecodedXdr,
                }],
            })
        }
    }
}

fn extract_tx_summary(
    env: &TransactionEnvelope,
    network: &NetworkContext,
    state: &mut ExtractionState,
) -> Result<TxSummary, SigncheckXdrError> {
    match env {
        TransactionEnvelope::TxV0(v0) => extract_tx_v0(&v0.tx, &v0.signatures, network, state),
        TransactionEnvelope::Tx(v1) => extract_tx_v1(
            "tx_v1",
            &v1.tx,
            &v1.signatures,
            None,
            None,
            None,
            network,
            state,
        ),
        TransactionEnvelope::TxFeeBump(fb) => {
            let outer_fee = fb.tx.fee;
            let outer_source = format_muxed_account(&fb.tx.fee_source);
            let outer_sigs = extract_signatures(&fb.signatures);
            match &fb.tx.inner_tx {
                FeeBumpTransactionInnerTx::Tx(inner) => extract_tx_v1(
                    "tx_fee_bump",
                    &inner.tx,
                    &inner.signatures,
                    Some(outer_fee),
                    Some(outer_source),
                    Some(outer_sigs),
                    network,
                    state,
                ),
            }
        }
    }
}

fn extract_tx_v0(
    tx: &TransactionV0,
    sigs: &[DecoratedSignature],
    network: &NetworkContext,
    state: &mut ExtractionState,
) -> Result<TxSummary, SigncheckXdrError> {
    let source = strkey_to_string(Strkey::PublicKeyEd25519(
        stellar_strkey::ed25519::PublicKey(tx.source_account_ed25519.0),
    ));
    let preconditions = match &tx.time_bounds {
        Some(tb) => PreconditionsSummary {
            kind: "time".to_string(),
            min_time: Some(tb.min_time.0),
            max_time: Some(tb.max_time.0),
        },
        None => PreconditionsSummary {
            kind: "none".to_string(),
            min_time: None,
            max_time: None,
        },
    };
    let operations = extract_operations(&tx.operations, network, state)?;
    Ok(TxSummary {
        envelope_variant: "tx_v0".to_string(),
        source_account: source,
        fee_stroops: i64::from(tx.fee),
        outer_fee_stroops: None,
        outer_fee_source: None,
        sequence_number: tx.seq_num.0,
        preconditions,
        signatures: extract_signatures(sigs),
        inner_signatures: None,
        operations,
        soroban: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn extract_tx_v1(
    variant: &str,
    tx: &Transaction,
    inner_sigs: &[DecoratedSignature],
    outer_fee_stroops: Option<i64>,
    outer_fee_source: Option<String>,
    outer_sigs: Option<SignaturePresence>,
    network: &NetworkContext,
    state: &mut ExtractionState,
) -> Result<TxSummary, SigncheckXdrError> {
    let source = format_muxed_account(&tx.source_account);
    let preconditions = match &tx.cond {
        Preconditions::None => PreconditionsSummary {
            kind: "none".to_string(),
            min_time: None,
            max_time: None,
        },
        Preconditions::Time(tb) => PreconditionsSummary {
            kind: "time".to_string(),
            min_time: Some(tb.min_time.0),
            max_time: Some(tb.max_time.0),
        },
        Preconditions::V2(v2) => PreconditionsSummary {
            kind: "v2".to_string(),
            min_time: v2.time_bounds.as_ref().map(|tb| tb.min_time.0),
            max_time: v2.time_bounds.as_ref().map(|tb| tb.max_time.0),
        },
    };

    let operations = extract_operations(&tx.operations, network, state)?;

    let soroban = match &tx.ext {
        TransactionExt::V0 => None,
        TransactionExt::V1(data) => {
            let mut read_only = Vec::with_capacity(data.resources.footprint.read_only.len());
            for (i, key) in data.resources.footprint.read_only.iter().enumerate() {
                let kpath = format!("tx.soroban.footprint.read_only[{i}]");
                inspect_footprint_key(key, &kpath, state)?;
                read_only.push(format_ledger_key(key));
            }
            let mut read_write = Vec::with_capacity(data.resources.footprint.read_write.len());
            for (i, key) in data.resources.footprint.read_write.iter().enumerate() {
                let kpath = format!("tx.soroban.footprint.read_write[{i}]");
                inspect_footprint_key(key, &kpath, state)?;
                read_write.push(format_ledger_key(key));
            }
            Some(SorobanSummary {
                resource_fee_stroops: data.resource_fee,
                instructions: data.resources.instructions,
                read_bytes: data.resources.disk_read_bytes,
                write_bytes: data.resources.write_bytes,
                footprint: FootprintSummary {
                    read_only,
                    read_write,
                },
            })
        }
    };

    let (signatures, inner_signatures) = match outer_sigs {
        Some(outer) => (outer, Some(extract_signatures(inner_sigs))),
        None => (extract_signatures(inner_sigs), None),
    };

    Ok(TxSummary {
        envelope_variant: variant.to_string(),
        source_account: source,
        fee_stroops: i64::from(tx.fee),
        outer_fee_stroops,
        outer_fee_source,
        sequence_number: tx.seq_num.0,
        preconditions,
        signatures,
        inner_signatures,
        operations,
        soroban,
    })
}

fn extract_signatures(sigs: &[DecoratedSignature]) -> SignaturePresence {
    SignaturePresence {
        signature_count: sigs.len(),
        signature_hints: sigs.iter().map(|s| hex::encode(s.hint.0)).collect(),
    }
}

fn extract_operations(
    ops: &[Operation],
    network: &NetworkContext,
    state: &mut ExtractionState,
) -> Result<Vec<OperationSummary>, SigncheckXdrError> {
    let mut out = Vec::with_capacity(ops.len());
    for (idx, op) in ops.iter().enumerate() {
        let path = format!("tx.operations[{idx}]");
        let source_account = op.source_account.as_ref().map(format_muxed_account);
        let (op_type, detail) = match &op.body {
            OperationBody::AccountMerge(dest) => (
                "account_merge".to_string(),
                OperationDetail::AccountMerge {
                    destination: format_muxed_account(dest),
                },
            ),
            OperationBody::SetOptions(so) => {
                let mut mutated = Vec::new();
                if so.inflation_dest.is_some() {
                    mutated.push("inflation_dest".to_string());
                }
                if so.clear_flags.is_some() {
                    mutated.push("clear_flags".to_string());
                }
                if so.set_flags.is_some() {
                    mutated.push("set_flags".to_string());
                }
                if so.master_weight.is_some() {
                    mutated.push("master_weight".to_string());
                }
                if so.low_threshold.is_some() {
                    mutated.push("low_threshold".to_string());
                }
                if so.med_threshold.is_some() {
                    mutated.push("med_threshold".to_string());
                }
                if so.high_threshold.is_some() {
                    mutated.push("high_threshold".to_string());
                }
                if so.home_domain.is_some() {
                    mutated.push("home_domain".to_string());
                }
                let (signer_key, signer_weight) = match &so.signer {
                    Some(s) => {
                        if s.weight == 0 {
                            mutated.push("signer_removed".to_string());
                        } else {
                            mutated.push("signer_added_or_changed".to_string());
                        }
                        (Some(format_signer_key(&s.key)), Some(s.weight))
                    }
                    None => (None, None),
                };
                (
                    "set_options".to_string(),
                    OperationDetail::SetOptions {
                        mutated_fields: mutated,
                        master_weight: so.master_weight,
                        low_threshold: so.low_threshold,
                        med_threshold: so.med_threshold,
                        high_threshold: so.high_threshold,
                        set_flags: so.set_flags,
                        clear_flags: so.clear_flags,
                        home_domain: so.home_domain.as_ref().map(|d| d.to_utf8_string_lossy()),
                        inflation_dest: so.inflation_dest.as_ref().map(format_account_id),
                        signer_key,
                        signer_weight,
                    },
                )
            }
            OperationBody::ChangeTrust(ct) => {
                let is_max = ct.limit == i64::MAX;
                (
                    "change_trust".to_string(),
                    OperationDetail::ChangeTrust {
                        asset: format_change_trust_asset(&ct.line),
                        limit_stroops: ct.limit,
                        is_max_representable_limit: is_max,
                        limit_classification: if is_max {
                            "MAX_REPRESENTABLE_TRUSTLINE_LIMIT"
                        } else if ct.limit == 0 {
                            "REMOVE_TRUSTLINE"
                        } else {
                            "EXPLICIT_LIMIT"
                        },
                    },
                )
            }
            OperationBody::Clawback(cb) => (
                "clawback".to_string(),
                OperationDetail::Clawback {
                    asset: format_asset(&cb.asset),
                    from: format_muxed_account(&cb.from),
                    amount_stroops: cb.amount,
                },
            ),
            OperationBody::ClawbackClaimableBalance(ccb) => (
                "clawback_claimable_balance".to_string(),
                OperationDetail::ClawbackClaimableBalance {
                    balance_id: format!("{:?}", ccb.balance_id),
                },
            ),
            OperationBody::SetTrustLineFlags(stf) => (
                "set_trust_line_flags".to_string(),
                OperationDetail::SetTrustLineFlags {
                    trustor: format_account_id(&stf.trustor),
                    asset: format_asset(&stf.asset),
                    set_flags: stf.set_flags,
                    clear_flags: stf.clear_flags,
                },
            ),
            OperationBody::RestoreFootprint(_) => (
                "restore_footprint".to_string(),
                OperationDetail::RestoreFootprint {},
            ),
            OperationBody::ExtendFootprintTtl(ext) => (
                "extend_footprint_ttl".to_string(),
                OperationDetail::ExtendFootprintTtl {
                    extend_to: ext.extend_to,
                },
            ),
            OperationBody::InvokeHostFunction(ihf) => {
                let (hf_type, contract_id, fn_name) = inspect_host_function(
                    &ihf.host_function,
                    &format!("{path}.host_function"),
                    state,
                )?;
                let mut auth_entries = Vec::with_capacity(ihf.auth.len());
                for (aidx, entry) in ihf.auth.iter().enumerate() {
                    let apath = format!("{path}.auth[{aidx}]");
                    auth_entries.push(extract_auth_entry(entry, &apath, network, state)?);
                }
                (
                    "invoke_host_function".to_string(),
                    OperationDetail::InvokeHostFunction {
                        host_function_type: hf_type,
                        contract_id,
                        function_name: fn_name,
                        auth_entries,
                    },
                )
            }
            other => (
                format!("{:?}", other.discriminant()).to_lowercase(),
                OperationDetail::Other {
                    summary: format!("{:?}", other.discriminant()),
                },
            ),
        };

        out.push(OperationSummary {
            index: idx,
            xdr_path: path,
            op_type,
            source_account,
            detail,
        });
    }
    Ok(out)
}

fn inspect_host_function(
    hf: &HostFunction,
    path: &str,
    state: &mut ExtractionState,
) -> Result<(String, Option<String>, Option<String>), SigncheckXdrError> {
    match hf {
        HostFunction::InvokeContract(args) => {
            let cid = state
                .inspect_sc_address(&args.contract_address, &format!("{path}.contract_address"));
            let fname = args.function_name.to_utf8_string_lossy();
            for (i, arg) in args.args.iter().enumerate() {
                state.visit_scval(arg, &format!("{path}.args[{i}]"))?;
            }
            Ok(("invoke_contract".to_string(), Some(cid), Some(fname)))
        }
        HostFunction::CreateContract(args) => {
            inspect_create_contract(args, path, state);
            Ok(("create_contract".to_string(), None, None))
        }
        HostFunction::CreateContractV2(args) => {
            inspect_create_contract_v2(args, path, state)?;
            Ok(("create_contract_v2".to_string(), None, None))
        }
        HostFunction::UploadContractWasm(_) => Ok(("upload_contract_wasm".to_string(), None, None)),
    }
}

fn inspect_create_contract(args: &CreateContractArgs, path: &str, state: &mut ExtractionState) {
    if let ContractIdPreimage::Address(a) = &args.contract_id_preimage {
        let _ =
            state.inspect_sc_address(&a.address, &format!("{path}.contract_id_preimage.address"));
    }
    state.inspect_contract_executable(&args.executable, &format!("{path}.executable"));
}

fn inspect_create_contract_v2(
    args: &CreateContractArgsV2,
    path: &str,
    state: &mut ExtractionState,
) -> Result<(), SigncheckXdrError> {
    if let ContractIdPreimage::Address(a) = &args.contract_id_preimage {
        let _ =
            state.inspect_sc_address(&a.address, &format!("{path}.contract_id_preimage.address"));
    }
    state.inspect_contract_executable(&args.executable, &format!("{path}.executable"));
    for (i, arg) in args.constructor_args.iter().enumerate() {
        state.visit_scval(arg, &format!("{path}.constructor_args[{i}]"))?;
    }
    Ok(())
}

fn extract_auth_entry(
    entry: &SorobanAuthorizationEntry,
    path: &str,
    network: &NetworkContext,
    state: &mut ExtractionState,
) -> Result<AuthEntrySummary, SigncheckXdrError> {
    let (cred_type, address, nonce, exp_ledger, payload_hash) = match &entry.credentials {
        SorobanCredentials::SourceAccount => ("source_account".to_string(), None, None, None, None),
        SorobanCredentials::Address(addr_cred) => {
            let addr_str = state
                .inspect_sc_address(&addr_cred.address, &format!("{path}.credentials.address"));
            state.visit_scval(
                &addr_cred.signature,
                &format!("{path}.credentials.signature"),
            )?;
            let hash = compute_soroban_auth_hash(
                network,
                addr_cred.nonce,
                addr_cred.signature_expiration_ledger,
                None,
                &entry.root_invocation,
            )?;
            (
                "address".to_string(),
                Some(addr_str),
                Some(addr_cred.nonce),
                Some(addr_cred.signature_expiration_ledger),
                hash,
            )
        }
        SorobanCredentials::AddressV2(addr_cred) => {
            let addr_str = state
                .inspect_sc_address(&addr_cred.address, &format!("{path}.credentials.address"));
            state.visit_scval(
                &addr_cred.signature,
                &format!("{path}.credentials.signature"),
            )?;
            let hash = compute_soroban_auth_hash(
                network,
                addr_cred.nonce,
                addr_cred.signature_expiration_ledger,
                Some(&addr_cred.address),
                &entry.root_invocation,
            )?;
            (
                "address_v2".to_string(),
                Some(addr_str),
                Some(addr_cred.nonce),
                Some(addr_cred.signature_expiration_ledger),
                hash,
            )
        }
        SorobanCredentials::AddressWithDelegates(wd) => {
            let addr_cred = &wd.address_credentials;
            let addr_str = state
                .inspect_sc_address(&addr_cred.address, &format!("{path}.credentials.address"));
            state.visit_scval(
                &addr_cred.signature,
                &format!("{path}.credentials.signature"),
            )?;
            state.visit_delegate_signatures(
                &wd.delegates,
                &format!("{path}.credentials.delegates"),
                1,
            )?;
            if network.is_network_aware() {
                state.unresolved_items.push(UnresolvedItem {
                    kind: "soroban_delegate_auth_payload_hash".to_string(),
                    xdr_path: format!("{path}.credentials"),
                    reason: "stellar-xdr 30.0.0 does not define a dedicated HashIdPreimage variant for SorobanCredentials::AddressWithDelegates".to_string(),
                    evidence_class: EvidenceClass::Unknown,
                });
            }
            (
                "address_with_delegates".to_string(),
                Some(addr_str),
                Some(addr_cred.nonce),
                Some(addr_cred.signature_expiration_ledger),
                None,
            )
        }
    };

    let root_invocation = extract_invocation_node(
        &entry.root_invocation,
        &format!("{path}.root_invocation"),
        1,
        state,
    )?;

    Ok(AuthEntrySummary {
        xdr_path: path.to_string(),
        credentials_type: cred_type,
        address,
        nonce,
        signature_expiration_ledger: exp_ledger,
        auth_payload_hash: payload_hash,
        root_invocation,
    })
}

fn compute_soroban_auth_hash(
    network: &NetworkContext,
    nonce: i64,
    signature_expiration_ledger: u32,
    address: Option<&ScAddress>,
    invocation: &SorobanAuthorizedInvocation,
) -> Result<Option<String>, SigncheckXdrError> {
    let Some(net_id) = network.network_id else {
        return Ok(None);
    };
    let preimage = match address {
        None => HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: Hash(net_id),
            nonce,
            signature_expiration_ledger,
            invocation: invocation.clone(),
        }),
        Some(addr) => HashIdPreimage::SorobanAuthorizationWithAddress(
            HashIdPreimageSorobanAuthorizationWithAddress {
                network_id: Hash(net_id),
                nonce,
                signature_expiration_ledger,
                address: addr.clone(),
                invocation: invocation.clone(),
            },
        ),
    };
    let xdr = preimage
        .to_xdr(Limits::none())
        .map_err(|e| SigncheckXdrError::InvalidInput {
            detail: format!("failed to serialize Soroban auth preimage: {e}"),
        })?;
    Ok(Some(hex::encode(Sha256::digest(&xdr))))
}

fn extract_invocation_node(
    inv: &SorobanAuthorizedInvocation,
    path: &str,
    depth: usize,
    state: &mut ExtractionState,
) -> Result<AuthInvocationNode, SigncheckXdrError> {
    if depth > MAX_AUTH_DEPTH {
        return Err(SigncheckXdrError::AuthDepthExceeded {
            limit: MAX_AUTH_DEPTH,
        });
    }

    let (fn_type, contract_id, fn_name) = match &inv.function {
        SorobanAuthorizedFunction::ContractFn(args) => {
            let cid = state.inspect_sc_address(
                &args.contract_address,
                &format!("{path}.function.contract_address"),
            );
            let fname = args.function_name.to_utf8_string_lossy();
            for (i, arg) in args.args.iter().enumerate() {
                state.visit_scval(arg, &format!("{path}.function.args[{i}]"))?;
            }
            ("contract_fn".to_string(), Some(cid), Some(fname))
        }
        SorobanAuthorizedFunction::CreateContractHostFn(args) => {
            inspect_create_contract(args, &format!("{path}.function"), state);
            ("create_contract_host_fn".to_string(), None, None)
        }
        SorobanAuthorizedFunction::CreateContractV2HostFn(args) => {
            inspect_create_contract_v2(args, &format!("{path}.function"), state)?;
            ("create_contract_v2_host_fn".to_string(), None, None)
        }
    };

    let mut subs = Vec::with_capacity(inv.sub_invocations.len());
    for (i, sub) in inv.sub_invocations.iter().enumerate() {
        subs.push(extract_invocation_node(
            sub,
            &format!("{path}.sub_invocations[{i}]"),
            depth + 1,
            state,
        )?);
    }

    Ok(AuthInvocationNode {
        xdr_path: path.to_string(),
        depth,
        function_type: fn_type,
        contract_id,
        function_name: fn_name,
        sub_invocations: subs,
    })
}

fn strkey_to_string(s: Strkey) -> String {
    s.to_string().as_str().to_owned()
}

fn format_account_id(acc: &AccountId) -> String {
    match &acc.0 {
        PublicKey::PublicKeyTypeEd25519(k) => strkey_to_string(Strkey::PublicKeyEd25519(
            stellar_strkey::ed25519::PublicKey(k.0),
        )),
    }
}

fn format_muxed_account(acc: &MuxedAccount) -> String {
    match acc {
        MuxedAccount::Ed25519(k) => strkey_to_string(Strkey::PublicKeyEd25519(
            stellar_strkey::ed25519::PublicKey(k.0),
        )),
        MuxedAccount::MuxedEd25519(m) => strkey_to_string(Strkey::MuxedAccountEd25519(
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: m.ed25519.0,
                id: m.id,
            },
        )),
    }
}

fn format_asset(asset: &Asset) -> String {
    match asset {
        Asset::Native => "XLM".to_string(),
        Asset::CreditAlphanum4(a) => {
            let code = String::from_utf8_lossy(&a.asset_code.0)
                .trim_end_matches('\0')
                .to_string();
            format!("{code}:{}", format_account_id(&a.issuer))
        }
        Asset::CreditAlphanum12(a) => {
            let code = String::from_utf8_lossy(&a.asset_code.0)
                .trim_end_matches('\0')
                .to_string();
            format!("{code}:{}", format_account_id(&a.issuer))
        }
    }
}

fn format_change_trust_asset(asset: &ChangeTrustAsset) -> String {
    match asset {
        ChangeTrustAsset::Native => "XLM".to_string(),
        ChangeTrustAsset::CreditAlphanum4(a) => {
            let code = String::from_utf8_lossy(&a.asset_code.0)
                .trim_end_matches('\0')
                .to_string();
            format!("{code}:{}", format_account_id(&a.issuer))
        }
        ChangeTrustAsset::CreditAlphanum12(a) => {
            let code = String::from_utf8_lossy(&a.asset_code.0)
                .trim_end_matches('\0')
                .to_string();
            format!("{code}:{}", format_account_id(&a.issuer))
        }
        ChangeTrustAsset::PoolShare(_) => "liquidity_pool_share".to_string(),
    }
}

fn inspect_footprint_key(
    key: &LedgerKey,
    path: &str,
    state: &mut ExtractionState,
) -> Result<(), SigncheckXdrError> {
    if let LedgerKey::ContractData(cd) = key {
        let _ = state.inspect_sc_address(&cd.contract, &format!("{path}.contract"));
        state.visit_scval(&cd.key, &format!("{path}.key"))?;
    }
    Ok(())
}

fn format_signer_key(key: &SignerKey) -> String {
    match key {
        SignerKey::Ed25519(k) => strkey_to_string(Strkey::PublicKeyEd25519(
            stellar_strkey::ed25519::PublicKey(k.0),
        )),
        SignerKey::PreAuthTx(k) => {
            strkey_to_string(Strkey::PreAuthTx(stellar_strkey::PreAuthTx(k.0)))
        }
        SignerKey::HashX(k) => strkey_to_string(Strkey::HashX(stellar_strkey::HashX(k.0))),
        SignerKey::Ed25519SignedPayload(p) => {
            match stellar_strkey::ed25519::SignedPayload::new(p.ed25519.0, p.payload.as_slice()) {
                Ok(sp) => strkey_to_string(Strkey::SignedPayloadEd25519(sp)),
                Err(_) => format!("signed_payload:{}", hex::encode(p.ed25519.0)),
            }
        }
    }
}

fn format_ledger_key(key: &LedgerKey) -> String {
    match key {
        LedgerKey::Account(a) => format!("account:{}", format_account_id(&a.account_id)),
        LedgerKey::ContractData(cd) => {
            let contract = match &cd.contract {
                ScAddress::Contract(c) => strkey_to_string(Strkey::Contract(Contract(c.0 .0))),
                other => format!("{other:?}"),
            };
            if matches!(cd.key, ScVal::LedgerKeyContractInstance) {
                format!("contract_instance:{contract}:{:?}", cd.durability)
            } else {
                format!("contract_data:{contract}:{:?}", cd.durability)
            }
        }
        LedgerKey::ContractCode(cc) => format!("contract_code:{}", hex::encode(cc.hash.0)),
        other => format!("{:?}", other.discriminant()).to_lowercase(),
    }
}
