use std::collections::BTreeSet;

use serde::Serialize;
use sha2::{Digest, Sha256};
use stellar_xdr::{
    FeeBumpTransactionInnerTx, HostFunction, Limits, Memo, Operation, OperationBody, Preconditions,
    SequenceNumber, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanResources, TransactionEnvelope, TransactionExt, WriteXdr,
};

use crate::error::SigncheckXdrError;
use crate::ingest::{decode_payload, ingest_raw_bytes, DecodedPayload, InputFormat, PayloadType};
use crate::ir::{
    build_inspection_report, AuthEntrySummary, AuthInvocationNode, Cap84AddressRef,
    Cap85ExecutableRef, InspectionReport, OperationDetail, OperationSummary, PreconditionsSummary,
    SorobanSummary, TxSummary,
};
use crate::network::{NetworkContext, NetworkContextReport};

pub const DIFF_SCHEMA_VERSION: &str = "1";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiffOptions {
    pub ignore_sequence: bool,
    pub ignore_time_bounds_shift: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiffRisk {
    Info,
    Low,
    Elevated,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffChange {
    pub xdr_path: String,
    pub change_kind: ChangeKind,
    pub risk: DiffRisk,
    pub left_value: Option<String>,
    pub right_value: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PayloadDigest {
    pub sha256: String,
    pub tx_hash: Option<String>,
    pub payload_type: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DiffCounts {
    pub info: usize,
    pub low: usize,
    pub elevated: usize,
    pub critical: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffSummary {
    pub identical: bool,
    pub highest_risk: Option<DiffRisk>,
    pub counts: DiffCounts,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub schema_version: &'static str,
    pub tool_version: String,
    pub mode: &'static str,
    pub left: PayloadDigest,
    pub right: PayloadDigest,
    pub network_context: NetworkContextReport,
    pub summary: DiffSummary,
    pub changes: Vec<DiffChange>,
    pub policy_delta: Option<serde_json::Value>,
}

/// Decode two raw XDR payloads and produce a deterministic offline `DiffReport`.
pub fn diff_bytes(
    left_raw: &[u8],
    right_raw: &[u8],
    format: InputFormat,
    payload_type: PayloadType,
    network: &NetworkContext,
    options: &DiffOptions,
    tool_version: &str,
) -> Result<DiffReport, SigncheckXdrError> {
    let (report, _, _) = diff_bytes_with_reports(
        left_raw,
        right_raw,
        format,
        payload_type,
        network,
        options,
        tool_version,
    )?;
    Ok(report)
}

/// Decode two raw XDR payloads once, run full decoded-XDR + IR diffing with fail-closed
/// canonical fallback, and return `(DiffReport, left_inspection, right_inspection)`.
pub fn diff_bytes_with_reports(
    left_raw: &[u8],
    right_raw: &[u8],
    format: InputFormat,
    payload_type: PayloadType,
    network: &NetworkContext,
    options: &DiffOptions,
    tool_version: &str,
) -> Result<(DiffReport, InspectionReport, InspectionReport), SigncheckXdrError> {
    let left_xdr = ingest_raw_bytes(left_raw, format)?;
    let right_xdr = ingest_raw_bytes(right_raw, format)?;
    let left_decoded = decode_payload(&left_xdr, payload_type)?;
    let right_decoded = decode_payload(&right_xdr, payload_type)?;

    let left_insp = build_inspection_report(&left_decoded, &left_xdr, network, tool_version)?;
    let right_insp = build_inspection_report(&right_decoded, &right_xdr, network, tool_version)?;

    let mut report = diff_reports(&left_insp, &right_insp, options)?;
    diff_decoded_payloads(&left_decoded, &right_decoded, options, &mut report.changes);

    // Fail-closed canonical XDR catch-all invariant: if normalized canonical XDR bytes differ
    // and no domain rule emitted a change, emit a CRITICAL unmodeled delta.
    if report.changes.is_empty()
        && canonical_normalized_xdr(&left_decoded, options)
            != canonical_normalized_xdr(&right_decoded, options)
    {
        push_change(
            &mut report.changes,
            "xdr.unmodeled_delta",
            ChangeKind::Modified,
            DiffRisk::Critical,
            Some(left_insp.input.sha256.clone()),
            Some(right_insp.input.sha256.clone()),
            "Decoded XDR payloads differ outside modeled diff fields (fail-closed fallback)",
        );
    }

    finalize_diff_report(&mut report);
    Ok((report, left_insp, right_insp))
}

fn finalize_diff_report(report: &mut DiffReport) {
    report.changes.sort_by(|a, b| {
        a.xdr_path
            .cmp(&b.xdr_path)
            .then_with(|| a.change_kind.cmp(&b.change_kind))
            .then_with(|| a.risk.cmp(&b.risk))
            .then_with(|| a.left_value.cmp(&b.left_value))
            .then_with(|| a.right_value.cmp(&b.right_value))
            .then_with(|| a.reason.cmp(&b.reason))
    });
    report.changes.dedup();

    let mut counts = DiffCounts::default();
    let mut highest_risk: Option<DiffRisk> = None;
    for c in &report.changes {
        match c.risk {
            DiffRisk::Info => counts.info += 1,
            DiffRisk::Low => counts.low += 1,
            DiffRisk::Elevated => counts.elevated += 1,
            DiffRisk::Critical => counts.critical += 1,
        }
        highest_risk = Some(match highest_risk {
            Some(prev) => prev.max(c.risk),
            None => c.risk,
        });
    }

    report.summary = DiffSummary {
        identical: report.changes.is_empty(),
        highest_risk,
        counts,
    };
}

fn xdr_sha256<T: WriteXdr>(val: &T) -> String {
    match val.to_xdr(Limits::none()) {
        Ok(bytes) => hex::encode(Sha256::digest(&bytes)),
        Err(_) => "xdr_encode_error".to_string(),
    }
}

fn canonical_normalized_xdr(payload: &DecodedPayload, options: &DiffOptions) -> Option<Vec<u8>> {
    match payload {
        DecodedPayload::TransactionEnvelope(env) => {
            let mut cloned = env.as_ref().clone();
            if options.ignore_sequence {
                match &mut cloned {
                    TransactionEnvelope::TxV0(v0) => v0.tx.seq_num = SequenceNumber(0),
                    TransactionEnvelope::Tx(v1) => v1.tx.seq_num = SequenceNumber(0),
                    TransactionEnvelope::TxFeeBump(fb) => match &mut fb.tx.inner_tx {
                        FeeBumpTransactionInnerTx::Tx(inner) => {
                            inner.tx.seq_num = SequenceNumber(0);
                        }
                    },
                }
            }
            cloned.to_xdr(Limits::none()).ok()
        }
        DecodedPayload::SorobanAuthEntry(entry) => entry.to_xdr(Limits::none()).ok(),
    }
}

fn diff_decoded_payloads(
    left: &DecodedPayload,
    right: &DecodedPayload,
    options: &DiffOptions,
    changes: &mut Vec<DiffChange>,
) {
    match (left, right) {
        (DecodedPayload::TransactionEnvelope(le), DecodedPayload::TransactionEnvelope(re)) => {
            diff_decoded_envelopes(le, re, options, changes);
        }
        (DecodedPayload::SorobanAuthEntry(la), DecodedPayload::SorobanAuthEntry(ra)) => {
            diff_decoded_auth_entry(la, ra, "auth_entry", changes);
        }
        _ => {}
    }
}

fn extract_inner_tx_parts(
    env: &TransactionEnvelope,
) -> (
    &Memo,
    Option<&Preconditions>,
    &[Operation],
    Option<&SorobanResources>,
    &[stellar_xdr::DecoratedSignature],
) {
    match env {
        TransactionEnvelope::TxV0(v0) => (
            &v0.tx.memo,
            None,
            v0.tx.operations.as_slice(),
            None,
            v0.signatures.as_slice(),
        ),
        TransactionEnvelope::Tx(v1) => {
            let res = match &v1.tx.ext {
                TransactionExt::V1(data) => Some(&data.resources),
                TransactionExt::V0 => None,
            };
            (
                &v1.tx.memo,
                Some(&v1.tx.cond),
                v1.tx.operations.as_slice(),
                res,
                v1.signatures.as_slice(),
            )
        }
        TransactionEnvelope::TxFeeBump(fb) => match &fb.tx.inner_tx {
            FeeBumpTransactionInnerTx::Tx(v1) => {
                let res = match &v1.tx.ext {
                    TransactionExt::V1(data) => Some(&data.resources),
                    TransactionExt::V0 => None,
                };
                (
                    &v1.tx.memo,
                    Some(&v1.tx.cond),
                    v1.tx.operations.as_slice(),
                    res,
                    fb.signatures.as_slice(),
                )
            }
        },
    }
}

fn diff_decoded_envelopes(
    left: &TransactionEnvelope,
    right: &TransactionEnvelope,
    _options: &DiffOptions,
    changes: &mut Vec<DiffChange>,
) {
    let (lmemo, lcond, lops, lres, lsigs) = extract_inner_tx_parts(left);
    let (rmemo, rcond, rops, rres, rsigs) = extract_inner_tx_parts(right);

    // 1. Memo
    if lmemo != rmemo {
        push_change(
            changes,
            "tx.memo",
            ChangeKind::Modified,
            DiffRisk::Elevated,
            Some(format!("{lmemo:?}")),
            Some(format!("{rmemo:?}")),
            "Transaction memo changed",
        );
    }

    // 2. Preconditions::V2 (extra_signers, ledger_bounds, min_seq_num, min_seq_age, min_seq_ledger_gap)
    if let (Some(lc), Some(rc)) = (lcond, rcond) {
        diff_decoded_preconditions_v2(lc, rc, changes);
    }

    // 3. Operations (Payment, CreateAccount, InvokeHostFunction details, generic body fallback)
    let min_ops = lops.len().min(rops.len());
    for i in 0..min_ops {
        diff_decoded_operation_body(&lops[i].body, &rops[i].body, i, changes);
    }

    // 4. SorobanResources (instructions, disk_read_bytes, write_bytes)
    if let (Some(lr), Some(rr)) = (lres, rres) {
        diff_decoded_soroban_resources(lr, rr, changes);
    }

    // 5. Envelope signature bytes (same count, different content)
    if lsigs.len() == rsigs.len() && lsigs != rsigs {
        push_change(
            changes,
            "envelope.signatures",
            ChangeKind::Modified,
            DiffRisk::Info,
            Some(format!("count={},sha256={}", lsigs.len(), xdr_sha256(left))),
            Some(format!(
                "count={},sha256={}",
                rsigs.len(),
                xdr_sha256(right)
            )),
            "Envelope signature bytes changed",
        );
    }
}

fn diff_decoded_preconditions_v2(
    left: &Preconditions,
    right: &Preconditions,
    changes: &mut Vec<DiffChange>,
) {
    let (l_es, l_lb, l_msn, l_msa, l_mslg) = match left {
        Preconditions::V2(v2) => (
            v2.extra_signers.as_slice(),
            v2.ledger_bounds.as_ref(),
            v2.min_seq_num.as_ref(),
            v2.min_seq_age.0,
            v2.min_seq_ledger_gap,
        ),
        _ => (&[][..], None, None, 0, 0),
    };
    let (r_es, r_lb, r_msn, r_msa, r_mslg) = match right {
        Preconditions::V2(v2) => (
            v2.extra_signers.as_slice(),
            v2.ledger_bounds.as_ref(),
            v2.min_seq_num.as_ref(),
            v2.min_seq_age.0,
            v2.min_seq_ledger_gap,
        ),
        _ => (&[][..], None, None, 0, 0),
    };

    if l_es != r_es {
        push_change(
            changes,
            "tx.preconditions.extra_signers",
            ChangeKind::Modified,
            DiffRisk::Critical,
            Some(format!("count={}", l_es.len())),
            Some(format!("count={}", r_es.len())),
            "Preconditions V2 extra_signers changed",
        );
    }
    if l_lb != r_lb {
        let l_bounded = matches!(l_lb, Some(lb) if lb.max_ledger > 0);
        let r_bounded = matches!(r_lb, Some(lb) if lb.max_ledger > 0);
        let (risk, reason) = if l_bounded && !r_bounded {
            (
                DiffRisk::Critical,
                "Preconditions V2 ledger_bounds upper bound removed or set to 0",
            )
        } else {
            (DiffRisk::Elevated, "Preconditions V2 ledger_bounds changed")
        };
        push_change(
            changes,
            "tx.preconditions.ledger_bounds",
            ChangeKind::Modified,
            risk,
            Some(format!("{l_lb:?}")),
            Some(format!("{r_lb:?}")),
            reason,
        );
    }
    if l_msn != r_msn {
        push_change(
            changes,
            "tx.preconditions.min_seq_num",
            ChangeKind::Modified,
            DiffRisk::Elevated,
            Some(format!("{l_msn:?}")),
            Some(format!("{r_msn:?}")),
            "Preconditions V2 min_seq_num changed",
        );
    }
    if l_msa != r_msa {
        push_change(
            changes,
            "tx.preconditions.min_seq_age",
            ChangeKind::Modified,
            DiffRisk::Elevated,
            Some(l_msa.to_string()),
            Some(r_msa.to_string()),
            "Preconditions V2 min_seq_age changed",
        );
    }
    if l_mslg != r_mslg {
        push_change(
            changes,
            "tx.preconditions.min_seq_ledger_gap",
            ChangeKind::Modified,
            DiffRisk::Elevated,
            Some(l_mslg.to_string()),
            Some(r_mslg.to_string()),
            "Preconditions V2 min_seq_ledger_gap changed",
        );
    }
}

fn diff_decoded_operation_body(
    left: &OperationBody,
    right: &OperationBody,
    index: usize,
    changes: &mut Vec<DiffChange>,
) {
    let base = format!("tx.operations[{index}]");
    match (left, right) {
        (OperationBody::Payment(lp), OperationBody::Payment(rp)) => {
            if lp.destination != rp.destination {
                push_change(
                    changes,
                    format!("{base}.payment.destination"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(format!("{:?}", lp.destination)),
                    Some(format!("{:?}", rp.destination)),
                    "Payment destination changed",
                );
            }
            if lp.asset != rp.asset {
                push_change(
                    changes,
                    format!("{base}.payment.asset"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(format!("{:?}", lp.asset)),
                    Some(format!("{:?}", rp.asset)),
                    "Payment asset changed",
                );
            }
            if lp.amount != rp.amount {
                let (risk, reason) = if rp.amount > lp.amount {
                    (DiffRisk::Critical, "Payment amount increased")
                } else {
                    (DiffRisk::Elevated, "Payment amount decreased")
                };
                push_change(
                    changes,
                    format!("{base}.payment.amount"),
                    ChangeKind::Modified,
                    risk,
                    Some(lp.amount.to_string()),
                    Some(rp.amount.to_string()),
                    reason,
                );
            }
        }
        (OperationBody::CreateAccount(lc), OperationBody::CreateAccount(rc)) => {
            if lc.destination != rc.destination {
                push_change(
                    changes,
                    format!("{base}.create_account.destination"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(format!("{:?}", lc.destination)),
                    Some(format!("{:?}", rc.destination)),
                    "CreateAccount destination changed",
                );
            }
            if lc.starting_balance != rc.starting_balance {
                let (risk, reason) = if rc.starting_balance > lc.starting_balance {
                    (
                        DiffRisk::Critical,
                        "CreateAccount starting balance increased",
                    )
                } else {
                    (
                        DiffRisk::Elevated,
                        "CreateAccount starting balance decreased",
                    )
                };
                push_change(
                    changes,
                    format!("{base}.create_account.starting_balance"),
                    ChangeKind::Modified,
                    risk,
                    Some(lc.starting_balance.to_string()),
                    Some(rc.starting_balance.to_string()),
                    reason,
                );
            }
        }
        (OperationBody::InvokeHostFunction(li), OperationBody::InvokeHostFunction(ri)) => {
            diff_decoded_host_function(
                &li.host_function,
                &ri.host_function,
                &format!("{base}.body.invoke_host_function"),
                changes,
            );
            let min_auth = li.auth.len().min(ri.auth.len());
            for j in 0..min_auth {
                diff_decoded_auth_entry(
                    &li.auth[j],
                    &ri.auth[j],
                    &format!("{base}.auth[{j}]"),
                    changes,
                );
            }
        }
        (
            OperationBody::AccountMerge(_)
            | OperationBody::SetOptions(_)
            | OperationBody::ChangeTrust(_)
            | OperationBody::Clawback(_)
            | OperationBody::ClawbackClaimableBalance(_),
            _,
        ) => {
            // Already modeled in IR diff; canonical catch-all covers any residual edge.
        }
        _ => {
            if std::mem::discriminant(left) == std::mem::discriminant(right) && left != right {
                push_change(
                    changes,
                    format!("{base}.body"),
                    ChangeKind::Modified,
                    DiffRisk::Elevated,
                    Some(xdr_sha256(left)),
                    Some(xdr_sha256(right)),
                    "Operation body parameters changed",
                );
            }
        }
    }
}

fn diff_decoded_host_function(
    left: &HostFunction,
    right: &HostFunction,
    path: &str,
    changes: &mut Vec<DiffChange>,
) {
    match (left, right) {
        (HostFunction::InvokeContract(la), HostFunction::InvokeContract(ra)) => {
            if la.args != ra.args {
                push_change(
                    changes,
                    format!("{path}.args"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.args)),
                    Some(xdr_sha256(&ra.args)),
                    "Soroban InvokeContract arguments (ScVal) changed",
                );
            }
        }
        (HostFunction::CreateContract(la), HostFunction::CreateContract(ra)) => {
            if la.contract_id_preimage != ra.contract_id_preimage {
                push_change(
                    changes,
                    format!("{path}.contract_id_preimage"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.contract_id_preimage)),
                    Some(xdr_sha256(&ra.contract_id_preimage)),
                    "CreateContract contract_id_preimage changed",
                );
            }
            if la.executable != ra.executable {
                push_change(
                    changes,
                    format!("{path}.executable"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.executable)),
                    Some(xdr_sha256(&ra.executable)),
                    "CreateContract executable (Wasm hash or ExternalRef) changed",
                );
            }
        }
        (HostFunction::CreateContractV2(la), HostFunction::CreateContractV2(ra)) => {
            if la.contract_id_preimage != ra.contract_id_preimage {
                push_change(
                    changes,
                    format!("{path}.contract_id_preimage"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.contract_id_preimage)),
                    Some(xdr_sha256(&ra.contract_id_preimage)),
                    "CreateContractV2 contract_id_preimage changed",
                );
            }
            if la.executable != ra.executable {
                push_change(
                    changes,
                    format!("{path}.executable"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.executable)),
                    Some(xdr_sha256(&ra.executable)),
                    "CreateContractV2 executable (Wasm hash or ExternalRef) changed",
                );
            }
            if la.constructor_args != ra.constructor_args {
                push_change(
                    changes,
                    format!("{path}.constructor_args"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.constructor_args)),
                    Some(xdr_sha256(&ra.constructor_args)),
                    "CreateContractV2 constructor_args changed",
                );
            }
        }
        (HostFunction::UploadContractWasm(lb), HostFunction::UploadContractWasm(rb))
            if lb != rb =>
        {
            push_change(
                changes,
                format!("{path}.wasm_bytes"),
                ChangeKind::Modified,
                DiffRisk::Critical,
                Some(hex::encode(Sha256::digest(lb.as_slice()))),
                Some(hex::encode(Sha256::digest(rb.as_slice()))),
                "UploadContractWasm bytecode changed",
            );
        }
        _ => {}
    }
}

fn diff_decoded_auth_entry(
    left: &SorobanAuthorizationEntry,
    right: &SorobanAuthorizationEntry,
    path: &str,
    changes: &mut Vec<DiffChange>,
) {
    diff_decoded_auth_invocation(
        &left.root_invocation,
        &right.root_invocation,
        &format!("{path}.root_invocation"),
        changes,
    );
}

fn diff_decoded_auth_invocation(
    left: &SorobanAuthorizedInvocation,
    right: &SorobanAuthorizedInvocation,
    path: &str,
    changes: &mut Vec<DiffChange>,
) {
    match (&left.function, &right.function) {
        (SorobanAuthorizedFunction::ContractFn(la), SorobanAuthorizedFunction::ContractFn(ra)) => {
            if la.args != ra.args {
                push_change(
                    changes,
                    format!("{path}.args"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.args)),
                    Some(xdr_sha256(&ra.args)),
                    "SorobanAuthorizedInvocation ContractFn arguments (ScVal) changed",
                );
            }
        }
        (
            SorobanAuthorizedFunction::CreateContractHostFn(la),
            SorobanAuthorizedFunction::CreateContractHostFn(ra),
        ) => {
            if la.contract_id_preimage != ra.contract_id_preimage {
                push_change(
                    changes,
                    format!("{path}.contract_id_preimage"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.contract_id_preimage)),
                    Some(xdr_sha256(&ra.contract_id_preimage)),
                    "Authorized CreateContractHostFn contract_id_preimage changed",
                );
            }
            if la.executable != ra.executable {
                push_change(
                    changes,
                    format!("{path}.executable"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.executable)),
                    Some(xdr_sha256(&ra.executable)),
                    "Authorized CreateContractHostFn executable changed",
                );
            }
        }
        (
            SorobanAuthorizedFunction::CreateContractV2HostFn(la),
            SorobanAuthorizedFunction::CreateContractV2HostFn(ra),
        ) => {
            if la.contract_id_preimage != ra.contract_id_preimage {
                push_change(
                    changes,
                    format!("{path}.contract_id_preimage"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.contract_id_preimage)),
                    Some(xdr_sha256(&ra.contract_id_preimage)),
                    "Authorized CreateContractV2HostFn contract_id_preimage changed",
                );
            }
            if la.executable != ra.executable {
                push_change(
                    changes,
                    format!("{path}.executable"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.executable)),
                    Some(xdr_sha256(&ra.executable)),
                    "Authorized CreateContractV2HostFn executable changed",
                );
            }
            if la.constructor_args != ra.constructor_args {
                push_change(
                    changes,
                    format!("{path}.constructor_args"),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(xdr_sha256(&la.constructor_args)),
                    Some(xdr_sha256(&ra.constructor_args)),
                    "Authorized CreateContractV2HostFn constructor_args changed",
                );
            }
        }
        _ => {}
    }

    let min_sub = left.sub_invocations.len().min(right.sub_invocations.len());
    for i in 0..min_sub {
        diff_decoded_auth_invocation(
            &left.sub_invocations[i],
            &right.sub_invocations[i],
            &format!("{path}.sub_invocations[{i}]"),
            changes,
        );
    }
}

fn diff_decoded_soroban_resources(
    left: &SorobanResources,
    right: &SorobanResources,
    changes: &mut Vec<DiffChange>,
) {
    if left.instructions != right.instructions {
        let (risk, reason) = if right.instructions > left.instructions {
            (DiffRisk::Elevated, "Soroban CPU instructions increased")
        } else {
            (DiffRisk::Low, "Soroban CPU instructions decreased")
        };
        push_change(
            changes,
            "tx.soroban.resources.instructions",
            ChangeKind::Modified,
            risk,
            Some(left.instructions.to_string()),
            Some(right.instructions.to_string()),
            reason,
        );
    }
    if left.disk_read_bytes != right.disk_read_bytes {
        let (risk, reason) = if right.disk_read_bytes > left.disk_read_bytes {
            (DiffRisk::Elevated, "Soroban disk_read_bytes increased")
        } else {
            (DiffRisk::Low, "Soroban disk_read_bytes decreased")
        };
        push_change(
            changes,
            "tx.soroban.resources.disk_read_bytes",
            ChangeKind::Modified,
            risk,
            Some(left.disk_read_bytes.to_string()),
            Some(right.disk_read_bytes.to_string()),
            reason,
        );
    }
    if left.write_bytes != right.write_bytes {
        let (risk, reason) = if right.write_bytes > left.write_bytes {
            (DiffRisk::Elevated, "Soroban write_bytes increased")
        } else {
            (DiffRisk::Low, "Soroban write_bytes decreased")
        };
        push_change(
            changes,
            "tx.soroban.resources.write_bytes",
            ChangeKind::Modified,
            risk,
            Some(left.write_bytes.to_string()),
            Some(right.write_bytes.to_string()),
            reason,
        );
    }
}

/// Compare two canonical `InspectionReport` values and produce a deterministic `DiffReport`.
pub fn diff_reports(
    left: &InspectionReport,
    right: &InspectionReport,
    options: &DiffOptions,
) -> Result<DiffReport, SigncheckXdrError> {
    if left.input.payload_type != right.input.payload_type {
        return Err(SigncheckXdrError::InvalidInput {
            detail: format!(
                "cannot diff mismatched payload classes: left is '{}', right is '{}'",
                left.input.payload_type, right.input.payload_type
            ),
        });
    }

    let mut changes = Vec::new();

    match (
        &left.observations.transaction,
        &right.observations.transaction,
    ) {
        (Some(ltx), Some(rtx)) => diff_transactions(ltx, rtx, options, &mut changes),
        (None, None) => {}
        _ => {
            return Err(SigncheckXdrError::InvalidInput {
                detail: "mismatched transaction presence between left and right payloads"
                    .to_string(),
            });
        }
    }

    match (
        &left.observations.standalone_auth_entry,
        &right.observations.standalone_auth_entry,
    ) {
        (Some(la), Some(ra)) => diff_auth_entry(la, ra, &mut changes),
        (None, None) => {}
        _ => {
            return Err(SigncheckXdrError::InvalidInput {
                detail: "mismatched standalone auth entry presence between left and right payloads"
                    .to_string(),
            });
        }
    }

    diff_cap84(
        &left.observations.cap84_addresses,
        &right.observations.cap84_addresses,
        &mut changes,
    );
    diff_cap85(
        &left.observations.cap85_executables,
        &right.observations.cap85_executables,
        &mut changes,
    );

    changes.sort_by(|a, b| {
        a.xdr_path
            .cmp(&b.xdr_path)
            .then_with(|| a.change_kind.cmp(&b.change_kind))
            .then_with(|| a.risk.cmp(&b.risk))
            .then_with(|| a.left_value.cmp(&b.left_value))
            .then_with(|| a.right_value.cmp(&b.right_value))
            .then_with(|| a.reason.cmp(&b.reason))
    });

    let mut counts = DiffCounts::default();
    let mut highest_risk: Option<DiffRisk> = None;
    for c in &changes {
        match c.risk {
            DiffRisk::Info => counts.info += 1,
            DiffRisk::Low => counts.low += 1,
            DiffRisk::Elevated => counts.elevated += 1,
            DiffRisk::Critical => counts.critical += 1,
        }
        highest_risk = Some(match highest_risk {
            Some(prev) => prev.max(c.risk),
            None => c.risk,
        });
    }

    let summary = DiffSummary {
        identical: changes.is_empty(),
        highest_risk,
        counts,
    };

    Ok(DiffReport {
        schema_version: DIFF_SCHEMA_VERSION,
        tool_version: left.tool_version.clone(),
        mode: "offline_diff",
        left: PayloadDigest {
            sha256: left.input.sha256.clone(),
            tx_hash: left.input.tx_hash.clone(),
            payload_type: left.input.payload_type.to_string(),
        },
        right: PayloadDigest {
            sha256: right.input.sha256.clone(),
            tx_hash: right.input.tx_hash.clone(),
            payload_type: right.input.payload_type.to_string(),
        },
        network_context: left.network_context.clone(),
        summary,
        changes,
        policy_delta: None,
    })
}

fn push_change(
    changes: &mut Vec<DiffChange>,
    xdr_path: impl Into<String>,
    change_kind: ChangeKind,
    risk: DiffRisk,
    left_value: Option<String>,
    right_value: Option<String>,
    reason: impl Into<String>,
) {
    changes.push(DiffChange {
        xdr_path: xdr_path.into(),
        change_kind,
        risk,
        left_value,
        right_value,
        reason: reason.into(),
    });
}

fn diff_transactions(
    left: &TxSummary,
    right: &TxSummary,
    options: &DiffOptions,
    changes: &mut Vec<DiffChange>,
) {
    if left.envelope_variant != right.envelope_variant {
        push_change(
            changes,
            "envelope.variant",
            ChangeKind::Modified,
            DiffRisk::Critical,
            Some(left.envelope_variant.clone()),
            Some(right.envelope_variant.clone()),
            "Transaction envelope variant changed",
        );
    }

    if left.source_account != right.source_account {
        push_change(
            changes,
            "tx.source_account",
            ChangeKind::Modified,
            DiffRisk::Critical,
            Some(left.source_account.clone()),
            Some(right.source_account.clone()),
            "Transaction source account changed",
        );
    }

    if left.outer_fee_source != right.outer_fee_source {
        let kind = match (&left.outer_fee_source, &right.outer_fee_source) {
            (None, Some(_)) => ChangeKind::Added,
            (Some(_), None) => ChangeKind::Removed,
            _ => ChangeKind::Modified,
        };
        push_change(
            changes,
            "envelope.fee_bump.fee_source",
            kind,
            DiffRisk::Critical,
            left.outer_fee_source.clone(),
            right.outer_fee_source.clone(),
            "FeeBump outer fee payer changed",
        );
    }

    if left.outer_fee_stroops != right.outer_fee_stroops {
        let (kind, risk, reason) = match (left.outer_fee_stroops, right.outer_fee_stroops) {
            (None, Some(_)) => (
                ChangeKind::Added,
                DiffRisk::Critical,
                "FeeBump outer max fee added",
            ),
            (Some(_), None) => (
                ChangeKind::Removed,
                DiffRisk::Low,
                "FeeBump outer max fee removed",
            ),
            (Some(l), Some(r)) if r > l => (
                ChangeKind::Modified,
                DiffRisk::Critical,
                "FeeBump outer max fee increased",
            ),
            _ => (
                ChangeKind::Modified,
                DiffRisk::Low,
                "FeeBump outer max fee decreased",
            ),
        };
        push_change(
            changes,
            "envelope.fee_bump.fee",
            kind,
            risk,
            left.outer_fee_stroops.map(|v| v.to_string()),
            right.outer_fee_stroops.map(|v| v.to_string()),
            reason,
        );
    }

    if left.fee_stroops != right.fee_stroops {
        let (risk, reason) = if right.fee_stroops > left.fee_stroops {
            (DiffRisk::Elevated, "Transaction max fee increased")
        } else {
            (DiffRisk::Low, "Transaction max fee decreased")
        };
        push_change(
            changes,
            "tx.fee",
            ChangeKind::Modified,
            risk,
            Some(left.fee_stroops.to_string()),
            Some(right.fee_stroops.to_string()),
            reason,
        );
    }

    if !options.ignore_sequence && left.sequence_number != right.sequence_number {
        push_change(
            changes,
            "tx.seq_num",
            ChangeKind::Modified,
            DiffRisk::Info,
            Some(left.sequence_number.to_string()),
            Some(right.sequence_number.to_string()),
            "Transaction sequence number changed",
        );
    }

    if left.signatures.signature_count != right.signatures.signature_count {
        push_change(
            changes,
            "envelope.signatures.count",
            ChangeKind::Modified,
            DiffRisk::Info,
            Some(left.signatures.signature_count.to_string()),
            Some(right.signatures.signature_count.to_string()),
            "Envelope signature count changed",
        );
    }

    diff_preconditions(&left.preconditions, &right.preconditions, options, changes);
    diff_operations(&left.operations, &right.operations, changes);
    diff_soroban(&left.soroban, &right.soroban, changes);
}

fn diff_preconditions(
    left: &PreconditionsSummary,
    right: &PreconditionsSummary,
    options: &DiffOptions,
    changes: &mut Vec<DiffChange>,
) {
    if left.kind == right.kind && left.min_time == right.min_time && left.max_time == right.max_time
    {
        return;
    }

    let left_bounded = matches!(left.max_time, Some(m) if m > 0);
    let right_bounded = matches!(right.max_time, Some(m) if m > 0);

    if left_bounded && !right_bounded {
        push_change(
            changes,
            "tx.preconditions.time_bounds",
            ChangeKind::Modified,
            DiffRisk::Critical,
            Some(format!("min={:?},max={:?}", left.min_time, left.max_time)),
            Some(format!("min={:?},max={:?}", right.min_time, right.max_time)),
            "TimeBounds upper bound removed or set to 0 (unbounded expiration)",
        );
        return;
    }

    if left_bounded && right_bounded {
        let l_min = left.min_time.unwrap_or(0);
        let l_max = left.max_time.unwrap_or(0);
        let r_min = right.min_time.unwrap_or(0);
        let r_max = right.max_time.unwrap_or(0);
        let l_dur = l_max.saturating_sub(l_min);
        let r_dur = r_max.saturating_sub(r_min);

        if r_dur > l_dur {
            push_change(
                changes,
                "tx.preconditions.time_bounds",
                ChangeKind::Modified,
                DiffRisk::Elevated,
                Some(format!("min={l_min},max={l_max},duration={l_dur}")),
                Some(format!("min={r_min},max={r_max},duration={r_dur}")),
                "TimeBounds validity window widened",
            );
            return;
        }

        let risk = if options.ignore_time_bounds_shift {
            DiffRisk::Low
        } else {
            DiffRisk::Elevated
        };
        push_change(
            changes,
            "tx.preconditions.time_bounds",
            ChangeKind::Modified,
            risk,
            Some(format!("min={l_min},max={l_max},duration={l_dur}")),
            Some(format!("min={r_min},max={r_max},duration={r_dur}")),
            "TimeBounds shifted with equal or shorter validity window",
        );
        return;
    }

    push_change(
        changes,
        "tx.preconditions",
        ChangeKind::Modified,
        DiffRisk::Elevated,
        Some(format!(
            "kind={},min={:?},max={:?}",
            left.kind, left.min_time, left.max_time
        )),
        Some(format!(
            "kind={},min={:?},max={:?}",
            right.kind, right.min_time, right.max_time
        )),
        "Transaction preconditions changed",
    );
}

fn diff_operations(
    left: &[OperationSummary],
    right: &[OperationSummary],
    changes: &mut Vec<DiffChange>,
) {
    let max_len = left.len().max(right.len());
    for i in 0..max_len {
        match (left.get(i), right.get(i)) {
            (None, Some(rop)) => {
                let risk = match &rop.detail {
                    OperationDetail::AccountMerge { .. }
                    | OperationDetail::SetOptions { .. }
                    | OperationDetail::Clawback { .. }
                    | OperationDetail::ClawbackClaimableBalance { .. }
                    | OperationDetail::InvokeHostFunction { .. } => DiffRisk::Critical,
                    OperationDetail::ChangeTrust {
                        is_max_representable_limit: true,
                        ..
                    } => DiffRisk::Critical,
                    _ => DiffRisk::Elevated,
                };
                push_change(
                    changes,
                    rop.xdr_path.clone(),
                    ChangeKind::Added,
                    risk,
                    None,
                    Some(rop.op_type.clone()),
                    format!("Operation '{}' added", rop.op_type),
                );
            }
            (Some(lop), None) => {
                push_change(
                    changes,
                    lop.xdr_path.clone(),
                    ChangeKind::Removed,
                    DiffRisk::Low,
                    Some(lop.op_type.clone()),
                    None,
                    format!("Operation '{}' removed", lop.op_type),
                );
            }
            (Some(lop), Some(rop)) => diff_single_operation(lop, rop, changes),
            (None, None) => {}
        }
    }
}

fn diff_single_operation(
    left: &OperationSummary,
    right: &OperationSummary,
    changes: &mut Vec<DiffChange>,
) {
    if left.source_account != right.source_account {
        push_change(
            changes,
            format!("{}.source_account", left.xdr_path),
            ChangeKind::Modified,
            DiffRisk::Critical,
            left.source_account.clone(),
            right.source_account.clone(),
            "Operation source account override changed",
        );
    }

    if left.op_type != right.op_type {
        push_change(
            changes,
            left.xdr_path.clone(),
            ChangeKind::Modified,
            DiffRisk::Critical,
            Some(left.op_type.clone()),
            Some(right.op_type.clone()),
            "Operation type changed",
        );
        return;
    }

    match (&left.detail, &right.detail) {
        (
            OperationDetail::AccountMerge { destination: ld },
            OperationDetail::AccountMerge { destination: rd },
        ) => {
            if ld != rd {
                push_change(
                    changes,
                    format!("{}.destination", left.xdr_path),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(ld.clone()),
                    Some(rd.clone()),
                    "AccountMerge destination changed",
                );
            }
        }
        (
            OperationDetail::SetOptions {
                mutated_fields: lm,
                master_weight: lmw,
                low_threshold: llt,
                med_threshold: lmt,
                high_threshold: lht,
                set_flags: lsf,
                clear_flags: lcf,
                home_domain: lhd,
                inflation_dest: lid,
                signer_key: lsk,
                signer_weight: lsw,
            },
            OperationDetail::SetOptions {
                mutated_fields: rm,
                master_weight: rmw,
                low_threshold: rlt,
                med_threshold: rmt,
                high_threshold: rht,
                set_flags: rsf,
                clear_flags: rcf,
                home_domain: rhd,
                inflation_dest: rid,
                signer_key: rsk,
                signer_weight: rsw,
            },
        ) => {
            if (lm, lmw, llt, lmt, lht, lsf, lcf, lhd, lid, lsk, lsw)
                != (rm, rmw, rlt, rmt, rht, rsf, rcf, rhd, rid, rsk, rsw)
            {
                push_change(
                    changes,
                    format!("{}.set_options", left.xdr_path),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(format!("fields={lm:?},signer={lsk:?}:{lsw:?}")),
                    Some(format!("fields={rm:?},signer={rsk:?}:{rsw:?}")),
                    "SetOptions governance/signer parameters changed",
                );
            }
        }
        (
            OperationDetail::ChangeTrust {
                asset: la,
                limit_stroops: ll,
                is_max_representable_limit: lmax,
                ..
            },
            OperationDetail::ChangeTrust {
                asset: ra,
                limit_stroops: rl,
                is_max_representable_limit: rmax,
                ..
            },
        ) => {
            if la != ra {
                push_change(
                    changes,
                    format!("{}.asset", left.xdr_path),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(la.clone()),
                    Some(ra.clone()),
                    "ChangeTrust asset changed",
                );
            }
            if ll != rl {
                let (risk, reason) = if *rmax && !*lmax {
                    (
                        DiffRisk::Critical,
                        "ChangeTrust limit escalated to max representable i64::MAX",
                    )
                } else if rl > ll {
                    (DiffRisk::Critical, "ChangeTrust limit increased")
                } else {
                    (DiffRisk::Low, "ChangeTrust limit decreased")
                };
                push_change(
                    changes,
                    format!("{}.limit", left.xdr_path),
                    ChangeKind::Modified,
                    risk,
                    Some(ll.to_string()),
                    Some(rl.to_string()),
                    reason,
                );
            }
        }
        (
            OperationDetail::Clawback {
                asset: la,
                from: lf,
                amount_stroops: lam,
            },
            OperationDetail::Clawback {
                asset: ra,
                from: rf,
                amount_stroops: ram,
            },
        ) => {
            if (la, lf, lam) != (ra, rf, ram) {
                push_change(
                    changes,
                    format!("{}.clawback", left.xdr_path),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(format!("asset={la},from={lf},amount={lam}")),
                    Some(format!("asset={ra},from={rf},amount={ram}")),
                    "Clawback parameters changed",
                );
            }
        }
        (
            OperationDetail::ClawbackClaimableBalance { balance_id: lb },
            OperationDetail::ClawbackClaimableBalance { balance_id: rb },
        ) => {
            if lb != rb {
                push_change(
                    changes,
                    format!("{}.balance_id", left.xdr_path),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(lb.clone()),
                    Some(rb.clone()),
                    "ClawbackClaimableBalance balance_id changed",
                );
            }
        }
        (
            OperationDetail::InvokeHostFunction {
                host_function_type: lht,
                contract_id: lc,
                function_name: lf,
                auth_entries: lauth,
            },
            OperationDetail::InvokeHostFunction {
                host_function_type: rht,
                contract_id: rc,
                function_name: rf,
                auth_entries: rauth,
            },
        ) => {
            if lht != rht {
                push_change(
                    changes,
                    format!("{}.host_function", left.xdr_path),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    Some(lht.clone()),
                    Some(rht.clone()),
                    "Soroban host function type changed",
                );
            }
            if lc != rc {
                push_change(
                    changes,
                    format!("{}.contract_id", left.xdr_path),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    lc.clone(),
                    rc.clone(),
                    "Soroban target contract ID changed",
                );
            }
            if lf != rf {
                push_change(
                    changes,
                    format!("{}.function_name", left.xdr_path),
                    ChangeKind::Modified,
                    DiffRisk::Critical,
                    lf.clone(),
                    rf.clone(),
                    "Soroban invoked function name changed",
                );
            }
            let max_auth = lauth.len().max(rauth.len());
            for j in 0..max_auth {
                match (lauth.get(j), rauth.get(j)) {
                    (None, Some(ra)) => push_change(
                        changes,
                        ra.xdr_path.clone(),
                        ChangeKind::Added,
                        DiffRisk::Critical,
                        None,
                        Some(ra.credentials_type.clone()),
                        "Soroban authorization entry added",
                    ),
                    (Some(la), None) => push_change(
                        changes,
                        la.xdr_path.clone(),
                        ChangeKind::Removed,
                        DiffRisk::Low,
                        Some(la.credentials_type.clone()),
                        None,
                        "Soroban authorization entry removed",
                    ),
                    (Some(la), Some(ra)) => diff_auth_entry(la, ra, changes),
                    (None, None) => {}
                }
            }
        }
        (OperationDetail::Other { summary: ls }, OperationDetail::Other { summary: rs })
            if ls != rs =>
        {
            push_change(
                changes,
                format!("{}.detail", left.xdr_path),
                ChangeKind::Modified,
                DiffRisk::Elevated,
                Some(ls.clone()),
                Some(rs.clone()),
                "Operation parameters changed",
            );
        }
        _ => {}
    }
}

fn diff_auth_entry(
    left: &AuthEntrySummary,
    right: &AuthEntrySummary,
    changes: &mut Vec<DiffChange>,
) {
    if left.credentials_type != right.credentials_type {
        push_change(
            changes,
            format!("{}.credentials_type", left.xdr_path),
            ChangeKind::Modified,
            DiffRisk::Critical,
            Some(left.credentials_type.clone()),
            Some(right.credentials_type.clone()),
            "Soroban auth credentials type changed",
        );
    }
    if left.address != right.address {
        push_change(
            changes,
            format!("{}.address", left.xdr_path),
            ChangeKind::Modified,
            DiffRisk::Critical,
            left.address.clone(),
            right.address.clone(),
            "Soroban auth signer address changed",
        );
    }
    if left.nonce != right.nonce {
        push_change(
            changes,
            format!("{}.nonce", left.xdr_path),
            ChangeKind::Modified,
            DiffRisk::Info,
            left.nonce.map(|v| v.to_string()),
            right.nonce.map(|v| v.to_string()),
            "Soroban auth nonce changed",
        );
    }
    if left.signature_expiration_ledger != right.signature_expiration_ledger {
        let (risk, reason) = match (
            left.signature_expiration_ledger,
            right.signature_expiration_ledger,
        ) {
            (Some(l), Some(r)) if r > l => (
                DiffRisk::Elevated,
                "Soroban auth signature expiration ledger extended",
            ),
            (None, Some(_)) => (
                DiffRisk::Low,
                "Soroban auth signature expiration ledger added",
            ),
            (Some(_), None) => (
                DiffRisk::Elevated,
                "Soroban auth signature expiration ledger removed",
            ),
            _ => (
                DiffRisk::Low,
                "Soroban auth signature expiration ledger shortened",
            ),
        };
        push_change(
            changes,
            format!("{}.signature_expiration_ledger", left.xdr_path),
            ChangeKind::Modified,
            risk,
            left.signature_expiration_ledger.map(|v| v.to_string()),
            right.signature_expiration_ledger.map(|v| v.to_string()),
            reason,
        );
    }

    diff_auth_node(&left.root_invocation, &right.root_invocation, changes);
}

fn diff_auth_node(
    left: &AuthInvocationNode,
    right: &AuthInvocationNode,
    changes: &mut Vec<DiffChange>,
) {
    if left.function_type != right.function_type {
        push_change(
            changes,
            format!("{}.function_type", left.xdr_path),
            ChangeKind::Modified,
            DiffRisk::Critical,
            Some(left.function_type.clone()),
            Some(right.function_type.clone()),
            "Authorized invocation function type changed",
        );
    }
    if left.contract_id != right.contract_id {
        push_change(
            changes,
            format!("{}.contract_id", left.xdr_path),
            ChangeKind::Modified,
            DiffRisk::Critical,
            left.contract_id.clone(),
            right.contract_id.clone(),
            "Authorized invocation target contract changed",
        );
    }
    if left.function_name != right.function_name {
        push_change(
            changes,
            format!("{}.function_name", left.xdr_path),
            ChangeKind::Modified,
            DiffRisk::Critical,
            left.function_name.clone(),
            right.function_name.clone(),
            "Authorized invocation function name changed",
        );
    }

    let max_sub = left.sub_invocations.len().max(right.sub_invocations.len());
    for i in 0..max_sub {
        match (left.sub_invocations.get(i), right.sub_invocations.get(i)) {
            (None, Some(rs)) => push_change(
                changes,
                rs.xdr_path.clone(),
                ChangeKind::Added,
                DiffRisk::Critical,
                None,
                Some(format!(
                    "{}:{:?}:{:?}",
                    rs.function_type, rs.contract_id, rs.function_name
                )),
                "Nested Soroban sub-invocation added",
            ),
            (Some(ls), None) => push_change(
                changes,
                ls.xdr_path.clone(),
                ChangeKind::Removed,
                DiffRisk::Low,
                Some(format!(
                    "{}:{:?}:{:?}",
                    ls.function_type, ls.contract_id, ls.function_name
                )),
                None,
                "Nested Soroban sub-invocation removed",
            ),
            (Some(ls), Some(rs)) => diff_auth_node(ls, rs, changes),
            (None, None) => {}
        }
    }
}

fn diff_soroban(
    left: &Option<SorobanSummary>,
    right: &Option<SorobanSummary>,
    changes: &mut Vec<DiffChange>,
) {
    match (left, right) {
        (None, None) => {}
        (None, Some(rs)) => push_change(
            changes,
            "tx.soroban",
            ChangeKind::Added,
            DiffRisk::Elevated,
            None,
            Some(format!("resource_fee={}", rs.resource_fee_stroops)),
            "Soroban transaction data added",
        ),
        (Some(ls), None) => push_change(
            changes,
            "tx.soroban",
            ChangeKind::Removed,
            DiffRisk::Low,
            Some(format!("resource_fee={}", ls.resource_fee_stroops)),
            None,
            "Soroban transaction data removed",
        ),
        (Some(ls), Some(rs)) => {
            if ls.resource_fee_stroops != rs.resource_fee_stroops {
                let (risk, reason) = if rs.resource_fee_stroops > ls.resource_fee_stroops {
                    (DiffRisk::Elevated, "Soroban resource fee increased")
                } else {
                    (DiffRisk::Low, "Soroban resource fee decreased")
                };
                push_change(
                    changes,
                    "tx.soroban.resource_fee",
                    ChangeKind::Modified,
                    risk,
                    Some(ls.resource_fee_stroops.to_string()),
                    Some(rs.resource_fee_stroops.to_string()),
                    reason,
                );
            }

            let l_rw: BTreeSet<&String> = ls.footprint.read_write.iter().collect();
            let r_rw: BTreeSet<&String> = rs.footprint.read_write.iter().collect();
            for key in r_rw.difference(&l_rw) {
                let is_code_or_instance = key.contains("ContractCode")
                    || key.contains("contract_code")
                    || key.contains("ContractInstance")
                    || key.contains("contract_instance")
                    || key.contains("LedgerKeyContractInstance");
                let (risk, reason) = if is_code_or_instance {
                    (
                        DiffRisk::Critical,
                        "ContractCode or ContractInstance key added to read_write footprint",
                    )
                } else {
                    (
                        DiffRisk::Elevated,
                        "Ledger key added to Soroban read_write footprint",
                    )
                };
                push_change(
                    changes,
                    "tx.soroban.footprint.read_write",
                    ChangeKind::Added,
                    risk,
                    None,
                    Some((*key).clone()),
                    reason,
                );
            }
            for key in l_rw.difference(&r_rw) {
                push_change(
                    changes,
                    "tx.soroban.footprint.read_write",
                    ChangeKind::Removed,
                    DiffRisk::Low,
                    Some((*key).clone()),
                    None,
                    "Ledger key removed from Soroban read_write footprint",
                );
            }

            let l_ro: BTreeSet<&String> = ls.footprint.read_only.iter().collect();
            let r_ro: BTreeSet<&String> = rs.footprint.read_only.iter().collect();
            for key in r_ro.difference(&l_ro) {
                push_change(
                    changes,
                    "tx.soroban.footprint.read_only",
                    ChangeKind::Added,
                    DiffRisk::Low,
                    None,
                    Some((*key).clone()),
                    "Ledger key added to Soroban read_only footprint",
                );
            }
            for key in l_ro.difference(&r_ro) {
                push_change(
                    changes,
                    "tx.soroban.footprint.read_only",
                    ChangeKind::Removed,
                    DiffRisk::Info,
                    Some((*key).clone()),
                    None,
                    "Ledger key removed from Soroban read_only footprint",
                );
            }
        }
    }
}

fn diff_cap84(left: &[Cap84AddressRef], right: &[Cap84AddressRef], changes: &mut Vec<DiffChange>) {
    let l_set: BTreeSet<(&str, &str)> = left
        .iter()
        .map(|a| (a.xdr_path.as_str(), a.muxed_contract_strkey.as_str()))
        .collect();
    let r_set: BTreeSet<(&str, &str)> = right
        .iter()
        .map(|a| (a.xdr_path.as_str(), a.muxed_contract_strkey.as_str()))
        .collect();

    for (path, muxed) in r_set.difference(&l_set) {
        push_change(
            changes,
            *path,
            ChangeKind::Added,
            DiffRisk::Critical,
            None,
            Some((*muxed).to_string()),
            "CAP-84 muxed contract address (W...) introduced",
        );
    }
    for (path, muxed) in l_set.difference(&r_set) {
        push_change(
            changes,
            *path,
            ChangeKind::Removed,
            DiffRisk::Low,
            Some((*muxed).to_string()),
            None,
            "CAP-84 muxed contract address (W...) removed",
        );
    }
}

fn diff_cap85(
    left: &[Cap85ExecutableRef],
    right: &[Cap85ExecutableRef],
    changes: &mut Vec<DiffChange>,
) {
    let l_set: BTreeSet<(&str, &str, &str)> = left
        .iter()
        .map(|e| {
            (
                e.xdr_path.as_str(),
                e.executable_owner.as_str(),
                e.tag.as_str(),
            )
        })
        .collect();
    let r_set: BTreeSet<(&str, &str, &str)> = right
        .iter()
        .map(|e| {
            (
                e.xdr_path.as_str(),
                e.executable_owner.as_str(),
                e.tag.as_str(),
            )
        })
        .collect();

    for (path, owner, tag) in r_set.difference(&l_set) {
        push_change(
            changes,
            *path,
            ChangeKind::Added,
            DiffRisk::Critical,
            None,
            Some(format!("owner={owner},tag={tag}")),
            "CAP-85 external executable reference introduced or modified",
        );
    }
    for (path, owner, tag) in l_set.difference(&r_set) {
        push_change(
            changes,
            *path,
            ChangeKind::Removed,
            DiffRisk::Low,
            Some(format!("owner={owner},tag={tag}")),
            None,
            "CAP-85 external executable reference removed",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::NetworkAlias;
    use stellar_xdr::{
        AccountId, ChangeTrustAsset, ChangeTrustOp, ContractExecutable, ContractId,
        ContractIdPreimage, CreateContractArgs, FeeBumpTransaction, FeeBumpTransactionExt,
        FeeBumpTransactionInnerTx, Hash, HostFunction, InvokeContractArgs, InvokeHostFunctionOp,
        LedgerFootprint, LedgerKey, LedgerKeyContractCode, Limits, Memo, MuxedAccount, Operation,
        OperationBody, Preconditions, PublicKey, ScAddress, ScString, ScSymbol, ScVal,
        SequenceNumber, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, SorobanCredentials, SorobanResources, SorobanTransactionData,
        SorobanTransactionDataExt, TimeBounds, TimePoint, Transaction, TransactionEnvelope,
        TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
    };

    fn test_account(byte: u8) -> MuxedAccount {
        MuxedAccount::Ed25519(Uint256([byte; 32]))
    }

    fn test_account_id(byte: u8) -> AccountId {
        AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([byte; 32])))
    }

    fn base_v1_tx(
        seq: i64,
        fee: u32,
        min_time: u64,
        max_time: u64,
        ops: Vec<Operation>,
    ) -> TransactionEnvelope {
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: test_account(1),
                fee,
                seq_num: SequenceNumber(seq),
                cond: Preconditions::Time(TimeBounds {
                    min_time: TimePoint(min_time),
                    max_time: TimePoint(max_time),
                }),
                memo: Memo::None,
                operations: ops.try_into().unwrap(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        })
    }

    fn env_bytes(env: &TransactionEnvelope) -> Vec<u8> {
        env.to_xdr(Limits::none()).unwrap()
    }

    #[test]
    fn identical_envelopes_produce_empty_diff() {
        let env = base_v1_tx(100, 1000, 1000, 2000, vec![]);
        let bytes = env_bytes(&env);
        let net = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();
        let report = diff_bytes(
            &bytes,
            &bytes,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert!(report.summary.identical);
        assert!(report.changes.is_empty());
        assert_eq!(report.summary.highest_risk, None);
    }

    #[test]
    fn sequence_change_honors_ignore_sequence() {
        let left = env_bytes(&base_v1_tx(100, 1000, 1000, 2000, vec![]));
        let right = env_bytes(&base_v1_tx(101, 1000, 1000, 2000, vec![]));
        let net = NetworkContext::none();

        let r1 = diff_bytes(
            &left,
            &right,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert!(!r1.summary.identical);
        assert_eq!(r1.summary.highest_risk, Some(DiffRisk::Info));

        let r2 = diff_bytes(
            &left,
            &right,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions {
                ignore_sequence: true,
                ignore_time_bounds_shift: false,
            },
            "0.1.0",
        )
        .unwrap();
        assert!(r2.summary.identical);
    }

    #[test]
    fn time_bounds_shift_vs_widening_vs_unbounded() {
        let base = env_bytes(&base_v1_tx(100, 1000, 1000, 2000, vec![]));
        let shifted = env_bytes(&base_v1_tx(100, 1000, 1500, 2500, vec![]));
        let widened = env_bytes(&base_v1_tx(100, 1000, 1000, 5000, vec![]));
        let unbounded = env_bytes(&base_v1_tx(100, 1000, 1000, 0, vec![]));
        let net = NetworkContext::none();
        let ignore_shift = DiffOptions {
            ignore_sequence: false,
            ignore_time_bounds_shift: true,
        };

        let r_shift = diff_bytes(
            &base,
            &shifted,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &ignore_shift,
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_shift.summary.highest_risk, Some(DiffRisk::Low));

        let r_wide = diff_bytes(
            &base,
            &widened,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &ignore_shift,
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_wide.summary.highest_risk, Some(DiffRisk::Elevated));

        let r_unbounded = diff_bytes(
            &base,
            &unbounded,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &ignore_shift,
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_unbounded.summary.highest_risk, Some(DiffRisk::Critical));
    }

    #[test]
    fn classic_escalations_account_merge_changetrust_and_feebump() {
        let base = env_bytes(&base_v1_tx(100, 1000, 1000, 2000, vec![]));
        let with_merge = env_bytes(&base_v1_tx(
            100,
            1000,
            1000,
            2000,
            vec![Operation {
                source_account: None,
                body: OperationBody::AccountMerge(test_account(2)),
            }],
        ));
        let net = NetworkContext::none();

        let r_merge = diff_bytes(
            &base,
            &with_merge,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_merge.summary.highest_risk, Some(DiffRisk::Critical));

        let ct_small = env_bytes(&base_v1_tx(
            100,
            1000,
            1000,
            2000,
            vec![Operation {
                source_account: None,
                body: OperationBody::ChangeTrust(ChangeTrustOp {
                    line: ChangeTrustAsset::CreditAlphanum4(stellar_xdr::AlphaNum4 {
                        asset_code: stellar_xdr::AssetCode4(*b"USDC"),
                        issuer: test_account_id(3),
                    }),
                    limit: 1000,
                }),
            }],
        ));
        let ct_max = env_bytes(&base_v1_tx(
            100,
            1000,
            1000,
            2000,
            vec![Operation {
                source_account: None,
                body: OperationBody::ChangeTrust(ChangeTrustOp {
                    line: ChangeTrustAsset::CreditAlphanum4(stellar_xdr::AlphaNum4 {
                        asset_code: stellar_xdr::AssetCode4(*b"USDC"),
                        issuer: test_account_id(3),
                    }),
                    limit: i64::MAX,
                }),
            }],
        ));
        let r_ct = diff_bytes(
            &ct_small,
            &ct_max,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_ct.summary.highest_risk, Some(DiffRisk::Critical));

        let inner = match base_v1_tx(100, 1000, 1000, 2000, vec![]) {
            TransactionEnvelope::Tx(v1) => v1,
            _ => unreachable!(),
        };
        let fee_bump = env_bytes(&TransactionEnvelope::TxFeeBump(
            stellar_xdr::FeeBumpTransactionEnvelope {
                tx: FeeBumpTransaction {
                    fee_source: test_account(9),
                    fee: 500_000,
                    inner_tx: FeeBumpTransactionInnerTx::Tx(inner),
                    ext: FeeBumpTransactionExt::V0,
                },
                signatures: VecM::default(),
            },
        ));
        let r_fb = diff_bytes(
            &base,
            &fee_bump,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_fb.summary.highest_risk, Some(DiffRisk::Critical));
    }

    #[test]
    fn soroban_cap85_cap84_auth_depth_and_footprint_escalations() {
        let net = NetworkContext::none();
        let wasm_tx = env_bytes(&base_v1_tx(
            1,
            1000,
            100,
            200,
            vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::CreateContract(CreateContractArgs {
                        contract_id_preimage: ContractIdPreimage::Asset(stellar_xdr::Asset::Native),
                        executable: ContractExecutable::Wasm(Hash([7u8; 32])),
                    }),
                    auth: VecM::default(),
                }),
            }],
        ));
        let ext_ref_tx = env_bytes(&base_v1_tx(
            1,
            1000,
            100,
            200,
            vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::CreateContract(CreateContractArgs {
                        contract_id_preimage: ContractIdPreimage::Asset(stellar_xdr::Asset::Native),
                        executable: ContractExecutable::ExternalRef(
                            stellar_xdr::ContractExecutableExternalRef {
                                executable_owner: ScAddress::Account(test_account_id(4)),
                                tag: ScString::try_from("prod".as_bytes().to_vec()).unwrap(),
                            },
                        ),
                    }),
                    auth: VecM::default(),
                }),
            }],
        ));
        let r_cap85 = diff_bytes(
            &wasm_tx,
            &ext_ref_tx,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_cap85.summary.highest_risk, Some(DiffRisk::Critical));

        // Footprint ContractCode write addition
        let mut fp_tx_left = TransactionV1Envelope {
            tx: Transaction {
                source_account: test_account(1),
                fee: 1000,
                seq_num: SequenceNumber(1),
                cond: Preconditions::Time(TimeBounds {
                    min_time: TimePoint(100),
                    max_time: TimePoint(200),
                }),
                memo: Memo::None,
                operations: VecM::default(),
                ext: TransactionExt::V1(SorobanTransactionData {
                    ext: SorobanTransactionDataExt::V0,
                    resources: SorobanResources {
                        footprint: LedgerFootprint {
                            read_only: VecM::default(),
                            read_write: VecM::default(),
                        },
                        instructions: 100,
                        disk_read_bytes: 100,
                        write_bytes: 100,
                    },
                    resource_fee: 100,
                }),
            },
            signatures: VecM::default(),
        };
        let left_fp = env_bytes(&TransactionEnvelope::Tx(fp_tx_left.clone()));
        fp_tx_left.tx.ext = TransactionExt::V1(SorobanTransactionData {
            ext: SorobanTransactionDataExt::V0,
            resources: SorobanResources {
                footprint: LedgerFootprint {
                    read_only: VecM::default(),
                    read_write: vec![LedgerKey::ContractCode(LedgerKeyContractCode {
                        hash: Hash([9u8; 32]),
                    })]
                    .try_into()
                    .unwrap(),
                },
                instructions: 100,
                disk_read_bytes: 100,
                write_bytes: 100,
            },
            resource_fee: 100,
        });
        let right_fp = env_bytes(&TransactionEnvelope::Tx(fp_tx_left));
        let r_fp = diff_bytes(
            &left_fp,
            &right_fp,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_fp.summary.highest_risk, Some(DiffRisk::Critical));

        // Determinism check
        let j1 = serde_json::to_string(&r_fp).unwrap();
        let j2 = serde_json::to_string(&r_fp).unwrap();
        assert_eq!(j1, j2);
    }

    #[test]
    fn mismatched_payload_class_returns_invalid_input() {
        let env = env_bytes(&base_v1_tx(1, 1000, 100, 200, vec![]));
        let auth = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
                    function_name: ScSymbol::try_from("transfer".as_bytes().to_vec()).unwrap(),
                    args: vec![ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: 10 })]
                        .try_into()
                        .unwrap(),
                }),
                sub_invocations: VecM::default(),
            },
        }
        .to_xdr(Limits::none())
        .unwrap();

        let net = NetworkContext::none();
        let err = diff_bytes(
            &env,
            &auth,
            InputFormat::Binary,
            PayloadType::Auto,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap_err();
        assert_eq!(err.code(), "ERR_INVALID_INPUT");
        assert_eq!(err.exit_code(), 3);
    }

    #[test]
    fn adversarial_soroban_args_wasm_cap84_and_auth_depth_caught() {
        let net = NetworkContext::none();

        // 1. InvokeContract ScVal argument swap (same contract & function) -> CRITICAL
        let invoke_tx = |amt: u64| {
            env_bytes(&base_v1_tx(
                1,
                1000,
                100,
                200,
                vec![Operation {
                    source_account: None,
                    body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                        host_function: HostFunction::InvokeContract(InvokeContractArgs {
                            contract_address: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
                            function_name: ScSymbol::try_from("transfer".as_bytes().to_vec())
                                .unwrap(),
                            args: vec![ScVal::U64(amt)].try_into().unwrap(),
                        }),
                        auth: VecM::default(),
                    }),
                }],
            ))
        };
        let r_args = diff_bytes(
            &invoke_tx(100),
            &invoke_tx(999_999),
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert!(!r_args.summary.identical);
        assert_eq!(r_args.summary.highest_risk, Some(DiffRisk::Critical));

        // 2. Standalone SorobanAuthorizationEntry ContractFn argument swap -> CRITICAL
        let auth_entry = |amt: u64, sub: Vec<SorobanAuthorizedInvocation>| {
            SorobanAuthorizationEntry {
                credentials: SorobanCredentials::SourceAccount,
                root_invocation: SorobanAuthorizedInvocation {
                    function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                        contract_address: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
                        function_name: ScSymbol::try_from("transfer".as_bytes().to_vec()).unwrap(),
                        args: vec![ScVal::U64(amt)].try_into().unwrap(),
                    }),
                    sub_invocations: sub.try_into().unwrap(),
                },
            }
            .to_xdr(Limits::none())
            .unwrap()
        };
        let r_auth_args = diff_bytes(
            &auth_entry(10, vec![]),
            &auth_entry(20, vec![]),
            InputFormat::Binary,
            PayloadType::AuthEntry,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_auth_args.summary.highest_risk, Some(DiffRisk::Critical));

        // 3. Nested Soroban auth sub-invocation addition -> CRITICAL
        let sub_node = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([2u8; 32]))),
                function_name: ScSymbol::try_from("approve".as_bytes().to_vec()).unwrap(),
                args: VecM::default(),
            }),
            sub_invocations: VecM::default(),
        };
        let r_depth = diff_bytes(
            &auth_entry(10, vec![]),
            &auth_entry(10, vec![sub_node]),
            InputFormat::Binary,
            PayloadType::AuthEntry,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_depth.summary.highest_risk, Some(DiffRisk::Critical));

        // 4. CreateContract Wasm(hash_A) -> Wasm(hash_B) AND UploadContractWasm bytecode swap -> CRITICAL
        let create_wasm = |h: u8| {
            env_bytes(&base_v1_tx(
                1,
                1000,
                100,
                200,
                vec![Operation {
                    source_account: None,
                    body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                        host_function: HostFunction::CreateContract(CreateContractArgs {
                            contract_id_preimage: ContractIdPreimage::Asset(
                                stellar_xdr::Asset::Native,
                            ),
                            executable: ContractExecutable::Wasm(Hash([h; 32])),
                        }),
                        auth: VecM::default(),
                    }),
                }],
            ))
        };
        let r_wasm = diff_bytes(
            &create_wasm(1),
            &create_wasm(2),
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_wasm.summary.highest_risk, Some(DiffRisk::Critical));

        let upload_wasm = |b: &[u8]| {
            env_bytes(&base_v1_tx(
                1,
                1000,
                100,
                200,
                vec![Operation {
                    source_account: None,
                    body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                        host_function: HostFunction::UploadContractWasm(
                            b.to_vec().try_into().unwrap(),
                        ),
                        auth: VecM::default(),
                    }),
                }],
            ))
        };
        let r_upload = diff_bytes(
            &upload_wasm(b"\x00asm\x01\x00\x00\x00"),
            &upload_wasm(b"\x00asm\x01\x00\x00\x01"),
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_upload.summary.highest_risk, Some(DiffRisk::Critical));

        // 5. CAP-84 muxed contract introduction -> CRITICAL
        let with_cap84 = env_bytes(&base_v1_tx(
            1,
            1000,
            100,
            200,
            vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(InvokeContractArgs {
                        contract_address: ScAddress::MuxedContract(stellar_xdr::MuxedContract {
                            contract_id: ContractId(Hash([1u8; 32])),
                            id: 42,
                        }),
                        function_name: ScSymbol::try_from("transfer".as_bytes().to_vec()).unwrap(),
                        args: vec![ScVal::U64(100)].try_into().unwrap(),
                    }),
                    auth: VecM::default(),
                }),
            }],
        ));
        let r_cap84 = diff_bytes(
            &invoke_tx(100),
            &with_cap84,
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_cap84.summary.highest_risk, Some(DiffRisk::Critical));
    }

    #[test]
    fn adversarial_preconditions_v2_memo_payment_and_resources_caught() {
        let net = NetworkContext::none();

        // 1. Preconditions::V2 extra_signers added -> CRITICAL; Memo changed -> ELEVATED
        let base_env = base_v1_tx(1, 1000, 100, 200, vec![]);
        let mut with_memo = base_env.clone();
        if let TransactionEnvelope::Tx(ref mut v1) = with_memo {
            v1.tx.memo = Memo::Text(b"changed".to_vec().try_into().unwrap());
        }
        let r_memo = diff_bytes(
            &env_bytes(&base_env),
            &env_bytes(&with_memo),
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_memo.summary.highest_risk, Some(DiffRisk::Elevated));

        let mut with_extra_signer = base_env.clone();
        if let TransactionEnvelope::Tx(ref mut v1) = with_extra_signer {
            v1.tx.cond = Preconditions::V2(stellar_xdr::PreconditionsV2 {
                time_bounds: Some(TimeBounds {
                    min_time: TimePoint(100),
                    max_time: TimePoint(200),
                }),
                ledger_bounds: None,
                min_seq_num: None,
                min_seq_age: stellar_xdr::Duration(0),
                min_seq_ledger_gap: 0,
                extra_signers: vec![stellar_xdr::SignerKey::Ed25519(Uint256([5u8; 32]))]
                    .try_into()
                    .unwrap(),
            });
        }
        let r_es = diff_bytes(
            &env_bytes(&base_env),
            &env_bytes(&with_extra_signer),
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_es.summary.highest_risk, Some(DiffRisk::Critical));

        // 2. Classic Payment amount/destination escalation -> CRITICAL
        let pay_tx = |dest_byte: u8, amount: i64| {
            env_bytes(&base_v1_tx(
                1,
                1000,
                100,
                200,
                vec![Operation {
                    source_account: None,
                    body: OperationBody::Payment(stellar_xdr::PaymentOp {
                        destination: test_account(dest_byte),
                        asset: stellar_xdr::Asset::Native,
                        amount,
                    }),
                }],
            ))
        };
        let r_pay = diff_bytes(
            &pay_tx(2, 100),
            &pay_tx(3, 500),
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_pay.summary.highest_risk, Some(DiffRisk::Critical));

        // 3. SorobanResources instructions increase -> ELEVATED
        let res_tx = |insns: u32| {
            env_bytes(&TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: Transaction {
                    source_account: test_account(1),
                    fee: 1000,
                    seq_num: SequenceNumber(1),
                    cond: Preconditions::Time(TimeBounds {
                        min_time: TimePoint(100),
                        max_time: TimePoint(200),
                    }),
                    memo: Memo::None,
                    operations: VecM::default(),
                    ext: TransactionExt::V1(SorobanTransactionData {
                        ext: SorobanTransactionDataExt::V0,
                        resources: SorobanResources {
                            footprint: LedgerFootprint {
                                read_only: VecM::default(),
                                read_write: VecM::default(),
                            },
                            instructions: insns,
                            disk_read_bytes: 100,
                            write_bytes: 100,
                        },
                        resource_fee: 100,
                    }),
                },
                signatures: VecM::default(),
            }))
        };
        let r_res = diff_bytes(
            &res_tx(100),
            &res_tx(500_000),
            InputFormat::Binary,
            PayloadType::Envelope,
            &net,
            &DiffOptions::default(),
            "0.1.0",
        )
        .unwrap();
        assert_eq!(r_res.summary.highest_risk, Some(DiffRisk::Elevated));
    }
}
