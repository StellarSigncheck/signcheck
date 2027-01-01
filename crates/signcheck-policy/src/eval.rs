use serde::Serialize;
use signcheck_xdr::{
    AuthEntrySummary, AuthInvocationNode, EvidenceClass, InspectionReport, OperationDetail,
    UnresolvedItem,
};

use crate::error::EvalError;
use crate::schema::{
    Cap85OnResolved, IndeterminateAction, Policy, Severity, SUPPORTED_SCHEMA_VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleStatus {
    Pass,
    Fail,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Cap85ResolutionStatus {
    Resolved,
    IndeterminateMissingEntry,
    IndeterminateInvalidValue,
    IndeterminateMissingCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cap85ResolutionResult {
    pub xdr_path: String,
    pub owner: String,
    pub tag: String,
    pub status: Cap85ResolutionStatus,
    pub resolved_wasm_hash: Option<String>,
    pub code_exists: bool,
    pub code_live_until_ledger: Option<u32>,
    pub resolved_at_ledger: u32,
    pub external_ref_mutable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContractWasmStatus {
    ResolvedWasm,
    ResolvedStellarAsset,
    NotFound,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContractWasmInfo {
    pub contract_id: String,
    pub status: ContractWasmStatus,
    pub resolved_wasm_hash: Option<String>,
    pub resolved_at_ledger: u32,
}

#[derive(Debug, Clone, Default)]
pub struct EvalOptions {
    pub fail_on_warn: bool,
    /// Optional operator-supplied reference ledger for relative Soroban auth expiration checks.
    pub reference_ledger: Option<u32>,
    /// Optional read-only RPC CAP-85 external executable resolution results.
    pub cap85_resolutions: Vec<Cap85ResolutionResult>,
    /// Optional read-only RPC contract-instance Wasm hash resolution results.
    pub contract_wasm_resolutions: Vec<ContractWasmInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub status: RuleStatus,
    pub message: String,
    pub xdr_path: String,
    pub actual_value: Option<String>,
    pub expected_value: Option<String>,
    pub evidence_class: EvidenceClass,
    pub unresolved_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleResult {
    pub rule_id: String,
    pub severity: Severity,
    pub status: RuleStatus,
    pub on_indeterminate: IndeterminateAction,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyEvaluation {
    pub policy_schema_version: &'static str,
    pub policy_sha256: String,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub rule_results: Vec<RuleResult>,
    pub unresolved_items: Vec<UnresolvedItem>,
}

/// Evaluate a validated `Policy` against an offline `InspectionReport`.
pub fn evaluate(
    policy: &Policy,
    report: &InspectionReport,
    options: EvalOptions,
) -> Result<PolicyEvaluation, EvalError> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut rule_results: Vec<RuleResult> = Vec::new();
    let mut unresolved_items: Vec<UnresolvedItem> = report.unresolved_items.clone();

    // SC-POLICY-001: Network ID pin enforcement
    if let Some(expected_id) = &policy.expected_network_id {
        match &report.network_context.network_id {
            None => {
                return Err(EvalError::MissingRequiredNetworkContext {
                    expected_network_id: expected_id.clone(),
                });
            }
            Some(actual_id) => {
                if actual_id != expected_id {
                    findings.push(Finding {
                        rule_id: "SC-POLICY-001".to_string(),
                        severity: Severity::Block,
                        status: RuleStatus::Fail,
                        message: "Declared network_id does not match policy expected_network_id"
                            .to_string(),
                        xdr_path: "network_context.network_id".to_string(),
                        actual_value: Some(actual_id.clone()),
                        expected_value: Some(expected_id.clone()),
                        evidence_class: EvidenceClass::OperatorDeclared,
                        unresolved_reason: None,
                    });
                    rule_results.push(RuleResult {
                        rule_id: "SC-POLICY-001".to_string(),
                        severity: Severity::Block,
                        status: RuleStatus::Fail,
                        on_indeterminate: IndeterminateAction::Block,
                    });
                } else {
                    rule_results.push(RuleResult {
                        rule_id: "SC-POLICY-001".to_string(),
                        severity: Severity::Block,
                        status: RuleStatus::Pass,
                        on_indeterminate: IndeterminateAction::Block,
                    });
                }
            }
        }
    }

    let rules = &policy.rules;

    // SC-CLASSIC-001: AccountMerge
    if let Some(cfg) = &rules.classic_account_merge {
        if cfg.enabled {
            let mut failed = false;
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    if let OperationDetail::AccountMerge { destination } = &op.detail {
                        failed = true;
                        findings.push(Finding {
                            rule_id: "SC-CLASSIC-001".to_string(),
                            severity: cfg.severity,
                            status: RuleStatus::Fail,
                            message: "AccountMerge operation present".to_string(),
                            xdr_path: op.xdr_path.clone(),
                            actual_value: Some(destination.clone()),
                            expected_value: Some("no AccountMerge".to_string()),
                            evidence_class: EvidenceClass::DecodedXdr,
                            unresolved_reason: None,
                        });
                    }
                }
            }
            rule_results.push(RuleResult {
                rule_id: "SC-CLASSIC-001".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: cfg.effective_indeterminate_action(),
            });
        }
    }

    // SC-CLASSIC-002: SetOptions master_weight, thresholds, or signers
    if let Some(cfg) = &rules.classic_set_options_signers {
        if cfg.enabled {
            let mut failed = false;
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    if let OperationDetail::SetOptions {
                        master_weight,
                        low_threshold,
                        med_threshold,
                        high_threshold,
                        signer_weight,
                        ..
                    } = &op.detail
                    {
                        let mut hit = Vec::new();
                        if master_weight.is_some() {
                            hit.push("master_weight");
                        }
                        if low_threshold.is_some() {
                            hit.push("low_threshold");
                        }
                        if med_threshold.is_some() {
                            hit.push("med_threshold");
                        }
                        if high_threshold.is_some() {
                            hit.push("high_threshold");
                        }
                        if signer_weight.is_some() {
                            hit.push("signer");
                        }
                        if !hit.is_empty() {
                            failed = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-002".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "SetOptions mutates account authority fields: {}",
                                    hit.join(", ")
                                ),
                                xdr_path: op.xdr_path.clone(),
                                actual_value: Some(hit.join(",")),
                                expected_value: Some("no signer or threshold mutation".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                }
            }
            rule_results.push(RuleResult {
                rule_id: "SC-CLASSIC-002".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: cfg.effective_indeterminate_action(),
            });
        }
    }

    // SC-CLASSIC-003: SetOptions auth flags (set_flags / clear_flags)
    if let Some(cfg) = &rules.classic_set_options_flags {
        if cfg.enabled {
            let mut failed = false;
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    if let OperationDetail::SetOptions {
                        set_flags,
                        clear_flags,
                        ..
                    } = &op.detail
                    {
                        if set_flags.is_some() || clear_flags.is_some() {
                            failed = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-003".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: "SetOptions mutates account authorization flags"
                                    .to_string(),
                                xdr_path: op.xdr_path.clone(),
                                actual_value: Some(format!(
                                    "set_flags={set_flags:?},clear_flags={clear_flags:?}"
                                )),
                                expected_value: Some("no auth flag mutation".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                }
            }
            rule_results.push(RuleResult {
                rule_id: "SC-CLASSIC-003".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: cfg.effective_indeterminate_action(),
            });
        }
    }

    // SC-CLASSIC-004: ChangeTrust i64::MAX or > ceiling
    if let Some(cfg) = &rules.classic_change_trust {
        if cfg.enabled {
            let mut failed = false;
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    if let OperationDetail::ChangeTrust {
                        asset,
                        limit_stroops,
                        is_max_representable_limit,
                        limit_classification,
                    } = &op.detail
                    {
                        if cfg.disallow_max_limit && *is_max_representable_limit {
                            failed = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-004".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "ChangeTrust for {asset} uses {limit_classification} ({limit_stroops} stroops)"
                                ),
                                xdr_path: op.xdr_path.clone(),
                                actual_value: Some(limit_stroops.to_string()),
                                expected_value: Some("limit < 9223372036854775807".to_string()),
                                evidence_class: EvidenceClass::Inferred,
                                unresolved_reason: None,
                            });
                        } else if let Some(max_limit) = cfg.max_limit_stroops {
                            if *limit_stroops > max_limit {
                                failed = true;
                                findings.push(Finding {
                                    rule_id: "SC-CLASSIC-004".to_string(),
                                    severity: cfg.severity,
                                    status: RuleStatus::Fail,
                                    message: format!(
                                        "ChangeTrust for {asset} limit {limit_stroops} exceeds policy ceiling {max_limit}"
                                    ),
                                    xdr_path: op.xdr_path.clone(),
                                    actual_value: Some(limit_stroops.to_string()),
                                    expected_value: Some(format!("<= {max_limit}")),
                                    evidence_class: EvidenceClass::DecodedXdr,
                                    unresolved_reason: None,
                                });
                            }
                        }
                    }
                }
            }
            let on_ind = cfg.on_indeterminate.unwrap_or(match cfg.severity {
                Severity::Block => IndeterminateAction::Block,
                Severity::Warn | Severity::Info => IndeterminateAction::Warn,
            });
            rule_results.push(RuleResult {
                rule_id: "SC-CLASSIC-004".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: on_ind,
            });
        }
    }

    // SC-CLASSIC-005: Clawback / ClawbackClaimableBalance
    if let Some(cfg) = &rules.classic_clawback {
        if cfg.enabled {
            let mut failed = false;
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    if matches!(
                        op.detail,
                        OperationDetail::Clawback { .. }
                            | OperationDetail::ClawbackClaimableBalance { .. }
                    ) {
                        failed = true;
                        findings.push(Finding {
                            rule_id: "SC-CLASSIC-005".to_string(),
                            severity: cfg.severity,
                            status: RuleStatus::Fail,
                            message: format!("Clawback operation present ({})", op.op_type),
                            xdr_path: op.xdr_path.clone(),
                            actual_value: Some(op.op_type.clone()),
                            expected_value: Some("no clawback operation".to_string()),
                            evidence_class: EvidenceClass::DecodedXdr,
                            unresolved_reason: None,
                        });
                    }
                }
            }
            rule_results.push(RuleResult {
                rule_id: "SC-CLASSIC-005".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: cfg.effective_indeterminate_action(),
            });
        }
    }

    // SC-CLASSIC-006: Fee ceiling (inner fee + FeeBump outer fee)
    if let Some(cfg) = &rules.classic_max_fee {
        if cfg.enabled {
            let mut failed = false;
            if let Some(tx) = &report.observations.transaction {
                if tx.fee_stroops > cfg.max_fee_stroops {
                    failed = true;
                    findings.push(Finding {
                        rule_id: "SC-CLASSIC-006".to_string(),
                        severity: cfg.severity,
                        status: RuleStatus::Fail,
                        message: format!(
                            "Transaction fee {} stroops exceeds ceiling {}",
                            tx.fee_stroops, cfg.max_fee_stroops
                        ),
                        xdr_path: "tx.fee".to_string(),
                        actual_value: Some(tx.fee_stroops.to_string()),
                        expected_value: Some(format!("<= {}", cfg.max_fee_stroops)),
                        evidence_class: EvidenceClass::DecodedXdr,
                        unresolved_reason: None,
                    });
                }
                if let Some(outer) = tx.outer_fee_stroops {
                    if outer > cfg.max_fee_stroops {
                        failed = true;
                        findings.push(Finding {
                            rule_id: "SC-CLASSIC-006".to_string(),
                            severity: cfg.severity,
                            status: RuleStatus::Fail,
                            message: format!(
                                "FeeBump outer fee {} stroops exceeds ceiling {}",
                                outer, cfg.max_fee_stroops
                            ),
                            xdr_path: "fee_bump.fee".to_string(),
                            actual_value: Some(outer.to_string()),
                            expected_value: Some(format!("<= {}", cfg.max_fee_stroops)),
                            evidence_class: EvidenceClass::DecodedXdr,
                            unresolved_reason: None,
                        });
                    }
                }
            }
            let on_ind = cfg.on_indeterminate.unwrap_or(match cfg.severity {
                Severity::Block => IndeterminateAction::Block,
                Severity::Warn | Severity::Info => IndeterminateAction::Warn,
            });
            rule_results.push(RuleResult {
                rule_id: "SC-CLASSIC-006".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: on_ind,
            });
        }
    }

    // SC-CLASSIC-007: TimeBounds presence & validity window
    if let Some(cfg) = &rules.classic_time_bounds {
        if cfg.enabled {
            let mut failed = false;
            if let Some(tx) = &report.observations.transaction {
                let pc = &tx.preconditions;
                match (pc.min_time, pc.max_time) {
                    (None, None) => {
                        if cfg.require_time_bounds {
                            failed = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-007".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: "Transaction is missing TimeBounds preconditions"
                                    .to_string(),
                                xdr_path: "tx.preconditions".to_string(),
                                actual_value: Some("none".to_string()),
                                expected_value: Some("bounded TimeBounds".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                    (min_t, max_t) => {
                        let min_v = min_t.unwrap_or(0);
                        let max_v = max_t.unwrap_or(0);
                        if max_v == 0
                            && (cfg.disallow_open_max_time
                                || cfg.max_validity_window_secs.is_some())
                        {
                            failed = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-007".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: "TimeBounds has open-ended max_time == 0".to_string(),
                                xdr_path: "tx.preconditions.max_time".to_string(),
                                actual_value: Some("0".to_string()),
                                expected_value: Some("max_time > 0".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        } else if max_v > 0 && max_v < min_v {
                            failed = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-007".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "TimeBounds invalid: max_time ({max_v}) < min_time ({min_v})"
                                ),
                                xdr_path: "tx.preconditions".to_string(),
                                actual_value: Some(format!("min={min_v},max={max_v}")),
                                expected_value: Some("max_time >= min_time".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        } else if let Some(max_win) = cfg.max_validity_window_secs {
                            let window = max_v.saturating_sub(min_v);
                            if window > max_win {
                                failed = true;
                                findings.push(Finding {
                                    rule_id: "SC-CLASSIC-007".to_string(),
                                    severity: cfg.severity,
                                    status: RuleStatus::Fail,
                                    message: format!(
                                        "TimeBounds validity window ({window}s) exceeds ceiling ({max_win}s)"
                                    ),
                                    xdr_path: "tx.preconditions".to_string(),
                                    actual_value: Some(window.to_string()),
                                    expected_value: Some(format!("<= {max_win}")),
                                    evidence_class: EvidenceClass::DecodedXdr,
                                    unresolved_reason: None,
                                });
                            }
                        }
                    }
                }
            }
            let on_ind = cfg.on_indeterminate.unwrap_or(match cfg.severity {
                Severity::Block => IndeterminateAction::Block,
                Severity::Warn | Severity::Info => IndeterminateAction::Warn,
            });
            rule_results.push(RuleResult {
                rule_id: "SC-CLASSIC-007".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: on_ind,
            });
        }
    }

    // Collect all Soroban auth entries (both from Tx ops and standalone auth entry)
    let auth_entries = collect_auth_entries(report);

    // SC-SOROBAN-001: Nested sub-invocation depth & disallowed sub-contracts
    if let Some(cfg) = &rules.soroban_sub_invocations {
        if cfg.enabled {
            let mut failed = false;
            for entry in &auth_entries {
                check_sub_invocations(
                    &entry.root_invocation,
                    cfg.max_depth,
                    &cfg.disallowed_sub_contracts,
                    cfg.severity,
                    &mut findings,
                    &mut failed,
                );
            }
            let on_ind = cfg.on_indeterminate.unwrap_or(match cfg.severity {
                Severity::Block => IndeterminateAction::Block,
                Severity::Warn | Severity::Info => IndeterminateAction::Warn,
            });
            rule_results.push(RuleResult {
                rule_id: "SC-SOROBAN-001".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: on_ind,
            });
        }
    }

    // SC-SOROBAN-002: Disallowed contract ID or (contract_id, function_name)
    if let Some(cfg) = &rules.soroban_contracts {
        if cfg.enabled {
            let mut failed = false;
            let mut invocations: Vec<(String, String, Option<String>)> = Vec::new();
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    if let OperationDetail::InvokeHostFunction {
                        contract_id: Some(cid),
                        function_name,
                        ..
                    } = &op.detail
                    {
                        invocations.push((
                            format!("{}.host_function", op.xdr_path),
                            cid.clone(),
                            function_name.clone(),
                        ));
                    }
                }
            }
            for entry in &auth_entries {
                collect_invocation_targets(&entry.root_invocation, &mut invocations);
            }

            for (path, cid, fname) in invocations {
                if cfg.denylist.iter().any(|d| d == &cid) {
                    failed = true;
                    findings.push(Finding {
                        rule_id: "SC-SOROBAN-002".to_string(),
                        severity: cfg.severity,
                        status: RuleStatus::Fail,
                        message: format!("Invoked denylisted contract {cid}"),
                        xdr_path: path.clone(),
                        actual_value: Some(cid.clone()),
                        expected_value: Some("not in denylist".to_string()),
                        evidence_class: EvidenceClass::DecodedXdr,
                        unresolved_reason: None,
                    });
                    continue;
                }
                if !cfg.allowlist.is_empty() {
                    let allowed = cfg.allowlist.iter().any(|entry| {
                        entry.contract_id == cid
                            && (entry.functions.is_empty()
                                || fname
                                    .as_ref()
                                    .is_some_and(|f| entry.functions.iter().any(|af| af == f)))
                    });
                    if !allowed {
                        failed = true;
                        let target = match &fname {
                            Some(f) => format!("{cid}::{f}"),
                            None => cid.clone(),
                        };
                        findings.push(Finding {
                            rule_id: "SC-SOROBAN-002".to_string(),
                            severity: cfg.severity,
                            status: RuleStatus::Fail,
                            message: format!(
                                "Contract invocation '{target}' is not in policy allowlist"
                            ),
                            xdr_path: path,
                            actual_value: Some(target),
                            expected_value: Some("in policy allowlist".to_string()),
                            evidence_class: EvidenceClass::DecodedXdr,
                            unresolved_reason: None,
                        });
                    }
                }
            }
            let on_ind = cfg.on_indeterminate.unwrap_or(match cfg.severity {
                Severity::Block => IndeterminateAction::Block,
                Severity::Warn | Severity::Info => IndeterminateAction::Warn,
            });
            rule_results.push(RuleResult {
                rule_id: "SC-SOROBAN-002".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: on_ind,
            });
        }
    }

    // SC-SOROBAN-003: SorobanAuthorizationEntry expiration ledger
    if let Some(cfg) = &rules.soroban_auth_expiration {
        if cfg.enabled {
            let mut status = RuleStatus::Pass;
            for entry in &auth_entries {
                if let Some(exp) = entry.signature_expiration_ledger {
                    if let Some(abs_max) = cfg.max_expiration_ledger {
                        if exp > abs_max {
                            status = RuleStatus::Fail;
                            findings.push(Finding {
                                rule_id: "SC-SOROBAN-003".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "Soroban auth expiration ledger {exp} exceeds max {abs_max}"
                                ),
                                xdr_path: format!(
                                    "{}.credentials.signature_expiration_ledger",
                                    entry.xdr_path
                                ),
                                actual_value: Some(exp.to_string()),
                                expected_value: Some(format!("<= {abs_max}")),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                    if let Some(ref_ledger) = options.reference_ledger {
                        if exp < ref_ledger {
                            status = RuleStatus::Fail;
                            findings.push(Finding {
                                rule_id: "SC-SOROBAN-003".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "Soroban auth expiration ledger {exp} is already expired relative to reference_ledger {ref_ledger}"
                                ),
                                xdr_path: format!(
                                    "{}.credentials.signature_expiration_ledger",
                                    entry.xdr_path
                                ),
                                actual_value: Some(exp.to_string()),
                                expected_value: Some(format!(">= {ref_ledger}")),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                    if let Some(rel_max) = cfg.max_relative_ledgers {
                        match options.reference_ledger {
                            Some(ref_ledger) => {
                                let max_allowed = ref_ledger.saturating_add(rel_max);
                                if exp > max_allowed {
                                    status = RuleStatus::Fail;
                                    findings.push(Finding {
                                        rule_id: "SC-SOROBAN-003".to_string(),
                                        severity: cfg.severity,
                                        status: RuleStatus::Fail,
                                        message: format!(
                                            "Soroban auth expiration ledger {exp} exceeds reference_ledger ({ref_ledger}) + {rel_max}"
                                        ),
                                        xdr_path: format!(
                                            "{}.credentials.signature_expiration_ledger",
                                            entry.xdr_path
                                        ),
                                        actual_value: Some(exp.to_string()),
                                        expected_value: Some(format!("<= {max_allowed}")),
                                        evidence_class: EvidenceClass::DecodedXdr,
                                        unresolved_reason: None,
                                    });
                                }
                            }
                            None => {
                                if status != RuleStatus::Fail {
                                    status = RuleStatus::Indeterminate;
                                }
                                let reason = "Relative expiration ledger check requires operator-supplied reference_ledger offline".to_string();
                                findings.push(Finding {
                                    rule_id: "SC-SOROBAN-003".to_string(),
                                    severity: cfg.severity,
                                    status: RuleStatus::Indeterminate,
                                    message: reason.clone(),
                                    xdr_path: format!(
                                        "{}.credentials.signature_expiration_ledger",
                                        entry.xdr_path
                                    ),
                                    actual_value: Some(exp.to_string()),
                                    expected_value: Some(format!(
                                        "<= reference_ledger + {rel_max}"
                                    )),
                                    evidence_class: EvidenceClass::Unknown,
                                    unresolved_reason: Some(reason.clone()),
                                });
                                unresolved_items.push(UnresolvedItem {
                                    kind: "soroban_auth_relative_expiration".to_string(),
                                    xdr_path: format!(
                                        "{}.credentials.signature_expiration_ledger",
                                        entry.xdr_path
                                    ),
                                    reason,
                                    evidence_class: EvidenceClass::Unknown,
                                });
                            }
                        }
                    }
                }
            }
            rule_results.push(RuleResult {
                rule_id: "SC-SOROBAN-003".to_string(),
                severity: cfg.severity,
                status,
                on_indeterminate: cfg.effective_indeterminate_action(),
            });
        }
    }

    // SC-SOROBAN-004: Contract deployment or Wasm upload
    if let Some(cfg) = &rules.soroban_deployments {
        if cfg.enabled {
            let mut failed = false;
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    if let OperationDetail::InvokeHostFunction {
                        host_function_type, ..
                    } = &op.detail
                    {
                        if matches!(
                            host_function_type.as_str(),
                            "create_contract" | "create_contract_v2" | "upload_contract_wasm"
                        ) {
                            failed = true;
                            findings.push(Finding {
                                rule_id: "SC-SOROBAN-004".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "Contract deployment or Wasm upload host function: {host_function_type}"
                                ),
                                xdr_path: format!("{}.host_function", op.xdr_path),
                                actual_value: Some(host_function_type.clone()),
                                expected_value: Some("no contract deployment or wasm upload".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                }
            }
            for entry in &auth_entries {
                check_auth_deployments(
                    &entry.root_invocation,
                    cfg.severity,
                    &mut findings,
                    &mut failed,
                );
            }
            rule_results.push(RuleResult {
                rule_id: "SC-SOROBAN-004".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: cfg.effective_indeterminate_action(),
            });
        }
    }

    // SC-SOROBAN-005: Footprint read-write set restrictions
    if let Some(cfg) = &rules.soroban_footprint_writes {
        if cfg.enabled {
            let mut failed = false;
            if let Some(tx) = &report.observations.transaction {
                if let Some(soroban) = &tx.soroban {
                    for (idx, key) in soroban.footprint.read_write.iter().enumerate() {
                        let path = format!("tx.soroban.footprint.read_write[{idx}]");
                        let instance_hit = cfg.disallow_contract_instance_writes
                            && key.starts_with("contract_instance:");
                        let code_hit =
                            cfg.disallow_contract_code_writes && key.starts_with("contract_code:");
                        let prefix_hit = cfg
                            .disallowed_key_prefixes
                            .iter()
                            .any(|p| key.starts_with(p));
                        if instance_hit || code_hit || prefix_hit {
                            failed = true;
                            findings.push(Finding {
                                rule_id: "SC-SOROBAN-005".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "Footprint write-set touches disallowed key: {key}"
                                ),
                                xdr_path: path,
                                actual_value: Some(key.clone()),
                                expected_value: Some("permitted write-set key".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                }
            }
            let on_ind = cfg.on_indeterminate.unwrap_or(match cfg.severity {
                Severity::Block => IndeterminateAction::Block,
                Severity::Warn | Severity::Info => IndeterminateAction::Warn,
            });
            rule_results.push(RuleResult {
                rule_id: "SC-SOROBAN-005".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: on_ind,
            });
        }
    }

    // SC-CAP84-001: Muxed contract address (W...) present
    if let Some(cfg) = &rules.cap84_muxed_contracts {
        if cfg.enabled {
            let mut failed = false;
            for cap84 in &report.observations.cap84_addresses {
                let allowed = cfg
                    .allow_underlying_contracts
                    .iter()
                    .any(|c| c == &cap84.contract_id);
                if !allowed {
                    failed = true;
                    findings.push(Finding {
                        rule_id: "SC-CAP84-001".to_string(),
                        severity: cfg.severity,
                        status: RuleStatus::Fail,
                        message: format!(
                            "CAP-84 muxed contract address {} (underlying {}, mux_id={}) present",
                            cap84.muxed_contract_strkey, cap84.contract_id, cap84.mux_id
                        ),
                        xdr_path: cap84.xdr_path.clone(),
                        actual_value: Some(cap84.muxed_contract_strkey.clone()),
                        expected_value: Some(
                            "no unallowlisted W... muxed contract address".to_string(),
                        ),
                        evidence_class: EvidenceClass::DecodedXdr,
                        unresolved_reason: None,
                    });
                }
            }
            let on_ind = cfg.on_indeterminate.unwrap_or(match cfg.severity {
                Severity::Block => IndeterminateAction::Block,
                Severity::Warn | Severity::Info => IndeterminateAction::Warn,
            });
            rule_results.push(RuleResult {
                rule_id: "SC-CAP84-001".to_string(),
                severity: cfg.severity,
                status: if failed {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: on_ind,
            });
        }
    }

    // SC-CAP85-001: Externally managed executable reference
    if let Some(cfg) = &rules.cap85_external_executables {
        if cfg.enabled {
            let mut has_hard_fail = false;
            let mut has_indeterminate = false;
            let mut has_warn = false;
            let allowed_hashes: Vec<String> = cfg
                .allowed_wasm_hashes
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();
            let blocked_hashes: Vec<String> = cfg
                .blocked_wasm_hashes
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();

            for cap85 in &report.observations.cap85_executables {
                let matched = options.cap85_resolutions.iter().find(|r| {
                    r.xdr_path == cap85.xdr_path
                        && r.owner == cap85.executable_owner
                        && r.tag == cap85.tag
                });

                match matched {
                    Some(res)
                        if res.status == Cap85ResolutionStatus::Resolved
                            && res.resolved_wasm_hash.is_some() =>
                    {
                        let hash = res
                            .resolved_wasm_hash
                            .as_deref()
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        if blocked_hashes.contains(&hash) {
                            has_hard_fail = true;
                            findings.push(Finding {
                                rule_id: "SC-CAP85-001".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "CAP-85 external executable resolved to blocked Wasm hash {hash} at ledger {}",
                                    res.resolved_at_ledger
                                ),
                                xdr_path: cap85.xdr_path.clone(),
                                actual_value: Some(hash),
                                expected_value: Some("not in blocked_wasm_hashes".to_string()),
                                evidence_class: EvidenceClass::PolicyConfig,
                                unresolved_reason: None,
                            });
                        } else if !cfg.allowed_owners.is_empty()
                            && !cfg
                                .allowed_owners
                                .iter()
                                .any(|o| o == &cap85.executable_owner)
                        {
                            has_hard_fail = true;
                            findings.push(Finding {
                                rule_id: "SC-CAP85-001".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "CAP-85 external executable owner {} is not in allowed_owners",
                                    cap85.executable_owner
                                ),
                                xdr_path: cap85.xdr_path.clone(),
                                actual_value: Some(cap85.executable_owner.clone()),
                                expected_value: Some("owner in allowed_owners".to_string()),
                                evidence_class: EvidenceClass::PolicyConfig,
                                unresolved_reason: None,
                            });
                        } else if !allowed_hashes.is_empty() && !allowed_hashes.contains(&hash) {
                            has_hard_fail = true;
                            findings.push(Finding {
                                rule_id: "SC-CAP85-001".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "CAP-85 external executable resolved to Wasm hash {hash} which is not in allowed_wasm_hashes"
                                ),
                                xdr_path: cap85.xdr_path.clone(),
                                actual_value: Some(hash),
                                expected_value: Some("hash in allowed_wasm_hashes".to_string()),
                                evidence_class: EvidenceClass::PolicyConfig,
                                unresolved_reason: None,
                            });
                        } else {
                            match cfg.on_resolved {
                                Cap85OnResolved::Block => {
                                    has_hard_fail = true;
                                    findings.push(Finding {
                                        rule_id: "SC-CAP85-001".to_string(),
                                        severity: cfg.severity,
                                        status: RuleStatus::Fail,
                                        message: format!(
                                            "CAP-85 external executable resolved to {hash} at ledger {} but policy sets on_resolved = block",
                                            res.resolved_at_ledger
                                        ),
                                        xdr_path: cap85.xdr_path.clone(),
                                        actual_value: Some(hash),
                                        expected_value: Some(
                                            "on_resolved = allow or warn".to_string(),
                                        ),
                                        evidence_class: EvidenceClass::PolicyConfig,
                                        unresolved_reason: None,
                                    });
                                }
                                Cap85OnResolved::Warn => {
                                    has_warn = true;
                                    findings.push(Finding {
                                        rule_id: "SC-CAP85-001".to_string(),
                                        severity: Severity::Warn,
                                        status: RuleStatus::Fail,
                                        message: format!(
                                            "CAP-85 external executable resolved to {hash} at ledger {} (mutable external ref; TOCTOU boundary applies)",
                                            res.resolved_at_ledger
                                        ),
                                        xdr_path: cap85.xdr_path.clone(),
                                        actual_value: Some(hash),
                                        expected_value: Some(
                                            "immutable Wasm hash or accepted TOCTOU risk"
                                                .to_string(),
                                        ),
                                        evidence_class: EvidenceClass::PolicyConfig,
                                        unresolved_reason: None,
                                    });
                                }
                                Cap85OnResolved::Allow => {}
                            }
                        }
                    }
                    other => {
                        has_indeterminate = true;
                        let reason = match other {
                            Some(res) => format!(
                                "CAP-85 external executable (owner={}, tag='{}') resolution indeterminate ({:?}) at ledger {}",
                                cap85.executable_owner, cap85.tag, res.status, res.resolved_at_ledger
                            ),
                            None => format!(
                                "CAP-85 external executable (owner={}, tag='{}') cannot be resolved to a Wasm hash offline",
                                cap85.executable_owner, cap85.tag
                            ),
                        };
                        findings.push(Finding {
                            rule_id: "SC-CAP85-001".to_string(),
                            severity: cfg.severity,
                            status: RuleStatus::Indeterminate,
                            message: reason.clone(),
                            xdr_path: cap85.xdr_path.clone(),
                            actual_value: Some(format!("{}:{}", cap85.executable_owner, cap85.tag)),
                            expected_value: Some("verified immutable Wasm hash".to_string()),
                            evidence_class: EvidenceClass::Unknown,
                            unresolved_reason: Some(reason),
                        });
                    }
                }
            }

            let (status, effective_severity) = if has_hard_fail && cfg.severity == Severity::Block {
                (RuleStatus::Fail, Severity::Block)
            } else if has_indeterminate {
                (RuleStatus::Indeterminate, cfg.severity)
            } else if has_hard_fail {
                (RuleStatus::Fail, cfg.severity)
            } else if has_warn {
                (RuleStatus::Fail, Severity::Warn)
            } else {
                (RuleStatus::Pass, cfg.severity)
            };

            rule_results.push(RuleResult {
                rule_id: "SC-CAP85-001".to_string(),
                severity: effective_severity,
                status,
                on_indeterminate: cfg.effective_indeterminate_action(),
            });
        }
    }

    // SC-SOROBAN-RES-001..004: Soroban transaction resource ceilings
    if let Some(cfg) = &rules.soroban_resources {
        if cfg.enabled {
            let mut failed_fee = false;
            let mut failed_instr = false;
            let mut failed_ro = false;
            let mut failed_rw = false;
            if let Some(tx) = &report.observations.transaction {
                if let Some(soroban) = &tx.soroban {
                    if let Some(max_fee) = cfg.max_resource_fee_stroops {
                        if soroban.resource_fee_stroops > max_fee {
                            failed_fee = true;
                            findings.push(Finding {
                                rule_id: "SC-SOROBAN-RES-001".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "Soroban resource fee {} exceeds maximum {}",
                                    soroban.resource_fee_stroops, max_fee
                                ),
                                xdr_path: "tx.ext.soroban_data.resource_fee".to_string(),
                                actual_value: Some(soroban.resource_fee_stroops.to_string()),
                                expected_value: Some(format!("<= {max_fee}")),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                    if let Some(max_instr) = cfg.max_instructions {
                        if soroban.instructions > max_instr {
                            failed_instr = true;
                            findings.push(Finding {
                                rule_id: "SC-SOROBAN-RES-002".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "Soroban instructions {} exceed maximum {}",
                                    soroban.instructions, max_instr
                                ),
                                xdr_path: "tx.ext.soroban_data.resources.instructions".to_string(),
                                actual_value: Some(soroban.instructions.to_string()),
                                expected_value: Some(format!("<= {max_instr}")),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                    if let Some(max_ro) = cfg.max_read_only_keys {
                        if soroban.footprint.read_only.len() > max_ro {
                            failed_ro = true;
                            findings.push(Finding {
                                rule_id: "SC-SOROBAN-RES-003".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "Soroban read-only footprint keys ({}) exceed maximum {}",
                                    soroban.footprint.read_only.len(),
                                    max_ro
                                ),
                                xdr_path: "tx.soroban.footprint.read_only".to_string(),
                                actual_value: Some(soroban.footprint.read_only.len().to_string()),
                                expected_value: Some(format!("<= {max_ro}")),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                    if let Some(max_rw) = cfg.max_read_write_keys {
                        if soroban.footprint.read_write.len() > max_rw {
                            failed_rw = true;
                            findings.push(Finding {
                                rule_id: "SC-SOROBAN-RES-004".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "Soroban read-write footprint keys ({}) exceed maximum {}",
                                    soroban.footprint.read_write.len(),
                                    max_rw
                                ),
                                xdr_path: "tx.soroban.footprint.read_write".to_string(),
                                actual_value: Some(soroban.footprint.read_write.len().to_string()),
                                expected_value: Some(format!("<= {max_rw}")),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                    }
                }
            }
            let indet = cfg.on_indeterminate.unwrap_or(IndeterminateAction::Block);
            for (rule_id, failed) in [
                ("SC-SOROBAN-RES-001", failed_fee),
                ("SC-SOROBAN-RES-002", failed_instr),
                ("SC-SOROBAN-RES-003", failed_ro),
                ("SC-SOROBAN-RES-004", failed_rw),
            ] {
                rule_results.push(RuleResult {
                    rule_id: rule_id.to_string(),
                    severity: cfg.severity,
                    status: if failed {
                        RuleStatus::Fail
                    } else {
                        RuleStatus::Pass
                    },
                    on_indeterminate: indet,
                });
            }
        }
    }

    // SC-SOROBAN-TTL-001..003: Soroban state lifecycle
    if let Some(cfg) = &rules.soroban_state_lifecycle {
        if cfg.enabled {
            let mut failed_restore = false;
            let mut failed_extend = false;
            let mut ttl_status = RuleStatus::Pass;
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    match &op.detail {
                        OperationDetail::RestoreFootprint {} => {
                            if !cfg.allow_restore_footprint {
                                failed_restore = true;
                                findings.push(Finding {
                                    rule_id: "SC-SOROBAN-TTL-001".to_string(),
                                    severity: cfg.severity,
                                    status: RuleStatus::Fail,
                                    message: "RestoreFootprint operation is disallowed by policy"
                                        .to_string(),
                                    xdr_path: op.xdr_path.clone(),
                                    actual_value: Some("restore_footprint".to_string()),
                                    expected_value: Some("no restore_footprint".to_string()),
                                    evidence_class: EvidenceClass::DecodedXdr,
                                    unresolved_reason: None,
                                });
                            }
                        }
                        OperationDetail::ExtendFootprintTtl { extend_to } => {
                            if !cfg.allow_extend_ttl {
                                failed_extend = true;
                                findings.push(Finding {
                                    rule_id: "SC-SOROBAN-TTL-002".to_string(),
                                    severity: cfg.severity,
                                    status: RuleStatus::Fail,
                                    message: "ExtendFootprintTtl operation is disallowed by policy"
                                        .to_string(),
                                    xdr_path: op.xdr_path.clone(),
                                    actual_value: Some(extend_to.to_string()),
                                    expected_value: Some("no extend_footprint_ttl".to_string()),
                                    evidence_class: EvidenceClass::DecodedXdr,
                                    unresolved_reason: None,
                                });
                            }
                            if let Some(max_ahead) = cfg.max_extend_to_ledgers_ahead {
                                if *extend_to > max_ahead {
                                    ttl_status = RuleStatus::Fail;
                                    findings.push(Finding {
                                        rule_id: "SC-SOROBAN-TTL-003".to_string(),
                                        severity: cfg.severity,
                                        status: RuleStatus::Fail,
                                        message: format!(
                                            "ExtendFootprintTtl extend_to ({extend_to}) exceeds policy maximum {max_ahead} ledgers"
                                        ),
                                        xdr_path: format!("{}.extend_to", op.xdr_path),
                                        actual_value: Some(extend_to.to_string()),
                                        expected_value: Some(format!("<= {max_ahead}")),
                                        evidence_class: EvidenceClass::DecodedXdr,
                                        unresolved_reason: None,
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            let indet = cfg.effective_indeterminate_action();
            rule_results.push(RuleResult {
                rule_id: "SC-SOROBAN-TTL-001".to_string(),
                severity: cfg.severity,
                status: if failed_restore {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: indet,
            });
            rule_results.push(RuleResult {
                rule_id: "SC-SOROBAN-TTL-002".to_string(),
                severity: cfg.severity,
                status: if failed_extend {
                    RuleStatus::Fail
                } else {
                    RuleStatus::Pass
                },
                on_indeterminate: indet,
            });
            rule_results.push(RuleResult {
                rule_id: "SC-SOROBAN-TTL-003".to_string(),
                severity: cfg.severity,
                status: ttl_status,
                on_indeterminate: indet,
            });
        }
    }

    // SC-CLASSIC-ISSUER-001..004: Classic issuer controls
    if let Some(cfg) = &rules.classic_issuer_controls {
        if cfg.enabled {
            let mut f_clawback = false;
            let mut f_clawback_cb = false;
            let mut f_set_tl = false;
            let mut f_set_flags = false;
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    match &op.detail {
                        OperationDetail::Clawback { asset, from, .. } if !cfg.allow_clawback => {
                            f_clawback = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-ISSUER-001".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "Classic Clawback operation (asset={asset}, from={from}) is disallowed by policy"
                                ),
                                xdr_path: op.xdr_path.clone(),
                                actual_value: Some(asset.clone()),
                                expected_value: Some("no clawback".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                        OperationDetail::ClawbackClaimableBalance { balance_id }
                            if !cfg.allow_clawback_claimable_balance =>
                        {
                            f_clawback_cb = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-ISSUER-002".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "ClawbackClaimableBalance ({balance_id}) is disallowed by policy"
                                ),
                                xdr_path: op.xdr_path.clone(),
                                actual_value: Some(balance_id.clone()),
                                expected_value: Some("no clawback_claimable_balance".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                        OperationDetail::SetTrustLineFlags {
                            trustor,
                            asset,
                            set_flags,
                            clear_flags,
                        } if !cfg.allow_set_trust_line_flags => {
                            f_set_tl = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-ISSUER-003".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "SetTrustLineFlags (trustor={trustor}, asset={asset}, set={set_flags:#x}, clear={clear_flags:#x}) is disallowed by policy"
                                ),
                                xdr_path: op.xdr_path.clone(),
                                actual_value: Some(format!("{set_flags:#x}/{clear_flags:#x}")),
                                expected_value: Some("no set_trust_line_flags".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                        OperationDetail::SetOptions {
                            set_flags: Some(flags),
                            ..
                        } if cfg.forbid_enabling_revocable_or_clawback_flags
                            && (*flags & (0x2 | 0x8)) != 0 =>
                        {
                            f_set_flags = true;
                            findings.push(Finding {
                                rule_id: "SC-CLASSIC-ISSUER-004".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Fail,
                                message: format!(
                                    "SetOptions enables AUTH_REVOCABLE (0x2) or AUTH_CLAWBACK_ENABLED (0x8) flag (set_flags={flags:#x})"
                                ),
                                xdr_path: format!("{}.set_flags", op.xdr_path),
                                actual_value: Some(format!("{flags:#x}")),
                                expected_value: Some("no 0x2 or 0x8 bits in set_flags".to_string()),
                                evidence_class: EvidenceClass::DecodedXdr,
                                unresolved_reason: None,
                            });
                        }
                        _ => {}
                    }
                }
            }
            let indet = cfg.on_indeterminate.unwrap_or(IndeterminateAction::Block);
            for (rule_id, failed) in [
                ("SC-CLASSIC-ISSUER-001", f_clawback),
                ("SC-CLASSIC-ISSUER-002", f_clawback_cb),
                ("SC-CLASSIC-ISSUER-003", f_set_tl),
                ("SC-CLASSIC-ISSUER-004", f_set_flags),
            ] {
                rule_results.push(RuleResult {
                    rule_id: rule_id.to_string(),
                    severity: cfg.severity,
                    status: if failed {
                        RuleStatus::Fail
                    } else {
                        RuleStatus::Pass
                    },
                    on_indeterminate: indet,
                });
            }
        }
    }

    // SC-SOROBAN-WASM-001..004: Opt-in RPC contract-instance Wasm hash policy
    if let Some(cfg) = &policy.rules.soroban_contract_wasm {
        if cfg.enabled {
            let mut targets: Vec<(String, String)> = Vec::new();
            if let Some(tx) = &report.observations.transaction {
                for op in &tx.operations {
                    if let OperationDetail::InvokeHostFunction {
                        contract_id,
                        auth_entries,
                        ..
                    } = &op.detail
                    {
                        if let Some(cid) = contract_id {
                            if cid.starts_with('C') {
                                targets.push((op.xdr_path.clone(), cid.clone()));
                            }
                        }
                        for ae in auth_entries {
                            let mut auth_targets = Vec::new();
                            collect_invocation_targets(&ae.root_invocation, &mut auth_targets);
                            for (p, cid, _) in auth_targets {
                                if cid.starts_with('C') {
                                    targets.push((p, cid));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ae) = &report.observations.standalone_auth_entry {
                let mut auth_targets = Vec::new();
                collect_invocation_targets(&ae.root_invocation, &mut auth_targets);
                for (p, cid, _) in auth_targets {
                    if cid.starts_with('C') {
                        targets.push((p, cid));
                    }
                }
            }
            for cap84 in &report.observations.cap84_addresses {
                if cap84.contract_id.starts_with('C') {
                    targets.push((cap84.xdr_path.clone(), cap84.contract_id.clone()));
                }
            }

            let mut by_contract: std::collections::BTreeMap<&str, &ContractWasmInfo> =
                std::collections::BTreeMap::new();
            for info in &options.contract_wasm_resolutions {
                by_contract.insert(info.contract_id.as_str(), info);
            }

            let mut f_blocked = false;
            let mut f_not_allowed = false;
            let mut f_sac_disallowed = false;
            let mut f_indeterminate = false;

            for (xdr_path, cid) in targets {
                match by_contract.get(cid.as_str()) {
                    Some(info) => match info.status {
                        ContractWasmStatus::ResolvedWasm => {
                            if let Some(hash) = &info.resolved_wasm_hash {
                                if cfg.blocked_wasm_hashes.iter().any(|b| b == hash) {
                                    f_blocked = true;
                                    findings.push(Finding {
                                        rule_id: "SC-SOROBAN-WASM-001".to_string(),
                                        severity: cfg.severity,
                                        status: RuleStatus::Fail,
                                        message: format!(
                                            "Contract {cid} resolves to blocked Wasm hash {hash} at ledger {} (mutable contract instance; TOCTOU boundary)",
                                            info.resolved_at_ledger
                                        ),
                                        xdr_path,
                                        actual_value: Some(hash.clone()),
                                        expected_value: Some("not in blocked_wasm_hashes".to_string()),
                                        evidence_class: EvidenceClass::Inferred,
                                        unresolved_reason: None,
                                    });
                                } else if !cfg.allowed_wasm_hashes.is_empty()
                                    && !cfg.allowed_wasm_hashes.iter().any(|a| a == hash)
                                {
                                    f_not_allowed = true;
                                    findings.push(Finding {
                                        rule_id: "SC-SOROBAN-WASM-002".to_string(),
                                        severity: cfg.severity,
                                        status: RuleStatus::Fail,
                                        message: format!(
                                            "Contract {cid} resolves to Wasm hash {hash} not in allowed_wasm_hashes at ledger {} (mutable contract instance; TOCTOU boundary)",
                                            info.resolved_at_ledger
                                        ),
                                        xdr_path,
                                        actual_value: Some(hash.clone()),
                                        expected_value: Some("in allowed_wasm_hashes".to_string()),
                                        evidence_class: EvidenceClass::Inferred,
                                        unresolved_reason: None,
                                    });
                                }
                            } else {
                                f_indeterminate = true;
                                let reason = format!(
                                    "Contract {cid} Wasm hash missing from RPC resolution result"
                                );
                                findings.push(Finding {
                                    rule_id: "SC-SOROBAN-WASM-004".to_string(),
                                    severity: cfg.severity,
                                    status: RuleStatus::Indeterminate,
                                    message: reason.clone(),
                                    xdr_path,
                                    actual_value: Some(cid),
                                    expected_value: Some("resolved contract Wasm hash".to_string()),
                                    evidence_class: EvidenceClass::Unknown,
                                    unresolved_reason: Some(reason),
                                });
                            }
                        }
                        ContractWasmStatus::ResolvedStellarAsset => {
                            if !cfg.allow_stellar_asset_contract {
                                f_sac_disallowed = true;
                                findings.push(Finding {
                                    rule_id: "SC-SOROBAN-WASM-003".to_string(),
                                    severity: cfg.severity,
                                    status: RuleStatus::Fail,
                                    message: format!(
                                        "Contract {cid} is a Stellar Asset Contract (SAC), disallowed by policy at ledger {}",
                                        info.resolved_at_ledger
                                    ),
                                    xdr_path,
                                    actual_value: Some("StellarAsset".to_string()),
                                    expected_value: Some("Wasm contract executable".to_string()),
                                    evidence_class: EvidenceClass::Inferred,
                                    unresolved_reason: None,
                                });
                            }
                        }
                        ContractWasmStatus::NotFound | ContractWasmStatus::Unresolved => {
                            f_indeterminate = true;
                            let reason = format!(
                                "Contract {cid} instance Wasm hash could not be resolved via RPC ({:?})",
                                info.status
                            );
                            findings.push(Finding {
                                rule_id: "SC-SOROBAN-WASM-004".to_string(),
                                severity: cfg.severity,
                                status: RuleStatus::Indeterminate,
                                message: reason.clone(),
                                xdr_path: xdr_path.clone(),
                                actual_value: Some(cid),
                                expected_value: Some("resolved contract Wasm hash".to_string()),
                                evidence_class: EvidenceClass::Unknown,
                                unresolved_reason: Some(reason.clone()),
                            });
                            unresolved_items.push(UnresolvedItem {
                                kind: "soroban_contract_wasm".to_string(),
                                xdr_path,
                                reason,
                                evidence_class: EvidenceClass::Unknown,
                            });
                        }
                    },
                    None => {
                        f_indeterminate = true;
                        let reason = format!(
                            "Contract {cid} instance Wasm hash requires opt-in --rpc-url enrichment"
                        );
                        findings.push(Finding {
                            rule_id: "SC-SOROBAN-WASM-004".to_string(),
                            severity: cfg.severity,
                            status: RuleStatus::Indeterminate,
                            message: reason.clone(),
                            xdr_path: xdr_path.clone(),
                            actual_value: Some(cid),
                            expected_value: Some("resolved contract Wasm hash".to_string()),
                            evidence_class: EvidenceClass::Unknown,
                            unresolved_reason: Some(reason.clone()),
                        });
                        unresolved_items.push(UnresolvedItem {
                            kind: "soroban_contract_wasm".to_string(),
                            xdr_path,
                            reason,
                            evidence_class: EvidenceClass::Unknown,
                        });
                    }
                }
            }

            if f_blocked {
                rule_results.push(RuleResult {
                    rule_id: "SC-SOROBAN-WASM-001".to_string(),
                    severity: cfg.severity,
                    status: RuleStatus::Fail,
                    on_indeterminate: cfg.on_indeterminate,
                });
            }
            if f_not_allowed {
                rule_results.push(RuleResult {
                    rule_id: "SC-SOROBAN-WASM-002".to_string(),
                    severity: cfg.severity,
                    status: RuleStatus::Fail,
                    on_indeterminate: cfg.on_indeterminate,
                });
            }
            if f_sac_disallowed {
                rule_results.push(RuleResult {
                    rule_id: "SC-SOROBAN-WASM-003".to_string(),
                    severity: cfg.severity,
                    status: RuleStatus::Fail,
                    on_indeterminate: cfg.on_indeterminate,
                });
            }
            if f_indeterminate {
                rule_results.push(RuleResult {
                    rule_id: "SC-SOROBAN-WASM-004".to_string(),
                    severity: cfg.severity,
                    status: RuleStatus::Indeterminate,
                    on_indeterminate: cfg.on_indeterminate,
                });
            }
            if !f_blocked && !f_not_allowed && !f_sac_disallowed && !f_indeterminate {
                rule_results.push(RuleResult {
                    rule_id: "SC-SOROBAN-WASM-001".to_string(),
                    severity: cfg.severity,
                    status: RuleStatus::Pass,
                    on_indeterminate: cfg.on_indeterminate,
                });
            }
        }
    }

    // Deterministic sorting: (rule_id, xdr_path, severity)
    findings.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.xdr_path.cmp(&b.xdr_path))
            .then_with(|| a.severity.cmp(&b.severity))
    });
    rule_results.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

    let verdict = compute_verdict(&rule_results, options.fail_on_warn);

    Ok(PolicyEvaluation {
        policy_schema_version: SUPPORTED_SCHEMA_VERSION,
        policy_sha256: policy.policy_sha256.clone(),
        verdict,
        findings,
        rule_results,
        unresolved_items,
    })
}

/// Fail-closed verdict computation.
pub fn compute_verdict(rule_results: &[RuleResult], fail_on_warn: bool) -> Verdict {
    for r in rule_results {
        match r.status {
            RuleStatus::Pass => {}
            RuleStatus::Fail => match r.severity {
                Severity::Block => return Verdict::Block,
                Severity::Warn if fail_on_warn => return Verdict::Block,
                Severity::Warn | Severity::Info => {}
            },
            RuleStatus::Indeterminate => match r.on_indeterminate {
                IndeterminateAction::Block => return Verdict::Block,
                IndeterminateAction::Warn if fail_on_warn => return Verdict::Block,
                IndeterminateAction::Warn => {}
            },
        }
    }
    Verdict::Pass
}

fn collect_auth_entries(report: &InspectionReport) -> Vec<&AuthEntrySummary> {
    let mut entries = Vec::new();
    if let Some(tx) = &report.observations.transaction {
        for op in &tx.operations {
            if let OperationDetail::InvokeHostFunction { auth_entries, .. } = &op.detail {
                for e in auth_entries {
                    entries.push(e);
                }
            }
        }
    }
    if let Some(standalone) = &report.observations.standalone_auth_entry {
        entries.push(standalone);
    }
    entries
}

fn check_sub_invocations(
    node: &AuthInvocationNode,
    max_depth: Option<usize>,
    disallowed_sub_contracts: &[String],
    severity: Severity,
    findings: &mut Vec<Finding>,
    failed: &mut bool,
) {
    if let Some(limit) = max_depth {
        if node.depth > limit {
            *failed = true;
            findings.push(Finding {
                rule_id: "SC-SOROBAN-001".to_string(),
                severity,
                status: RuleStatus::Fail,
                message: format!(
                    "Soroban auth invocation depth {} exceeds policy maximum {}",
                    node.depth, limit
                ),
                xdr_path: node.xdr_path.clone(),
                actual_value: Some(node.depth.to_string()),
                expected_value: Some(format!("<= {limit}")),
                evidence_class: EvidenceClass::DecodedXdr,
                unresolved_reason: None,
            });
        }
    }
    if node.depth > 1 {
        if let Some(cid) = &node.contract_id {
            if disallowed_sub_contracts.iter().any(|d| d == cid) {
                *failed = true;
                findings.push(Finding {
                    rule_id: "SC-SOROBAN-001".to_string(),
                    severity,
                    status: RuleStatus::Fail,
                    message: format!(
                        "Disallowed sub-invocation contract {cid} at depth {}",
                        node.depth
                    ),
                    xdr_path: node.xdr_path.clone(),
                    actual_value: Some(cid.clone()),
                    expected_value: Some("not in disallowed_sub_contracts".to_string()),
                    evidence_class: EvidenceClass::DecodedXdr,
                    unresolved_reason: None,
                });
            }
        }
    }
    for sub in &node.sub_invocations {
        check_sub_invocations(
            sub,
            max_depth,
            disallowed_sub_contracts,
            severity,
            findings,
            failed,
        );
    }
}

fn collect_invocation_targets(
    node: &AuthInvocationNode,
    out: &mut Vec<(String, String, Option<String>)>,
) {
    if let Some(cid) = &node.contract_id {
        out.push((
            node.xdr_path.clone(),
            cid.clone(),
            node.function_name.clone(),
        ));
    }
    for sub in &node.sub_invocations {
        collect_invocation_targets(sub, out);
    }
}

fn check_auth_deployments(
    node: &AuthInvocationNode,
    severity: Severity,
    findings: &mut Vec<Finding>,
    failed: &mut bool,
) {
    if matches!(
        node.function_type.as_str(),
        "create_contract_host_fn" | "create_contract_v2_host_fn"
    ) {
        *failed = true;
        findings.push(Finding {
            rule_id: "SC-SOROBAN-004".to_string(),
            severity,
            status: RuleStatus::Fail,
            message: format!("Authorized contract deployment: {}", node.function_type),
            xdr_path: node.xdr_path.clone(),
            actual_value: Some(node.function_type.clone()),
            expected_value: Some("no contract deployment".to_string()),
            evidence_class: EvidenceClass::DecodedXdr,
            unresolved_reason: None,
        });
    }
    for sub in &node.sub_invocations {
        check_auth_deployments(sub, severity, findings, failed);
    }
}
