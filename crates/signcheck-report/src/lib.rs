use std::fmt::Write as _;

use serde::Serialize;
use serde_json::{json, Value};
use signcheck_policy::{Finding, PolicyEvaluation, RuleResult, RuleStatus, Severity, Verdict};
use signcheck_xdr::{
    AuthInvocationNode, CoverageSummary, DiffReport, DiffRisk, EvidenceClass, EvidenceSource,
    InputSummary, InspectionReport, NetworkContextReport, Observations, OperationDetail,
    UnresolvedItem, REPORT_SCHEMA_VERSION,
};
use thiserror::Error;

pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
pub const TOOL_NAME: &str = "stellar-signcheck";
pub const TOOL_INFO_URI: &str = "https://github.com/StellarSigncheck/signcheck";

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("failed to serialize report: {0}")]
    Serialize(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReportVerdict {
    Pass,
    Block,
    InspectOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyMetadata {
    pub schema_version: String,
    pub sha256: String,
}

/// Unified canonical report (`report_schema_version = "1"`) for both `inspect` and `check`.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub report_schema_version: &'static str,
    pub tool_version: String,
    pub analysis_mode: &'static str,
    pub network_context: NetworkContextReport,
    pub input: InputSummary,
    pub policy: Option<PolicyMetadata>,
    pub verdict: ReportVerdict,
    pub observations: Observations,
    pub coverage: CoverageSummary,
    pub findings: Vec<Finding>,
    pub rule_results: Vec<RuleResult>,
    pub unresolved_items: Vec<UnresolvedItem>,
    pub evidence_sources: Vec<EvidenceSource>,
    pub rpc_enrichment: Option<Value>,
}

impl Report {
    /// Build a canonical `INSPECT_ONLY` report from an offline `InspectionReport`.
    pub fn from_inspection(insp: InspectionReport) -> Self {
        Self {
            report_schema_version: REPORT_SCHEMA_VERSION,
            tool_version: insp.tool_version,
            analysis_mode: insp.analysis_mode,
            network_context: insp.network_context,
            input: insp.input,
            policy: None,
            verdict: ReportVerdict::InspectOnly,
            observations: insp.observations,
            coverage: insp.coverage,
            findings: Vec::new(),
            rule_results: Vec::new(),
            unresolved_items: insp.unresolved_items,
            evidence_sources: insp.evidence_sources,
            rpc_enrichment: None,
        }
    }

    /// Build a canonical `PASS | BLOCK` report from an offline `InspectionReport` and `PolicyEvaluation`.
    pub fn from_check(insp: InspectionReport, eval: PolicyEvaluation) -> Self {
        let mut evidence_sources = insp.evidence_sources;
        evidence_sources.push(EvidenceSource {
            source_type: "policy_toml",
            description: format!(
                "Policy TOML v{} (sha256:{})",
                eval.policy_schema_version, eval.policy_sha256
            ),
            evidence_class: EvidenceClass::PolicyConfig,
        });

        let verdict = match eval.verdict {
            Verdict::Pass => ReportVerdict::Pass,
            Verdict::Block => ReportVerdict::Block,
        };

        Self {
            report_schema_version: REPORT_SCHEMA_VERSION,
            tool_version: insp.tool_version,
            analysis_mode: insp.analysis_mode,
            network_context: insp.network_context,
            input: insp.input,
            policy: Some(PolicyMetadata {
                schema_version: eval.policy_schema_version.to_string(),
                sha256: eval.policy_sha256,
            }),
            verdict,
            observations: insp.observations,
            coverage: insp.coverage,
            findings: eval.findings,
            rule_results: eval.rule_results,
            unresolved_items: eval.unresolved_items,
            evidence_sources,
            rpc_enrichment: None,
        }
    }

    /// Attach sanitized read-only RPC enrichment metadata to this report.
    pub fn with_rpc_enrichment(mut self, enrichment: Value) -> Self {
        self.rpc_enrichment = Some(enrichment);
        self
    }
}

/// Render canonical pretty-printed JSON with a trailing newline.
pub fn render_json(report: &Report) -> Result<String, ReportError> {
    let mut s = serde_json::to_string_pretty(report)?;
    s.push('\n');
    Ok(s)
}

/// Render a deterministic, plain-text human-readable summary (no ANSI escape codes, zero em dashes).
pub fn render_human(report: &Report) -> String {
    let mut out = String::new();
    let verdict_str = match report.verdict {
        ReportVerdict::Pass => "PASS",
        ReportVerdict::Block => "BLOCK",
        ReportVerdict::InspectOnly => "INSPECT_ONLY",
    };

    let _ = writeln!(
        out,
        "StellarSigncheck v{} ({})",
        report.tool_version, report.analysis_mode
    );
    let _ = writeln!(out, "Verdict      : {verdict_str}");
    let _ = writeln!(out, "Analysis mode: {}", report.analysis_mode);
    let _ = writeln!(
        out,
        "Network      : {}",
        match (
            &report.network_context.alias,
            &report.network_context.network_id
        ) {
            (Some(alias), Some(id)) => format!("{alias} ({id})"),
            (None, Some(id)) => format!("custom ({id})"),
            _ => "none (Level A network-independent)".to_string(),
        }
    );
    let _ = writeln!(out, "Payload type : {}", report.input.payload_type);
    if let Some(variant) = &report.input.envelope_variant {
        let _ = writeln!(out, "Envelope     : {variant}");
    }
    let _ = writeln!(
        out,
        "Tx hash      : {}",
        report.input.tx_hash.as_deref().unwrap_or("not_evaluated")
    );
    let _ = writeln!(
        out,
        "Signatures   : {} present (presence does not prove validity or threshold satisfaction offline)",
        report.input.signature_count
    );

    if let Some(tx) = &report.observations.transaction {
        let _ = writeln!(out, "Source       : {}", tx.source_account);
        let _ = writeln!(out, "Fee (stroops): {}", tx.fee_stroops);
        if let Some(outer) = tx.outer_fee_stroops {
            let _ = writeln!(out, "Outer fee    : {outer}");
        }
        if let Some(inner_sigs) = &tx.inner_signatures {
            let _ = writeln!(out, "Inner sigs   : {} present", inner_sigs.signature_count);
        }
        let _ = writeln!(
            out,
            "Preconditions: {} (min_time={:?}, max_time={:?})",
            tx.preconditions.kind, tx.preconditions.min_time, tx.preconditions.max_time
        );
        if let Some(soroban) = &tx.soroban {
            let _ = writeln!(
                out,
                "Footprint    : read_only={} read_write={}",
                soroban.footprint.read_only.len(),
                soroban.footprint.read_write.len()
            );
        }
        let _ = writeln!(out, "Operations   : {}", tx.operations.len());
        for op in &tx.operations {
            let _ = writeln!(out, "  [{}] {}", op.index, op.op_type);
            match &op.detail {
                OperationDetail::AccountMerge { destination } => {
                    let _ = writeln!(out, "      destination={destination}");
                }
                OperationDetail::SetOptions {
                    mutated_fields,
                    signer_key,
                    signer_weight,
                    ..
                } => {
                    let _ = writeln!(out, "      mutated_fields={}", mutated_fields.join(","));
                    if let Some(sk) = signer_key {
                        let _ = writeln!(
                            out,
                            "      signer_key={sk} signer_weight={:?}",
                            signer_weight
                        );
                    }
                }
                OperationDetail::ChangeTrust {
                    asset,
                    limit_stroops,
                    limit_classification,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "      asset={asset} limit={limit_stroops} ({limit_classification})"
                    );
                }
                OperationDetail::Clawback {
                    asset,
                    from,
                    amount_stroops,
                } => {
                    let _ = writeln!(
                        out,
                        "      asset={asset} from={from} amount={amount_stroops}"
                    );
                }
                OperationDetail::InvokeHostFunction {
                    host_function_type,
                    contract_id,
                    function_name,
                    auth_entries,
                } => {
                    let _ = writeln!(
                        out,
                        "      host_function={} contract={} fn={} auth_entries={}",
                        host_function_type,
                        contract_id.as_deref().unwrap_or("-"),
                        function_name.as_deref().unwrap_or("-"),
                        auth_entries.len()
                    );
                    for a in auth_entries {
                        let _ = writeln!(
                            out,
                            "      auth: credentials={} exp_ledger={:?}",
                            a.credentials_type, a.signature_expiration_ledger
                        );
                        render_auth_tree(&mut out, &a.root_invocation, 4);
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(auth) = &report.observations.standalone_auth_entry {
        let _ = writeln!(
            out,
            "Auth entry   : {} (exp_ledger={:?})",
            auth.credentials_type, auth.signature_expiration_ledger
        );
        render_auth_tree(&mut out, &auth.root_invocation, 2);
    }

    if !report.observations.cap84_addresses.is_empty() {
        let _ = writeln!(
            out,
            "CAP-84 W...  : {} muxed contract address(es)",
            report.observations.cap84_addresses.len()
        );
        for c in &report.observations.cap84_addresses {
            let _ = writeln!(
                out,
                "  - {} (contract={}, mux_id={}, path={})",
                c.muxed_contract_strkey, c.contract_id, c.mux_id, c.xdr_path
            );
        }
    }

    if !report.observations.cap85_executables.is_empty() {
        let _ = writeln!(
            out,
            "CAP-85 ext   : {} external executable reference(s)",
            report.observations.cap85_executables.len()
        );
        for c in &report.observations.cap85_executables {
            let _ = writeln!(
                out,
                "  - owner={} tag='{}' status={} path={}",
                c.executable_owner, c.tag, c.resolution_status, c.xdr_path
            );
        }
    }

    if !report.findings.is_empty() {
        let _ = writeln!(out, "Findings     : {}", report.findings.len());
        for f in &report.findings {
            let sev = match f.severity {
                Severity::Block => "BLOCK",
                Severity::Warn => "WARN",
                Severity::Info => "INFO",
            };
            let st = match f.status {
                RuleStatus::Pass => "pass",
                RuleStatus::Fail => "fail",
                RuleStatus::Indeterminate => "indeterminate",
            };
            let _ = writeln!(
                out,
                "  - [{}|{}|{}] {} ({})",
                f.rule_id, sev, st, f.message, f.xdr_path
            );
        }
    }

    if !report.unresolved_items.is_empty() {
        let _ = writeln!(out, "Unresolved   : {}", report.unresolved_items.len());
        for u in &report.unresolved_items {
            let _ = writeln!(out, "  - [{}] {} ({})", u.kind, u.reason, u.xdr_path);
        }
    }

    if let Some(rpc) = &report.rpc_enrichment {
        let _ = writeln!(out, "RPC Enrichment (Read-Only):");
        let _ = writeln!(
            out,
            "  Endpoint   : {}",
            rpc["rpc_url_sanitized"].as_str().unwrap_or("-")
        );
        let ledger = rpc["ledger_sequence"].as_u64().unwrap_or(0);
        let _ = writeln!(out, "  Ledger     : {ledger}");
        if let Some(resolutions) = rpc["cap85_resolutions"].as_array() {
            for r in resolutions {
                let status = r["status"].as_str().unwrap_or("UNKNOWN");
                let owner = r["owner"].as_str().unwrap_or("-");
                let tag = r["tag"].as_str().unwrap_or("-");
                let hash = r["resolved_wasm_hash"].as_str().unwrap_or("none");
                let _ = writeln!(
                    out,
                    "  CAP-85     : status={status} owner={owner} tag={tag} wasm_hash={hash} (mutable external ref; TOCTOU boundary at ledger {ledger})"
                );
            }
        }
        if let Some(wasm_res) = rpc["contract_wasm_resolutions"].as_array() {
            for r in wasm_res {
                let status = r["status"].as_str().unwrap_or("UNKNOWN");
                let cid = r["contract_id"].as_str().unwrap_or("-");
                let hash = r["resolved_wasm_hash"].as_str().unwrap_or("none");
                let _ = writeln!(
                    out,
                    "  Contract   : status={status} contract={cid} wasm_hash={hash} (mutable contract instance; TOCTOU boundary at ledger {ledger})"
                );
            }
        }
        if let Some(acc) = rpc["source_account_context"].as_object() {
            let _ = writeln!(
                out,
                "  Account    : {} (master={}, thresholds={}/{}/{}, signers={})",
                acc.get("account_id").and_then(Value::as_str).unwrap_or("-"),
                acc.get("master_weight")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                acc.get("low_threshold")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                acc.get("med_threshold")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                acc.get("high_threshold")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                acc.get("signer_count").and_then(Value::as_u64).unwrap_or(0),
            );
        }
    }

    let _ = writeln!(
        out,
        "Note         : Soroban authorization trees record authorized intent only and are not complete execution traces."
    );
    out
}

fn render_auth_tree(out: &mut String, node: &AuthInvocationNode, indent: usize) {
    let pad = " ".repeat(indent);
    let _ = writeln!(
        out,
        "{pad}- [depth={}] {} contract={} fn={}",
        node.depth,
        node.function_type,
        node.contract_id.as_deref().unwrap_or("-"),
        node.function_name.as_deref().unwrap_or("-")
    );
    for sub in &node.sub_invocations {
        render_auth_tree(out, sub, indent + 2);
    }
}

struct SarifRuleDef {
    id: &'static str,
    name: &'static str,
    short_description: &'static str,
    default_level: &'static str,
}

const SARIF_RULES: &[SarifRuleDef] = &[
    SarifRuleDef {
        id: "SC-CLASSIC-001",
        name: "ClassicAccountMerge",
        short_description: "AccountMerge operation present",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-002",
        name: "ClassicSetOptionsAuthority",
        short_description: "SetOptions mutates master weight, thresholds, or signers",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-003",
        name: "ClassicSetOptionsFlags",
        short_description: "SetOptions mutates account authorization flags",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-004",
        name: "ClassicChangeTrustLimit",
        short_description: "ChangeTrust uses maximum representable limit or exceeds policy ceiling",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-005",
        name: "ClassicClawback",
        short_description: "Clawback or ClawbackClaimableBalance operation present",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-006",
        name: "ClassicFeeCeiling",
        short_description: "Transaction or FeeBump outer fee exceeds configured stroop ceiling",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-007",
        name: "ClassicTimeBounds",
        short_description: "Missing TimeBounds, open-ended max_time, or excessive validity window",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-001",
        name: "SorobanSubInvocation",
        short_description:
            "Nested Soroban sub-invocation depth exceeded or disallowed sub-contract called",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-002",
        name: "SorobanContractPolicy",
        short_description: "Disallowed Soroban contract ID or function name invoked",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-003",
        name: "SorobanAuthExpiration",
        short_description: "SorobanAuthorizationEntry expiration ledger missing or excessive",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-004",
        name: "SorobanDeployment",
        short_description: "Contract deployment or Wasm upload host function present",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-005",
        name: "SorobanFootprintWrite",
        short_description:
            "Footprint read-write set touches disallowed ledger keys or contract instance/code",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CAP84-001",
        name: "Cap84MuxedContract",
        short_description: "CAP-84 muxed contract address (W...) present",
        default_level: "warning",
    },
    SarifRuleDef {
        id: "SC-CAP85-001",
        name: "Cap85ExternalExecutable",
        short_description: "CAP-85 externally managed executable reference unresolved offline",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-POLICY-001",
        name: "PolicyNetworkPinMismatch",
        short_description: "Declared network_id does not match policy expected_network_id",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-RES-001",
        name: "SorobanResourceFeeLimit",
        short_description: "Soroban resource fee exceeds policy ceiling",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-RES-002",
        name: "SorobanInstructionsLimit",
        short_description: "Soroban CPU instructions exceed policy ceiling",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-RES-003",
        name: "SorobanReadOnlyFootprintLimit",
        short_description: "Soroban read-only footprint key count exceeds policy ceiling",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-RES-004",
        name: "SorobanReadWriteFootprintLimit",
        short_description: "Soroban read-write footprint key count exceeds policy ceiling",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-TTL-001",
        name: "SorobanRestoreFootprint",
        short_description: "Soroban RestoreFootprint operation disallowed by policy",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-TTL-002",
        name: "SorobanExtendFootprintTtl",
        short_description: "Soroban ExtendFootprintTtl operation disallowed by policy",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-TTL-003",
        name: "SorobanExtendFootprintTtlBound",
        short_description: "Soroban ExtendFootprintTtl extend_to exceeds policy maximum ledgers",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-ISSUER-001",
        name: "ClassicIssuerClawback",
        short_description: "Classic Clawback operation disallowed by issuer controls",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-ISSUER-002",
        name: "ClassicIssuerClawbackClaimableBalance",
        short_description:
            "Classic ClawbackClaimableBalance operation disallowed by issuer controls",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-ISSUER-003",
        name: "ClassicIssuerSetTrustLineFlags",
        short_description: "Classic SetTrustLineFlags operation disallowed by issuer controls",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-CLASSIC-ISSUER-004",
        name: "ClassicIssuerAccountFlags",
        short_description: "SetOptions enables AUTH_REVOCABLE or AUTH_CLAWBACK_ENABLED flag",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-WASM-001",
        name: "SorobanContractWasmBlocked",
        short_description: "Invoked contract resolves to a blocked Wasm hash via read-only RPC",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-WASM-002",
        name: "SorobanContractWasmNotAllowed",
        short_description: "Invoked contract Wasm hash is not in allowed_wasm_hashes",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-WASM-003",
        name: "SorobanContractStellarAssetDisallowed",
        short_description: "Invoked Stellar Asset Contract (SAC) is disallowed by policy",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-SOROBAN-WASM-004",
        name: "SorobanContractWasmUnresolved",
        short_description:
            "Invoked contract instance Wasm hash could not be resolved (requires opt-in --rpc-url)",
        default_level: "warning",
    },
];

/// Render a deterministic SARIF 2.1.0 document with a trailing newline.
pub fn render_sarif(report: &Report, input_uri: &str) -> Result<String, ReportError> {
    let artifact_uri = if input_uri == "-" || input_uri.is_empty() {
        "stdin"
    } else {
        input_uri
    };

    let rules: Vec<Value> = SARIF_RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.short_description },
                "defaultConfiguration": { "level": r.default_level }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .filter(|f| matches!(f.status, RuleStatus::Fail | RuleStatus::Indeterminate))
        .map(|f| {
            let level = match f.severity {
                Severity::Block => "error",
                Severity::Warn => "warning",
                Severity::Info => "note",
            };
            json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": { "text": f.message },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": { "uri": artifact_uri }
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": f.xdr_path,
                                "kind": "xdr_path"
                            }
                        ]
                    }
                ],
                "properties": {
                    "status": f.status,
                    "evidence_class": f.evidence_class,
                    "actual_value": f.actual_value,
                    "expected_value": f.expected_value,
                    "unresolved_reason": f.unresolved_reason
                }
            })
        })
        .collect();

    let mut run_obj = json!({
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": report.tool_version,
                "informationUri": TOOL_INFO_URI,
                "rules": rules
            }
        },
        "results": results
    });
    if let Some(rpc) = &report.rpc_enrichment {
        run_obj["properties"] = json!({ "rpcEnrichment": rpc });
    }

    let sarif = json!({
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [run_obj]
    });

    let mut s = serde_json::to_string_pretty(&sarif)?;
    s.push('\n');
    Ok(s)
}

const SARIF_DIFF_RULES: &[SarifRuleDef] = &[
    SarifRuleDef {
        id: "SC-DIFF-001",
        name: "DiffCriticalChange",
        short_description: "Critical structural XDR change detected between baseline and candidate",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-DIFF-002",
        name: "DiffElevatedChange",
        short_description: "Elevated structural XDR change detected between baseline and candidate",
        default_level: "error",
    },
    SarifRuleDef {
        id: "SC-DIFF-003",
        name: "DiffLowChange",
        short_description: "Low-risk structural XDR change detected between baseline and candidate",
        default_level: "warning",
    },
    SarifRuleDef {
        id: "SC-DIFF-004",
        name: "DiffInfoChange",
        short_description: "Informational XDR change detected between baseline and candidate",
        default_level: "note",
    },
];

/// Render a deterministic SARIF 2.1.0 document for an offline structural diff.
pub fn render_diff_sarif(report: &DiffReport, right_uri: &str) -> Result<String, ReportError> {
    let artifact_uri = if right_uri == "-" || right_uri.is_empty() {
        "stdin"
    } else {
        right_uri
    };

    let rules: Vec<Value> = SARIF_DIFF_RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.short_description },
                "defaultConfiguration": { "level": r.default_level }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .changes
        .iter()
        .map(|c| {
            let (rule_id, level, risk_tier) = match c.risk {
                DiffRisk::Critical => ("SC-DIFF-001", "error", "CRITICAL"),
                DiffRisk::Elevated => ("SC-DIFF-002", "error", "ELEVATED"),
                DiffRisk::Low => ("SC-DIFF-003", "warning", "LOW"),
                DiffRisk::Info => ("SC-DIFF-004", "note", "INFO"),
            };
            json!({
                "ruleId": rule_id,
                "level": level,
                "message": { "text": c.reason },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": { "uri": artifact_uri }
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": c.xdr_path,
                                "kind": "xdr_path"
                            }
                        ]
                    }
                ],
                "properties": {
                    "risk_tier": risk_tier,
                    "change_kind": c.change_kind,
                    "diff_summary": report.summary
                }
            })
        })
        .collect();

    let run_obj = json!({
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": report.tool_version,
                "informationUri": TOOL_INFO_URI,
                "rules": rules
            }
        },
        "results": results,
        "properties": {
            "diffSummary": report.summary,
            "leftSha256": report.left.sha256,
            "rightSha256": report.right.sha256
        }
    });

    let sarif = json!({
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [run_obj]
    });

    let mut s = serde_json::to_string_pretty(&sarif)?;
    s.push('\n');
    Ok(s)
}
