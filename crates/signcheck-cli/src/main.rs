use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use signcheck_policy::{
    evaluate, EvalError, EvalOptions, Finding, Policy, PolicyError, PolicyExplanation, Severity,
    Verdict,
};
use signcheck_report::{
    render_diff_sarif, render_human, render_json, render_sarif, Report, ReportError,
};
use signcheck_rpc::{
    enrich_inspection, RpcClient, RpcConfig, RpcEnrichmentReport, RpcError, DEFAULT_RPC_TIMEOUT_MS,
};
use signcheck_xdr::{
    diff_bytes_with_reports, inspect_bytes, inspect_reader, read_bounded, DiffOptions, DiffReport,
    DiffRisk, InputFormat, NetworkAlias, NetworkContext, PayloadType, SigncheckXdrError,
    MAX_BASE64_INPUT_BYTES, MAX_BINARY_INPUT_BYTES,
};

#[derive(Debug, Parser)]
#[command(
    name = "stellar-signcheck",
    version,
    about = "Offline-first, read-only pre-signing XDR verifier and policy engine for Stellar Classic and Soroban (Protocol 30)."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect an unsigned or partially signed XDR payload offline.
    Inspect {
        /// Path to XDR file, or '-' to read from stdin.
        input: String,

        /// Input encoding format.
        #[arg(long, value_enum, default_value_t = CliInputFormat::Auto)]
        input_format: CliInputFormat,

        /// Expected XDR payload type.
        #[arg(long, value_enum, default_value_t = CliPayloadType::Auto)]
        payload_type: CliPayloadType,

        /// Operator-declared network alias (offline context only).
        #[arg(long, value_enum)]
        network: Option<CliNetwork>,

        /// Operator-declared custom network passphrase (offline context only).
        #[arg(long)]
        network_passphrase: Option<String>,

        /// Output format.
        #[arg(long, value_enum, default_value_t = InspectOutputFormat::Human)]
        format: InspectOutputFormat,

        /// Write output safely to a file (refuses symlinks, atomic rename).
        #[arg(long)]
        out: Option<PathBuf>,

        /// Opt-in read-only Soroban RPC URL (offline by default when omitted).
        #[arg(long)]
        rpc_url: Option<String>,

        /// Timeout in milliseconds for opt-in RPC calls (default 5000, max 30000).
        #[arg(long, default_value_t = DEFAULT_RPC_TIMEOUT_MS)]
        rpc_timeout_ms: u64,

        /// Optional HTTP header for RPC calls ('Name: Value'); falls back to SIGNCHECK_RPC_HEADER.
        #[arg(long)]
        rpc_header: Option<String>,

        /// Allow plain http:// only for loopback RPC URLs (127.0.0.1, ::1, localhost).
        #[arg(long)]
        allow_insecure_http: bool,
    },

    /// Evaluate an XDR payload against a TOML v1 policy file offline.
    Check {
        /// Path to XDR file, or '-' to read from stdin.
        input: String,

        /// Path to TOML v1 policy file.
        #[arg(long)]
        policy: PathBuf,

        /// Input encoding format.
        #[arg(long, value_enum, default_value_t = CliInputFormat::Auto)]
        input_format: CliInputFormat,

        /// Expected XDR payload type.
        #[arg(long, value_enum, default_value_t = CliPayloadType::Auto)]
        payload_type: CliPayloadType,

        /// Operator-declared network alias (offline context only).
        #[arg(long, value_enum)]
        network: Option<CliNetwork>,

        /// Operator-declared custom network passphrase (offline context only).
        #[arg(long)]
        network_passphrase: Option<String>,

        /// Optional operator-supplied reference ledger for relative Soroban auth expiration checks.
        #[arg(long)]
        reference_ledger: Option<u32>,

        /// Promote warn-severity findings to BLOCK (exit code 2).
        #[arg(long)]
        fail_on_warn: bool,

        /// Output format.
        #[arg(long, value_enum, default_value_t = CheckOutputFormat::Human)]
        format: CheckOutputFormat,

        /// Write output safely to a file (refuses symlinks, atomic rename).
        #[arg(long)]
        out: Option<PathBuf>,

        /// Opt-in read-only Soroban RPC URL (offline by default when omitted).
        #[arg(long)]
        rpc_url: Option<String>,

        /// Timeout in milliseconds for opt-in RPC calls (default 5000, max 30000).
        #[arg(long, default_value_t = DEFAULT_RPC_TIMEOUT_MS)]
        rpc_timeout_ms: u64,

        /// Optional HTTP header for RPC calls ('Name: Value'); falls back to SIGNCHECK_RPC_HEADER.
        #[arg(long)]
        rpc_header: Option<String>,

        /// Allow plain http:// only for loopback RPC URLs (127.0.0.1, ::1, localhost).
        #[arg(long)]
        allow_insecure_http: bool,
    },

    /// Compare two unsigned or partially signed XDR payloads offline.
    Diff {
        /// Path to left (baseline) XDR file, or '-' to read from stdin.
        left: String,

        /// Path to right (candidate) XDR file, or '-' to read from stdin.
        right: String,

        /// Input encoding format.
        #[arg(long, value_enum, default_value_t = CliInputFormat::Auto)]
        input_format: CliInputFormat,

        /// Expected XDR payload type.
        #[arg(long, value_enum, default_value_t = CliPayloadType::Auto)]
        payload_type: CliPayloadType,

        /// Operator-declared network alias (offline context only).
        #[arg(long, value_enum)]
        network: Option<CliNetwork>,

        /// Operator-declared custom network passphrase (offline context only).
        #[arg(long)]
        network_passphrase: Option<String>,

        /// Optional TOML v1 policy file to compute policy regression delta.
        #[arg(long)]
        policy: Option<PathBuf>,

        /// Output format.
        #[arg(long, value_enum, default_value_t = CheckOutputFormat::Human)]
        format: CheckOutputFormat,

        /// Write output safely to a file (refuses symlinks, atomic rename).
        #[arg(long)]
        out: Option<PathBuf>,

        /// Ignore transaction sequence number differences.
        #[arg(long)]
        ignore_sequence: bool,

        /// Downgrade equal-or-shorter TimeBounds shifts from ELEVATED to LOW.
        #[arg(long)]
        ignore_time_bounds_shift: bool,

        /// Exit with code 2 if any non-ignored structural change is detected.
        #[arg(long)]
        fail_on_change: bool,

        /// Exit with code 2 on ELEVATED/CRITICAL diff risk or policy regression.
        #[arg(long)]
        fail_on_escalation: bool,
    },

    /// Policy management commands.
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommands {
    /// Validate a TOML v1 policy file strictly.
    Validate {
        /// Path to TOML v1 policy file (positional).
        file: Option<PathBuf>,

        /// Path to TOML v1 policy file (flag alternative).
        #[arg(long)]
        policy: Option<PathBuf>,

        /// Output format.
        #[arg(long, value_enum, default_value_t = InspectOutputFormat::Human)]
        format: InspectOutputFormat,
    },

    /// Explain enabled and disabled rules in a TOML v1 policy file.
    Explain {
        /// Path to TOML v1 policy file (positional).
        file: Option<PathBuf>,

        /// Path to TOML v1 policy file (flag alternative).
        #[arg(long)]
        policy: Option<PathBuf>,

        /// Output format.
        #[arg(long, value_enum, default_value_t = InspectOutputFormat::Human)]
        format: InspectOutputFormat,

        /// Write output safely to a file (refuses symlinks, atomic rename).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliInputFormat {
    Auto,
    Base64,
    Binary,
}

impl From<CliInputFormat> for InputFormat {
    fn from(value: CliInputFormat) -> Self {
        match value {
            CliInputFormat::Auto => InputFormat::Auto,
            CliInputFormat::Base64 => InputFormat::Base64,
            CliInputFormat::Binary => InputFormat::Binary,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPayloadType {
    Auto,
    Envelope,
    AuthEntry,
}

impl From<CliPayloadType> for PayloadType {
    fn from(value: CliPayloadType) -> Self {
        match value {
            CliPayloadType::Auto => PayloadType::Auto,
            CliPayloadType::Envelope => PayloadType::Envelope,
            CliPayloadType::AuthEntry => PayloadType::AuthEntry,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliNetwork {
    Mainnet,
    Testnet,
    Futurenet,
}

impl From<CliNetwork> for NetworkAlias {
    fn from(value: CliNetwork) -> Self {
        match value {
            CliNetwork::Mainnet => NetworkAlias::Mainnet,
            CliNetwork::Testnet => NetworkAlias::Testnet,
            CliNetwork::Futurenet => NetworkAlias::Futurenet,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum InspectOutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CheckOutputFormat {
    Human,
    Json,
    Sarif,
}

enum CliError {
    Xdr(SigncheckXdrError),
    Policy(PolicyError),
    Eval(EvalError),
    Report(ReportError),
    Rpc(RpcError),
    Io(io::Error),
}

impl CliError {
    fn code(&self) -> &'static str {
        match self {
            Self::Xdr(e) => e.code(),
            Self::Policy(e) => e.code(),
            Self::Eval(e) => e.code(),
            Self::Report(_) => "ERR_REPORT_SERIALIZE",
            Self::Rpc(e) => e.code(),
            Self::Io(_) => "ERR_IO",
        }
    }

    fn exit_code(&self) -> u8 {
        match self {
            Self::Xdr(e) => e.exit_code() as u8,
            Self::Policy(e) => e.exit_code() as u8,
            Self::Eval(e) => e.exit_code() as u8,
            Self::Rpc(e) => e.exit_code(),
            Self::Report(_) | Self::Io(_) => 1,
        }
    }

    fn message(&self) -> String {
        match self {
            Self::Xdr(e) => e.to_string(),
            Self::Policy(e) => e.to_string(),
            Self::Eval(e) => e.to_string(),
            Self::Report(e) => e.to_string(),
            Self::Rpc(e) => e.to_string(),
            Self::Io(e) => e.to_string(),
        }
    }
}

impl From<RpcError> for CliError {
    fn from(e: RpcError) -> Self {
        Self::Rpc(e)
    }
}

impl From<SigncheckXdrError> for CliError {
    fn from(e: SigncheckXdrError) -> Self {
        Self::Xdr(e)
    }
}
impl From<PolicyError> for CliError {
    fn from(e: PolicyError) -> Self {
        Self::Policy(e)
    }
}
impl From<EvalError> for CliError {
    fn from(e: EvalError) -> Self {
        Self::Eval(e)
    }
}
impl From<ReportError> for CliError {
    fn from(e: ReportError) -> Self {
        Self::Report(e)
    }
}
impl From<io::Error> for CliError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error [{}]: {}", err.code(), err.message());
            ExitCode::from(err.exit_code())
        }
    }
}

fn run(cli: Cli) -> Result<u8, CliError> {
    let version = env!("CARGO_PKG_VERSION");

    match cli.command {
        Commands::Inspect {
            input,
            input_format,
            payload_type,
            network,
            network_passphrase,
            format,
            out,
            rpc_url,
            rpc_timeout_ms,
            rpc_header,
            allow_insecure_http,
        } => {
            let net_ctx = NetworkContext::resolve(network.map(Into::into), network_passphrase)?;
            let (insp, rpc_enrichment) = inspect_with_optional_rpc(
                &input,
                input_format,
                payload_type,
                &net_ctx,
                version,
                rpc_url.as_deref(),
                rpc_timeout_ms,
                rpc_header.as_deref(),
                allow_insecure_http,
            )?;
            let mut report = Report::from_inspection(insp);
            if let Some(enr) = rpc_enrichment {
                report = report
                    .with_rpc_enrichment(serde_json::to_value(&enr).map_err(ReportError::from)?);
            }
            let rendered = match format {
                InspectOutputFormat::Human => render_human(&report),
                InspectOutputFormat::Json => render_json(&report)?,
            };
            emit_output(&rendered, out.as_deref())?;
            Ok(0)
        }
        Commands::Check {
            input,
            policy: policy_path,
            input_format,
            payload_type,
            network,
            network_passphrase,
            reference_ledger,
            fail_on_warn,
            format,
            out,
            rpc_url,
            rpc_timeout_ms,
            rpc_header,
            allow_insecure_http,
        } => {
            let policy = Policy::from_file(&policy_path)?;
            let net_ctx = NetworkContext::resolve(network.map(Into::into), network_passphrase)?;
            let (insp, rpc_enrichment) = inspect_with_optional_rpc(
                &input,
                input_format,
                payload_type,
                &net_ctx,
                version,
                rpc_url.as_deref(),
                rpc_timeout_ms,
                rpc_header.as_deref(),
                allow_insecure_http,
            )?;
            let effective_ref_ledger =
                reference_ledger.or_else(|| rpc_enrichment.as_ref().map(|e| e.ledger_sequence));
            let cap85_resolutions = rpc_enrichment
                .as_ref()
                .map(|e| e.cap85_resolutions.clone())
                .unwrap_or_default();
            let contract_wasm_resolutions = rpc_enrichment
                .as_ref()
                .map(|e| {
                    e.contract_wasm_resolutions
                        .iter()
                        .map(|r| signcheck_policy::ContractWasmInfo {
                            contract_id: r.contract_id.clone(),
                            status: match r.status {
                                signcheck_rpc::ContractWasmResolutionStatus::ResolvedWasm => {
                                    signcheck_policy::ContractWasmStatus::ResolvedWasm
                                }
                                signcheck_rpc::ContractWasmResolutionStatus::ResolvedStellarAsset => {
                                    signcheck_policy::ContractWasmStatus::ResolvedStellarAsset
                                }
                                signcheck_rpc::ContractWasmResolutionStatus::NotFound => {
                                    signcheck_policy::ContractWasmStatus::NotFound
                                }
                                signcheck_rpc::ContractWasmResolutionStatus::Unresolved => {
                                    signcheck_policy::ContractWasmStatus::Unresolved
                                }
                            },
                            resolved_wasm_hash: r.resolved_wasm_hash.clone(),
                            resolved_at_ledger: r.resolved_at_ledger,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let eval = evaluate(
                &policy,
                &insp,
                EvalOptions {
                    fail_on_warn,
                    reference_ledger: effective_ref_ledger,
                    cap85_resolutions,
                    contract_wasm_resolutions,
                },
            )?;
            let exit_code = match eval.verdict {
                Verdict::Pass => 0,
                Verdict::Block => 2,
            };
            let mut report = Report::from_check(insp, eval);
            if let Some(enr) = rpc_enrichment {
                report = report
                    .with_rpc_enrichment(serde_json::to_value(&enr).map_err(ReportError::from)?);
            }
            let rendered = match format {
                CheckOutputFormat::Human => render_human(&report),
                CheckOutputFormat::Json => render_json(&report)?,
                CheckOutputFormat::Sarif => render_sarif(&report, &input)?,
            };
            emit_output(&rendered, out.as_deref())?;
            Ok(exit_code)
        }
        Commands::Diff {
            left,
            right,
            input_format,
            payload_type,
            network,
            network_passphrase,
            policy: policy_path,
            format,
            out,
            ignore_sequence,
            ignore_time_bounds_shift,
            fail_on_change,
            fail_on_escalation,
        } => {
            if left == "-" && right == "-" {
                return Err(CliError::Xdr(SigncheckXdrError::InvalidInput {
                    detail: "left and right inputs cannot both be stdin ('-')".to_string(),
                }));
            }
            let net_ctx = NetworkContext::resolve(network.map(Into::into), network_passphrase)?;
            let left_raw = read_raw_input(&left, input_format)?;
            let right_raw = read_raw_input(&right, input_format)?;
            let (mut diff_report, left_insp, right_insp) = diff_bytes_with_reports(
                &left_raw,
                &right_raw,
                input_format.into(),
                payload_type.into(),
                &net_ctx,
                &DiffOptions {
                    ignore_sequence,
                    ignore_time_bounds_shift,
                },
                version,
            )?;

            let mut policy_regressed = false;
            let mut added_warn_or_block = false;
            if let Some(p_path) = policy_path.as_deref() {
                let policy = Policy::from_file(p_path)?;
                let left_eval = evaluate(&policy, &left_insp, EvalOptions::default())?;
                let right_eval = evaluate(&policy, &right_insp, EvalOptions::default())?;

                policy_regressed =
                    left_eval.verdict == Verdict::Pass && right_eval.verdict == Verdict::Block;

                let key_of = |f: &Finding| {
                    (
                        f.rule_id.clone(),
                        f.xdr_path.clone(),
                        format!("{:?}", f.severity),
                        format!("{:?}", f.status),
                    )
                };
                let left_keys: BTreeSet<_> = left_eval.findings.iter().map(key_of).collect();
                let right_keys: BTreeSet<_> = right_eval.findings.iter().map(key_of).collect();

                let added_findings: Vec<&Finding> = right_eval
                    .findings
                    .iter()
                    .filter(|f| !left_keys.contains(&key_of(f)))
                    .collect();
                let resolved_findings: Vec<&Finding> = left_eval
                    .findings
                    .iter()
                    .filter(|f| !right_keys.contains(&key_of(f)))
                    .collect();

                added_warn_or_block = added_findings
                    .iter()
                    .any(|f| matches!(f.severity, Severity::Warn | Severity::Block));

                let policy_name = p_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("policy.toml")
                    .to_string();

                diff_report.policy_delta = Some(json!({
                    "policy_name": policy_name,
                    "policy_sha256": policy.policy_sha256,
                    "left_verdict": left_eval.verdict,
                    "right_verdict": right_eval.verdict,
                    "verdict_regressed": policy_regressed,
                    "added_findings": added_findings,
                    "resolved_findings": resolved_findings,
                }));
            }

            let rendered = match format {
                CheckOutputFormat::Human => render_diff_human(&diff_report),
                CheckOutputFormat::Json => {
                    let mut s =
                        serde_json::to_string_pretty(&diff_report).map_err(ReportError::from)?;
                    s.push('\n');
                    s
                }
                CheckOutputFormat::Sarif => render_diff_sarif(&diff_report, &right)?,
            };
            emit_output(&rendered, out.as_deref())?;

            let has_escalation = matches!(
                diff_report.summary.highest_risk,
                Some(DiffRisk::Elevated | DiffRisk::Critical)
            ) || policy_regressed
                || added_warn_or_block;

            let triggered = (fail_on_change && !diff_report.summary.identical)
                || (fail_on_escalation && has_escalation);

            Ok(if triggered { 2 } else { 0 })
        }
        Commands::Policy { command } => match command {
            PolicyCommands::Validate {
                file,
                policy,
                format,
            } => {
                let path = resolve_policy_arg(file, policy)?;
                let loaded = Policy::from_file(&path)?;
                let rule_count = count_configured_rules(&loaded);
                match format {
                    InspectOutputFormat::Json => {
                        let obj = json!({
                            "valid": true,
                            "schema_version": loaded.schema_version,
                            "policy_sha256": loaded.policy_sha256,
                            "expected_network": loaded.expected_network_alias.map(|a| a.as_str()),
                            "expected_network_id": loaded.expected_network_id,
                            "configured_rule_count": rule_count,
                        });
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&obj).map_err(ReportError::from)?
                        );
                    }
                    InspectOutputFormat::Human => {
                        println!("Policy valid : true");
                        println!("Schema       : {}", loaded.schema_version);
                        println!("SHA-256      : {}", loaded.policy_sha256);
                        println!(
                            "Network pin  : {}",
                            loaded.expected_network_id.as_deref().unwrap_or("none")
                        );
                        println!("Rules        : {rule_count} configured");
                    }
                }
                Ok(0)
            }
            PolicyCommands::Explain {
                file,
                policy,
                format,
                out,
            } => {
                let path = resolve_policy_arg(file, policy)?;
                let loaded = Policy::from_file(&path)?;
                let explanation = loaded.explain();
                let rendered = match format {
                    InspectOutputFormat::Json => {
                        let mut s = serde_json::to_string_pretty(&explanation)
                            .map_err(ReportError::from)?;
                        s.push('\n');
                        s
                    }
                    InspectOutputFormat::Human => render_policy_explain_human(&explanation),
                };
                emit_output(&rendered, out.as_deref())?;
                Ok(0)
            }
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_with_optional_rpc(
    input: &str,
    input_format: CliInputFormat,
    payload_type: CliPayloadType,
    net_ctx: &NetworkContext,
    version: &str,
    rpc_url: Option<&str>,
    rpc_timeout_ms: u64,
    rpc_header: Option<&str>,
    allow_insecure_http: bool,
) -> Result<(signcheck_xdr::InspectionReport, Option<RpcEnrichmentReport>), CliError> {
    let Some(url) = rpc_url else {
        let insp = read_and_inspect(input, input_format, payload_type, net_ctx, version)?;
        return Ok((insp, None));
    };

    let raw = read_raw_input(input, input_format)?;
    let mut insp = inspect_bytes(
        &raw,
        input_format.into(),
        payload_type.into(),
        net_ctx,
        version,
    )?;

    let mut headers = Vec::new();
    let env_header = std::env::var("SIGNCHECK_RPC_HEADER").ok();
    if let Some(raw_hdr) = rpc_header.or(env_header.as_deref()) {
        if !raw_hdr.trim().is_empty() {
            headers.push(RpcConfig::parse_header(raw_hdr)?);
        }
    }

    let client = RpcClient::new(RpcConfig {
        url: url.to_string(),
        timeout_ms: rpc_timeout_ms,
        headers,
        allow_insecure_http,
    })?;

    let enrichment = enrich_inspection(&client, &insp, net_ctx)?;
    if !net_ctx.is_network_aware() && !enrichment.passphrase.is_empty() {
        let rpc_net = NetworkContext::resolve(None, Some(enrichment.passphrase.clone()))?;
        insp = inspect_bytes(
            &raw,
            input_format.into(),
            payload_type.into(),
            &rpc_net,
            version,
        )?;
        insp.network_context.source = "rpc";
    }
    insp.coverage.rpc_enriched = true;
    insp.analysis_mode = "rpc_enriched";

    Ok((insp, Some(enrichment)))
}

fn read_raw_input(input: &str, input_format: CliInputFormat) -> Result<Vec<u8>, SigncheckXdrError> {
    let max_bytes = match InputFormat::from(input_format) {
        InputFormat::Binary => MAX_BINARY_INPUT_BYTES,
        InputFormat::Base64 | InputFormat::Auto => MAX_BASE64_INPUT_BYTES,
    };
    if input == "-" {
        let stdin = io::stdin();
        read_bounded(stdin.lock(), max_bytes)
    } else {
        let file = File::open(input)?;
        read_bounded(file, max_bytes)
    }
}

fn read_and_inspect(
    input: &str,
    input_format: CliInputFormat,
    payload_type: CliPayloadType,
    net_ctx: &NetworkContext,
    version: &str,
) -> Result<signcheck_xdr::InspectionReport, SigncheckXdrError> {
    if input == "-" {
        let stdin = io::stdin();
        inspect_reader(
            stdin.lock(),
            input_format.into(),
            payload_type.into(),
            net_ctx,
            version,
        )
    } else {
        let file = File::open(input)?;
        inspect_reader(
            file,
            input_format.into(),
            payload_type.into(),
            net_ctx,
            version,
        )
    }
}

fn emit_output(content: &str, out: Option<&Path>) -> Result<(), io::Error> {
    match out {
        None => {
            print!("{content}");
            Ok(())
        }
        Some(path) => write_file_safely(path, content.as_bytes()),
    }
}

/// Refuse symlinks and atomically write via a temporary file in the same parent directory.
fn write_file_safely(target: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to overwrite symlink: {}", target.display()),
            ));
        }
    }

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("parent directory does not exist: {}", parent.display()),
        ));
    }

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let pid = std::process::id();
    let mut tmp_path = None;
    let mut tmp_file = None;

    for attempt in 0u32..100 {
        let candidate = parent.join(format!(".{file_name}.signcheck.{pid}.{attempt}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    let (tmp_path, mut tmp_file) = match (tmp_path, tmp_file) {
        (Some(p), Some(f)) => (p, f),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to allocate temporary output file",
            ))
        }
    };

    let write_res = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    Ok(())
}

fn render_diff_human(report: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str("StellarSigncheck Offline Diff\n");
    out.push_str(&format!("Left SHA-256  : {}\n", report.left.sha256));
    out.push_str(&format!("Right SHA-256 : {}\n", report.right.sha256));
    out.push_str(&format!("Identical     : {}\n", report.summary.identical));
    out.push_str(&format!(
        "Highest Risk  : {}\n",
        report
            .summary
            .highest_risk
            .map(|r| format!("{r:?}").to_uppercase())
            .unwrap_or_else(|| "NONE".to_string())
    ));
    out.push_str(&format!(
        "Counts        : critical={}, elevated={}, low={}, info={}\n",
        report.summary.counts.critical,
        report.summary.counts.elevated,
        report.summary.counts.low,
        report.summary.counts.info
    ));

    if !report.changes.is_empty() {
        out.push_str("\nChanges:\n");
        out.push_str("Risk | Kind | XDR Path | Reason\n");
        for c in &report.changes {
            out.push_str(&format!(
                "{} | {:?} | {} | {}\n",
                format!("{:?}", c.risk).to_uppercase(),
                c.change_kind,
                c.xdr_path,
                c.reason
            ));
        }
    }

    if let Some(pd) = &report.policy_delta {
        out.push_str("\nPolicy Delta:\n");
        out.push_str(&format!(
            "Policy        : {} ({})\n",
            pd["policy_name"].as_str().unwrap_or("unknown"),
            pd["policy_sha256"].as_str().unwrap_or("")
        ));
        out.push_str(&format!(
            "Verdict       : {} -> {} (regressed={})\n",
            pd["left_verdict"].as_str().unwrap_or("UNKNOWN"),
            pd["right_verdict"].as_str().unwrap_or("UNKNOWN"),
            pd["verdict_regressed"].as_bool().unwrap_or(false)
        ));
        out.push_str(&format!(
            "Findings      : added={}, resolved={}\n",
            pd["added_findings"].as_array().map_or(0, Vec::len),
            pd["resolved_findings"].as_array().map_or(0, Vec::len)
        ));
    }

    out
}

fn resolve_policy_arg(file: Option<PathBuf>, policy: Option<PathBuf>) -> Result<PathBuf, CliError> {
    match (file, policy) {
        (Some(p), None) | (None, Some(p)) => Ok(p),
        (Some(_), Some(_)) => Err(CliError::Policy(PolicyError::InvalidValue {
            field: "policy".to_string(),
            detail: "supply either positional <file> or --policy <path>, not both".to_string(),
        })),
        (None, None) => Err(CliError::Policy(PolicyError::InvalidValue {
            field: "policy".to_string(),
            detail: "missing policy file path (provide <file> or --policy <path>)".to_string(),
        })),
    }
}

fn render_policy_explain_human(exp: &PolicyExplanation) -> String {
    let mut out = String::new();
    out.push_str("StellarSigncheck Policy Explanation\n");
    out.push_str(&format!(
        "Name         : {}\n",
        exp.name.as_deref().unwrap_or("unnamed")
    ));
    out.push_str(&format!("Schema       : {}\n", exp.schema_version));
    out.push_str(&format!("SHA-256      : {}\n", exp.policy_sha256));
    out.push_str(&format!(
        "Network pin  : {}\n",
        exp.expected_network_id.as_deref().unwrap_or("none")
    ));
    out.push_str(&format!(
        "Enabled      : {} rules\n",
        exp.enabled_rules.len()
    ));
    for rule in &exp.enabled_rules {
        out.push_str(&format!(
            "  - {} [{:?}] {}\n",
            rule.rule_key, rule.severity, rule.summary
        ));
    }
    out.push_str(&format!(
        "Disabled     : {} rules\n",
        exp.disabled_rules.len()
    ));
    if !exp.disabled_rules.is_empty() {
        out.push_str(&format!("  {}\n", exp.disabled_rules.join(", ")));
    }
    out
}

fn count_configured_rules(policy: &Policy) -> usize {
    let r = &policy.rules;
    let mut n = usize::from(policy.expected_network_id.is_some());
    n += usize::from(r.classic_account_merge.is_some());
    n += usize::from(r.classic_set_options_signers.is_some());
    n += usize::from(r.classic_set_options_flags.is_some());
    n += usize::from(r.classic_change_trust.is_some());
    n += usize::from(r.classic_clawback.is_some());
    n += usize::from(r.classic_max_fee.is_some());
    n += usize::from(r.classic_time_bounds.is_some());
    n += usize::from(r.soroban_sub_invocations.is_some());
    n += usize::from(r.soroban_contracts.is_some());
    n += usize::from(r.soroban_auth_expiration.is_some());
    n += usize::from(r.soroban_deployments.is_some());
    n += usize::from(r.soroban_footprint_writes.is_some());
    n += usize::from(r.cap84_muxed_contracts.is_some());
    n += usize::from(r.cap85_external_executables.is_some());
    n += usize::from(r.soroban_resources.is_some());
    n += usize::from(r.soroban_state_lifecycle.is_some());
    n += usize::from(r.classic_issuer_controls.is_some());
    n += usize::from(r.soroban_contract_wasm.is_some());
    n
}
