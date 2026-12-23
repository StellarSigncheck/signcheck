use std::fs::File;
use std::io;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use signcheck_xdr::{
    inspect_reader, InputFormat, InspectionReport, NetworkAlias, NetworkContext, PayloadType,
    SigncheckXdrError,
};

#[derive(Debug, Parser)]
#[command(
    name = "stellar-signcheck",
    version,
    about = "Offline-first, read-only pre-signing XDR verifier for Stellar Classic and Soroban (Protocol 30)."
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
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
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
enum OutputFormat {
    Human,
    Json,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::from(0),
        Err(err) => {
            eprintln!("error [{}]: {err}", err.code());
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

fn run(cli: Cli) -> Result<(), SigncheckXdrError> {
    match cli.command {
        Commands::Inspect {
            input,
            input_format,
            payload_type,
            network,
            network_passphrase,
            format,
        } => {
            let net_ctx = NetworkContext::resolve(network.map(Into::into), network_passphrase)?;
            let version = env!("CARGO_PKG_VERSION");

            let report = if input == "-" {
                let stdin = io::stdin();
                inspect_reader(
                    stdin.lock(),
                    input_format.into(),
                    payload_type.into(),
                    &net_ctx,
                    version,
                )?
            } else {
                let file = File::open(&input)?;
                inspect_reader(
                    file,
                    input_format.into(),
                    payload_type.into(),
                    &net_ctx,
                    version,
                )?
            };

            match format {
                OutputFormat::Json => {
                    let json = serde_json::to_string_pretty(&report).map_err(|e| {
                        SigncheckXdrError::InvalidInput {
                            detail: format!("failed to serialize report: {e}"),
                        }
                    })?;
                    println!("{json}");
                }
                OutputFormat::Human => {
                    print_human_report(&report);
                }
            }
            Ok(())
        }
    }
}

fn print_human_report(report: &InspectionReport) {
    println!(
        "StellarSigncheck v{} (offline inspect)",
        report.tool_version
    );
    println!("Payload type : {}", report.input.payload_type);
    if let Some(variant) = &report.input.envelope_variant {
        println!("Envelope     : {variant}");
    }
    println!(
        "Network      : {}",
        report
            .network_context
            .alias
            .as_deref()
            .or(report.network_context.network_id.as_deref())
            .unwrap_or("none (network-independent Level A)")
    );
    if let Some(tx_hash) = &report.input.tx_hash {
        println!("Tx hash      : {tx_hash}");
    } else {
        println!("Tx hash      : not_evaluated");
    }
    println!(
        "Signatures   : {} present (thresholds not verified offline)",
        report.input.signature_count
    );

    if let Some(tx) = &report.observations.transaction {
        println!("Source       : {}", tx.source_account);
        println!("Fee (stroops): {}", tx.fee_stroops);
        if let Some(outer) = tx.outer_fee_stroops {
            println!("Outer fee    : {outer}");
        }
        println!("Operations   : {}", tx.operations.len());
        for op in &tx.operations {
            println!("  [{}] {}", op.index, op.op_type);
        }
    }

    if let Some(auth) = &report.observations.standalone_auth_entry {
        println!(
            "Auth entry   : {} ({})",
            auth.credentials_type, auth.root_invocation.function_type
        );
    }

    if !report.observations.cap84_addresses.is_empty() {
        println!(
            "CAP-84 W...  : {} muxed contract address(es)",
            report.observations.cap84_addresses.len()
        );
    }
    if !report.observations.cap85_executables.is_empty() {
        println!(
            "CAP-85 ext   : {} external executable reference(s) (unresolved offline)",
            report.observations.cap85_executables.len()
        );
    }
    println!("Note         : Soroban authorization trees are not complete execution traces.");
}
