pub mod diff;
pub mod error;
pub mod ingest;
pub mod ir;
pub mod network;

use std::io::Read;

pub use diff::{
    diff_bytes, diff_bytes_with_reports, diff_reports, ChangeKind, DiffChange, DiffCounts,
    DiffOptions, DiffReport, DiffRisk, DiffSummary, PayloadDigest, DIFF_SCHEMA_VERSION,
};

pub use error::SigncheckXdrError;
pub use ingest::{
    decode_payload, ingest_raw_bytes, read_bounded, DecodedPayload, InputFormat, PayloadType,
    MAX_BASE64_INPUT_BYTES, MAX_BINARY_INPUT_BYTES, MAX_XDR_DEPTH,
};
pub use ir::{
    build_inspection_report, AuthEntrySummary, AuthInvocationNode, Cap84AddressRef,
    Cap85ExecutableRef, CoverageSummary, EvidenceClass, EvidenceSource, FootprintSummary,
    InputSummary, InspectionReport, Observations, OperationDetail, OperationSummary,
    SignaturePresence, SorobanSummary, TxSummary, UnresolvedItem, MAX_AUTH_DEPTH, MAX_SCVAL_NODES,
    REPORT_SCHEMA_VERSION,
};
pub use network::{
    derive_network_id, NetworkAlias, NetworkContext, NetworkContextReport, FUTURENET_PASSPHRASE,
    MAINNET_PASSPHRASE, TESTNET_PASSPHRASE,
};

/// Inspect raw input bytes (base64 or binary) and produce a canonical offline `InspectionReport`.
pub fn inspect_bytes(
    raw: &[u8],
    format: InputFormat,
    payload_type: PayloadType,
    network: &NetworkContext,
    tool_version: &str,
) -> Result<InspectionReport, SigncheckXdrError> {
    let xdr_bytes = ingest_raw_bytes(raw, format)?;
    let decoded = decode_payload(&xdr_bytes, payload_type)?;
    build_inspection_report(&decoded, &xdr_bytes, network, tool_version)
}

/// Inspect a `Read` stream with strict pre-allocation size limits.
pub fn inspect_reader<R: Read>(
    reader: R,
    format: InputFormat,
    payload_type: PayloadType,
    network: &NetworkContext,
    tool_version: &str,
) -> Result<InspectionReport, SigncheckXdrError> {
    let max_bytes = match format {
        InputFormat::Binary => MAX_BINARY_INPUT_BYTES,
        InputFormat::Base64 | InputFormat::Auto => MAX_BASE64_INPUT_BYTES,
    };
    let raw = read_bounded(reader, max_bytes)?;
    inspect_bytes(&raw, format, payload_type, network, tool_version)
}
