use std::io::Write;
use std::process::{Command, Stdio};

use base64::Engine;
use stellar_xdr::{
    Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction, TransactionEnvelope,
    TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

fn sample_b64_envelope() -> String {
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([7u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: VecM::default(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    let bytes = env.to_xdr(Limits::none()).unwrap();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn cli_inspect_offline_stdin_json_and_network_conflict() {
    let bin = env!("CARGO_BIN_EXE_stellar-signcheck");
    let b64 = sample_b64_envelope();

    // 1. Valid offline inspect via stdin -> exit 0, JSON has expected fields
    let mut child = Command::new(bin)
        .args(["inspect", "-", "--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b64.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["report_schema_version"], "1");
    assert_eq!(json["analysis_mode"], "offline");
    assert_eq!(json["verdict"], "INSPECT_ONLY");
    assert_eq!(json["coverage"]["auth_tree_is_not_execution_trace"], true);
    assert!(json["input"]["tx_hash"].is_null());

    // 2. Conflicting network flags -> exit 3
    let mut child = Command::new(bin)
        .args([
            "inspect",
            "-",
            "--network",
            "mainnet",
            "--network-passphrase",
            "Custom Wrong Network",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b64.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn cargo_lock_contains_zero_http_client_crates() {
    let lock_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("Cargo.lock");
    let lock_content = std::fs::read_to_string(&lock_path).unwrap();
    for forbidden in ["name = \"reqwest\"", "name = \"hyper\"", "name = \"ureq\""] {
        assert!(
            !lock_content.contains(forbidden),
            "forbidden networking crate found in Cargo.lock: {forbidden}"
        );
    }
}
