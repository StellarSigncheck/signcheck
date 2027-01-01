use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use base64::Engine;
use stellar_xdr::{
    Limits, Memo, MuxedAccount, Operation, OperationBody, Preconditions, SequenceNumber,
    Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM,
    WriteXdr,
};

fn tx_b64(ops: Vec<Operation>) -> String {
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: ops.try_into().unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    base64::engine::general_purpose::STANDARD.encode(env.to_xdr(Limits::none()).unwrap())
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "signcheck_cli_test_{}_{}",
        std::process::id(),
        name
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn cli_check_pass_block_warn_and_network_pin_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_stellar-signcheck");
    let dir = temp_dir("exit_codes");

    let policy_path = dir.join("policy.toml");
    fs::write(
        &policy_path,
        r#"
schema_version = "1"
expected_network = "testnet"
[rules.classic_account_merge]
severity = "block"
[rules.classic_time_bounds]
severity = "warn"
require_time_bounds = true
"#,
    )
    .unwrap();

    let clean_xdr = dir.join("clean.xdr.b64");
    fs::write(&clean_xdr, tx_b64(vec![])).unwrap();

    let bad_xdr = dir.join("bad.xdr.b64");
    fs::write(
        &bad_xdr,
        tx_b64(vec![Operation {
            source_account: None,
            body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256([2u8; 32]))),
        }]),
    )
    .unwrap();

    // 1. Missing --network on network-pinned policy -> exit 3
    let out = Command::new(bin)
        .args([
            "check",
            clean_xdr.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));

    // 2. Mismatched --network (mainnet vs testnet) -> exit 2 (SC-POLICY-001)
    let out = Command::new(bin)
        .args([
            "check",
            clean_xdr.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--network",
            "mainnet",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["verdict"], "BLOCK");

    // 3. Matching --network on clean tx (warn only, no --fail-on-warn) -> exit 0
    for fmt in ["human", "json", "sarif"] {
        let out = Command::new(bin)
            .args([
                "check",
                clean_xdr.to_str().unwrap(),
                "--policy",
                policy_path.to_str().unwrap(),
                "--network",
                "testnet",
                "--format",
                fmt,
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "format={fmt}");
    }

    // 4. --fail-on-warn promotes warn -> exit 2
    let out = Command::new(bin)
        .args([
            "check",
            clean_xdr.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--network",
            "testnet",
            "--fail-on-warn",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // 5. Blocked tx (AccountMerge) -> exit 2 across human, json, sarif
    for fmt in ["human", "json", "sarif"] {
        let out = Command::new(bin)
            .args([
                "check",
                bad_xdr.to_str().unwrap(),
                "--policy",
                policy_path.to_str().unwrap(),
                "--network",
                "testnet",
                "--format",
                fmt,
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "format={fmt}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_stdin_sarif_out_and_symlink_refusal_and_policy_validate() {
    let bin = env!("CARGO_BIN_EXE_stellar-signcheck");
    let dir = temp_dir("sarif_symlink");

    let policy_path = dir.join("policy.toml");
    fs::write(
        &policy_path,
        r#"
schema_version = "1"
[rules.classic_account_merge]
severity = "block"
"#,
    )
    .unwrap();

    // 1. policy validate valid -> exit 0
    let out = Command::new(bin)
        .args([
            "policy",
            "validate",
            policy_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let pv: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pv["valid"], true);
    assert_eq!(pv["schema_version"], "1");

    // 2. policy validate invalid (unknown key) -> exit 3
    let bad_policy = dir.join("bad_policy.toml");
    fs::write(&bad_policy, "schema_version = \"1\"\nunknown_field = 123\n").unwrap();
    let out = Command::new(bin)
        .args(["policy", "validate", bad_policy.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));

    // 3. Stdin (-) + --format sarif + --out <file>
    let sarif_out = dir.join("out.sarif");
    let bad_b64 = tx_b64(vec![Operation {
        source_account: None,
        body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256([2u8; 32]))),
    }]);
    let mut child = Command::new(bin)
        .args([
            "check",
            "-",
            "--policy",
            policy_path.to_str().unwrap(),
            "--format",
            "sarif",
            "--out",
            sarif_out.to_str().unwrap(),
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
        .write_all(bad_b64.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let sarif: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_out).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
            ["uri"],
        "stdin"
    );

    // 4. Symlink refusal on --out -> exit 1, sentinel untouched
    #[cfg(unix)]
    {
        let sentinel = dir.join("sentinel.txt");
        fs::write(&sentinel, "DO_NOT_OVERWRITE").unwrap();
        let link = dir.join("link.sarif");
        std::os::unix::fs::symlink(&sentinel, &link).unwrap();

        let mut child = Command::new(bin)
            .args([
                "inspect",
                "-",
                "--format",
                "json",
                "--out",
                link.to_str().unwrap(),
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
            .write_all(bad_b64.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "DO_NOT_OVERWRITE");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_policy_validate_and_explain_work_and_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_stellar-signcheck");
    let dir = std::env::temp_dir().join(format!("signcheck-m9b1-u1-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);

    let valid_pol = dir.join("valid.toml");
    fs::write(
        &valid_pol,
        r#"schema_version = "1"
name = "unit1-test"
expected_network = "testnet"

[rules.classic_account_merge]
severity = "block"

[rules.cap85_external_executables]
severity = "block"
on_indeterminate = "block"
on_resolved = "allow"
allowed_wasm_hashes = ["1111111111111111111111111111111111111111111111111111111111111111"]
blocked_wasm_hashes = ["2222222222222222222222222222222222222222222222222222222222222222"]
"#,
    )
    .unwrap();

    let v_json = Command::new(bin)
        .args([
            "policy",
            "validate",
            "--policy",
            valid_pol.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(v_json.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&v_json.stdout).unwrap();
    assert_eq!(parsed["valid"], true);

    let e1 = Command::new(bin)
        .args([
            "policy",
            "explain",
            "--policy",
            valid_pol.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let e2 = Command::new(bin)
        .args([
            "policy",
            "explain",
            "--policy",
            valid_pol.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(e1.status.code(), Some(0));
    assert_eq!(e1.stdout, e2.stdout);
    let exp: serde_json::Value = serde_json::from_slice(&e1.stdout).unwrap();
    assert_eq!(exp["name"], "unit1-test");
    assert_eq!(exp["enabled_rules"].as_array().unwrap().len(), 3);

    let exp_out = dir.join("explain.txt");
    let e_human = Command::new(bin)
        .args([
            "policy",
            "explain",
            "--policy",
            valid_pol.to_str().unwrap(),
            "--format",
            "human",
            "--out",
            exp_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(e_human.status.code(), Some(0));
    assert!(fs::read_to_string(&exp_out)
        .unwrap()
        .contains("StellarSigncheck Policy Explanation"));

    let conflict_pol = dir.join("conflict.toml");
    fs::write(
        &conflict_pol,
        r#"schema_version = "1"
[rules.soroban_contracts]
severity = "block"
denylist = ["CAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDB3V"]
[[rules.soroban_contracts.allowlist]]
contract_id = "CAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDB3V"
"#,
    )
    .unwrap();
    let c_out = Command::new(bin)
        .args([
            "policy",
            "validate",
            "--policy",
            conflict_pol.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(c_out.status.code(), Some(3));

    let upper_pol = dir.join("upper.toml");
    fs::write(
        &upper_pol,
        r#"schema_version = "1"
[rules.cap85_external_executables]
severity = "block"
allowed_wasm_hashes = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
"#,
    )
    .unwrap();
    let u_out = Command::new(bin)
        .args([
            "policy",
            "validate",
            "--policy",
            upper_pol.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(u_out.status.code(), Some(3));

    let _ = fs::remove_dir_all(&dir);
}
