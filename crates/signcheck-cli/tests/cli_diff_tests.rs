use std::fs;
use std::path::PathBuf;
use std::process::Command;

use base64::Engine;
use stellar_xdr::{
    ContractId, Hash, InvokeContractArgs, Limits, Memo, MuxedAccount, Operation, OperationBody,
    Preconditions, ScAddress, ScSymbol, ScVal, SequenceNumber, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, TimeBounds,
    TimePoint, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256,
    VecM, WriteXdr,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_stellar-signcheck")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("signcheck-diff-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn tx_b64(seq: i64, ops: Vec<Operation>) -> String {
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
            fee: 1000,
            seq_num: SequenceNumber(seq),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1000),
                max_time: TimePoint(2000),
            }),
            memo: Memo::None,
            operations: ops.try_into().unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    base64::engine::general_purpose::STANDARD.encode(env.to_xdr(Limits::none()).unwrap())
}

#[test]
fn cli_diff_identical_escalation_ignore_sequence_and_determinism() {
    let dir = temp_dir("core");
    let clean = dir.join("clean.xdr.b64");
    let seq_bump = dir.join("seq.xdr.b64");
    let merge = dir.join("merge.xdr.b64");

    fs::write(&clean, tx_b64(10, vec![])).unwrap();
    fs::write(&seq_bump, tx_b64(11, vec![])).unwrap();
    fs::write(
        &merge,
        tx_b64(
            10,
            vec![Operation {
                source_account: None,
                body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256([2u8; 32]))),
            }],
        ),
    )
    .unwrap();

    // 1. Clean identical pair -> exit 0, identical=true
    let out1 = Command::new(bin())
        .args([
            "diff",
            clean.to_str().unwrap(),
            clean.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(0));
    let v1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(v1["summary"]["identical"], true);

    // 2. Escalating pair -> exit 0 by default, exit 2 with --fail-on-escalation and --fail-on-change
    let out_default = Command::new(bin())
        .args([
            "diff",
            clean.to_str().unwrap(),
            merge.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_default.status.code(), Some(0));

    let out_esc = Command::new(bin())
        .args([
            "diff",
            clean.to_str().unwrap(),
            merge.to_str().unwrap(),
            "--fail-on-escalation",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_esc.status.code(), Some(2));
    assert_eq!(out_default.stdout, out_esc.stdout);

    let out_chg = Command::new(bin())
        .args([
            "diff",
            clean.to_str().unwrap(),
            merge.to_str().unwrap(),
            "--fail-on-change",
        ])
        .output()
        .unwrap();
    assert_eq!(out_chg.status.code(), Some(2));

    // 3. Sequence-only pair with --ignore-sequence --fail-on-change -> exit 0
    let out_seq = Command::new(bin())
        .args([
            "diff",
            clean.to_str().unwrap(),
            seq_bump.to_str().unwrap(),
            "--ignore-sequence",
            "--fail-on-change",
        ])
        .output()
        .unwrap();
    assert_eq!(out_seq.status.code(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_diff_policy_regression_mismatch_and_symlink_refusal() {
    let dir = temp_dir("policy");
    let clean = dir.join("clean.xdr.b64");
    let merge = dir.join("merge.xdr.b64");
    let auth = dir.join("auth.xdr.b64");
    let policy = dir.join("policy.toml");

    fs::write(&clean, tx_b64(10, vec![])).unwrap();
    fs::write(
        &merge,
        tx_b64(
            10,
            vec![Operation {
                source_account: None,
                body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256([2u8; 32]))),
            }],
        ),
    )
    .unwrap();

    let auth_entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
                function_name: ScSymbol::try_from("transfer".as_bytes().to_vec()).unwrap(),
                args: vec![ScVal::Bool(true)].try_into().unwrap(),
            }),
            sub_invocations: VecM::default(),
        },
    };
    fs::write(
        &auth,
        base64::engine::general_purpose::STANDARD
            .encode(auth_entry.to_xdr(Limits::none()).unwrap()),
    )
    .unwrap();

    fs::write(
        &policy,
        r#"
schema_version = "1"
expected_network = "testnet"

[rules.classic_account_merge]
enabled = true
severity = "block"
"#,
    )
    .unwrap();

    // Policy regression PASS -> BLOCK with --fail-on-escalation -> exit 2
    let out_pol = Command::new(bin())
        .args([
            "diff",
            clean.to_str().unwrap(),
            merge.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--network",
            "testnet",
            "--fail-on-escalation",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_pol.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&out_pol.stdout).unwrap();
    assert_eq!(v["policy_delta"]["left_verdict"], "PASS");
    assert_eq!(v["policy_delta"]["right_verdict"], "BLOCK");
    assert_eq!(v["policy_delta"]["verdict_regressed"], true);
    assert!(!v["policy_delta"]["added_findings"]
        .as_array()
        .unwrap()
        .is_empty());

    // Mismatched payload classes -> exit 3
    let out_mismatch = Command::new(bin())
        .args(["diff", clean.to_str().unwrap(), auth.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out_mismatch.status.code(), Some(3));

    // Symlink target on --out -> exit 1 and sentinel untouched
    #[cfg(unix)]
    {
        let sentinel = dir.join("sentinel.txt");
        let link = dir.join("out_link.json");
        fs::write(&sentinel, "DO_NOT_OVERWRITE").unwrap();
        std::os::unix::fs::symlink(&sentinel, &link).unwrap();

        let out_sym = Command::new(bin())
            .args([
                "diff",
                clean.to_str().unwrap(),
                clean.to_str().unwrap(),
                "--out",
                link.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(out_sym.status.code(), Some(1));
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "DO_NOT_OVERWRITE");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_diff_soroban_arg_mutation_exits_2_and_missing_network_pin_exits_3() {
    let dir = temp_dir("soroban_args");
    let left = dir.join("left.xdr.b64");
    let right = dir.join("right.xdr.b64");
    let policy = dir.join("pinned.toml");

    let make_invoke = |amt: u64| {
        tx_b64(
            10,
            vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(stellar_xdr::InvokeHostFunctionOp {
                    host_function: stellar_xdr::HostFunction::InvokeContract(InvokeContractArgs {
                        contract_address: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
                        function_name: ScSymbol::try_from("transfer".as_bytes().to_vec()).unwrap(),
                        args: vec![ScVal::U64(amt)].try_into().unwrap(),
                    }),
                    auth: VecM::default(),
                }),
            }],
        )
    };
    fs::write(&left, make_invoke(100)).unwrap();
    fs::write(&right, make_invoke(999_999)).unwrap();
    fs::write(
        &policy,
        r#"
schema_version = "1"
expected_network = "testnet"

[rules.classic_account_merge]
enabled = true
severity = "block"
"#,
    )
    .unwrap();

    // Soroban InvokeContract argument mutation MUST exit 2 under --fail-on-escalation
    let out_esc = Command::new(bin())
        .args([
            "diff",
            left.to_str().unwrap(),
            right.to_str().unwrap(),
            "--fail-on-escalation",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_esc.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&out_esc.stdout).unwrap();
    assert_eq!(v["summary"]["identical"], false);
    assert_eq!(v["summary"]["highest_risk"], "CRITICAL");

    // Network-pinned policy with omitted --network MUST fail closed with exit 3
    let out_pin = Command::new(bin())
        .args([
            "diff",
            left.to_str().unwrap(),
            right.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_pin.status.code(), Some(3));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_diff_sarif_identical_escalation_and_determinism() {
    let bin = env!("CARGO_BIN_EXE_stellar-signcheck");
    let dir = std::env::temp_dir().join(format!("signcheck-diff-sarif-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);

    let f_left = dir.join("left.xdr.b64");
    let f_same = dir.join("same.xdr.b64");
    let f_merge = dir.join("merge.xdr.b64");
    fs::write(&f_left, tx_b64(10, vec![])).unwrap();
    fs::write(&f_same, tx_b64(11, vec![])).unwrap();
    fs::write(
        &f_merge,
        tx_b64(
            10,
            vec![Operation {
                source_account: None,
                body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256([9u8; 32]))),
            }],
        ),
    )
    .unwrap();

    let out_id = Command::new(bin)
        .args([
            "diff",
            f_left.to_str().unwrap(),
            f_same.to_str().unwrap(),
            "--ignore-sequence",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(out_id.status.code(), Some(0));
    let sarif_id: serde_json::Value = serde_json::from_slice(&out_id.stdout).unwrap();
    assert_eq!(sarif_id["version"], "2.1.0");
    assert_eq!(sarif_id["runs"][0]["results"].as_array().unwrap().len(), 0);

    let out_esc1 = Command::new(bin)
        .args([
            "diff",
            f_left.to_str().unwrap(),
            f_merge.to_str().unwrap(),
            "--fail-on-escalation",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    let out_esc2 = Command::new(bin)
        .args([
            "diff",
            f_left.to_str().unwrap(),
            f_merge.to_str().unwrap(),
            "--fail-on-escalation",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(out_esc1.status.code(), Some(2));
    assert_eq!(out_esc1.stdout, out_esc2.stdout);
    let sarif_esc: serde_json::Value = serde_json::from_slice(&out_esc1.stdout).unwrap();
    assert_eq!(sarif_esc["version"], "2.1.0");
    let results = sarif_esc["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    assert!(results
        .iter()
        .any(|r| r["level"] == "error" && r["ruleId"] == "SC-DIFF-001"));

    let _ = fs::remove_dir_all(&dir);
}
