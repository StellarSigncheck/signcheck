use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use base64::Engine;
use signcheck_xdr::{MAX_BASE64_INPUT_BYTES, MAX_BINARY_INPUT_BYTES};
use stellar_strkey::{Contract, Strkey};
use stellar_xdr::{
    AccountId, AlphaNum4, AssetCode4, ChangeTrustAsset, ChangeTrustOp, ContractExecutable,
    ContractExecutableExternalRef, ContractId, ContractIdPreimage, ContractIdPreimageFromAddress,
    CreateContractArgs, Hash, InvokeContractArgs, Limits, Memo, MuxedAccount, MuxedContract,
    Operation, OperationBody, Preconditions, PublicKey, ScAddress, ScString, ScSymbol, ScVal,
    SequenceNumber, SetOptionsOp, Signer, SignerKey, SorobanAddressCredentials,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope,
    Uint256, VecM, WriteXdr,
};

fn sample_account_id(seed: u8) -> AccountId {
    AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([seed; 32])))
}

fn sample_muxed(seed: u8) -> MuxedAccount {
    MuxedAccount::Ed25519(Uint256([seed; 32]))
}

fn contract_strkey(seed: u8) -> String {
    Strkey::Contract(Contract([seed; 32]))
        .to_string()
        .as_str()
        .to_owned()
}

fn to_xdr<T: WriteXdr>(v: &T) -> Vec<u8> {
    v.to_xdr(Limits::none()).unwrap()
}

fn build_tx(ops: Vec<Operation>) -> TransactionEnvelope {
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: sample_muxed(1),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: ops.try_into().unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    })
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("signcheck_adv_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_stellar-signcheck");
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_bytes)
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn adv_01_deeply_nested_scval_exceeding_depth_32_exits_3() {
    let mut val = ScVal::U32(1);
    for _ in 0..40 {
        val = ScVal::Vec(Some(vec![val].try_into().unwrap()));
    }
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
                function_name: ScSymbol(b"f".to_vec().try_into().unwrap()),
                args: vec![val].try_into().unwrap(),
            }),
            sub_invocations: VecM::default(),
        },
    };
    let out = run_with_stdin(
        &[
            "inspect",
            "-",
            "--input-format",
            "binary",
            "--payload-type",
            "auth-entry",
        ],
        &to_xdr(&entry),
    );
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn adv_02_wide_scval_exceeding_10000_nodes_exits_3() {
    let vals: Vec<ScVal> = (0..10_050).map(ScVal::U32).collect();
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([2u8; 32]))),
                function_name: ScSymbol(b"wide".to_vec().try_into().unwrap()),
                args: vec![ScVal::Vec(Some(vals.try_into().unwrap()))]
                    .try_into()
                    .unwrap(),
            }),
            sub_invocations: VecM::default(),
        },
    };
    let out = run_with_stdin(
        &[
            "inspect",
            "-",
            "--input-format",
            "binary",
            "--payload-type",
            "auth-entry",
        ],
        &to_xdr(&entry),
    );
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn adv_03_hidden_nested_sub_invocation_4_levels_deep_caught() {
    let dir = temp_dir("nested4");
    let allowed = contract_strkey(0x10);
    let smuggled = contract_strkey(0x99);
    let policy_path = dir.join("policy.toml");
    fs::write(
        &policy_path,
        format!(
            r#"
schema_version = "1"
[rules.soroban_sub_invocations]
severity = "block"
max_depth = 3
disallowed_sub_contracts = ["{smuggled}"]
[rules.soroban_contracts]
severity = "block"
[[rules.soroban_contracts.allowlist]]
contract_id = "{allowed}"
"#
        ),
    )
    .unwrap();

    let l4 = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0x99; 32]))),
            function_name: ScSymbol(b"steal".to_vec().try_into().unwrap()),
            args: VecM::default(),
        }),
        sub_invocations: VecM::default(),
    };
    let mut node = l4;
    for _ in 0..3 {
        node = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x10; 32]))),
                function_name: ScSymbol(b"step".to_vec().try_into().unwrap()),
                args: VecM::default(),
            }),
            sub_invocations: vec![node].try_into().unwrap(),
        };
    }
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: node,
    };

    let out = run_with_stdin(
        &[
            "check",
            "-",
            "--policy",
            policy_path.to_str().unwrap(),
            "--input-format",
            "binary",
            "--payload-type",
            "auth-entry",
            "--format",
            "json",
        ],
        &to_xdr(&entry),
    );
    assert_eq!(out.status.code(), Some(2));
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = j["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "SC-SOROBAN-001"));
    assert!(findings.iter().any(|f| f["rule_id"] == "SC-SOROBAN-002"));
    assert!(findings.iter().any(|f| f["xdr_path"]
        .as_str()
        .unwrap()
        .contains("sub_invocations[0].sub_invocations[0].sub_invocations[0]")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn adv_04_set_options_takeover_and_adv_05_change_trust_max_terminology() {
    let dir = temp_dir("classic_adv");
    let policy_path = dir.join("policy.toml");
    fs::write(
        &policy_path,
        r#"
schema_version = "1"
[rules.classic_set_options_signers]
severity = "block"
[rules.classic_change_trust]
severity = "block"
disallow_max_limit = true
"#,
    )
    .unwrap();

    let env = build_tx(vec![
        Operation {
            source_account: None,
            body: OperationBody::SetOptions(SetOptionsOp {
                inflation_dest: None,
                clear_flags: None,
                set_flags: None,
                master_weight: Some(0),
                low_threshold: Some(1),
                med_threshold: Some(1),
                high_threshold: Some(1),
                home_domain: None,
                signer: Some(Signer {
                    key: SignerKey::Ed25519(Uint256([0xaa; 32])),
                    weight: 10,
                }),
            }),
        },
        Operation {
            source_account: None,
            body: OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                    asset_code: AssetCode4(*b"USDC"),
                    issuer: sample_account_id(3),
                }),
                limit: i64::MAX,
            }),
        },
    ]);

    let out = run_with_stdin(
        &[
            "check",
            "-",
            "--policy",
            policy_path.to_str().unwrap(),
            "--input-format",
            "binary",
            "--format",
            "json",
        ],
        &to_xdr(&env),
    );
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.to_lowercase().contains("unbounded"));
    let j: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = j["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "SC-CLASSIC-002"));
    assert!(findings.iter().any(|f| f["rule_id"] == "SC-CLASSIC-004"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn adv_06_soroban_auth_expiration_adv_07_cap84_and_adv_08_cap85() {
    let dir = temp_dir("soroban_caps");
    let policy_path = dir.join("policy.toml");
    fs::write(
        &policy_path,
        r#"
schema_version = "1"
[rules.soroban_auth_expiration]
severity = "block"
max_expiration_ledger = 1000
max_relative_ledgers = 50
[rules.cap84_muxed_contracts]
severity = "block"
[rules.cap85_external_executables]
severity = "block"
"#,
    )
    .unwrap();

    // Malformed W... in policy -> exit 3
    let bad_cap84_policy = dir.join("bad_cap84.toml");
    fs::write(
        &bad_cap84_policy,
        r#"
schema_version = "1"
[rules.cap84_muxed_contracts]
allow_underlying_contracts = ["W_INVALID_STRKEY"]
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_stellar-signcheck"))
        .args(["policy", "validate", bad_cap84_policy.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));

    // Auth entry with expiration > 1000, CAP-84 W..., and CAP-85 ExternalRef
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: ScAddress::Account(sample_account_id(6)),
            nonce: 1,
            signature_expiration_ledger: 999_999,
            signature: ScVal::Void,
        }),
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::CreateContractHostFn(CreateContractArgs {
                contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
                    address: ScAddress::Account(sample_account_id(5)),
                    salt: Uint256([0x22; 32]),
                }),
                executable: ContractExecutable::ExternalRef(ContractExecutableExternalRef {
                    executable_owner: ScAddress::MuxedContract(MuxedContract {
                        id: 77,
                        contract_id: ContractId(Hash([0x33; 32])),
                    }),
                    tag: ScString(b"latest".to_vec().try_into().unwrap()),
                }),
            }),
            sub_invocations: VecM::default(),
        },
    };

    let out = run_with_stdin(
        &[
            "check",
            "-",
            "--policy",
            policy_path.to_str().unwrap(),
            "--input-format",
            "binary",
            "--payload-type",
            "auth-entry",
            "--format",
            "json",
        ],
        &to_xdr(&entry),
    );
    assert_eq!(out.status.code(), Some(2));
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = j["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "SC-SOROBAN-003"));
    assert!(findings.iter().any(|f| f["rule_id"] == "SC-CAP84-001"));
    assert!(findings.iter().any(|f| f["rule_id"] == "SC-CAP85-001"));
    assert!(j["unresolved_items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["kind"] == "cap85_external_executable"));

    // Expired auth check via CLI --reference-ledger 1000000 (entry expires at 999_999 < 1_000_000)
    let out_exp = run_with_stdin(
        &[
            "check",
            "-",
            "--policy",
            policy_path.to_str().unwrap(),
            "--input-format",
            "binary",
            "--payload-type",
            "auth-entry",
            "--reference-ledger",
            "1000000",
            "--format",
            "json",
        ],
        &to_xdr(&entry),
    );
    assert_eq!(out_exp.status.code(), Some(2));
    let j_exp: serde_json::Value = serde_json::from_slice(&out_exp.stdout).unwrap();
    assert_eq!(j_exp["verdict"], "BLOCK");
    assert!(j_exp["findings"].as_array().unwrap().iter().any(|f| {
        f["rule_id"] == "SC-SOROBAN-003"
            && f["message"]
                .as_str()
                .is_some_and(|m| m.to_lowercase().contains("expired"))
    }));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn adv_09_policy_limits_adv_10_trailing_bytes_adv_11_oversized_and_adv_12_symlink() {
    let dir = temp_dir("bounds_and_io");

    // 9. Oversized policy (> 256 KiB) and wrong schema_version = "2" -> exit 3
    let bad_ver = dir.join("bad_ver.toml");
    fs::write(&bad_ver, "schema_version = \"2\"\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_stellar-signcheck"))
        .args(["policy", "validate", bad_ver.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));

    let big_policy = dir.join("big.toml");
    let mut big_content = String::from("schema_version = \"1\"\n# ");
    big_content.push_str(&"a".repeat(270_000));
    fs::write(&big_policy, big_content).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_stellar-signcheck"))
        .args(["policy", "validate", big_policy.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));

    // 10. Trailing bytes after valid binary AND valid base64 -> exit 3
    let valid_bin = to_xdr(&build_tx(vec![]));
    let mut bin_trailing = valid_bin.clone();
    bin_trailing.extend_from_slice(&[0x00, 0x01]);
    let out = run_with_stdin(&["inspect", "-", "--input-format", "binary"], &bin_trailing);
    assert_eq!(out.status.code(), Some(3));

    let b64_trailing = base64::engine::general_purpose::STANDARD.encode(&bin_trailing);
    let out = run_with_stdin(
        &["inspect", "-", "--input-format", "base64"],
        b64_trailing.as_bytes(),
    );
    assert_eq!(out.status.code(), Some(3));

    // 11. Oversized binary and base64 -> exit 3
    let oversized_bin = vec![0u8; MAX_BINARY_INPUT_BYTES + 16];
    let out = run_with_stdin(
        &["inspect", "-", "--input-format", "binary"],
        &oversized_bin,
    );
    assert_eq!(out.status.code(), Some(3));

    let oversized_b64 = vec![b'A'; MAX_BASE64_INPUT_BYTES + 16];
    let out = run_with_stdin(
        &["inspect", "-", "--input-format", "base64"],
        &oversized_b64,
    );
    assert_eq!(out.status.code(), Some(3));

    // 12. Symlink refusal -> exit 1
    #[cfg(unix)]
    {
        let sentinel = dir.join("sentinel.txt");
        fs::write(&sentinel, "INTACT").unwrap();
        let link = dir.join("out_link.json");
        std::os::unix::fs::symlink(&sentinel, &link).unwrap();
        let out = run_with_stdin(
            &[
                "inspect",
                "-",
                "--input-format",
                "binary",
                "--format",
                "json",
                "--out",
                link.to_str().unwrap(),
            ],
            &valid_bin,
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "INTACT");
    }

    let _ = fs::remove_dir_all(&dir);
}
