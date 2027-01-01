use signcheck_policy::{
    evaluate, EvalError, EvalOptions, Policy, PolicyError, RuleStatus, Verdict,
};
use signcheck_xdr::{inspect_bytes, InputFormat, NetworkAlias, NetworkContext, PayloadType};
use stellar_strkey::{Contract, Strkey};
use stellar_xdr::{
    AccountId, AlphaNum4, Asset, AssetCode4, ChangeTrustAsset, ChangeTrustOp, ClawbackOp,
    ContractDataDurability, ContractExecutable, ContractExecutableExternalRef, ContractId,
    ContractIdPreimage, ContractIdPreimageFromAddress, CreateContractArgs, FeeBumpTransaction,
    FeeBumpTransactionEnvelope, FeeBumpTransactionExt, FeeBumpTransactionInnerTx, Hash,
    HostFunction, InvokeContractArgs, InvokeHostFunctionOp, LedgerFootprint, LedgerKey,
    LedgerKeyContractCode, LedgerKeyContractData, Limits, Memo, MuxedAccount, MuxedContract,
    Operation, OperationBody, Preconditions, PublicKey, ScAddress, ScString, ScSymbol, ScVal,
    SequenceNumber, SetOptionsOp, SorobanAddressCredentials, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, SorobanResources,
    SorobanTransactionData, SorobanTransactionDataExt, TimeBounds, TimePoint, Transaction,
    TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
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

fn inspect_env(env: &TransactionEnvelope, net: &NetworkContext) -> signcheck_xdr::InspectionReport {
    let bytes = env.to_xdr(Limits::none()).unwrap();
    inspect_bytes(
        &bytes,
        InputFormat::Binary,
        PayloadType::Envelope,
        net,
        "0.1.0",
    )
    .unwrap()
}

fn build_tx(
    ops: Vec<Operation>,
    fee: u32,
    cond: Preconditions,
    ext: TransactionExt,
) -> TransactionEnvelope {
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: sample_muxed(1),
            fee,
            seq_num: SequenceNumber(10),
            cond,
            memo: Memo::None,
            operations: ops.try_into().unwrap(),
            ext,
        },
        signatures: VecM::default(),
    })
}

#[test]
fn strict_toml_parser_rejects_unknown_fields_bad_schema_bad_strkey_and_network_conflict() {
    // Unknown top-level field
    let err = Policy::from_toml_str(
        r#"
schema_version = "1"
unexpected_key = true
"#,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::TomlParse(_)));
    assert_eq!(err.exit_code(), 3);

    // Unsupported schema_version
    let err = Policy::from_toml_str(r#"schema_version = "2""#).unwrap_err();
    assert!(matches!(err, PolicyError::UnsupportedSchemaVersion { .. }));
    assert_eq!(err.exit_code(), 3);

    // Invalid strkey
    let err = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.soroban_contracts]
denylist = ["NOT_A_STRKEY"]
"#,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::InvalidStrkey { .. }));

    // Conflicting expected_network + expected_network_id
    let err = Policy::from_toml_str(
        r#"
schema_version = "1"
expected_network = "mainnet"
expected_network_id = "0000000000000000000000000000000000000000000000000000000000000000"
"#,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::ConflictingNetworkPin { .. }));
    assert_eq!(err.exit_code(), 3);
}

#[test]
fn sc_policy_001_network_pin_missing_context_and_mismatch() {
    let policy = Policy::from_toml_str(
        r#"
schema_version = "1"
expected_network = "mainnet"
"#,
    )
    .unwrap();
    let env = build_tx(vec![], 100, Preconditions::None, TransactionExt::V0);

    // Missing network context -> EvalError::MissingRequiredNetworkContext (exit 3)
    let report_none = inspect_env(&env, &NetworkContext::none());
    let err = evaluate(&policy, &report_none, EvalOptions::default()).unwrap_err();
    assert!(matches!(
        err,
        EvalError::MissingRequiredNetworkContext { .. }
    ));
    assert_eq!(err.exit_code(), 3);

    // Mismatched network (testnet vs mainnet) -> SC-POLICY-001 Fail -> BLOCK
    let testnet = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();
    let report_test = inspect_env(&env, &testnet);
    let eval = evaluate(&policy, &report_test, EvalOptions::default()).unwrap();
    assert_eq!(eval.verdict, Verdict::Block);
    assert!(eval.findings.iter().any(|f| f.rule_id == "SC-POLICY-001"));

    // Matching network (mainnet) -> PASS
    let mainnet = NetworkContext::resolve(Some(NetworkAlias::Mainnet), None).unwrap();
    let report_main = inspect_env(&env, &mainnet);
    let eval = evaluate(&policy, &report_main, EvalOptions::default()).unwrap();
    assert_eq!(eval.verdict, Verdict::Pass);
}

#[test]
fn sc_classic_001_through_007_rules() {
    let policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.classic_account_merge]
severity = "block"
[rules.classic_set_options_signers]
severity = "block"
[rules.classic_set_options_flags]
severity = "block"
[rules.classic_change_trust]
severity = "block"
disallow_max_limit = true
max_limit_stroops = 1000000
[rules.classic_clawback]
severity = "block"
[rules.classic_max_fee]
severity = "block"
max_fee_stroops = 1000
[rules.classic_time_bounds]
severity = "block"
require_time_bounds = true
disallow_open_max_time = true
max_validity_window_secs = 3600
"#,
    )
    .unwrap();

    // Clean passing tx
    let clean = build_tx(
        vec![],
        500,
        Preconditions::Time(TimeBounds {
            min_time: TimePoint(1000),
            max_time: TimePoint(2000),
        }),
        TransactionExt::V0,
    );
    let eval = evaluate(
        &policy,
        &inspect_env(&clean, &NetworkContext::none()),
        EvalOptions::default(),
    )
    .unwrap();
    assert_eq!(eval.verdict, Verdict::Pass);

    // Violating all 7 classic rules
    let bad = build_tx(
        vec![
            Operation {
                source_account: None,
                body: OperationBody::AccountMerge(sample_muxed(2)),
            },
            Operation {
                source_account: None,
                body: OperationBody::SetOptions(SetOptionsOp {
                    inflation_dest: None,
                    clear_flags: None,
                    set_flags: Some(1),
                    master_weight: Some(0),
                    low_threshold: None,
                    med_threshold: None,
                    high_threshold: None,
                    home_domain: None,
                    signer: None,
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
            Operation {
                source_account: None,
                body: OperationBody::Clawback(ClawbackOp {
                    asset: Asset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(*b"USDC"),
                        issuer: sample_account_id(3),
                    }),
                    from: sample_muxed(4),
                    amount: 100,
                }),
            },
        ],
        5000,
        Preconditions::None,
        TransactionExt::V0,
    );
    let eval = evaluate(
        &policy,
        &inspect_env(&bad, &NetworkContext::none()),
        EvalOptions::default(),
    )
    .unwrap();
    assert_eq!(eval.verdict, Verdict::Block);
    for rule_id in [
        "SC-CLASSIC-001",
        "SC-CLASSIC-002",
        "SC-CLASSIC-003",
        "SC-CLASSIC-004",
        "SC-CLASSIC-005",
        "SC-CLASSIC-006",
        "SC-CLASSIC-007",
    ] {
        assert!(
            eval.findings.iter().any(|f| f.rule_id == rule_id),
            "expected finding for {rule_id}"
        );
    }

    // FeeBump passing inner fee (500 <= 1000) but failing outer fee (5000 > 1000)
    let fb = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
        tx: FeeBumpTransaction {
            fee_source: sample_muxed(9),
            fee: 5000,
            inner_tx: FeeBumpTransactionInnerTx::Tx(TransactionV1Envelope {
                tx: Transaction {
                    source_account: sample_muxed(1),
                    fee: 500,
                    seq_num: SequenceNumber(1),
                    cond: Preconditions::Time(TimeBounds {
                        min_time: TimePoint(1000),
                        max_time: TimePoint(2000),
                    }),
                    memo: Memo::None,
                    operations: VecM::default(),
                    ext: TransactionExt::V0,
                },
                signatures: VecM::default(),
            }),
            ext: FeeBumpTransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    let eval = evaluate(
        &policy,
        &inspect_env(&fb, &NetworkContext::none()),
        EvalOptions::default(),
    )
    .unwrap();
    assert_eq!(eval.verdict, Verdict::Block);
    assert!(eval
        .findings
        .iter()
        .any(|f| f.rule_id == "SC-CLASSIC-006" && f.xdr_path == "fee_bump.fee"));
}

#[test]
fn sc_soroban_001_through_005_and_cap84_cap85() {
    let allowed_cid = contract_strkey(0x10);
    let bad_sub_cid = contract_strkey(0x20);

    let policy = Policy::from_toml_str(&format!(
        r#"
schema_version = "1"
[rules.soroban_sub_invocations]
severity = "block"
max_depth = 2
disallowed_sub_contracts = ["{bad_sub_cid}"]
[rules.soroban_contracts]
severity = "block"
[[rules.soroban_contracts.allowlist]]
contract_id = "{allowed_cid}"
functions = ["transfer"]
[rules.soroban_auth_expiration]
severity = "block"
max_relative_ledgers = 100
[rules.soroban_deployments]
severity = "block"
[rules.soroban_footprint_writes]
severity = "block"
disallow_contract_instance_writes = true
disallow_contract_code_writes = true
[rules.cap84_muxed_contracts]
severity = "block"
[rules.cap85_external_executables]
severity = "block"
"#
    ))
    .unwrap();

    // Build 3-level nested invocation with disallowed sub-contract, CAP-84 W..., CAP-85 ExternalRef, and instance write
    let level3 = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::CreateContractHostFn(CreateContractArgs {
            contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
                address: ScAddress::Account(sample_account_id(5)),
                salt: Uint256([0x22; 32]),
            }),
            executable: ContractExecutable::ExternalRef(ContractExecutableExternalRef {
                executable_owner: ScAddress::Contract(ContractId(Hash([0x33; 32]))),
                tag: ScString(b"ext-v1".to_vec().try_into().unwrap()),
            }),
        }),
        sub_invocations: VecM::default(),
    };
    let level2 = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0x20; 32]))),
            function_name: ScSymbol(b"drain".to_vec().try_into().unwrap()),
            args: VecM::default(),
        }),
        sub_invocations: vec![level3].try_into().unwrap(),
    };
    let level1 = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0x10; 32]))),
            function_name: ScSymbol(b"transfer".to_vec().try_into().unwrap()),
            args: vec![ScVal::Address(ScAddress::MuxedContract(MuxedContract {
                id: 42,
                contract_id: ContractId(Hash([0x10; 32])),
            }))]
            .try_into()
            .unwrap(),
        }),
        sub_invocations: vec![level2].try_into().unwrap(),
    };

    let auth_entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: ScAddress::Account(sample_account_id(6)),
            nonce: 1,
            signature_expiration_ledger: 5000,
            signature: ScVal::Void,
        }),
        root_invocation: level1,
    };

    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x10; 32]))),
                function_name: ScSymbol(b"transfer".to_vec().try_into().unwrap()),
                args: VecM::default(),
            }),
            auth: vec![auth_entry].try_into().unwrap(),
        }),
    };

    let soroban_data = SorobanTransactionData {
        ext: SorobanTransactionDataExt::V0,
        resources: SorobanResources {
            footprint: LedgerFootprint {
                read_only: VecM::default(),
                read_write: vec![
                    LedgerKey::ContractData(LedgerKeyContractData {
                        contract: ScAddress::Contract(ContractId(Hash([0x10; 32]))),
                        key: ScVal::LedgerKeyContractInstance,
                        durability: ContractDataDurability::Persistent,
                    }),
                    LedgerKey::ContractCode(LedgerKeyContractCode {
                        hash: Hash([0x99; 32]),
                    }),
                ]
                .try_into()
                .unwrap(),
            },
            instructions: 1000,
            disk_read_bytes: 0,
            write_bytes: 100,
        },
        resource_fee: 100,
    };

    let env = build_tx(
        vec![op],
        100,
        Preconditions::None,
        TransactionExt::V1(soroban_data),
    );
    let report = inspect_env(&env, &NetworkContext::none());

    // Without reference_ledger: SC-SOROBAN-003 is Indeterminate, SC-CAP85-001 is Indeterminate
    let eval = evaluate(&policy, &report, EvalOptions::default()).unwrap();
    assert_eq!(eval.verdict, Verdict::Block);
    for rule_id in [
        "SC-SOROBAN-001",
        "SC-SOROBAN-002",
        "SC-SOROBAN-003",
        "SC-SOROBAN-004",
        "SC-SOROBAN-005",
        "SC-CAP84-001",
        "SC-CAP85-001",
    ] {
        assert!(
            eval.findings.iter().any(|f| f.rule_id == rule_id),
            "expected finding for {rule_id}"
        );
    }
    assert!(eval
        .rule_results
        .iter()
        .any(|r| r.rule_id == "SC-SOROBAN-003" && r.status == RuleStatus::Indeterminate));
    assert!(eval
        .rule_results
        .iter()
        .any(|r| r.rule_id == "SC-CAP85-001" && r.status == RuleStatus::Indeterminate));
    assert!(eval
        .unresolved_items
        .iter()
        .any(|u| u.kind == "cap85_external_executable"));
}

#[test]
fn fail_on_warn_promotes_warn_but_leaves_info_as_pass() {
    let warn_policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.classic_account_merge]
severity = "warn"
"#,
    )
    .unwrap();
    let info_policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.classic_account_merge]
severity = "info"
"#,
    )
    .unwrap();

    let env = build_tx(
        vec![Operation {
            source_account: None,
            body: OperationBody::AccountMerge(sample_muxed(2)),
        }],
        100,
        Preconditions::None,
        TransactionExt::V0,
    );
    let report = inspect_env(&env, &NetworkContext::none());

    assert_eq!(
        evaluate(
            &warn_policy,
            &report,
            EvalOptions {
                fail_on_warn: false,
                reference_ledger: None,
                ..EvalOptions::default()
            }
        )
        .unwrap()
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        evaluate(
            &warn_policy,
            &report,
            EvalOptions {
                fail_on_warn: true,
                reference_ledger: None,
                ..EvalOptions::default()
            }
        )
        .unwrap()
        .verdict,
        Verdict::Block
    );
    assert_eq!(
        evaluate(
            &info_policy,
            &report,
            EvalOptions {
                fail_on_warn: true,
                reference_ledger: None,
                ..EvalOptions::default()
            }
        )
        .unwrap()
        .verdict,
        Verdict::Pass
    );
}

#[test]
fn timebounds_open_window_inverted_expired_auth_and_strkey_variant_enforcement() {
    // 1. SC-CLASSIC-007: max_time == 0 with disallow_open_max_time = false + max_validity_window_secs -> BLOCK
    let tb_policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.classic_time_bounds]
severity = "block"
require_time_bounds = true
disallow_open_max_time = false
max_validity_window_secs = 3600
"#,
    )
    .unwrap();
    let open_env = build_tx(
        vec![],
        100,
        Preconditions::Time(TimeBounds {
            min_time: TimePoint(1000),
            max_time: TimePoint(0),
        }),
        TransactionExt::V0,
    );
    let eval = evaluate(
        &tb_policy,
        &inspect_env(&open_env, &NetworkContext::none()),
        EvalOptions::default(),
    )
    .unwrap();
    assert_eq!(eval.verdict, Verdict::Block);
    assert!(eval.findings.iter().any(|f| f.rule_id == "SC-CLASSIC-007"));

    // 2. SC-CLASSIC-007: inverted TimeBounds (max_time < min_time) -> BLOCK
    let inverted_env = build_tx(
        vec![],
        100,
        Preconditions::Time(TimeBounds {
            min_time: TimePoint(5000),
            max_time: TimePoint(1000),
        }),
        TransactionExt::V0,
    );
    let eval = evaluate(
        &tb_policy,
        &inspect_env(&inverted_env, &NetworkContext::none()),
        EvalOptions::default(),
    )
    .unwrap();
    assert_eq!(eval.verdict, Verdict::Block);
    assert!(eval.findings.iter().any(|f| f.rule_id == "SC-CLASSIC-007"));

    // 3. SC-SOROBAN-003: expired auth (exp = 100 < reference_ledger = 5000) -> BLOCK
    let exp_policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.soroban_auth_expiration]
severity = "block"
max_relative_ledgers = 1000
"#,
    )
    .unwrap();
    let auth = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: ScAddress::Account(sample_account_id(1)),
            nonce: 1,
            signature_expiration_ledger: 100,
            signature: ScVal::Void,
        }),
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x10; 32]))),
                function_name: ScSymbol(b"f".to_vec().try_into().unwrap()),
                args: VecM::default(),
            }),
            sub_invocations: VecM::default(),
        },
    };
    let raw = auth.to_xdr(Limits::none()).unwrap();
    let rep = inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::AuthEntry,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap();
    let eval = evaluate(
        &exp_policy,
        &rep,
        EvalOptions {
            fail_on_warn: false,
            reference_ledger: Some(5000),
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(eval.verdict, Verdict::Block);
    assert!(eval.findings.iter().any(|f| f.rule_id == "SC-SOROBAN-003"));

    // 4. S... secret key and G... account key rejected in contract-ID policy fields
    let g_key = Strkey::PublicKeyEd25519(stellar_strkey::ed25519::PublicKey([1u8; 32]))
        .to_string()
        .as_str()
        .to_owned();
    let s_key = format!("S{}", "A".repeat(55));
    for bad in [&g_key, &s_key] {
        let err = Policy::from_toml_str(&format!(
            "schema_version = \"1\"\n[rules.soroban_contracts]\ndenylist = [\"{bad}\"]\n"
        ))
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
    }
}

#[test]
fn cap85_resolution_allowlist_denylist_warn_and_validation() {
    use signcheck_policy::{Cap85ResolutionResult, Cap85ResolutionStatus};

    let owner_strkey = Strkey::PublicKeyEd25519(stellar_strkey::ed25519::PublicKey([0x44; 32]))
        .to_string()
        .as_str()
        .to_owned();
    let other_owner = Strkey::PublicKeyEd25519(stellar_strkey::ed25519::PublicKey([0x55; 32]))
        .to_string()
        .as_str()
        .to_owned();
    let hash_good = "aa".repeat(32);
    let hash_other = "bb".repeat(32);

    let env = build_tx(
        vec![Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: HostFunction::CreateContract(CreateContractArgs {
                    contract_id_preimage: ContractIdPreimage::Asset(Asset::Native),
                    executable: ContractExecutable::ExternalRef(ContractExecutableExternalRef {
                        executable_owner: ScAddress::Account(sample_account_id(0x44)),
                        tag: ScString(b"v1".to_vec().try_into().unwrap()),
                    }),
                }),
                auth: VecM::default(),
            }),
        }],
        100,
        Preconditions::None,
        TransactionExt::V0,
    );
    let rep = inspect_env(&env, &NetworkContext::none());
    let xdr_path = rep.observations.cap85_executables[0].xdr_path.clone();

    let resolved = Cap85ResolutionResult {
        xdr_path: xdr_path.clone(),
        owner: owner_strkey.clone(),
        tag: "v1".to_string(),
        status: Cap85ResolutionStatus::Resolved,
        resolved_wasm_hash: Some(hash_good.clone()),
        code_exists: true,
        code_live_until_ledger: Some(10_000),
        resolved_at_ledger: 5000,
        external_ref_mutable: true,
    };

    // 1. v0.1.0 policy without new fields still blocks even when Resolved (on_resolved defaults to block)
    let legacy_pol = Policy::from_toml_str(
        "schema_version = \"1\"\n[rules.cap85_external_executables]\nseverity = \"block\"\n",
    )
    .unwrap();
    let ev = evaluate(
        &legacy_pol,
        &rep,
        EvalOptions {
            cap85_resolutions: vec![resolved.clone()],
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(ev.verdict, Verdict::Block);

    // 2. on_resolved = allow passes with matching owner + hash
    let allow_pol = Policy::from_toml_str(&format!(
        r#"
schema_version = "1"
[rules.cap85_external_executables]
severity = "block"
on_resolved = "allow"
allowed_owners = ["{owner_strkey}"]
allowed_wasm_hashes = ["{hash_good}"]
"#
    ))
    .unwrap();
    let ev_pass = evaluate(
        &allow_pol,
        &rep,
        EvalOptions {
            cap85_resolutions: vec![resolved.clone()],
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(ev_pass.verdict, Verdict::Pass);

    // 3. Denylist ALWAYS wins over allowlist
    let deny_wins_pol = Policy::from_toml_str(&format!(
        r#"
schema_version = "1"
[rules.cap85_external_executables]
severity = "block"
on_resolved = "allow"
allowed_owners = ["{owner_strkey}"]
allowed_wasm_hashes = ["{hash_good}"]
blocked_wasm_hashes = ["{hash_good}"]
"#
    ))
    .unwrap();
    let ev_deny = evaluate(
        &deny_wins_pol,
        &rep,
        EvalOptions {
            cap85_resolutions: vec![resolved.clone()],
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(ev_deny.verdict, Verdict::Block);

    // 4. Unlisted owner or unlisted hash blocks
    let wrong_owner_pol = Policy::from_toml_str(&format!(
        r#"
schema_version = "1"
[rules.cap85_external_executables]
severity = "block"
on_resolved = "allow"
allowed_owners = ["{other_owner}"]
"#
    ))
    .unwrap();
    assert_eq!(
        evaluate(
            &wrong_owner_pol,
            &rep,
            EvalOptions {
                cap85_resolutions: vec![resolved.clone()],
                ..EvalOptions::default()
            }
        )
        .unwrap()
        .verdict,
        Verdict::Block
    );

    let wrong_hash_pol = Policy::from_toml_str(&format!(
        r#"
schema_version = "1"
[rules.cap85_external_executables]
severity = "block"
on_resolved = "allow"
allowed_wasm_hashes = ["{hash_other}"]
"#
    ))
    .unwrap();
    assert_eq!(
        evaluate(
            &wrong_hash_pol,
            &rep,
            EvalOptions {
                cap85_resolutions: vec![resolved.clone()],
                ..EvalOptions::default()
            }
        )
        .unwrap()
        .verdict,
        Verdict::Block
    );

    // 5. on_resolved = warn -> PASS normally, BLOCK with fail_on_warn
    let warn_pol = Policy::from_toml_str(
        "schema_version = \"1\"\n[rules.cap85_external_executables]\nseverity = \"block\"\non_resolved = \"warn\"\n",
    )
    .unwrap();
    assert_eq!(
        evaluate(
            &warn_pol,
            &rep,
            EvalOptions {
                cap85_resolutions: vec![resolved.clone()],
                fail_on_warn: false,
                ..EvalOptions::default()
            }
        )
        .unwrap()
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        evaluate(
            &warn_pol,
            &rep,
            EvalOptions {
                cap85_resolutions: vec![resolved],
                fail_on_warn: true,
                ..EvalOptions::default()
            }
        )
        .unwrap()
        .verdict,
        Verdict::Block
    );

    // 6. Indeterminate status fails closed via on_indeterminate
    let indet = Cap85ResolutionResult {
        xdr_path,
        owner: owner_strkey,
        tag: "v1".to_string(),
        status: Cap85ResolutionStatus::IndeterminateMissingCode,
        resolved_wasm_hash: Some(hash_good),
        code_exists: false,
        code_live_until_ledger: None,
        resolved_at_ledger: 5000,
        external_ref_mutable: true,
    };
    assert_eq!(
        evaluate(
            &allow_pol,
            &rep,
            EvalOptions {
                cap85_resolutions: vec![indet],
                ..EvalOptions::default()
            }
        )
        .unwrap()
        .verdict,
        Verdict::Block
    );

    // 7. Invalid hex hash or invalid owner strkey rejected at load time (exit 3)
    let bad_hex = Policy::from_toml_str(
        "schema_version = \"1\"\n[rules.cap85_external_executables]\nallowed_wasm_hashes = [\"deadbeef\"]\n",
    )
    .unwrap_err();
    assert_eq!(bad_hex.exit_code(), 3);

    let bad_owner = Policy::from_toml_str(
        "schema_version = \"1\"\n[rules.cap85_external_executables]\nallowed_owners = [\"NOT_A_STRKEY\"]\n",
    )
    .unwrap_err();
    assert_eq!(bad_owner.exit_code(), 3);
}

#[test]
fn cap85_multi_ref_warn_does_not_shadow_indeterminate() {
    use signcheck_policy::{Cap85ResolutionResult, Cap85ResolutionStatus};

    let owner_strkey = Strkey::PublicKeyEd25519(stellar_strkey::ed25519::PublicKey([0x44; 32]))
        .to_string()
        .as_str()
        .to_owned();
    let hash_good = "aa".repeat(32);

    let make_op = |tag: &[u8]| Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::CreateContract(CreateContractArgs {
                contract_id_preimage: ContractIdPreimage::Asset(Asset::Native),
                executable: ContractExecutable::ExternalRef(ContractExecutableExternalRef {
                    executable_owner: ScAddress::Account(sample_account_id(0x44)),
                    tag: ScString(tag.to_vec().try_into().unwrap()),
                }),
            }),
            auth: VecM::default(),
        }),
    };

    let env = build_tx(
        vec![make_op(b"v1"), make_op(b"v2")],
        100,
        Preconditions::None,
        TransactionExt::V0,
    );
    let rep = inspect_env(&env, &NetworkContext::none());
    assert_eq!(rep.observations.cap85_executables.len(), 2);

    let pol = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.cap85_external_executables]
severity = "block"
on_indeterminate = "block"
on_resolved = "warn"
"#,
    )
    .unwrap();

    let eval = evaluate(
        &pol,
        &rep,
        EvalOptions {
            fail_on_warn: false,
            reference_ledger: None,
            contract_wasm_resolutions: Vec::new(),
            cap85_resolutions: vec![
                Cap85ResolutionResult {
                    xdr_path: rep.observations.cap85_executables[0].xdr_path.clone(),
                    owner: owner_strkey.clone(),
                    tag: "v1".to_string(),
                    status: Cap85ResolutionStatus::Resolved,
                    resolved_wasm_hash: Some(hash_good.clone()),
                    code_exists: true,
                    code_live_until_ledger: Some(10_000),
                    resolved_at_ledger: 5000,
                    external_ref_mutable: true,
                },
                Cap85ResolutionResult {
                    xdr_path: rep.observations.cap85_executables[1].xdr_path.clone(),
                    owner: owner_strkey,
                    tag: "v2".to_string(),
                    status: Cap85ResolutionStatus::IndeterminateMissingCode,
                    resolved_wasm_hash: Some(hash_good),
                    code_exists: false,
                    code_live_until_ledger: None,
                    resolved_at_ledger: 5000,
                    external_ref_mutable: true,
                },
            ],
        },
    )
    .unwrap();
    assert_eq!(eval.verdict, Verdict::Block);
}

#[test]
fn protocol30_soroban_resources_state_lifecycle_and_classic_issuer_controls() {
    use stellar_xdr::{
        AccountId, AlphaNum4, Asset, AssetCode4, ClaimableBalanceId, ClawbackClaimableBalanceOp,
        ClawbackOp, ExtendFootprintTtlOp, ExtensionPoint, Hash, LedgerFootprint, LedgerKey,
        LedgerKeyContractCode, Memo, Preconditions, PublicKey, RestoreFootprintOp, SequenceNumber,
        SetOptionsOp, SetTrustLineFlagsOp, SorobanResources, SorobanTransactionData,
        SorobanTransactionDataExt, Transaction, TransactionExt, TransactionV1Envelope,
    };

    let make_env = |ops: Vec<Operation>, ext: TransactionExt| {
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
                fee: 1000,
                seq_num: SequenceNumber(10),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: ops.try_into().unwrap(),
                ext,
            },
            signatures: vec![].try_into().unwrap(),
        })
    };
    let net = NetworkContext::none();

    // 1. Soroban resources rule (SC-SOROBAN-RES-001..004)
    let res_policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.soroban_resources]
severity = "block"
max_resource_fee_stroops = 1000
max_instructions = 50000
max_read_only_keys = 1
max_read_write_keys = 1
"#,
    )
    .unwrap();

    let tx_over = make_env(
        vec![],
        TransactionExt::V1(SorobanTransactionData {
            ext: SorobanTransactionDataExt::V0,
            resources: SorobanResources {
                footprint: LedgerFootprint {
                    read_only: vec![
                        LedgerKey::ContractCode(LedgerKeyContractCode {
                            hash: Hash([1u8; 32]),
                        }),
                        LedgerKey::ContractCode(LedgerKeyContractCode {
                            hash: Hash([2u8; 32]),
                        }),
                    ]
                    .try_into()
                    .unwrap(),
                    read_write: vec![
                        LedgerKey::ContractCode(LedgerKeyContractCode {
                            hash: Hash([3u8; 32]),
                        }),
                        LedgerKey::ContractCode(LedgerKeyContractCode {
                            hash: Hash([4u8; 32]),
                        }),
                    ]
                    .try_into()
                    .unwrap(),
                },
                instructions: 90_000,
                disk_read_bytes: 100,
                write_bytes: 100,
            },
            resource_fee: 5_000,
        }),
    );
    let insp_over = inspect_env(&tx_over, &net);
    let eval_over = evaluate(&res_policy, &insp_over, EvalOptions::default()).unwrap();
    assert_eq!(eval_over.verdict, Verdict::Block);
    for id in [
        "SC-SOROBAN-RES-001",
        "SC-SOROBAN-RES-002",
        "SC-SOROBAN-RES-003",
        "SC-SOROBAN-RES-004",
    ] {
        assert!(
            eval_over.findings.iter().any(|f| f.rule_id == id),
            "expected {id}"
        );
    }

    // 2. Soroban state lifecycle (SC-SOROBAN-TTL-001..003): extend_to is a relative ledger count
    let ttl_policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.soroban_state_lifecycle]
severity = "block"
allow_restore_footprint = false
allow_extend_ttl = true
max_extend_to_ledgers_ahead = 10000
"#,
    )
    .unwrap();

    // 2a. Within bound offline (extend_to = 5000 <= 10000, reference_ledger: None) -> PASS
    let tx_ttl_ok = make_env(
        vec![Operation {
            source_account: None,
            body: OperationBody::ExtendFootprintTtl(ExtendFootprintTtlOp {
                ext: ExtensionPoint::V0,
                extend_to: 5_000,
            }),
        }],
        TransactionExt::V0,
    );
    let eval_ttl_ok = evaluate(
        &ttl_policy,
        &inspect_env(&tx_ttl_ok, &net),
        EvalOptions::default(),
    )
    .unwrap();
    assert_eq!(eval_ttl_ok.verdict, Verdict::Pass);

    // 2b. Over bound (extend_to = 20000 > 10000) -> BLOCK even when reference_ledger = 55_000_000
    let tx_ttl = make_env(
        vec![
            Operation {
                source_account: None,
                body: OperationBody::RestoreFootprint(RestoreFootprintOp {
                    ext: ExtensionPoint::V0,
                }),
            },
            Operation {
                source_account: None,
                body: OperationBody::ExtendFootprintTtl(ExtendFootprintTtlOp {
                    ext: ExtensionPoint::V0,
                    extend_to: 20_000,
                }),
            },
        ],
        TransactionExt::V0,
    );
    let insp_ttl = inspect_env(&tx_ttl, &net);
    let eval_ttl_mainnet_ref = evaluate(
        &ttl_policy,
        &insp_ttl,
        EvalOptions {
            reference_ledger: Some(55_000_000),
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(eval_ttl_mainnet_ref.verdict, Verdict::Block);
    assert!(eval_ttl_mainnet_ref
        .findings
        .iter()
        .any(|f| f.rule_id == "SC-SOROBAN-TTL-001" && f.status == RuleStatus::Fail));
    assert!(eval_ttl_mainnet_ref
        .findings
        .iter()
        .any(|f| f.rule_id == "SC-SOROBAN-TTL-003" && f.status == RuleStatus::Fail));

    // 2c. Canonical sort order: findings across old and new rules are sorted by (rule_id, xdr_path, severity)
    let mix_policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.classic_account_merge]
severity = "block"
[rules.soroban_state_lifecycle]
severity = "block"
allow_restore_footprint = false
[rules.classic_issuer_controls]
severity = "block"
allow_clawback = false
"#,
    )
    .unwrap();
    let mix_asset = Asset::CreditAlphanum4(AlphaNum4 {
        asset_code: AssetCode4(*b"USDC"),
        issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([5u8; 32]))),
    });
    let tx_mix = make_env(
        vec![
            Operation {
                source_account: None,
                body: OperationBody::RestoreFootprint(RestoreFootprintOp {
                    ext: ExtensionPoint::V0,
                }),
            },
            Operation {
                source_account: None,
                body: OperationBody::Clawback(ClawbackOp {
                    asset: mix_asset,
                    from: MuxedAccount::Ed25519(Uint256([6u8; 32])),
                    amount: 100,
                }),
            },
            Operation {
                source_account: None,
                body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256([9u8; 32]))),
            },
        ],
        TransactionExt::V0,
    );
    let eval_mix = evaluate(
        &mix_policy,
        &inspect_env(&tx_mix, &net),
        EvalOptions::default(),
    )
    .unwrap();
    let ids: Vec<&str> = eval_mix
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec![
            "SC-CLASSIC-001",
            "SC-CLASSIC-ISSUER-001",
            "SC-SOROBAN-TTL-001"
        ]
    );

    // 3. Classic issuer controls (SC-CLASSIC-ISSUER-001..004)
    let issuer_policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.classic_issuer_controls]
severity = "block"
allow_clawback = false
allow_clawback_claimable_balance = false
allow_set_trust_line_flags = false
forbid_enabling_revocable_or_clawback_flags = true
"#,
    )
    .unwrap();

    let asset = Asset::CreditAlphanum4(AlphaNum4 {
        asset_code: AssetCode4(*b"USDC"),
        issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([5u8; 32]))),
    });
    let tx_issuer = make_env(
        vec![
            Operation {
                source_account: None,
                body: OperationBody::Clawback(ClawbackOp {
                    asset: asset.clone(),
                    from: MuxedAccount::Ed25519(Uint256([6u8; 32])),
                    amount: 100,
                }),
            },
            Operation {
                source_account: None,
                body: OperationBody::ClawbackClaimableBalance(ClawbackClaimableBalanceOp {
                    balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([7u8; 32])),
                }),
            },
            Operation {
                source_account: None,
                body: OperationBody::SetTrustLineFlags(SetTrustLineFlagsOp {
                    trustor: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([8u8; 32]))),
                    asset,
                    clear_flags: 0,
                    set_flags: 1,
                }),
            },
            Operation {
                source_account: None,
                body: OperationBody::SetOptions(SetOptionsOp {
                    inflation_dest: None,
                    clear_flags: None,
                    set_flags: Some(0x8),
                    master_weight: None,
                    low_threshold: None,
                    med_threshold: None,
                    high_threshold: None,
                    home_domain: None,
                    signer: None,
                }),
            },
        ],
        TransactionExt::V0,
    );
    let insp_issuer = inspect_env(&tx_issuer, &net);
    let eval_issuer = evaluate(&issuer_policy, &insp_issuer, EvalOptions::default()).unwrap();
    assert_eq!(eval_issuer.verdict, Verdict::Block);
    for id in [
        "SC-CLASSIC-ISSUER-001",
        "SC-CLASSIC-ISSUER-002",
        "SC-CLASSIC-ISSUER-003",
        "SC-CLASSIC-ISSUER-004",
    ] {
        assert!(
            eval_issuer.findings.iter().any(|f| f.rule_id == id),
            "expected {id}"
        );
    }
}

#[test]
fn soroban_contract_wasm_rule_allowlist_denylist_sac_and_indeterminate() {
    use signcheck_policy::{ContractWasmInfo, ContractWasmStatus, IndeterminateAction};

    let net = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();
    let cid_bytes = [0x33; 32];
    let cid_str = stellar_strkey::Strkey::Contract(stellar_strkey::Contract(cid_bytes))
        .to_string()
        .to_string();
    let tx_invoke = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
            fee: 1000,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(InvokeContractArgs {
                        contract_address: ScAddress::Contract(ContractId(Hash(cid_bytes))),
                        function_name: ScSymbol(b"swap".to_vec().try_into().unwrap()),
                        args: VecM::default(),
                    }),
                    auth: VecM::default(),
                }),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    let insp = inspect_env(&tx_invoke, &net);

    let good_hash = "a".repeat(64);
    let bad_hash = "b".repeat(64);

    // 1. Overlap between allowed_wasm_hashes and blocked_wasm_hashes is rejected
    let overlap = Policy::from_toml_str(&format!(
        r#"
schema_version = "1"
[rules.soroban_contract_wasm]
allowed_wasm_hashes = ["{good_hash}"]
blocked_wasm_hashes = ["{good_hash}"]
"#
    ));
    assert!(overlap.is_err());

    let policy = Policy::from_toml_str(&format!(
        r#"
schema_version = "1"
[rules.soroban_contract_wasm]
severity = "block"
on_indeterminate = "block"
allow_stellar_asset_contract = false
allowed_wasm_hashes = ["{good_hash}"]
blocked_wasm_hashes = ["{bad_hash}"]
"#
    ))
    .unwrap();

    // Explain includes soroban_contract_wasm
    let exp = policy.explain();
    assert!(exp
        .enabled_rules
        .iter()
        .any(|r| r.rule_key == "soroban_contract_wasm"));

    // 2. Offline (no RPC resolutions) -> SC-SOROBAN-WASM-004 Indeterminate -> BLOCK
    let eval_off = evaluate(&policy, &insp, EvalOptions::default()).unwrap();
    assert_eq!(eval_off.verdict, Verdict::Block);
    assert!(eval_off
        .findings
        .iter()
        .any(|f| f.rule_id == "SC-SOROBAN-WASM-004" && f.status == RuleStatus::Indeterminate));

    // 3. Allowed Wasm hash -> PASS
    let eval_pass = evaluate(
        &policy,
        &insp,
        EvalOptions {
            contract_wasm_resolutions: vec![ContractWasmInfo {
                contract_id: cid_str.clone(),
                status: ContractWasmStatus::ResolvedWasm,
                resolved_wasm_hash: Some(good_hash.clone()),
                resolved_at_ledger: 5000,
            }],
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(eval_pass.verdict, Verdict::Pass);

    // 4. Blocked Wasm hash -> SC-SOROBAN-WASM-001 -> BLOCK
    let eval_block = evaluate(
        &policy,
        &insp,
        EvalOptions {
            contract_wasm_resolutions: vec![ContractWasmInfo {
                contract_id: cid_str.clone(),
                status: ContractWasmStatus::ResolvedWasm,
                resolved_wasm_hash: Some(bad_hash),
                resolved_at_ledger: 5000,
            }],
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(eval_block.verdict, Verdict::Block);
    assert!(eval_block
        .findings
        .iter()
        .any(|f| f.rule_id == "SC-SOROBAN-WASM-001" && f.status == RuleStatus::Fail));

    // 5. Unlisted Wasm hash -> SC-SOROBAN-WASM-002 -> BLOCK
    let eval_unlisted = evaluate(
        &policy,
        &insp,
        EvalOptions {
            contract_wasm_resolutions: vec![ContractWasmInfo {
                contract_id: cid_str.clone(),
                status: ContractWasmStatus::ResolvedWasm,
                resolved_wasm_hash: Some("c".repeat(64)),
                resolved_at_ledger: 5000,
            }],
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(eval_unlisted.verdict, Verdict::Block);
    assert!(eval_unlisted
        .findings
        .iter()
        .any(|f| f.rule_id == "SC-SOROBAN-WASM-002" && f.status == RuleStatus::Fail));

    // 6. Disallowed Stellar Asset Contract -> SC-SOROBAN-WASM-003 -> BLOCK
    let eval_sac = evaluate(
        &policy,
        &insp,
        EvalOptions {
            contract_wasm_resolutions: vec![ContractWasmInfo {
                contract_id: cid_str,
                status: ContractWasmStatus::ResolvedStellarAsset,
                resolved_wasm_hash: None,
                resolved_at_ledger: 5000,
            }],
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(eval_sac.verdict, Verdict::Block);
    assert!(eval_sac
        .findings
        .iter()
        .any(|f| f.rule_id == "SC-SOROBAN-WASM-003" && f.status == RuleStatus::Fail));

    // 7. Default on_indeterminate derives from severity when omitted:
    //    severity = "warn" -> IndeterminateAction::Warn (Pass unless --fail-on-warn)
    //    severity = "block" -> IndeterminateAction::Block (Block offline)
    let warn_default_policy = Policy::from_toml_str(&format!(
        r#"
schema_version = "1"
[rules.soroban_contract_wasm]
severity = "warn"
allowed_wasm_hashes = ["{good_hash}"]
"#
    ))
    .unwrap();
    let eval_warn_off = evaluate(&warn_default_policy, &insp, EvalOptions::default()).unwrap();
    assert_eq!(eval_warn_off.verdict, Verdict::Pass);
    assert!(eval_warn_off.rule_results.iter().any(|r| {
        r.rule_id == "SC-SOROBAN-WASM-004"
            && r.status == RuleStatus::Indeterminate
            && r.on_indeterminate == IndeterminateAction::Warn
    }));
    let eval_warn_strict = evaluate(
        &warn_default_policy,
        &insp,
        EvalOptions {
            fail_on_warn: true,
            ..EvalOptions::default()
        },
    )
    .unwrap();
    assert_eq!(eval_warn_strict.verdict, Verdict::Block);

    let block_default_policy = Policy::from_toml_str(&format!(
        r#"
schema_version = "1"
[rules.soroban_contract_wasm]
severity = "block"
allowed_wasm_hashes = ["{good_hash}"]
"#
    ))
    .unwrap();
    let eval_block_off = evaluate(&block_default_policy, &insp, EvalOptions::default()).unwrap();
    assert_eq!(eval_block_off.verdict, Verdict::Block);
    assert!(eval_block_off.rule_results.iter().any(|r| {
        r.rule_id == "SC-SOROBAN-WASM-004"
            && r.status == RuleStatus::Indeterminate
            && r.on_indeterminate == IndeterminateAction::Block
    }));
}
