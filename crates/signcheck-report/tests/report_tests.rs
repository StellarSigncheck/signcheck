use signcheck_policy::{evaluate, EvalOptions, Policy};
use signcheck_report::{
    render_human, render_json, render_sarif, Report, SARIF_SCHEMA_URL, SARIF_VERSION,
};
use signcheck_xdr::{inspect_bytes, InputFormat, NetworkContext, PayloadType};
use stellar_xdr::{
    Limits, Memo, MuxedAccount, Operation, OperationBody, Preconditions, SequenceNumber,
    Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM,
    WriteXdr,
};

fn build_tx(ops: Vec<Operation>) -> Vec<u8> {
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
    env.to_xdr(Limits::none()).unwrap()
}

#[test]
fn report_json_human_and_sarif_are_deterministic_and_conformant() {
    let policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.classic_account_merge]
severity = "block"
[rules.classic_time_bounds]
severity = "warn"
require_time_bounds = true
"#,
    )
    .unwrap();

    let raw = build_tx(vec![Operation {
        source_account: None,
        body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256([2u8; 32]))),
    }]);

    let insp1 = inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap();
    let eval1 = evaluate(&policy, &insp1, EvalOptions::default()).unwrap();
    let rep1 = Report::from_check(insp1, eval1);

    let insp2 = inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap();
    let eval2 = evaluate(&policy, &insp2, EvalOptions::default()).unwrap();
    let rep2 = Report::from_check(insp2, eval2);

    // Byte-for-byte determinism
    let j1 = render_json(&rep1).unwrap();
    let j2 = render_json(&rep2).unwrap();
    assert_eq!(j1, j2);
    assert!(j1.ends_with('\n'));

    let h1 = render_human(&rep1);
    let h2 = render_human(&rep2);
    assert_eq!(h1, h2);
    assert!(!h1.contains('\u{2014}'));

    let s1 = render_sarif(&rep1, "tx.xdr").unwrap();
    let s2 = render_sarif(&rep2, "tx.xdr").unwrap();
    assert_eq!(s1, s2);

    // Zero non-runtime evidence strings
    for forbidden in ["UNIT_TEST", "INTEGRATION_TEST", "SOURCE_REVIEWED"] {
        assert!(!j1.contains(forbidden));
        assert!(!s1.contains(forbidden));
    }

    // Verify canonical JSON schema fields
    let jv: serde_json::Value = serde_json::from_str(&j1).unwrap();
    assert_eq!(jv["report_schema_version"], "1");
    assert_eq!(jv["analysis_mode"], "offline");
    assert_eq!(jv["verdict"], "BLOCK");
    assert_eq!(jv["coverage"]["auth_tree_is_not_execution_trace"], true);
    assert_eq!(jv["policy"]["schema_version"], "1");

    // Verify SARIF 2.1.0 structure
    let sv: serde_json::Value = serde_json::from_str(&s1).unwrap();
    assert_eq!(sv["$schema"], SARIF_SCHEMA_URL);
    assert_eq!(sv["version"], SARIF_VERSION);
    let driver = &sv["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "stellar-signcheck");
    assert_eq!(driver["rules"].as_array().unwrap().len(), 30);

    let results = sv["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["ruleId"], "SC-CLASSIC-001");
    assert_eq!(results[0]["level"], "error");
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "tx.xdr"
    );
    assert_eq!(results[1]["ruleId"], "SC-CLASSIC-007");
    assert_eq!(results[1]["level"], "warning");
}

#[test]
fn sarif_clean_pass_emits_empty_results() {
    let policy = Policy::from_toml_str(
        r#"
schema_version = "1"
[rules.classic_account_merge]
severity = "block"
"#,
    )
    .unwrap();
    let raw = build_tx(vec![]);
    let insp = inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap();
    let eval = evaluate(&policy, &insp, EvalOptions::default()).unwrap();
    let rep = Report::from_check(insp, eval);

    let sarif = render_sarif(&rep, "-").unwrap();
    let sv: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    assert_eq!(sv["version"], "2.1.0");
    assert_eq!(sv["runs"][0]["results"].as_array().unwrap().len(), 0);
}

#[test]
fn human_output_displays_details_and_policy_evidence_class_is_not_decoded_xdr() {
    use signcheck_xdr::{NetworkAlias, NetworkContext};
    use stellar_xdr::{SetOptionsOp, Signer, SignerKey};

    let policy = Policy::from_toml_str(
        r#"
schema_version = "1"
expected_network = "mainnet"
[rules.classic_account_merge]
severity = "block"
"#,
    )
    .unwrap();
    let raw = build_tx(vec![
        Operation {
            source_account: None,
            body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256([2u8; 32]))),
        },
        Operation {
            source_account: None,
            body: OperationBody::SetOptions(SetOptionsOp {
                inflation_dest: None,
                clear_flags: None,
                set_flags: None,
                master_weight: Some(0),
                low_threshold: None,
                med_threshold: None,
                high_threshold: None,
                home_domain: None,
                signer: Some(Signer {
                    key: SignerKey::Ed25519(Uint256([3u8; 32])),
                    weight: 5,
                }),
            }),
        },
    ]);
    let testnet = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();
    let insp = inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &testnet,
        "0.1.0",
    )
    .unwrap();
    let eval = evaluate(&policy, &insp, EvalOptions::default()).unwrap();
    let rep = Report::from_check(insp, eval);

    let human = render_human(&rep);
    assert!(human.contains("destination=G"));
    assert!(human.contains("signer_key=G"));

    let json: serde_json::Value = serde_json::from_str(&render_json(&rep).unwrap()).unwrap();
    let policy_finding = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "SC-POLICY-001")
        .unwrap();
    assert_ne!(policy_finding["evidence_class"], "DECODED_XDR");
    let policy_src = json["evidence_sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["source_type"] == "policy_toml")
        .unwrap();
    assert_ne!(policy_src["evidence_class"], "DECODED_XDR");
}
