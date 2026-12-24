use proptest::prelude::*;
use signcheck_policy::{
    compute_verdict, evaluate, EvalOptions, IndeterminateAction, Policy, RuleResult, RuleStatus,
    Severity, Verdict,
};
use signcheck_xdr::{inspect_bytes, InputFormat, NetworkContext, PayloadType};
use stellar_xdr::{
    Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction, TransactionEnvelope,
    TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

fn tx_with_fee(fee: u32) -> signcheck_xdr::InspectionReport {
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
            fee,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: VecM::default(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    let raw = env.to_xdr(Limits::none()).unwrap();
    inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap()
}

fn arb_severity() -> impl Strategy<Value = Severity> {
    prop_oneof![
        Just(Severity::Block),
        Just(Severity::Warn),
        Just(Severity::Info)
    ]
}

fn arb_status() -> impl Strategy<Value = RuleStatus> {
    prop_oneof![
        Just(RuleStatus::Pass),
        Just(RuleStatus::Fail),
        Just(RuleStatus::Indeterminate)
    ]
}

fn arb_ind_action() -> impl Strategy<Value = IndeterminateAction> {
    prop_oneof![
        Just(IndeterminateAction::Block),
        Just(IndeterminateAction::Warn)
    ]
}

fn arb_rule_result() -> impl Strategy<Value = RuleResult> {
    (
        "[A-Z]{2}-[A-Z]{4,8}-00[1-9]",
        arb_severity(),
        arb_status(),
        arb_ind_action(),
    )
        .prop_map(|(rule_id, severity, status, on_indeterminate)| RuleResult {
            rule_id,
            severity,
            status,
            on_indeterminate,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_determinism_identical_inputs_identical_json(fee in 0u32..100_000, ceiling in 0i64..100_000) {
        let policy = Policy::from_toml_str(&format!(
            "schema_version = \"1\"\n[rules.classic_max_fee]\nmax_fee_stroops = {ceiling}\n"
        )).unwrap();
        let report = tx_with_fee(fee);
        let e1 = evaluate(&policy, &report, EvalOptions::default()).unwrap();
        let e2 = evaluate(&policy, &report, EvalOptions::default()).unwrap();
        prop_assert_eq!(
            serde_json::to_string(&e1).unwrap(),
            serde_json::to_string(&e2).unwrap()
        );
    }

    #[test]
    fn prop_fail_closed_verdict_invariant(results in prop::collection::vec(arb_rule_result(), 0..20), fail_on_warn in any::<bool>()) {
        let verdict = compute_verdict(&results, fail_on_warn);
        let has_hard_block = results.iter().any(|r| {
            (r.status == RuleStatus::Fail && r.severity == Severity::Block)
                || (r.status == RuleStatus::Indeterminate && r.on_indeterminate == IndeterminateAction::Block)
        });
        if has_hard_block {
            prop_assert_eq!(verdict, Verdict::Block);
        }
    }

    #[test]
    fn prop_warn_promotion_monotonicity(results in prop::collection::vec(arb_rule_result(), 0..20)) {
        let v_off = compute_verdict(&results, false);
        let v_on = compute_verdict(&results, true);
        if v_off == Verdict::Block {
            prop_assert_eq!(v_on, Verdict::Block);
        }
    }

    #[test]
    fn prop_fee_ceiling_monotonicity(fee in 0u32..1_000_000, c1 in 0i64..500_000, delta in 0i64..500_000) {
        let c2 = c1 + delta;
        let p1 = Policy::from_toml_str(&format!(
            "schema_version = \"1\"\n[rules.classic_max_fee]\nmax_fee_stroops = {c1}\n"
        )).unwrap();
        let p2 = Policy::from_toml_str(&format!(
            "schema_version = \"1\"\n[rules.classic_max_fee]\nmax_fee_stroops = {c2}\n"
        )).unwrap();
        let report = tx_with_fee(fee);
        let e1 = evaluate(&p1, &report, EvalOptions::default()).unwrap();
        let e2 = evaluate(&p2, &report, EvalOptions::default()).unwrap();
        if e1.verdict == Verdict::Pass {
            prop_assert_eq!(e2.verdict, Verdict::Pass);
        }
        if i64::from(fee) > c1 {
            prop_assert_eq!(e1.verdict, Verdict::Block);
        }
    }

    #[test]
    fn prop_parser_panic_freedom(arbitrary in ".*") {
        let _ = Policy::from_toml_str(&arbitrary);
    }
}
