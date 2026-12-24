use std::time::Instant;

use signcheck_policy::{evaluate, EvalOptions, Policy};
use signcheck_report::{render_json, render_sarif, Report};
use signcheck_xdr::{inspect_bytes, InputFormat, NetworkAlias, NetworkContext, PayloadType};
use stellar_xdr::{
    AccountId, AlphaNum4, AssetCode4, BytesM, ChangeTrustAsset, ChangeTrustOp, ContractId, Hash,
    HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Limits, Memo, MuxedAccount, Operation,
    OperationBody, Preconditions, PublicKey, ScAddress, ScBytes, ScSymbol, ScVal, SequenceNumber,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, TimeBounds, TimePoint, Transaction, TransactionEnvelope, TransactionExt,
    TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

fn build_policy() -> Policy {
    Policy::from_toml_str(
        r#"
schema_version = "1"
expected_network = "testnet"
[rules.classic_account_merge]
severity = "block"
[rules.classic_set_options_signers]
severity = "block"
[rules.classic_set_options_flags]
severity = "block"
[rules.classic_change_trust]
severity = "block"
disallow_max_limit = true
max_limit_stroops = 1000000000
[rules.classic_clawback]
severity = "block"
[rules.classic_max_fee]
severity = "block"
max_fee_stroops = 100000
[rules.classic_time_bounds]
severity = "block"
require_time_bounds = true
disallow_open_max_time = true
max_validity_window_secs = 86400
[rules.soroban_sub_invocations]
severity = "block"
max_depth = 8
[rules.soroban_contracts]
severity = "block"
[rules.soroban_auth_expiration]
severity = "block"
max_expiration_ledger = 9999999
[rules.soroban_deployments]
severity = "block"
[rules.soroban_footprint_writes]
severity = "block"
disallow_contract_instance_writes = true
disallow_contract_code_writes = true
[rules.cap84_muxed_contracts]
severity = "warn"
[rules.cap85_external_executables]
severity = "block"
"#,
    )
    .unwrap()
}

fn build_standard_envelope() -> Vec<u8> {
    let mut ops = Vec::new();
    for i in 0u8..12 {
        ops.push(Operation {
            source_account: None,
            body: OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                    asset_code: AssetCode4(*b"USDC"),
                    issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([i + 1; 32]))),
                }),
                limit: 100_000,
            }),
        });
    }
    let auth = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x11; 32]))),
                function_name: ScSymbol(b"transfer".to_vec().try_into().unwrap()),
                args: vec![ScVal::Bytes(ScBytes(
                    BytesM::try_from(vec![0xab; 512]).unwrap(),
                ))]
                .try_into()
                .unwrap(),
            }),
            sub_invocations: VecM::default(),
        },
    };
    ops.push(Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x11; 32]))),
                function_name: ScSymbol(b"transfer".to_vec().try_into().unwrap()),
                args: vec![ScVal::Bytes(ScBytes(
                    BytesM::try_from(vec![0xcd; 512]).unwrap(),
                ))]
                .try_into()
                .unwrap(),
            }),
            auth: vec![auth].try_into().unwrap(),
        }),
    });

    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
            fee: 1000,
            seq_num: SequenceNumber(42),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_700_000_000),
                max_time: TimePoint(1_700_003_600),
            }),
            memo: Memo::None,
            operations: ops.try_into().unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    env.to_xdr(Limits::none()).unwrap()
}

fn build_large_100k_envelope() -> Vec<u8> {
    // ~98 KiB XDR envelope within the 1 MiB / 10,000 SCVal node budget
    let chunks: Vec<ScVal> = (0..100)
        .map(|i| ScVal::Bytes(ScBytes(BytesM::try_from(vec![i as u8; 960]).unwrap())))
        .collect();
    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x22; 32]))),
                function_name: ScSymbol(b"batch_exec".to_vec().try_into().unwrap()),
                args: vec![ScVal::Vec(Some(chunks.try_into().unwrap()))]
                    .try_into()
                    .unwrap(),
            }),
            auth: VecM::default(),
        }),
    };
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([2u8; 32])),
            fee: 5000,
            seq_num: SequenceNumber(99),
            cond: Preconditions::Time(TimeBounds {
                min_time: TimePoint(1_700_000_000),
                max_time: TimePoint(1_700_003_600),
            }),
            memo: Memo::None,
            operations: vec![op].try_into().unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    env.to_xdr(Limits::none()).unwrap()
}

fn run_bench(name: &str, xdr: &[u8], policy: &Policy, net: &NetworkContext, include_sarif: bool) {
    let warmup = 20;
    let iters = 200;

    for _ in 0..warmup {
        let insp = inspect_bytes(
            xdr,
            InputFormat::Binary,
            PayloadType::Envelope,
            net,
            "0.1.0",
        )
        .unwrap();
        let eval = evaluate(policy, &insp, EvalOptions::default()).unwrap();
        let rep = Report::from_check(insp, eval);
        let _ = render_json(&rep).unwrap();
        if include_sarif {
            let _ = render_sarif(&rep, "bench.xdr").unwrap();
        }
    }

    let mut samples_ms = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        let insp = inspect_bytes(
            xdr,
            InputFormat::Binary,
            PayloadType::Envelope,
            net,
            "0.1.0",
        )
        .unwrap();
        let eval = evaluate(policy, &insp, EvalOptions::default()).unwrap();
        let rep = Report::from_check(insp, eval);
        let _ = render_json(&rep).unwrap();
        if include_sarif {
            let _ = render_sarif(&rep, "bench.xdr").unwrap();
        }
        samples_ms.push(start.elapsed().as_secs_f64() * 1000.0);
    }

    samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let min = samples_ms[0];
    let p50 = samples_ms[iters / 2];
    let p95 = samples_ms[(iters * 95) / 100];
    let p99 = samples_ms[(iters * 99) / 100];
    let mean = samples_ms.iter().sum::<f64>() / (iters as f64);

    println!(
        "{name} | bytes={} | iters={} | min={min:.3}ms | p50={p50:.3}ms | p95={p95:.3}ms | p99={p99:.3}ms | mean={mean:.3}ms",
        xdr.len(),
        iters
    );
}

fn main() {
    let policy = build_policy();
    let net = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();

    let std_env = build_standard_envelope();
    let large_env = build_large_100k_envelope();

    run_bench("standard_envelope_json", &std_env, &policy, &net, false);
    run_bench(
        "large_100k_envelope_json_sarif",
        &large_env,
        &policy,
        &net,
        true,
    );
}
