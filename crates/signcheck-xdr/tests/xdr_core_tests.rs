use base64::Engine;
use signcheck_xdr::{
    inspect_bytes, InputFormat, NetworkAlias, NetworkContext, OperationDetail, PayloadType,
    SigncheckXdrError, MAX_BASE64_INPUT_BYTES, MAX_BINARY_INPUT_BYTES,
};
use stellar_xdr::{
    AccountId, AlphaNum4, AssetCode4, ChangeTrustAsset, ChangeTrustOp, ContractExecutable,
    ContractExecutableExternalRef, ContractId, ContractIdPreimage, CreateContractArgs,
    DecoratedSignature, FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
    FeeBumpTransactionInnerTx, Hash, HostFunction, InvokeContractArgs, InvokeHostFunctionOp,
    LedgerFootprint, LedgerKey, LedgerKeyContractCode, Limits, Memo, MuxedAccount, MuxedContract,
    Operation, OperationBody, Preconditions, PublicKey, ScAddress, ScString, ScSymbol, ScVal,
    SequenceNumber, Signature, SignatureHint, SorobanAddressCredentials, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, SorobanResources,
    SorobanTransactionData, SorobanTransactionDataExt, Transaction, TransactionEnvelope,
    TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

fn sample_account_id(seed: u8) -> AccountId {
    AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([seed; 32])))
}

fn sample_muxed(seed: u8) -> MuxedAccount {
    MuxedAccount::Ed25519(Uint256([seed; 32]))
}

fn sample_tx_v1(
    ops: Vec<Operation>,
    sigs: Vec<DecoratedSignature>,
    ext: TransactionExt,
) -> TransactionEnvelope {
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: sample_muxed(1),
            fee: 1000,
            seq_num: SequenceNumber(42),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: ops.try_into().unwrap(),
            ext,
        },
        signatures: sigs.try_into().unwrap(),
    })
}

fn to_xdr_bytes<T: WriteXdr>(v: &T) -> Vec<u8> {
    v.to_xdr(Limits::none()).unwrap()
}

#[test]
fn valid_classic_tx_v1_set_options_account_merge_change_trust_max() {
    let set_options = Operation {
        source_account: None,
        body: OperationBody::SetOptions(stellar_xdr::SetOptionsOp {
            inflation_dest: None,
            clear_flags: Some(1),
            set_flags: Some(2),
            master_weight: Some(0),
            low_threshold: Some(1),
            med_threshold: Some(2),
            high_threshold: Some(3),
            home_domain: None,
            signer: None,
        }),
    };
    let account_merge = Operation {
        source_account: None,
        body: OperationBody::AccountMerge(sample_muxed(2)),
    };
    let change_trust = Operation {
        source_account: None,
        body: OperationBody::ChangeTrust(ChangeTrustOp {
            line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                asset_code: AssetCode4(*b"USDC"),
                issuer: sample_account_id(3),
            }),
            limit: i64::MAX,
        }),
    };
    let sig = DecoratedSignature {
        hint: SignatureHint([0xaa, 0xbb, 0xcc, 0xdd]),
        signature: Signature(vec![1, 2, 3, 4].try_into().unwrap()),
    };

    let env = sample_tx_v1(
        vec![set_options, account_merge, change_trust],
        vec![sig],
        TransactionExt::V0,
    );
    let b64 = base64::engine::general_purpose::STANDARD.encode(to_xdr_bytes(&env));
    let report = inspect_bytes(
        b64.as_bytes(),
        InputFormat::Auto,
        PayloadType::Auto,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap();

    assert_eq!(report.input.payload_type, "transaction_envelope");
    assert_eq!(report.input.envelope_variant.as_deref(), Some("tx_v1"));
    assert_eq!(report.input.tx_hash, None);
    assert_eq!(report.input.signature_count, 1);
    assert!(report.coverage.auth_tree_is_not_execution_trace);

    let tx = report.observations.transaction.unwrap();
    assert_eq!(tx.signatures.signature_count, 1);
    assert_eq!(tx.signatures.signature_hints, vec!["aabbccdd"]);
    assert_eq!(tx.operations.len(), 3);

    match &tx.operations[0].detail {
        OperationDetail::SetOptions {
            mutated_fields,
            master_weight,
            ..
        } => {
            assert_eq!(*master_weight, Some(0));
            assert!(mutated_fields.contains(&"master_weight".to_string()));
            assert!(mutated_fields.contains(&"set_flags".to_string()));
            assert!(mutated_fields.contains(&"clear_flags".to_string()));
        }
        other => panic!("expected SetOptions, got {other:?}"),
    }

    assert!(matches!(
        tx.operations[1].detail,
        OperationDetail::AccountMerge { .. }
    ));

    match &tx.operations[2].detail {
        OperationDetail::ChangeTrust {
            limit_stroops,
            is_max_representable_limit,
            limit_classification,
            ..
        } => {
            assert_eq!(*limit_stroops, i64::MAX);
            assert!(*is_max_representable_limit);
            assert_eq!(*limit_classification, "MAX_REPRESENTABLE_TRUSTLINE_LIMIT");
        }
        other => panic!("expected ChangeTrust, got {other:?}"),
    }
}

#[test]
fn valid_fee_bump_extracts_outer_and_inner_fees() {
    let inner = TransactionV1Envelope {
        tx: Transaction {
            source_account: sample_muxed(1),
            fee: 500,
            seq_num: SequenceNumber(7),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::AccountMerge(sample_muxed(4)),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    };
    let fb = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
        tx: FeeBumpTransaction {
            fee_source: sample_muxed(9),
            fee: 5000,
            inner_tx: FeeBumpTransactionInnerTx::Tx(inner),
            ext: FeeBumpTransactionExt::V0,
        },
        signatures: VecM::default(),
    });

    let report = inspect_bytes(
        &to_xdr_bytes(&fb),
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap();

    let tx = report.observations.transaction.unwrap();
    assert_eq!(tx.envelope_variant, "tx_fee_bump");
    assert_eq!(tx.fee_stroops, 500);
    assert_eq!(tx.outer_fee_stroops, Some(5000));
    assert!(tx.outer_fee_source.is_some());
}

#[test]
fn valid_soroban_invoke_with_nested_auth_footprint_cap84_and_cap85() {
    let muxed_addr = ScAddress::MuxedContract(MuxedContract {
        id: 987654321,
        contract_id: ContractId(Hash([0x11; 32])),
    });
    let sub_inv = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::CreateContractHostFn(CreateContractArgs {
            contract_id_preimage: ContractIdPreimage::Address(
                stellar_xdr::ContractIdPreimageFromAddress {
                    address: ScAddress::Account(sample_account_id(5)),
                    salt: Uint256([0x22; 32]),
                },
            ),
            executable: ContractExecutable::ExternalRef(ContractExecutableExternalRef {
                executable_owner: ScAddress::Contract(ContractId(Hash([0x33; 32]))),
                tag: ScString(b"v1-release".to_vec().try_into().unwrap()),
            }),
        }),
        sub_invocations: VecM::default(),
    };
    let root_inv = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0x44; 32]))),
            function_name: ScSymbol(b"transfer".to_vec().try_into().unwrap()),
            args: vec![ScVal::Address(muxed_addr)].try_into().unwrap(),
        }),
        sub_invocations: vec![sub_inv].try_into().unwrap(),
    };
    let auth_entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: ScAddress::Account(sample_account_id(6)),
            nonce: 123,
            signature_expiration_ledger: 999_999,
            signature: ScVal::Void,
        }),
        root_invocation: root_inv,
    };

    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x44; 32]))),
                function_name: ScSymbol(b"transfer".to_vec().try_into().unwrap()),
                args: VecM::default(),
            }),
            auth: vec![auth_entry.clone()].try_into().unwrap(),
        }),
    };

    let soroban_data = SorobanTransactionData {
        ext: SorobanTransactionDataExt::V0,
        resources: SorobanResources {
            footprint: LedgerFootprint {
                read_only: vec![LedgerKey::ContractCode(LedgerKeyContractCode {
                    hash: Hash([0x55; 32]),
                })]
                .try_into()
                .unwrap(),
                read_write: VecM::default(),
            },
            instructions: 100_000,
            disk_read_bytes: 1024,
            write_bytes: 0,
        },
        resource_fee: 2500,
    };

    let env = sample_tx_v1(vec![op], vec![], TransactionExt::V1(soroban_data));
    let net = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();
    let report = inspect_bytes(
        &to_xdr_bytes(&env),
        InputFormat::Binary,
        PayloadType::Envelope,
        &net,
        "0.1.0",
    )
    .unwrap();

    // CAP-84 preserved
    assert_eq!(report.observations.cap84_addresses.len(), 1);
    let cap84 = &report.observations.cap84_addresses[0];
    assert_eq!(cap84.mux_id, 987654321);
    assert!(cap84.muxed_contract_strkey.starts_with('W'));
    assert!(cap84.contract_id.starts_with('C'));
    assert!(cap84.xdr_path.contains("args[0]"));

    // CAP-85 preserved and flagged unresolved offline
    assert_eq!(report.observations.cap85_executables.len(), 1);
    let cap85 = &report.observations.cap85_executables[0];
    assert_eq!(cap85.tag, "v1-release");
    assert_eq!(cap85.resolution_status, "UNKNOWN");
    assert_eq!(cap85.resolved_wasm_hash, None);

    // Footprint extracted
    let tx = report.observations.transaction.unwrap();
    let soroban = tx.soroban.unwrap();
    assert_eq!(soroban.resource_fee_stroops, 2500);
    assert_eq!(soroban.footprint.read_only.len(), 1);

    // Standalone SorobanAuthorizationEntry also decodes cleanly
    let standalone = inspect_bytes(
        &to_xdr_bytes(&auth_entry),
        InputFormat::Binary,
        PayloadType::Auto,
        &net,
        "0.1.0",
    )
    .unwrap();
    assert_eq!(standalone.input.payload_type, "soroban_auth_entry");
    let sa = standalone.observations.standalone_auth_entry.unwrap();
    assert!(sa.auth_payload_hash.is_some());
    assert_eq!(sa.root_invocation.sub_invocations.len(), 1);
}

#[test]
fn rejects_malformed_truncated_and_trailing_bytes() {
    let env = sample_tx_v1(vec![], vec![], TransactionExt::V0);
    let valid = to_xdr_bytes(&env);

    // Truncated
    let err = inspect_bytes(
        &valid[..valid.len() - 4],
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap_err();
    assert_eq!(err.exit_code(), 3);

    // Trailing bytes
    let mut with_trailing = valid.clone();
    with_trailing.extend_from_slice(&[0xde, 0xad]);
    let err = inspect_bytes(
        &with_trailing,
        InputFormat::Binary,
        PayloadType::Auto,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SigncheckXdrError::XdrTrailingBytes { remaining: 2 }
    ));
    assert_eq!(err.exit_code(), 3);

    // Malformed garbage
    let err = inspect_bytes(
        b"!!!not-base64-or-xdr!!!",
        InputFormat::Auto,
        PayloadType::Auto,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap_err();
    assert_eq!(err.exit_code(), 3);
}

#[test]
fn rejects_oversized_binary_and_base64_inputs() {
    let big_bin = vec![0u8; MAX_BINARY_INPUT_BYTES + 1];
    let err = inspect_bytes(
        &big_bin,
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap_err();
    assert!(matches!(err, SigncheckXdrError::InputTooLarge { .. }));
    assert_eq!(err.exit_code(), 3);

    let big_b64 = vec![b'A'; MAX_BASE64_INPUT_BYTES + 1];
    let err = inspect_bytes(
        &big_b64,
        InputFormat::Base64,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap_err();
    assert!(matches!(err, SigncheckXdrError::InputTooLarge { .. }));
    assert_eq!(err.exit_code(), 3);
}

#[test]
fn rejects_excessive_recursion_depth_and_scval_budget() {
    // 1. Recursive auth invocation depth > 32
    let mut inv = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0x01; 32]))),
            function_name: ScSymbol(b"f".to_vec().try_into().unwrap()),
            args: VecM::default(),
        }),
        sub_invocations: VecM::default(),
    };
    for _ in 0..35 {
        inv = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x01; 32]))),
                function_name: ScSymbol(b"f".to_vec().try_into().unwrap()),
                args: VecM::default(),
            }),
            sub_invocations: vec![inv].try_into().unwrap(),
        };
    }
    let deep_entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: inv,
    };
    let err = inspect_bytes(
        &to_xdr_bytes(&deep_entry),
        InputFormat::Binary,
        PayloadType::AuthEntry,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SigncheckXdrError::XdrLimitExceeded { .. } | SigncheckXdrError::AuthDepthExceeded { .. }
    ));
    assert_eq!(err.exit_code(), 3);

    // 2. Excessive SCVal nodes (> 10_000) in flat Vec
    let many_vals: Vec<ScVal> = (0..10_005).map(ScVal::U32).collect();
    let big_scval_entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x02; 32]))),
                function_name: ScSymbol(b"bulk".to_vec().try_into().unwrap()),
                args: vec![ScVal::Vec(Some(many_vals.try_into().unwrap()))]
                    .try_into()
                    .unwrap(),
            }),
            sub_invocations: VecM::default(),
        },
    };
    let err = inspect_bytes(
        &to_xdr_bytes(&big_scval_entry),
        InputFormat::Binary,
        PayloadType::AuthEntry,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap_err();
    assert!(matches!(err, SigncheckXdrError::ScValBudgetExceeded { .. }));
    assert_eq!(err.exit_code(), 3);
}

#[test]
fn network_context_isolation_and_conflict_rejection() {
    let env = sample_tx_v1(vec![], vec![], TransactionExt::V0);
    let raw = to_xdr_bytes(&env);

    // Level A: no network -> tx_hash is None
    let r_none = inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap();
    assert_eq!(r_none.input.tx_hash, None);
    assert_eq!(r_none.network_context.network_id, None);
    assert!(!r_none.coverage.network_aware);

    // Level B: mainnet vs testnet produce distinct network_id and tx_hash
    let mainnet = NetworkContext::resolve(Some(NetworkAlias::Mainnet), None).unwrap();
    let testnet = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();
    let r_main = inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &mainnet,
        "0.1.0",
    )
    .unwrap();
    let r_test = inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &testnet,
        "0.1.0",
    )
    .unwrap();
    assert!(r_main.input.tx_hash.is_some());
    assert!(r_test.input.tx_hash.is_some());
    assert_ne!(r_main.input.tx_hash, r_test.input.tx_hash);
    assert_ne!(
        r_main.network_context.network_id,
        r_test.network_context.network_id
    );

    // Conflicting alias + passphrase -> exit 3
    let conflict = NetworkContext::resolve(
        Some(NetworkAlias::Mainnet),
        Some("Wrong Passphrase".to_string()),
    )
    .unwrap_err();
    assert!(matches!(
        conflict,
        SigncheckXdrError::NetworkConflict { .. }
    ));
    assert_eq!(conflict.exit_code(), 3);
}

#[test]
fn footprint_scval_budget_and_cap84_in_footprint_and_create_contract_and_set_options_signer_key() {
    use stellar_xdr::{
        ContractDataDurability, LedgerKeyContractData, SetOptionsOp, Signer, SignerKey,
    };

    // 1. >10,000 ScVal nodes inside footprint.read_only -> ScValBudgetExceeded (exit 3)
    let many_vals: Vec<ScVal> = (0..10_010).map(ScVal::U32).collect();
    let big_fp_env = sample_tx_v1(
        vec![],
        vec![],
        TransactionExt::V1(SorobanTransactionData {
            ext: SorobanTransactionDataExt::V0,
            resources: SorobanResources {
                footprint: LedgerFootprint {
                    read_only: vec![LedgerKey::ContractData(LedgerKeyContractData {
                        contract: ScAddress::Contract(ContractId(Hash([0x01; 32]))),
                        key: ScVal::Vec(Some(many_vals.try_into().unwrap())),
                        durability: ContractDataDurability::Persistent,
                    })]
                    .try_into()
                    .unwrap(),
                    read_write: VecM::default(),
                },
                instructions: 100,
                disk_read_bytes: 0,
                write_bytes: 0,
            },
            resource_fee: 100,
        }),
    );
    let err = inspect_bytes(
        &to_xdr_bytes(&big_fp_env),
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap_err();
    assert!(matches!(err, SigncheckXdrError::ScValBudgetExceeded { .. }));
    assert_eq!(err.exit_code(), 3);

    // 2. CAP-84 W... in footprint.read_only AND CreateContract preimage + SetOptions signer_key
    let muxed_fp = ScAddress::MuxedContract(MuxedContract {
        id: 111,
        contract_id: ContractId(Hash([0x12; 32])),
    });
    let muxed_cc = ScAddress::MuxedContract(MuxedContract {
        id: 222,
        contract_id: ContractId(Hash([0x34; 32])),
    });
    let ops = vec![
        Operation {
            source_account: None,
            body: OperationBody::SetOptions(SetOptionsOp {
                inflation_dest: None,
                clear_flags: None,
                set_flags: None,
                master_weight: None,
                low_threshold: None,
                med_threshold: None,
                high_threshold: None,
                home_domain: None,
                signer: Some(Signer {
                    key: SignerKey::Ed25519(Uint256([0x77; 32])),
                    weight: 5,
                }),
            }),
        },
        Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: HostFunction::CreateContract(CreateContractArgs {
                    contract_id_preimage: ContractIdPreimage::Address(
                        stellar_xdr::ContractIdPreimageFromAddress {
                            address: muxed_cc,
                            salt: Uint256([0x56; 32]),
                        },
                    ),
                    executable: ContractExecutable::Wasm(Hash([0x88; 32])),
                }),
                auth: VecM::default(),
            }),
        },
    ];
    let env = sample_tx_v1(
        ops,
        vec![],
        TransactionExt::V1(SorobanTransactionData {
            ext: SorobanTransactionDataExt::V0,
            resources: SorobanResources {
                footprint: LedgerFootprint {
                    read_only: vec![LedgerKey::ContractData(LedgerKeyContractData {
                        contract: muxed_fp,
                        key: ScVal::Void,
                        durability: ContractDataDurability::Persistent,
                    })]
                    .try_into()
                    .unwrap(),
                    read_write: VecM::default(),
                },
                instructions: 100,
                disk_read_bytes: 0,
                write_bytes: 0,
            },
            resource_fee: 100,
        }),
    );
    let report = inspect_bytes(
        &to_xdr_bytes(&env),
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap();

    assert_eq!(report.observations.cap84_addresses.len(), 2);
    assert!(report
        .observations
        .cap84_addresses
        .iter()
        .any(|c| c.mux_id == 111 && c.xdr_path.contains("footprint.read_only[0]")));
    assert!(report
        .observations
        .cap84_addresses
        .iter()
        .any(|c| c.mux_id == 222 && c.xdr_path.contains("contract_id_preimage.address")));

    let tx = report.observations.transaction.unwrap();
    match &tx.operations[0].detail {
        OperationDetail::SetOptions {
            signer_key,
            signer_weight,
            ..
        } => {
            assert_eq!(*signer_weight, Some(5));
            assert!(signer_key.as_deref().is_some_and(|k| k.starts_with('G')));
        }
        other => panic!("expected SetOptions, got {other:?}"),
    }
}
