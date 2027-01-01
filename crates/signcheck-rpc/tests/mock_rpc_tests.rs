use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use base64::Engine;
use serde_json::{json, Value};
use signcheck_policy::Cap85ResolutionStatus;
use signcheck_rpc::{
    enrich_inspection, ContractWasmResolutionStatus, RpcClient, RpcConfig, RpcError,
    MAX_RESPONSE_BYTES,
};
use signcheck_xdr::{
    inspect_bytes, InputFormat, NetworkAlias, NetworkContext, PayloadType, TESTNET_PASSPHRASE,
};
use stellar_xdr::{
    AccountEntry, AccountEntryExt, AccountId, Asset, ContractCodeEntry, ContractCodeEntryExt,
    ContractDataDurability, ContractDataEntry, ContractExecutable, ContractExecutableExternalRef,
    ContractIdPreimage, CreateContractArgs, ExtensionPoint, Hash, HostFunction,
    InvokeHostFunctionOp, LedgerEntryData, LedgerKey, LedgerKeyAccount, LedgerKeyContractCode,
    LedgerKeyContractData, Limits, Memo, MuxedAccount, Operation, OperationBody, Preconditions,
    PublicKey, ScAddress, ScBytes, ScString, ScVal, SequenceNumber, SetOptionsOp, String32,
    Thresholds, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256,
    VecM, WriteXdr,
};

struct MockBehavior {
    passphrase: String,
    latest_ledger: u32,
    entries: HashMap<String, (String, Option<u32>)>,
    http_status: u16,
    redirect_to: Option<String>,
    oversized: bool,
    delay_ms: u64,
}

impl Default for MockBehavior {
    fn default() -> Self {
        Self {
            passphrase: TESTNET_PASSPHRASE.to_string(),
            latest_ledger: 5000,
            entries: HashMap::new(),
            http_status: 200,
            redirect_to: None,
            oversized: false,
            delay_ms: 0,
        }
    }
}

fn spawn_mock_rpc(behavior: MockBehavior, max_requests: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let behavior = Arc::new(behavior);

    thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let b = Arc::clone(&behavior);
            let mut req_bytes = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdrs = String::from_utf8_lossy(&req_bytes[..pos]);
                        for line in hdrs.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if req_bytes.len() >= end + content_len {
                        break;
                    }
                }
            }
            if req_bytes.is_empty() {
                continue;
            }
            if b.delay_ms > 0 {
                thread::sleep(Duration::from_millis(b.delay_ms));
            }
            if let Some(loc) = &b.redirect_to {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
                continue;
            }
            if b.http_status != 200 {
                let resp = format!(
                    "HTTP/1.1 {} Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror",
                    b.http_status
                );
                let _ = stream.write_all(resp.as_bytes());
                continue;
            }
            if b.oversized {
                let body = vec![b'a'; MAX_RESPONSE_BYTES + 1024];
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
                continue;
            }

            let body_slice = match header_end {
                Some(end) if end <= req_bytes.len() => &req_bytes[end..],
                _ => b"{}",
            };
            let v: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
            let method = v["method"].as_str().unwrap_or("");

            let result = match method {
                "getNetwork" => json!({
                    "passphrase": b.passphrase,
                    "protocolVersion": 30
                }),
                "getLatestLedger" => json!({
                    "id": "ab".repeat(32),
                    "sequence": b.latest_ledger,
                    "protocolVersion": 30
                }),
                "getLedgerEntries" => {
                    let keys = v["params"]["keys"].as_array().cloned().unwrap_or_default();
                    let mut out = Vec::new();
                    for k in keys {
                        if let Some(ks) = k.as_str() {
                            if let Some((xdr, live_until)) = b.entries.get(ks) {
                                let mut obj = json!({ "key": ks, "xdr": xdr });
                                if let Some(lu) = live_until {
                                    obj["liveUntilLedgerSeq"] = json!(lu);
                                }
                                out.push(obj);
                            }
                        }
                    }
                    json!({
                        "entries": out,
                        "latestLedger": b.latest_ledger
                    })
                }
                _ => json!(null),
            };

            let resp_body = json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    format!("http://{addr}")
}

fn sample_account_id(byte: u8) -> AccountId {
    AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([byte; 32])))
}

fn cap85_report(owner_byte: u8, tag: &str) -> signcheck_xdr::InspectionReport {
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
            fee: 1000,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::CreateContract(CreateContractArgs {
                        contract_id_preimage: ContractIdPreimage::Asset(Asset::Native),
                        executable: ContractExecutable::ExternalRef(
                            ContractExecutableExternalRef {
                                executable_owner: ScAddress::Account(sample_account_id(owner_byte)),
                                tag: ScString(tag.as_bytes().to_vec().try_into().unwrap()),
                            },
                        ),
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
    let raw = env.to_xdr(Limits::none()).unwrap();
    inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap(),
        "0.1.0",
    )
    .unwrap()
}

fn make_cap85_entries(
    owner_byte: u8,
    tag: &str,
    val: ScVal,
    include_code: Option<[u8; 32]>,
    live_until: Option<u32>,
) -> HashMap<String, (String, Option<u32>)> {
    let mut map = HashMap::new();
    let contract = ScAddress::Account(sample_account_id(owner_byte));
    let sc_tag = ScString(tag.as_bytes().to_vec().try_into().unwrap());
    let lk = LedgerKey::ContractData(LedgerKeyContractData {
        contract: contract.clone(),
        key: ScVal::ExecutableTag(sc_tag.clone()),
        durability: ContractDataDurability::Persistent,
    });
    let ld = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract,
        key: ScVal::ExecutableTag(sc_tag),
        durability: ContractDataDurability::Persistent,
        val,
    });
    let b64_k =
        base64::engine::general_purpose::STANDARD.encode(lk.to_xdr(Limits::none()).unwrap());
    let b64_v =
        base64::engine::general_purpose::STANDARD.encode(ld.to_xdr(Limits::none()).unwrap());
    map.insert(b64_k, (b64_v, live_until));

    if let Some(hash_bytes) = include_code {
        let clk = LedgerKey::ContractCode(LedgerKeyContractCode {
            hash: Hash(hash_bytes),
        });
        let cld = LedgerEntryData::ContractCode(ContractCodeEntry {
            ext: ContractCodeEntryExt::V0,
            hash: Hash(hash_bytes),
            code: b"\x00asm".to_vec().try_into().unwrap(),
        });
        let b64_ck =
            base64::engine::general_purpose::STANDARD.encode(clk.to_xdr(Limits::none()).unwrap());
        let b64_cv =
            base64::engine::general_purpose::STANDARD.encode(cld.to_xdr(Limits::none()).unwrap());
        map.insert(b64_ck, (b64_cv, live_until));
    }
    map
}

#[test]
fn cap85_two_pass_happy_path_and_indeterminate_cases() {
    let hash_bytes = [0xab; 32];
    let hash_hex = hex::encode(hash_bytes);
    let net = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();
    let rep = cap85_report(0x44, "v1");

    // 1. Happy path -> RESOLVED
    let url = spawn_mock_rpc(
        MockBehavior {
            entries: make_cap85_entries(
                0x44,
                "v1",
                ScVal::Bytes(ScBytes(hash_bytes.to_vec().try_into().unwrap())),
                Some(hash_bytes),
                Some(9000),
            ),
            ..MockBehavior::default()
        },
        4,
    );
    let client = RpcClient::new(RpcConfig {
        url,
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    let enriched = enrich_inspection(&client, &rep, &net).unwrap();
    assert_eq!(enriched.ledger_sequence, 5000);
    assert_eq!(enriched.cap85_resolutions.len(), 1);
    let r = &enriched.cap85_resolutions[0];
    assert_eq!(r.status, Cap85ResolutionStatus::Resolved);
    assert_eq!(r.resolved_wasm_hash.as_deref(), Some(hash_hex.as_str()));
    assert!(r.code_exists);
    assert_eq!(r.code_live_until_ledger, Some(9000));
    assert!(r.external_ref_mutable);

    // 2. Missing entry -> IndeterminateMissingEntry
    let url_miss = spawn_mock_rpc(MockBehavior::default(), 3);
    let c_miss = RpcClient::new(RpcConfig {
        url: url_miss,
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    let e_miss = enrich_inspection(&c_miss, &rep, &net).unwrap();
    assert_eq!(
        e_miss.cap85_resolutions[0].status,
        Cap85ResolutionStatus::IndeterminateMissingEntry
    );

    // 3. Invalid value (wrong length bytes) -> IndeterminateInvalidValue
    let url_bad = spawn_mock_rpc(
        MockBehavior {
            entries: make_cap85_entries(
                0x44,
                "v1",
                ScVal::Bytes(ScBytes(vec![1, 2, 3].try_into().unwrap())),
                None,
                Some(9000),
            ),
            ..MockBehavior::default()
        },
        3,
    );
    let c_bad = RpcClient::new(RpcConfig {
        url: url_bad,
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    let e_bad = enrich_inspection(&c_bad, &rep, &net).unwrap();
    assert_eq!(
        e_bad.cap85_resolutions[0].status,
        Cap85ResolutionStatus::IndeterminateInvalidValue
    );

    // 4. Missing ContractCode (Pass 2) -> IndeterminateMissingCode
    let url_nocode = spawn_mock_rpc(
        MockBehavior {
            entries: make_cap85_entries(
                0x44,
                "v1",
                ScVal::Bytes(ScBytes(hash_bytes.to_vec().try_into().unwrap())),
                None,
                Some(9000),
            ),
            ..MockBehavior::default()
        },
        4,
    );
    let c_nocode = RpcClient::new(RpcConfig {
        url: url_nocode,
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    let e_nocode = enrich_inspection(&c_nocode, &rep, &net).unwrap();
    assert_eq!(
        e_nocode.cap85_resolutions[0].status,
        Cap85ResolutionStatus::IndeterminateMissingCode
    );
}

#[test]
fn network_mismatch_transport_hardening_and_set_options_hydration() {
    let rep = cap85_report(0x44, "v1");

    // 1. NetworkMismatch when RPC returns testnet but operator declared mainnet
    let url_net = spawn_mock_rpc(MockBehavior::default(), 1);
    let c_net = RpcClient::new(RpcConfig {
        url: url_net,
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    let mainnet = NetworkContext::resolve(Some(NetworkAlias::Mainnet), None).unwrap();
    let err = enrich_inspection(&c_net, &rep, &mainnet).unwrap_err();
    assert!(matches!(err, RpcError::NetworkMismatch { .. }));
    assert_eq!(err.exit_code(), 3);

    // 2. Transport config hardening & header redaction
    let non_loopback = RpcClient::new(RpcConfig {
        url: "http://example.com/rpc".to_string(),
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    });
    assert_eq!(non_loopback.unwrap_err().exit_code(), 3);

    let loopback_no_flag = RpcClient::new(RpcConfig {
        url: "http://127.0.0.1:8000".to_string(),
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: false,
    });
    assert_eq!(loopback_no_flag.unwrap_err().exit_code(), 3);

    let cfg_secret = RpcConfig {
        url: "https://user:pass@rpc.example.com/v1?api_key=SECRET_Q".to_string(),
        timeout_ms: 5000,
        headers: vec![("Authorization".to_string(), "Bearer SECRET_HDR".to_string())],
        allow_insecure_http: false,
    };
    let dbg = format!("{cfg_secret:?}");
    assert!(!dbg.contains("SECRET_HDR"));
    assert!(!dbg.contains("SECRET_Q"));
    assert!(!dbg.contains("user:pass"));

    // 3. HTTP 302 redirect refused
    let url_redir = spawn_mock_rpc(
        MockBehavior {
            redirect_to: Some("http://127.0.0.1:1/".to_string()),
            ..MockBehavior::default()
        },
        1,
    );
    let c_redir = RpcClient::new(RpcConfig {
        url: url_redir,
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    assert_eq!(c_redir.get_network().unwrap_err().exit_code(), 1);

    // 4. HTTP 500 -> exit 1
    let url_500 = spawn_mock_rpc(
        MockBehavior {
            http_status: 500,
            ..MockBehavior::default()
        },
        1,
    );
    let c_500 = RpcClient::new(RpcConfig {
        url: url_500,
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    assert_eq!(c_500.get_network().unwrap_err().exit_code(), 1);

    // 5. Oversized > 2 MiB body refused
    let url_big = spawn_mock_rpc(
        MockBehavior {
            oversized: true,
            ..MockBehavior::default()
        },
        1,
    );
    let c_big = RpcClient::new(RpcConfig {
        url: url_big,
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    assert_eq!(c_big.get_network().unwrap_err().exit_code(), 1);

    // 6. SetOptions source account context hydration
    let acc_id = sample_account_id(1);
    let alk = LedgerKey::Account(LedgerKeyAccount {
        account_id: acc_id.clone(),
    });
    let ald = LedgerEntryData::Account(AccountEntry {
        account_id: acc_id,
        balance: 10_000_000,
        seq_num: SequenceNumber(1),
        num_sub_entries: 0,
        inflation_dest: None,
        flags: 0,
        home_domain: String32::default(),
        thresholds: Thresholds([10, 1, 2, 3]),
        signers: VecM::default(),
        ext: AccountEntryExt::V0,
    });
    let mut entries = HashMap::new();
    entries.insert(
        base64::engine::general_purpose::STANDARD.encode(alk.to_xdr(Limits::none()).unwrap()),
        (
            base64::engine::general_purpose::STANDARD.encode(ald.to_xdr(Limits::none()).unwrap()),
            None,
        ),
    );
    let url_acc = spawn_mock_rpc(
        MockBehavior {
            entries,
            ..MockBehavior::default()
        },
        3,
    );
    let c_acc = RpcClient::new(RpcConfig {
        url: url_acc,
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    let set_opts_env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
            fee: 1000,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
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
                    signer: None,
                }),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    let so_rep = inspect_bytes(
        &set_opts_env.to_xdr(Limits::none()).unwrap(),
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::none(),
        "0.1.0",
    )
    .unwrap();
    let so_enriched = enrich_inspection(&c_acc, &so_rep, &NetworkContext::none()).unwrap();
    let ctx = so_enriched.source_account_context.unwrap();
    assert_eq!(ctx.master_weight, 10);
    assert_eq!(ctx.low_threshold, 1);
    assert_eq!(ctx.med_threshold, 2);
    assert_eq!(ctx.high_threshold, 3);
    assert_eq!(ctx.signer_count, 0);
}

#[test]
fn spoofed_pass1_and_pass2_xdr_entries_fail_closed() {
    let hash_bytes = [0xab; 32];
    let net = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();
    let rep = cap85_report(0x44, "v1");

    let contract = ScAddress::Account(sample_account_id(0x44));
    let sc_tag_v1 = ScString(b"v1".to_vec().try_into().unwrap());
    let sc_tag_spoof = ScString(b"evil".to_vec().try_into().unwrap());

    let req_lk = LedgerKey::ContractData(LedgerKeyContractData {
        contract: contract.clone(),
        key: ScVal::ExecutableTag(sc_tag_v1.clone()),
        durability: ContractDataDurability::Persistent,
    });
    let b64_req_k =
        base64::engine::general_purpose::STANDARD.encode(req_lk.to_xdr(Limits::none()).unwrap());

    // 1. Spoofed Pass 1 entry with mismatched tag -> IndeterminateInvalidValue
    let spoof_tag_ld = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: contract.clone(),
        key: ScVal::ExecutableTag(sc_tag_spoof),
        durability: ContractDataDurability::Persistent,
        val: ScVal::Bytes(ScBytes(hash_bytes.to_vec().try_into().unwrap())),
    });
    let mut m1 = HashMap::new();
    m1.insert(
        b64_req_k.clone(),
        (
            base64::engine::general_purpose::STANDARD
                .encode(spoof_tag_ld.to_xdr(Limits::none()).unwrap()),
            Some(9000),
        ),
    );
    let c1 = RpcClient::new(RpcConfig {
        url: spawn_mock_rpc(
            MockBehavior {
                entries: m1,
                ..MockBehavior::default()
            },
            3,
        ),
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    assert_eq!(
        enrich_inspection(&c1, &rep, &net)
            .unwrap()
            .cap85_resolutions[0]
            .status,
        Cap85ResolutionStatus::IndeterminateInvalidValue
    );

    // 2. Spoofed Pass 1 entry with Temporary durability -> IndeterminateInvalidValue
    let spoof_dur_ld = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: contract.clone(),
        key: ScVal::ExecutableTag(sc_tag_v1.clone()),
        durability: ContractDataDurability::Temporary,
        val: ScVal::Bytes(ScBytes(hash_bytes.to_vec().try_into().unwrap())),
    });
    let mut m2 = HashMap::new();
    m2.insert(
        b64_req_k.clone(),
        (
            base64::engine::general_purpose::STANDARD
                .encode(spoof_dur_ld.to_xdr(Limits::none()).unwrap()),
            Some(9000),
        ),
    );
    let c2 = RpcClient::new(RpcConfig {
        url: spawn_mock_rpc(
            MockBehavior {
                entries: m2,
                ..MockBehavior::default()
            },
            3,
        ),
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    assert_eq!(
        enrich_inspection(&c2, &rep, &net)
            .unwrap()
            .cap85_resolutions[0]
            .status,
        Cap85ResolutionStatus::IndeterminateInvalidValue
    );

    // 3. Spoofed Pass 2 ContractCode with mismatched hash -> IndeterminateMissingCode
    let mut m3 = make_cap85_entries(
        0x44,
        "v1",
        ScVal::Bytes(ScBytes(hash_bytes.to_vec().try_into().unwrap())),
        None,
        Some(9000),
    );
    let clk = LedgerKey::ContractCode(LedgerKeyContractCode {
        hash: Hash(hash_bytes),
    });
    let spoof_code = LedgerEntryData::ContractCode(ContractCodeEntry {
        ext: ContractCodeEntryExt::V0,
        hash: Hash([0x99; 32]),
        code: b"\x00asm".to_vec().try_into().unwrap(),
    });
    m3.insert(
        base64::engine::general_purpose::STANDARD.encode(clk.to_xdr(Limits::none()).unwrap()),
        (
            base64::engine::general_purpose::STANDARD
                .encode(spoof_code.to_xdr(Limits::none()).unwrap()),
            Some(9000),
        ),
    );
    let c3 = RpcClient::new(RpcConfig {
        url: spawn_mock_rpc(
            MockBehavior {
                entries: m3,
                ..MockBehavior::default()
            },
            4,
        ),
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    assert_eq!(
        enrich_inspection(&c3, &rep, &net)
            .unwrap()
            .cap85_resolutions[0]
            .status,
        Cap85ResolutionStatus::IndeterminateMissingCode
    );
}

fn make_contract_instance_entry(
    contract_bytes: [u8; 32],
    executable: ContractExecutable,
    live_until: Option<u32>,
) -> (String, (String, Option<u32>)) {
    let sc_addr = ScAddress::Contract(stellar_xdr::ContractId(Hash(contract_bytes)));
    let lk = LedgerKey::ContractData(LedgerKeyContractData {
        contract: sc_addr.clone(),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });
    let ld = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: sc_addr,
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(stellar_xdr::ScContractInstance {
            executable,
            storage: None,
        }),
    });
    (
        base64::engine::general_purpose::STANDARD.encode(lk.to_xdr(Limits::none()).unwrap()),
        (
            base64::engine::general_purpose::STANDARD.encode(ld.to_xdr(Limits::none()).unwrap()),
            live_until,
        ),
    )
}

fn invoke_contract_with_sub_auth_report(
    top_contract: [u8; 32],
    sub_contract: [u8; 32],
) -> signcheck_xdr::InspectionReport {
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
            fee: 1000,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(stellar_xdr::InvokeContractArgs {
                        contract_address: ScAddress::Contract(stellar_xdr::ContractId(Hash(
                            top_contract,
                        ))),
                        function_name: stellar_xdr::ScSymbol(b"swap".to_vec().try_into().unwrap()),
                        args: VecM::default(),
                    }),
                    auth: vec![stellar_xdr::SorobanAuthorizationEntry {
                        credentials: stellar_xdr::SorobanCredentials::SourceAccount,
                        root_invocation: stellar_xdr::SorobanAuthorizedInvocation {
                            function: stellar_xdr::SorobanAuthorizedFunction::ContractFn(
                                stellar_xdr::InvokeContractArgs {
                                    contract_address: ScAddress::Contract(stellar_xdr::ContractId(
                                        Hash(top_contract),
                                    )),
                                    function_name: stellar_xdr::ScSymbol(
                                        b"swap".to_vec().try_into().unwrap(),
                                    ),
                                    args: VecM::default(),
                                },
                            ),
                            sub_invocations: vec![stellar_xdr::SorobanAuthorizedInvocation {
                                function: stellar_xdr::SorobanAuthorizedFunction::ContractFn(
                                    stellar_xdr::InvokeContractArgs {
                                        contract_address: ScAddress::Contract(
                                            stellar_xdr::ContractId(Hash(sub_contract)),
                                        ),
                                        function_name: stellar_xdr::ScSymbol(
                                            b"transfer".to_vec().try_into().unwrap(),
                                        ),
                                        args: VecM::default(),
                                    },
                                ),
                                sub_invocations: VecM::default(),
                            }]
                            .try_into()
                            .unwrap(),
                        },
                    }]
                    .try_into()
                    .unwrap(),
                }),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    let raw = env.to_xdr(Limits::none()).unwrap();
    inspect_bytes(
        &raw,
        InputFormat::Binary,
        PayloadType::Envelope,
        &NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap(),
        "0.2.0",
    )
    .unwrap()
}

#[test]
fn contract_instance_wasm_resolution_covers_wasm_sac_missing_and_spoofed() {
    let top_bytes = [0x11; 32];
    let sub_bytes = [0x22; 32];
    let wasm_hash = [0xcd; 32];
    let wasm_hex = hex::encode(wasm_hash);
    let top_strkey =
        stellar_strkey::Strkey::Contract(stellar_strkey::Contract(top_bytes)).to_string();
    let sub_strkey =
        stellar_strkey::Strkey::Contract(stellar_strkey::Contract(sub_bytes)).to_string();
    let top_strkey = top_strkey.as_str();
    let sub_strkey = sub_strkey.as_str();

    let rep = invoke_contract_with_sub_auth_report(top_bytes, sub_bytes);
    let net = NetworkContext::resolve(Some(NetworkAlias::Testnet), None).unwrap();

    // 1. Top = Wasm, Sub = StellarAsset -> deduplicated & deterministically sorted
    let mut entries = HashMap::new();
    let (k1, v1) = make_contract_instance_entry(
        top_bytes,
        ContractExecutable::Wasm(Hash(wasm_hash)),
        Some(9500),
    );
    let (k2, v2) =
        make_contract_instance_entry(sub_bytes, ContractExecutable::StellarAsset, Some(9600));
    entries.insert(k1, v1);
    entries.insert(k2, v2);

    let client = RpcClient::new(RpcConfig {
        url: spawn_mock_rpc(
            MockBehavior {
                entries,
                ..MockBehavior::default()
            },
            4,
        ),
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    let enriched = enrich_inspection(&client, &rep, &net).unwrap();
    assert_eq!(enriched.contract_wasm_resolutions.len(), 2);
    // Deterministic lexicographical order by contract_id
    assert!(
        enriched.contract_wasm_resolutions[0].contract_id
            < enriched.contract_wasm_resolutions[1].contract_id
    );
    let top_res = enriched
        .contract_wasm_resolutions
        .iter()
        .find(|r| r.contract_id == top_strkey)
        .unwrap();
    assert_eq!(top_res.status, ContractWasmResolutionStatus::ResolvedWasm);
    assert_eq!(
        top_res.resolved_wasm_hash.as_deref(),
        Some(wasm_hex.as_str())
    );
    assert_eq!(top_res.live_until_ledger_seq, Some(9500));
    assert!(top_res.instance_mutable_toctou);

    let sub_res = enriched
        .contract_wasm_resolutions
        .iter()
        .find(|r| r.contract_id == sub_strkey)
        .unwrap();
    assert_eq!(
        sub_res.status,
        ContractWasmResolutionStatus::ResolvedStellarAsset
    );
    assert_eq!(sub_res.resolved_wasm_hash, None);

    // 2. Missing entries -> NotFound
    let c_miss = RpcClient::new(RpcConfig {
        url: spawn_mock_rpc(MockBehavior::default(), 4),
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    let e_miss = enrich_inspection(&c_miss, &rep, &net).unwrap();
    assert_eq!(e_miss.contract_wasm_resolutions.len(), 2);
    assert!(e_miss
        .contract_wasm_resolutions
        .iter()
        .all(|r| r.status == ContractWasmResolutionStatus::NotFound));

    // 3. Spoofed contract identity in returned XDR -> Unresolved
    let mut spoof_entries = HashMap::new();
    let (k_req, _) = make_contract_instance_entry(
        top_bytes,
        ContractExecutable::Wasm(Hash(wasm_hash)),
        Some(9500),
    );
    let (_, v_spoof) = make_contract_instance_entry(
        [0x99; 32],
        ContractExecutable::Wasm(Hash(wasm_hash)),
        Some(9500),
    );
    spoof_entries.insert(k_req, v_spoof);
    let c_spoof = RpcClient::new(RpcConfig {
        url: spawn_mock_rpc(
            MockBehavior {
                entries: spoof_entries,
                ..MockBehavior::default()
            },
            4,
        ),
        timeout_ms: 5000,
        headers: vec![],
        allow_insecure_http: true,
    })
    .unwrap();
    let e_spoof = enrich_inspection(&c_spoof, &rep, &net).unwrap();
    let spoof_top = e_spoof
        .contract_wasm_resolutions
        .iter()
        .find(|r| r.contract_id == top_strkey)
        .unwrap();
    assert_eq!(spoof_top.status, ContractWasmResolutionStatus::Unresolved);
    assert_eq!(spoof_top.resolved_wasm_hash, None);
}
