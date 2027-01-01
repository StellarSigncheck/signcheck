use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread;

use base64::Engine;
use serde_json::{json, Value};
use stellar_strkey::Strkey;
use stellar_xdr::{
    AccountId, Asset, ContractCodeEntry, ContractCodeEntryExt, ContractDataDurability,
    ContractDataEntry, ContractExecutable, ContractExecutableExternalRef, ContractIdPreimage,
    CreateContractArgs, ExtensionPoint, Hash, HostFunction, InvokeHostFunctionOp, LedgerEntryData,
    LedgerKey, LedgerKeyContractCode, LedgerKeyContractData, Limits, Memo, MuxedAccount, Operation,
    OperationBody, Preconditions, PublicKey, ScAddress, ScBytes, ScString, ScVal, SequenceNumber,
    Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM,
    WriteXdr,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_stellar-signcheck")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "signcheck-cli-rpc-test-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn spawn_mock_rpc(entries: HashMap<String, (String, Option<u32>)>, max_requests: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let entries = Arc::new(entries);

    thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let entries = Arc::clone(&entries);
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
            let body_slice = match header_end {
                Some(end) if end <= req_bytes.len() => &req_bytes[end..],
                _ => b"{}",
            };
            let v: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
            let method = v["method"].as_str().unwrap_or("");
            let result = match method {
                "getNetwork" => json!({
                    "passphrase": "Test SDF Network ; September 2015",
                    "protocolVersion": 30
                }),
                "getLatestLedger" => json!({
                    "id": "ab".repeat(32),
                    "sequence": 5000,
                    "protocolVersion": 30
                }),
                "getLedgerEntries" => {
                    let keys = v["params"]["keys"].as_array().cloned().unwrap_or_default();
                    let mut out = Vec::new();
                    for k in keys {
                        if let Some(ks) = k.as_str() {
                            if let Some((xdr, live_until)) = entries.get(ks) {
                                let mut obj = json!({ "key": ks, "xdr": xdr });
                                if let Some(lu) = live_until {
                                    obj["liveUntilLedgerSeq"] = json!(lu);
                                }
                                out.push(obj);
                            }
                        }
                    }
                    json!({ "entries": out, "latestLedger": 5000 })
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

#[test]
fn cli_check_with_optin_rpc_cap85_pass_block_mismatch_and_header_redaction() {
    let dir = temp_dir("e2e");
    let tx_path = dir.join("cap85.xdr.b64");
    let allow_pol = dir.join("allow.toml");
    let deny_pol = dir.join("deny.toml");

    let owner_byte = 0x44u8;
    let owner_id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([owner_byte; 32])));
    let owner_strkey =
        Strkey::PublicKeyEd25519(stellar_strkey::ed25519::PublicKey([owner_byte; 32]))
            .to_string()
            .as_str()
            .to_owned();
    let hash_bytes = [0xcd; 32];
    let hash_hex = "cd".repeat(32);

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
                                executable_owner: ScAddress::Account(owner_id.clone()),
                                tag: ScString(b"v1".to_vec().try_into().unwrap()),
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
    fs::write(
        &tx_path,
        base64::engine::general_purpose::STANDARD.encode(env.to_xdr(Limits::none()).unwrap()),
    )
    .unwrap();

    fs::write(
        &allow_pol,
        format!(
            r#"
schema_version = "1"
expected_network = "testnet"
[rules.cap85_external_executables]
severity = "block"
on_resolved = "allow"
allowed_owners = ["{owner_strkey}"]
allowed_wasm_hashes = ["{hash_hex}"]
"#
        ),
    )
    .unwrap();

    fs::write(
        &deny_pol,
        format!(
            r#"
schema_version = "1"
expected_network = "testnet"
[rules.cap85_external_executables]
severity = "block"
on_resolved = "allow"
allowed_owners = ["{owner_strkey}"]
blocked_wasm_hashes = ["{hash_hex}"]
"#
        ),
    )
    .unwrap();

    // Build mock entries (Pass 1 + Pass 2)
    let contract = ScAddress::Account(owner_id);
    let sc_tag = ScString(b"v1".to_vec().try_into().unwrap());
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
        val: ScVal::Bytes(ScBytes(hash_bytes.to_vec().try_into().unwrap())),
    });
    let clk = LedgerKey::ContractCode(LedgerKeyContractCode {
        hash: Hash(hash_bytes),
    });
    let cld = LedgerEntryData::ContractCode(ContractCodeEntry {
        ext: ContractCodeEntryExt::V0,
        hash: Hash(hash_bytes),
        code: b"\x00asm".to_vec().try_into().unwrap(),
    });

    let mut full_entries = HashMap::new();
    full_entries.insert(
        base64::engine::general_purpose::STANDARD.encode(lk.to_xdr(Limits::none()).unwrap()),
        (
            base64::engine::general_purpose::STANDARD.encode(ld.to_xdr(Limits::none()).unwrap()),
            Some(9000),
        ),
    );
    let no_code_entries = full_entries.clone();
    full_entries.insert(
        base64::engine::general_purpose::STANDARD.encode(clk.to_xdr(Limits::none()).unwrap()),
        (
            base64::engine::general_purpose::STANDARD.encode(cld.to_xdr(Limits::none()).unwrap()),
            Some(9000),
        ),
    );

    // 1. Offline (no --rpc-url) -> exit 2 (BLOCK), rpc_enrichment == null
    let out_off = Command::new(bin())
        .args([
            "check",
            tx_path.to_str().unwrap(),
            "--policy",
            allow_pol.to_str().unwrap(),
            "--network",
            "testnet",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_off.status.code(), Some(2));
    let v_off: Value = serde_json::from_slice(&out_off.stdout).unwrap();
    assert!(v_off["rpc_enrichment"].is_null());

    // 2. Online allowlisted + secret header -> exit 0 (PASS), RESOLVED, header NEVER leaked
    let secret = "SUPER_SECRET_TOKEN_XYZ";
    let url_ok = spawn_mock_rpc(full_entries.clone(), 16);
    for fmt in ["json", "human", "sarif"] {
        let out_ok = Command::new(bin())
            .args([
                "check",
                tx_path.to_str().unwrap(),
                "--policy",
                allow_pol.to_str().unwrap(),
                "--network",
                "testnet",
                "--rpc-url",
                &url_ok,
                "--allow-insecure-http",
                "--rpc-header",
                &format!("Authorization: Bearer {secret}"),
                "--format",
                fmt,
            ])
            .output()
            .unwrap();
        assert_eq!(out_ok.status.code(), Some(0), "format={fmt}");
        let stdout_s = String::from_utf8_lossy(&out_ok.stdout);
        let stderr_s = String::from_utf8_lossy(&out_ok.stderr);
        assert!(!stdout_s.contains(secret));
        assert!(!stderr_s.contains(secret));
        if fmt == "json" {
            let v: Value = serde_json::from_slice(&out_ok.stdout).unwrap();
            assert_eq!(
                v["rpc_enrichment"]["cap85_resolutions"][0]["status"],
                "RESOLVED"
            );
        }
    }

    // 3. Denylisted Wasm hash -> exit 2 (BLOCK)
    let out_deny = Command::new(bin())
        .args([
            "check",
            tx_path.to_str().unwrap(),
            "--policy",
            deny_pol.to_str().unwrap(),
            "--network",
            "testnet",
            "--rpc-url",
            &url_ok,
            "--allow-insecure-http",
        ])
        .output()
        .unwrap();
    assert_eq!(out_deny.status.code(), Some(2));

    // 4. Missing ContractCode (Pass 2) -> exit 2 (BLOCK, INDETERMINATE)
    let url_nocode = spawn_mock_rpc(no_code_entries, 4);
    let out_nc = Command::new(bin())
        .args([
            "check",
            tx_path.to_str().unwrap(),
            "--policy",
            allow_pol.to_str().unwrap(),
            "--network",
            "testnet",
            "--rpc-url",
            &url_nocode,
            "--allow-insecure-http",
        ])
        .output()
        .unwrap();
    assert_eq!(out_nc.status.code(), Some(2));

    // 5. RPC network mismatch against --network mainnet -> exit 3
    let url_mis = spawn_mock_rpc(HashMap::new(), 2);
    let out_mis = Command::new(bin())
        .args([
            "check",
            tx_path.to_str().unwrap(),
            "--policy",
            allow_pol.to_str().unwrap(),
            "--network",
            "mainnet",
            "--rpc-url",
            &url_mis,
            "--allow-insecure-http",
        ])
        .output()
        .unwrap();
    assert_eq!(out_mis.status.code(), Some(3));

    // 6. Non-loopback plain http:// rejected -> exit 3
    let out_http = Command::new(bin())
        .args([
            "inspect",
            tx_path.to_str().unwrap(),
            "--rpc-url",
            "http://example.com",
            "--allow-insecure-http",
        ])
        .output()
        .unwrap();
    assert_eq!(out_http.status.code(), Some(3));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_check_with_optin_rpc_contract_wasm_allow_block_and_offline_fail_closed() {
    let dir = std::env::temp_dir().join(format!("signcheck_cli_wasm_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);

    let contract_bytes = [0x55; 32];
    let wasm_hash = [0xde; 32];
    let wasm_hex = "de".repeat(32);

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
                            contract_bytes,
                        ))),
                        function_name: stellar_xdr::ScSymbol(b"swap".to_vec().try_into().unwrap()),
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
    let tx_path = dir.join("invoke.xdr");
    fs::write(&tx_path, env.to_xdr(Limits::none()).unwrap()).unwrap();

    let allow_pol = dir.join("allow_wasm.toml");
    fs::write(
        &allow_pol,
        format!(
            r#"
schema_version = "1"
expected_network = "testnet"
[rules.soroban_contract_wasm]
severity = "block"
on_indeterminate = "block"
allowed_wasm_hashes = ["{wasm_hex}"]
"#
        ),
    )
    .unwrap();

    let deny_pol = dir.join("deny_wasm.toml");
    fs::write(
        &deny_pol,
        format!(
            r#"
schema_version = "1"
expected_network = "testnet"
[rules.soroban_contract_wasm]
severity = "block"
on_indeterminate = "block"
blocked_wasm_hashes = ["{wasm_hex}"]
"#
        ),
    )
    .unwrap();

    // 1. Offline without --rpc-url -> exit 2 (BLOCK, SC-SOROBAN-WASM-004 INDETERMINATE)
    let out_off = Command::new(bin())
        .args([
            "check",
            tx_path.to_str().unwrap(),
            "--policy",
            allow_pol.to_str().unwrap(),
            "--network",
            "testnet",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_off.status.code(), Some(2));
    let v_off: Value = serde_json::from_slice(&out_off.stdout).unwrap();
    assert_eq!(v_off["findings"][0]["rule_id"], "SC-SOROBAN-WASM-004");

    // Build mock ContractInstance ledger entry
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
            executable: ContractExecutable::Wasm(Hash(wasm_hash)),
            storage: None,
        }),
    });
    let mut entries = HashMap::new();
    entries.insert(
        base64::engine::general_purpose::STANDARD.encode(lk.to_xdr(Limits::none()).unwrap()),
        (
            base64::engine::general_purpose::STANDARD.encode(ld.to_xdr(Limits::none()).unwrap()),
            Some(9999),
        ),
    );

    let url = spawn_mock_rpc(entries, 12);

    // 2. Online allowlisted -> exit 0 (PASS), human output includes TOCTOU disclosure
    let out_pass = Command::new(bin())
        .args([
            "check",
            tx_path.to_str().unwrap(),
            "--policy",
            allow_pol.to_str().unwrap(),
            "--network",
            "testnet",
            "--rpc-url",
            &url,
            "--allow-insecure-http",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(out_pass.status.code(), Some(0));
    let human = String::from_utf8_lossy(&out_pass.stdout);
    assert!(human.contains("RESOLVED_WASM"));
    assert!(human.contains("TOCTOU"));

    // 3. Online denylisted -> exit 2 (BLOCK, SC-SOROBAN-WASM-001)
    let out_deny = Command::new(bin())
        .args([
            "check",
            tx_path.to_str().unwrap(),
            "--policy",
            deny_pol.to_str().unwrap(),
            "--network",
            "testnet",
            "--rpc-url",
            &url,
            "--allow-insecure-http",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_deny.status.code(), Some(2));
    let v_deny: Value = serde_json::from_slice(&out_deny.stdout).unwrap();
    assert_eq!(v_deny["findings"][0]["rule_id"], "SC-SOROBAN-WASM-001");
    assert_eq!(
        v_deny["rpc_enrichment"]["contract_wasm_resolutions"][0]["status"],
        "RESOLVED_WASM"
    );

    let _ = fs::remove_dir_all(&dir);
}
