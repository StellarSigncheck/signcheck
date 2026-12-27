use std::io::Write;
use std::process::{Command, Stdio};

use base64::Engine;
use stellar_xdr::{
    Limits, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction, TransactionEnvelope,
    TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

fn sample_b64_envelope() -> String {
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([7u8; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: VecM::default(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    });
    let bytes = env.to_xdr(Limits::none()).unwrap();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn cli_inspect_offline_stdin_json_and_network_conflict() {
    let bin = env!("CARGO_BIN_EXE_stellar-signcheck");
    let b64 = sample_b64_envelope();

    // 1. Valid offline inspect via stdin -> exit 0, JSON has expected fields
    let mut child = Command::new(bin)
        .args(["inspect", "-", "--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b64.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["report_schema_version"], "1");
    assert_eq!(json["analysis_mode"], "offline");
    assert_eq!(json["verdict"], "INSPECT_ONLY");
    assert_eq!(json["coverage"]["auth_tree_is_not_execution_trace"], true);
    assert!(json["input"]["tx_hash"].is_null());

    // 2. Conflicting network flags -> exit 3
    let mut child = Command::new(bin)
        .args([
            "inspect",
            "-",
            "--network",
            "mainnet",
            "--network-passphrase",
            "Custom Wrong Network",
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
        .write_all(b64.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn core_crates_contain_zero_http_or_async_deps() {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};

    let lock_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("Cargo.lock");
    let lock_content = std::fs::read_to_string(&lock_path).unwrap();

    // Parse Cargo.lock [[package]] blocks into name -> Vec<dep_name>
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut in_deps = false;
    for raw_line in lock_content.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            current_name = None;
            in_deps = false;
        } else if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                current_name = Some(name.to_string());
                adj.entry(name.to_string()).or_default();
            }
        } else if line == "dependencies = [" {
            in_deps = true;
        } else if in_deps {
            if line == "]" {
                in_deps = false;
            } else if let Some(dep_quoted) = line.strip_prefix('"') {
                if let Some(dep_entry) = dep_quoted.split('"').next() {
                    let dep_name = dep_entry.split_whitespace().next().unwrap_or("");
                    if let Some(cur) = &current_name {
                        adj.entry(cur.clone())
                            .or_default()
                            .push(dep_name.to_string());
                    }
                }
            }
        }
    }

    let transitive_dep_names = |root_crate: &str| -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(root_crate.to_string());
        while let Some(cur) = queue.pop_front() {
            if let Some(children) = adj.get(&cur) {
                for c in children {
                    if visited.insert(c.clone()) {
                        queue.push_back(c.clone());
                    }
                }
            }
        }
        visited
    };

    let forbidden_core = [
        "ureq",
        "reqwest",
        "hyper",
        "tokio",
        "rustls",
        "native-tls",
        "openssl",
        "openssl-sys",
    ];
    for core_crate in ["signcheck-xdr", "signcheck-policy", "signcheck-report"] {
        let deps = transitive_dep_names(core_crate);
        for f in forbidden_core {
            assert!(
                !deps.contains(f),
                "core offline crate '{core_crate}' must not depend on '{f}'"
            );
        }
    }

    let rpc_deps = transitive_dep_names("signcheck-rpc");
    for forbidden_rpc in ["tokio", "openssl", "openssl-sys", "native-tls"] {
        assert!(
            !rpc_deps.contains(forbidden_rpc),
            "signcheck-rpc must not depend on '{forbidden_rpc}'"
        );
    }
}
