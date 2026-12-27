# StellarSigncheck v0.2.0 Technical Specification

This document defines the v0.2.0 feature set for `stellar-signcheck`. It is split into two milestones:

- **Milestone 8A (Implemented):** Deterministic offline `diff` command, risk-delta classifier, optional `--policy` regression delta, and `fuzz_diff_pair` fuzz target.
- **Milestone 8B (Implemented):** Opt-in `--rpc-url` enrichment (`crates/signcheck-rpc`) for read-only Soroban RPC lookups, including two-pass CAP-85 external executable Wasm hash resolution and additive `[rules.cap85_external_executables]` policy evaluation.

---

## 1. Milestone 8A: Offline `diff` Command (Implemented)

`stellar-signcheck diff` compares two unsigned or partially signed Stellar XDR payloads (`TransactionEnvelope` or standalone `SorobanAuthorizationEntry`) strictly offline with zero network calls.

### CLI Interface

```bash
stellar-signcheck diff <LEFT_XDR> <RIGHT_XDR> \
  [--input-format auto|base64|binary] \
  [--payload-type auto|envelope|auth-entry] \
  [--network mainnet|testnet|futurenet | --network-passphrase <STRING>] \
  [--policy <PATH_TO_POLICY_TOML>] \
  [--format human|json] \
  [--out <PATH>] \
  [--ignore-sequence] \
  [--ignore-time-bounds-shift] \
  [--fail-on-change] \
  [--fail-on-escalation]
```

### Risk-Delta Classification

| Domain | Change | Risk Level |
| :--- | :--- | :--- |
| Payload Class | `TransactionEnvelope` vs `SorobanAuthorizationEntry` mismatch | Error (`exit 3`, `ERR_INVALID_INPUT`) |
| Envelope & Fee | Variant change (`V1 -> FeeBump`), outer fee payer swap, outer fee increase, source account change | `CRITICAL` |
| Envelope & Fee | Inner fee increase | `ELEVATED` |
| Envelope & Fee | Sequence number change (suppressed with `--ignore-sequence`), signature count change | `INFO` |
| Preconditions | Dropping `TimeBounds` or setting `max_time == 0` | `CRITICAL` |
| Preconditions | Widening `TimeBounds` validity window (never ignored by `--ignore-time-bounds-shift`) | `ELEVATED` |
| Preconditions | Equal-or-shorter `TimeBounds` shift | `LOW` with `--ignore-time-bounds-shift`, else `ELEVATED` |
| Classic Ops | Added `AccountMerge`, `SetOptions`, `Clawback`, `ChangeTrust` (`i64::MAX` or increase), destination/source change | `CRITICAL` |
| Soroban | Contract ID, function name, host function type, CAP-84 `W...` introduction, CAP-85 `ExternalRef` change, nested auth sub-invocation addition | `CRITICAL` |
| Soroban | Extended `signature_expiration_ledger`, increased `resource_fee`, added `ContractData` write key, increased `SorobanResources` (`instructions`, `disk_read_bytes`, `write_bytes`) | `ELEVATED` |
| Soroban Footprint | Added `ContractCode` or `ContractInstance` key to `read_write` footprint | `CRITICAL` |
| Canonical Catch-All | Any residual normalized XDR byte difference not covered by a domain rule (`xdr.unmodeled_delta`) | `CRITICAL` |

### Fail-Closed Canonical XDR Fallback Invariant

After running domain-specific IR and decoded-XDR comparisons, the engine clones both decoded payloads, normalizes only `seq_num` when `--ignore-sequence` is enabled, and compares their canonical XDR bytes. If the canonical bytes differ and no domain rule emitted a change, the engine emits a `CRITICAL` finding at `xdr.unmodeled_delta` so `summary.identical` can never silently report `true` on differing XDR payloads.

### JSON v1 Schema (`schema_version = "1"`, `mode = "offline_diff"`)

- `left` / `right`: `{ sha256, tx_hash, payload_type }`
- `network_context`: `{ alias, network_id, source }`
- `summary`: `{ identical, highest_risk, counts: { info, low, elevated, critical } }`
- `changes`: deterministically sorted array of `{ xdr_path, change_kind, risk, left_value, right_value, reason }`
- `policy_delta`: `null` unless `--policy` is supplied, in which case `{ policy_name, policy_sha256, left_verdict, right_verdict, verdict_regressed, added_findings, resolved_findings }`

### Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Clean decode and no triggered gate |
| `1` | Runtime or I/O error (including `--out` symlink refusal) |
| `2` | Triggered by `--fail-on-change` or `--fail-on-escalation` (`ELEVATED`/`CRITICAL`, `verdict_regressed == true`, or added `warn`/`block` finding) |
| `3` | Invalid CLI arguments, malformed XDR, mismatched payload class, invalid TOML policy, or missing network context on a network-pinned policy |

---

## 2. Milestone 8B: Opt-In `--rpc-url` Enrichment (Implemented)

Milestone 8B adds strictly opt-in, read-only Soroban RPC enrichment isolated in `crates/signcheck-rpc` (`ureq` + pure-Rust `rustls`; zero `tokio`, zero `openssl-sys`). Core crates (`signcheck-xdr`, `signcheck-policy`, `signcheck-report`) remain 100% synchronous and free of HTTP/TLS/async dependencies.

### CLI Opt-In Flags (`inspect` and `check`)

- `--rpc-url <URL>`: Enables read-only RPC enrichment. Offline remains the default with zero network calls when omitted.
- `--rpc-timeout-ms <MS>`: Request timeout in milliseconds (default `5000`, hard cap `30000`; `0` or `> 30000` exits `3`).
- `--rpc-header <HEADER>`: Optional HTTP header (`Name: Value`; falls back to `SIGNCHECK_RPC_HEADER`). Values are redacted in `Debug` output and never emitted in stdout, stderr, JSON, human, or SARIF reports.
- `--allow-insecure-http`: Permits plain `http://` only for loopback hosts (`127.0.0.1`, `[::1]`, `localhost`). Non-loopback `http://` is always rejected with exit `3`.

### Transport Hardening & Read-Only Method Allowlist

- Redirects are disabled (`redirects(0)` -> fail closed on 3xx).
- Response bodies are hard-capped at `2 MiB` (`2_097_152` bytes).
- `getLedgerEntries` batches are capped at `25` ledger keys per call.
- Only `getNetwork`, `getLatestLedger`, and `getLedgerEntries` are representable in the internal `RpcMethod` enum (`sendTransaction` and `simulateTransaction` are structurally impossible).

### Two-Pass CAP-85 External Executable Resolution

1. **Pass 1 (`LedgerKey::ContractData`):** Queries persistent contract data for `(owner, ScVal::ExecutableTag(ScString(tag)))`. Missing/expired entries yield `INDETERMINATE_MISSING_ENTRY`; non-32-byte values yield `INDETERMINATE_INVALID_VALUE`.
2. **Pass 2 (`LedgerKey::ContractCode`):** Verifies the resolved 32-byte Wasm hash exists and is live at `latest_ledger`. Missing/expired code yields `INDETERMINATE_MISSING_CODE`; live code yields `RESOLVED` with `external_ref_mutable: true` (documenting the ongoing TOCTOU mutability boundary at `resolved_at_ledger`).

### Additive `[rules.cap85_external_executables]` Policy Fields

- `on_resolved`: `"block"` (default, preserving v0.1.0 fail-closed behavior) | `"warn"` | `"allow"`.
- `allowed_owners`: optional list of `G...` or `C...` StrKeys.
- `allowed_wasm_hashes`: optional list of 64-char hex Wasm hashes.
- `blocked_wasm_hashes`: optional list of 64-char hex Wasm hashes (denylist always wins over allowlist).

### Report `rpc_enrichment` Object

Offline reports emit `"rpc_enrichment": null`. Enriched reports populate:
- `rpc_url_sanitized`, `rpc_protocol_version`, `network_id`, `ledger_sequence`, `ledger_hash`
- `cap85_resolutions`: array of `{ xdr_path, owner, tag, status, resolved_wasm_hash, code_exists, code_live_until_ledger, resolved_at_ledger, external_ref_mutable }`
- `source_account_context` (optional, when `SetOptions` is present): `{ account_id, master_weight, low_threshold, med_threshold, high_threshold, signer_count }`
