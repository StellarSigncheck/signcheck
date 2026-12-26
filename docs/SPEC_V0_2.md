# StellarSigncheck v0.2.0 Technical Specification

This document defines the v0.2.0 feature set for `stellar-signcheck`. It is split into two milestones:

- **Milestone 8A (Implemented):** Deterministic offline `diff` command, risk-delta classifier, optional `--policy` regression delta, and `fuzz_diff_pair` fuzz target.
- **Milestone 8B (Planned, Not Yet Implemented):** Opt-in `--rpc-url` enrichment for read-only Soroban RPC lookups, including CAP-85 external executable Wasm hash resolution.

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

## 2. Milestone 8B: Opt-In `--rpc-url` Enrichment (Planned, Not Yet Implemented)

Milestone 8B is planned for a subsequent PR and is **not** shipped in Milestone 8A:

- Strictly opt-in via `--rpc-url <URL>` (offline remains the default; zero network calls when omitted).
- Isolated in a dedicated crate so `signcheck-xdr` and `signcheck-policy` remain synchronous and free of HTTP/TLS dependencies.
- Read-only Soroban RPC queries (`getLedgerEntries`) to resolve CAP-85 `ContractExecutable::ExternalRef` `(executable_owner, tag)` references to their underlying Wasm hash and evaluate against policy allowlists.
- Never submits transactions (`sendTransaction` remains permanently prohibited).
