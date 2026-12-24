# StellarSigncheck (`signcheck`) - Phase 8 Frozen Specification

**Status:** Frozen Contract for v0.1.0 (verified against `stellar-xdr 30.0.0` / `stellar-strkey 1.0.1` pre-flight type reconciliation)  
**Target Protocol Baseline:** Stellar Protocol 30 ("Bell") | `stellar-xdr = "=30.0.0"` | `stellar-strkey = "=1.0.1"`  
**Repositories:** `StellarSigncheck/signcheck`, `StellarSigncheck/signcheck-packs`, `StellarSigncheck/signcheck-action`  
**Binary Name:** `stellar-signcheck` (native `stellar-cli` plugin: `stellar signcheck`)  
**License:** MIT

---

## 1. Permanent Security & Operational Boundaries
- Strictly read-only and offline-first. Zero network calls unless `--rpc-url` is explicitly supplied (v0.2+).
- Never accept secret keys (`S...`), seeds, hardware-wallet signing commands, or keystore paths.
- Never submit transactions (`sendTransaction`) or mutate XDR to auto-fix violations.
- Never deploy on-chain contracts, hosted backends, databases, or telemetry.
- Single MIT license per repo; zero em dashes in repository docs; locked builds everywhere (`--locked`); no automated dependency-update bots.

---

## 2. Network Context Specification (Network-Agnostic, Offline-First)

Network selection is an analysis context declaration, never network connectivity.

| Network Alias | Canonical Passphrase | Priority |
| :--- | :--- | :--- |
| `mainnet` | `Public Global Stellar Network ; September 2015` | Primary production context |
| `testnet` | `Test SDF Network ; September 2015` | Primary testing context |
| `futurenet` | `Test SDF Future Network ; October 2022` | Conditional (only after protocol compatibility check) |
| Custom (`--network-passphrase <VALUE>`) | Operator-supplied string | Supported for private/custom networks |

### Network Rules
1. Never silently default to Mainnet or Testnet when calculating network-dependent hashes or evaluating network-pinned policies.
2. Supplying both `--network <alias>` and `--network-passphrase <value>` when they disagree MUST fail closed with exit code `3` (`ERR_NETWORK_CONFLICT`).
3. Network ID is derived deterministically as `SHA-256(passphrase_utf8_bytes)` (32 bytes, hex-encoded lowercase in JSON reports).
4. **Two Analysis Levels:**
   - **Level A (Network-Independent):** Decodes XDR, extracts Classic ops, Soroban auth trees, footprints, visible `SCVal` data, CAP-84/CAP-85 structures, signature presence count, and structural risks. Network-dependent fields (`tx_hash`, `network_id`, auth signature payload hashes) are emitted as `null` / `not_evaluated`.
   - **Level B (Network-Aware):** Active when `--network` or `--network-passphrase` is explicitly passed. Computes `network_id`, transaction hash, and Soroban auth payload hashes, and enforces policy network pinning against the cryptographic `network_id`.
5. If a policy file pins `expected_network_id` (or `expected_network`) and the invocation omits network context or supplies a mismatched context, fail closed with exit code `3` (`ERR_NETWORK_CONTEXT_REQUIRED` / `ERR_NETWORK_PIN_MISMATCH`).

---

## 3. Bounded XDR Ingestion & Resource Limits

Limits MUST be enforced at every layer before unrestricted heap allocation:

| Layer | Hard Limit (Default) | Failure Behavior |
| :--- | :--- | :--- |
| Raw file / stdin read | `1_398_102` bytes base64 (~1 MiB decoded) / `1_048_576` bytes binary | Abort read immediately -> exit `3` (`ERR_INPUT_TOO_LARGE`) |
| Decoded XDR byte length | `1_048_576` bytes (`1 MiB`) | Reject -> exit `3` (`ERR_XDR_TOO_LARGE`) |
| `stellar-xdr` decode limits | `Limits { depth: 32, len: 1_048_576 }` (verified against `30.0.0` API) | Reject -> exit `3` (`ERR_XDR_LIMIT_EXCEEDED`) |
| Trailing unconsumed bytes | `0` bytes permitted | Reject -> exit `3` (`ERR_XDR_TRAILING_BYTES`) |
| Semantic `SCVal` traversal nodes | `10_000` nodes across entire payload | Stop immediately (no silent truncation) -> exit `3` (`ERR_SCVAL_BUDGET_EXCEEDED`) |
| Recursive auth invocation depth | `32` levels | Stop immediately -> exit `3` (`ERR_AUTH_DEPTH_EXCEEDED`) |

- Supported inputs: `TransactionEnvelope` (V0, V1, FeeBump) and standalone `SorobanAuthorizationEntry` via file path or stdin (`-`), in base64 or raw binary (`--input-format auto|base64|binary`).

---

## 4. Canonical IR & Protocol Semantics

1. **Authorization Trees Are Not Complete Execution Traces:** `SorobanAuthorizedInvocation` records authorized invocation intent only. Reports MUST never claim that an auth tree reveals all internal Wasm execution behavior.
2. **Partially Signed Envelopes:** Support envelopes with `0`, `1`, or `N` decorated signatures. Report `signature_count` and `signature_hints` (4-byte hint hex) only. NEVER emit `fully_signed = true` from offline XDR alone.
3. **Classic Risk Terminology:**
   - Do not label `i64::MAX` on `ChangeTrust` as "unbounded/unlimited"; classify accurately as `MAX_REPRESENTABLE_TRUSTLINE_LIMIT` (`9223372036854775807` stroops) and report exact numeric limits.
   - Classify `SetOptions` by exact mutated fields (`master_weight`, `low_threshold`, `med_threshold`, `high_threshold`, `signer_added`, `signer_removed`, `signer_weight_changed`, `set_flags`, `clear_flags`, `home_domain`, `inflation_dest`).
4. **CAP-84 (`W...` Muxed Contract Addresses):** Decode and preserve both the underlying contract ID (`C...`) and 64-bit `mux_id`, along with the exact XDR path/context where the `W...` address appears. Do not assume all contract functions accept muxed addresses.
5. **CAP-85 (Externally Managed Contract Executables):** Detect external executable references, preserve `owner` and `tag`, and flag offline that the resolved executable Wasm hash is `UNKNOWN` (mutable dependency owned by another contract) until optionally observed via RPC at a recorded ledger.
6. **CAP-87 (ML-DSA):** Verified in Pre-Flight against `stellar-xdr 30.0.0`. Only model transaction/auth-level XDR surfaces that actually exist in `stellar-xdr 30.0.0`; never claim independent verification of contract-internal ML-DSA execution.

---

## 5. Policy Engine Contract (`policy.toml` v1)

- Strict TOML parsing with `#[serde(deny_unknown_fields)]` on every struct. Unknown keys fail closed with exit code `3`.
- Required header: `schema_version = "1"`.
- **Network Pinning:** Policies may specify `expected_network_id = "<64-hex-sha256>"` (authoritative) and optional `expected_network = "mainnet" | "testnet"` (cross-checked against `expected_network_id` if both present; mismatch -> exit `3`).
- **Tri-State Rule Evaluation:** Every evaluated rule produces one of:
  - `pass`: Required evidence available and condition satisfied.
  - `fail`: Condition violated (enforces declared severity: `block`, `warn`, or `info`).
  - `indeterminate`: Required evidence unavailable (e.g., offline CAP-85 target hash or missing network context). MUST NEVER convert into `pass`; if rule severity is `block` (or `on_indeterminate = "block"`), fails closed with exit code `2` (or `3` for missing invocation context).
- **Deterministic Ordering:** Findings and rule results sorted deterministically by `(rule_id, xdr_path, severity)`.

---

## 6. Runtime Report Schema (`report_schema_version = "1"`) & SARIF 2.1.0

Top-level canonical JSON fields (zero wall-clock timestamps in offline mode):
- `report_schema_version`: `"1"`
- `tool_version`: semver string
- `analysis_mode`: `"offline"` (or `"rpc_enriched"` in v0.2)
- `network_context`: `{ "alias": string|null, "network_id": string|null, "source": "operator_declared" | "none" }`
- `input`: `{ "payload_type": "transaction_envelope" | "soroban_auth_entry", "envelope_variant": string|null, "tx_hash": string|null, "signature_count": number, "sha256": string }`
- `policy`: `{ "schema_version": "1", "sha256": string } | null`
- `verdict`: `"PASS" | "BLOCK" | "INSPECT_ONLY"`
- `observations`: structured Classic ops, Soroban auth trees, footprints, CAP-84/CAP-85 items
- `coverage`: `{ "network_aware": bool, "rpc_enriched": bool, "auth_tree_is_not_execution_trace": true }`
- `findings`: array of `{ "rule_id", "severity", "status", "message", "xdr_path", "actual_value", "expected_value", "evidence_class", "unresolved_reason" }`
- `rule_results`: deterministic tri-state summary per rule
- `unresolved_items`: explicit list of unknown/unverified dependencies (e.g., offline CAP-85 executable target, unverified signature weights)
- `evidence_sources`: array of source descriptors

### Runtime Evidence Classes (Strictly Runtime; Repo QA Classes Live in Phase 11 Claims Matrix)
- `DECODED_XDR`: Directly observed in decoded XDR bytes.
- `OBSERVED_LIVE`: Retrieved from explicitly configured RPC endpoint with recorded ledger sequence (v0.2+).
- `INFERRED`: Reasoned structural risk classification derived from decoded XDR.
- `POLICY_CONFIG`: Derived from operator-supplied `policy.toml` configuration.
- `OPERATOR_DECLARED`: Derived from operator-declared CLI context (such as `--network` or `--network-passphrase`).
- `UNKNOWN`: Not established from available inputs.

---

## 7. Rule ID Taxonomy (v0.1 Core)
- `SC-CLASSIC-001`: `AccountMerge` operation present
- `SC-CLASSIC-002`: `SetOptions` mutates master weight, thresholds, or signers
- `SC-CLASSIC-003`: `SetOptions` mutates account authorization flags (`set_flags` / `clear_flags`)
- `SC-CLASSIC-004`: `ChangeTrust` uses maximum representable limit (`i64::MAX`) or exceeds policy ceiling
- `SC-CLASSIC-005`: `Clawback` or `ClawbackClaimableBalance` operation present
- `SC-CLASSIC-006`: Fee exceeds configured stroop ceiling (covers both inner tx and `FeeBumpTransaction` outer fee)
- `SC-CLASSIC-007`: Missing `TimeBounds` or excessive validity window
- `SC-SOROBAN-001`: Nested sub-invocation depth exceeds policy maximum or disallowed sub-contract called
- `SC-SOROBAN-002`: Disallowed contract ID or function name invoked
- `SC-SOROBAN-003`: `SorobanAuthorizationEntry` expiration ledger missing/excessive relative to policy
- `SC-SOROBAN-004`: Contract deployment or Wasm upload (`CreateContract`, `CreateContractV2`, `UploadContractWasm`)
- `SC-SOROBAN-005`: Footprint write-set touches disallowed ledger keys or contract instance/code
- `SC-CAP84-001`: Muxed contract address (`W...`) present in invocation arguments or address fields
- `SC-CAP85-001`: Externally managed executable reference (`owner` + `tag`) present; runtime executable hash unresolved offline
- `SC-POLICY-001`: Network ID mismatch or missing required network context

---

## 8. Shared Exit-Code Contract (All 3 Repositories)
- `0`: Clean pass (zero `block` violations; or valid `inspect` / `diff` / `policy validate`).
- `1`: Runtime, I/O, or unexpected internal error (including refusing symlink overwrite on `--out`).
- `2`: Policy blocked (`block` rule failed or failed closed on `indeterminate`, or `warn` promoted via `--fail-on-warn`).
- `3`: Invalid input or configuration (malformed XDR, trailing bytes, parser limit exceeded, invalid TOML/unknown key, conflicting network flags, missing required network context).
- `4`: Enrichment or trust failure (v0.2+ RPC passphrase mismatch, timeout, or outage under `--require-rpc`).
