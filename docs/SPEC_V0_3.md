# StellarSigncheck v0.3 Specification (Milestones 9B-1 and 9B-2)

This specification defines the offline CLI extensions, SARIF 2.1.0 diff output, additive Protocol 30 policy rules (Milestone 9B-1), and opt-in read-only Soroban RPC contract-instance Wasm hash resolution (Milestone 9B-2).

## 1. `policy validate` and `policy explain` CLI Contract

### `stellar-signcheck policy validate`
- Invocation: `stellar-signcheck policy validate [<file> | --policy <path>] [--format human|json]`
- Strictly parses TOML v1 under `deny_unknown_fields`, validates `schema_version == "1"`, Stellar StrKeys, 64-character lowercase hex Wasm hashes, network pin consistency, and `soroban_contracts` allowlist/denylist conflict absence.
- Exit codes: `0` when valid, `3` when invalid or unreadable.

### `stellar-signcheck policy explain`
- Invocation: `stellar-signcheck policy explain [<file> | --policy <path>] [--format human|json] [--out <path>]`
- Emits a deterministic summary of `name`, `schema_version`, `policy_sha256`, `expected_network`, `expected_network_id`, `enabled_rules`, and `disabled_rules`.
- Exit codes: `0` on success, `1` on `--out` I/O or symlink refusal, `3` on invalid policy.

## 2. `diff --format sarif` (SARIF 2.1.0)

- Invocation: `stellar-signcheck diff <left> <right> --format sarif [--out <path>]`
- Emits deterministic SARIF 2.1.0 (`$schema`, `version: "2.1.0"`, `runs[0].tool.driver.rules`, `runs[0].results`).
- Rule ID and level mapping:
  - `SC-DIFF-001` (`CRITICAL`) -> `"error"`
  - `SC-DIFF-002` (`ELEVATED`) -> `"error"`
  - `SC-DIFF-003` (`LOW`) -> `"warning"`
  - `SC-DIFF-004` (`INFO`) -> `"note"`
- Identical diffs emit `results: []` with exit code `0`.

## 3. Additive Protocol 30 Offline Policy Rules (`policy.toml` v1)

All three rule tables default to disabled when omitted, preserving 100% backward compatibility with `v0.1.0` and `v0.2.0` policies.

### `[rules.soroban_resources]`
- `SC-SOROBAN-RES-001`: `max_resource_fee_stroops` (`i64`)
- `SC-SOROBAN-RES-002`: `max_instructions` (`u32`)
- `SC-SOROBAN-RES-003`: `max_read_only_keys` (`usize`)
- `SC-SOROBAN-RES-004`: `max_read_write_keys` (`usize`)

### `[rules.soroban_state_lifecycle]`
- `SC-SOROBAN-TTL-001`: `allow_restore_footprint` (`bool`, default `true`)
- `SC-SOROBAN-TTL-002`: `allow_extend_ttl` (`bool`, default `true`)
- `SC-SOROBAN-TTL-003`: `max_extend_to_ledgers_ahead` (`u32`, evaluated directly offline against `ExtendFootprintTtlOp.extend_to`, which is a relative ledger count in Soroban XDR; no `--reference-ledger` required)

### `[rules.classic_issuer_controls]`
- `SC-CLASSIC-ISSUER-001`: `allow_clawback` (`bool`, default `true`)
- `SC-CLASSIC-ISSUER-002`: `allow_clawback_claimable_balance` (`bool`, default `true`)
- `SC-CLASSIC-ISSUER-003`: `allow_set_trust_line_flags` (`bool`, default `true`)
- `SC-CLASSIC-ISSUER-004`: `forbid_enabling_revocable_or_clawback_flags` (`bool`, default `false`, checks `SetOptions.set_flags & (0x2 | 0x8)`)

## 4. Opt-In Read-Only Contract-Instance Wasm Hash Resolution (Milestone 9B-2)

### Read-Only RPC Query (`crates/signcheck-rpc`)
- Strictly opt-in via `--rpc-url`; zero network calls occur offline.
- Collects unique `C...` contract IDs from `InvokeHostFunction` (`InvokeContract` target, nested `SorobanAuthorizationEntry` `ContractFn` sub-invocations, standalone auth entries, and underlying CAP-84 `C...` contract IDs) in deterministic sorted order.
- Queries `LedgerKey::ContractData` with `key = ScVal::LedgerKeyContractInstance` and `durability = ContractDataDurability::Persistent` using the read-only `getLedgerEntries` RPC method (chunked to `MAX_LEDGER_KEYS_PER_CALL = 25`).
- Verifies returned XDR entry identity (`contract`, `key`, `durability`, and non-expired `liveUntilLedgerSeq`) and classifies each contract as `RESOLVED_WASM`, `RESOLVED_STELLAR_ASSET`, `NOT_FOUND`, or `UNRESOLVED`.
- Exposes `contract_wasm_resolutions` on `rpc_enrichment` with explicit `instance_mutable_toctou: true` disclosure: on-chain contract instances can be upgraded between `resolved_at_ledger` and transaction execution.

### `[rules.soroban_contract_wasm]`
- Optional TOML v1 rule table (`enabled`, `severity`, `on_indeterminate`, `allow_stellar_asset_contract`, `allowed_wasm_hashes`, `blocked_wasm_hashes`).
- Strict schema validation enforces 64-character lowercase hex Wasm hashes and rejects any overlap between `allowed_wasm_hashes` and `blocked_wasm_hashes`.
- Rule IDs:
  - `SC-SOROBAN-WASM-001`: Invoked contract resolves to a Wasm hash in `blocked_wasm_hashes`.
  - `SC-SOROBAN-WASM-002`: Invoked contract resolves to a Wasm hash not in `allowed_wasm_hashes`.
  - `SC-SOROBAN-WASM-003`: Invoked contract is a Stellar Asset Contract (SAC) when `allow_stellar_asset_contract = false`.
  - `SC-SOROBAN-WASM-004`: Contract instance Wasm hash is unresolved or `--rpc-url` was not supplied (`indeterminate`, fail-closed under `on_indeterminate = "block"`).
