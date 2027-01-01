# StellarSigncheck v0.3 Specification (Milestone 9B-1)

This specification defines the offline CLI extensions, SARIF 2.1.0 diff output, and additive Protocol 30 policy rules implemented in Milestone 9B-1. Opt-in contract-instance Wasm hash RPC resolution (Milestone 9B-2) follows in a separate pull request.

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
