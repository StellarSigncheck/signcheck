# StellarSigncheck Policy Schema (`policy.toml` v1)

`signcheck-policy` parses TOML v1 policy files strictly with `#[serde(deny_unknown_fields)]` on every struct and sub-table. Unknown keys, unsupported `schema_version` values, invalid Stellar strkeys, negative limits, or conflicting network pins fail closed with exit code `3`.

Maximum policy file size: `262_144` bytes (`256 KiB`).

## Top-Level Fields

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | string | Yes | Must be `"1"`. |
| `name` | string | No | Optional human-readable policy name. |
| `description` | string | No | Optional policy description. |
| `expected_network` | `"mainnet" \| "testnet" \| "futurenet"` | No | Optional network alias pin; derives canonical 32-byte SHA-256 `network_id`. |
| `expected_network_id` | 64 lowercase hex chars | No | Authoritative cryptographic network ID pin. If both `expected_network` and `expected_network_id` are present and disagree, loading fails closed (`ERR_POLICY_NETWORK_PIN_CONFLICT`). |
| `[rules]` | table | No | Rule configuration sections for the 15 v0.1 core rules. |

## Tri-State Evaluation Semantics

Every enabled rule supports:
- `enabled` (bool, default `true`)
- `severity` (`"block" | "warn" | "info"`)
- `on_indeterminate` (`"block" | "warn"`, defaults to `"block"` for `"block"`-severity rules)

Rules evaluate to `pass`, `fail`, or `indeterminate`. An `indeterminate` result never silently converts to `pass`.

## Rule Sections (`[rules.*]`)

| Rule ID | TOML Section | Key Options |
| :--- | :--- | :--- |
| `SC-POLICY-001` | Top-level `expected_network` / `expected_network_id` | Enforced automatically when pinned; missing network context fails closed (`ERR_NETWORK_CONTEXT_REQUIRED`, exit `3`). |
| `SC-CLASSIC-001` | `[rules.classic_account_merge]` | `enabled`, `severity`, `on_indeterminate` |
| `SC-CLASSIC-002` | `[rules.classic_set_options_signers]` | `enabled`, `severity`, `on_indeterminate` |
| `SC-CLASSIC-003` | `[rules.classic_set_options_flags]` | `enabled`, `severity`, `on_indeterminate` |
| `SC-CLASSIC-004` | `[rules.classic_change_trust]` | `disallow_max_limit` (bool, default `true`), `max_limit_stroops` (non-negative i64) |
| `SC-CLASSIC-005` | `[rules.classic_clawback]` | `enabled`, `severity`, `on_indeterminate` |
| `SC-CLASSIC-006` | `[rules.classic_max_fee]` | `max_fee_stroops` (non-negative i64; checks both inner tx fee and FeeBump outer fee) |
| `SC-CLASSIC-007` | `[rules.classic_time_bounds]` | `require_time_bounds` (bool), `disallow_open_max_time` (bool), `max_validity_window_secs` (u64) |
| `SC-SOROBAN-001` | `[rules.soroban_sub_invocations]` | `max_depth` (>= 1), `disallowed_sub_contracts` (list of `C...` strkeys) |
| `SC-SOROBAN-002` | `[rules.soroban_contracts]` | `allowlist` (`[{ contract_id, functions }]`, fail-closed when non-empty), `denylist` (list of `C...` strkeys) |
| `SC-SOROBAN-003` | `[rules.soroban_auth_expiration]` | `max_expiration_ledger` (u32), `max_relative_ledgers` (u32; `indeterminate` without `reference_ledger`) |
| `SC-SOROBAN-004` | `[rules.soroban_deployments]` | `enabled`, `severity`, `on_indeterminate` |
| `SC-SOROBAN-005` | `[rules.soroban_footprint_writes]` | `disallow_contract_instance_writes` (bool), `disallow_contract_code_writes` (bool), `disallowed_key_prefixes` (list of strings) |
| `SC-CAP84-001` | `[rules.cap84_muxed_contracts]` | `allow_underlying_contracts` (list of `C...` strkeys) |
| `SC-CAP85-001` | `[rules.cap85_external_executables]` | `enabled`, `severity`, `on_indeterminate` (offline external executable refs evaluate `indeterminate`, never `pass`) |
