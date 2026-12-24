# StellarSigncheck Report Schema (`report_schema_version = "1"`) & SARIF 2.1.0

`signcheck-report` renders deterministic, offline-first reports in three formats:
- Canonical JSON (`--format json`)
- Plain-text human summary (`--format human`)
- SARIF 2.1.0 (`--format sarif`, supported on `check`)

Offline reports contain zero wall-clock timestamps and serialize byte-for-byte identically for identical inputs.

## Canonical JSON Schema (`report_schema_version = "1"`)

Top-level fields:
- `report_schema_version`: `"1"`
- `tool_version`: semver string (e.g. `"0.1.0"`)
- `analysis_mode`: `"offline"`
- `network_context`: `{ "alias": string|null, "network_id": string|null, "source": "operator_declared" | "none" }`
- `input`: `{ "payload_type": "transaction_envelope" | "soroban_auth_entry", "envelope_variant": string|null, "tx_hash": string|null, "signature_count": number, "sha256": string }`
- `policy`: `{ "schema_version": "1", "sha256": string } | null` (`null` for `inspect`)
- `verdict`: `"PASS" | "BLOCK" | "INSPECT_ONLY"`
- `observations`: decoded Classic operations, Soroban authorization trees, footprints, CAP-84 `W...` addresses, and CAP-85 external executable references
- `coverage`: `{ "network_aware": bool, "rpc_enriched": false, "auth_tree_is_not_execution_trace": true }`
- `findings`: deterministically sorted array of `{ "rule_id", "severity", "status", "message", "xdr_path", "actual_value", "expected_value", "evidence_class", "unresolved_reason" }`
- `rule_results`: deterministically sorted tri-state summary per evaluated rule
- `unresolved_items`: explicit list of unknown or unverified offline dependencies
- `evidence_sources`: array of source descriptors

### Runtime Evidence Classes
Only runtime classes appear in reports: `DECODED_XDR`, `OBSERVED_LIVE`, `INFERRED`, `POLICY_CONFIG`, `OPERATOR_DECLARED`, `UNKNOWN`.

## SARIF 2.1.0 Mapping (`--format sarif`)
- `$schema`: `"https://json.schemastore.org/sarif-2.1.0.json"`
- `version`: `"2.1.0"`
- `runs[0].tool.driver.rules`: static catalog of all 15 frozen v0.1 rules (`SC-CLASSIC-001..007`, `SC-SOROBAN-001..005`, `SC-CAP84-001`, `SC-CAP85-001`, `SC-POLICY-001`).
- `runs[0].results`: one result per `fail` or `indeterminate` finding:
  - `block` -> `"error"`, `warn` -> `"warning"`, `info` -> `"note"`
  - `locations[0].physicalLocation.artifactLocation.uri`: normalized input path (or `"stdin"` for `-`)
  - `locations[0].logicalLocations[0].fullyQualifiedName`: `xdr_path`
- Clean `PASS` emits `"results": []`.

## Exit-Code Contract
- `0`: Clean pass (`PASS`, valid `inspect`, or valid `policy validate`)
- `1`: Runtime or I/O error (including `--out` symlink refusal)
- `2`: Policy blocked (`BLOCK`, or `warn` promoted via `--fail-on-warn`)
- `3`: Invalid input or configuration (malformed XDR, trailing bytes, limit exceeded, invalid TOML, conflicting network flags, missing required network context)
