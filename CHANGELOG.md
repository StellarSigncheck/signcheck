# Changelog

All notable changes to `stellar-signcheck` are documented in this file.

## [0.2.0] - 2026-12-27

### Added

- **Offline Structural `diff` Command (PR #7, `1c4faf5`):**
  - Added `stellar-signcheck diff <left> <right>` to compare `TransactionEnvelope` and standalone `SorobanAuthorizationEntry` payloads strictly offline (`--ignore-sequence`, `--ignore-time-bounds-shift`, `--fail-on-change`, `--fail-on-escalation`, optional `--policy` regression delta, and symlink-safe `--out`).
  - Added full decoded-XDR diffing covering `Memo`, `Preconditions::V2` (`extra_signers`, `ledger_bounds`, `min_seq_num`, `min_seq_age`, `min_seq_ledger_gap`), classic `Payment` and `CreateAccount`, Soroban `InvokeContract` `ScVal` args, `CreateContract` and `CreateContractV2` preimages, Wasm hashes, and constructor args, `UploadContractWasm` bytecode SHA-256, recursive auth invocation args, `SorobanResources`, and a fail-closed canonical XDR catch-all (`xdr.unmodeled_delta`).
  - Added 4th `cargo-fuzz` target (`fuzz_diff_pair`) and kernel-isolated `unshare -n` CI coverage for offline `diff`.
- **Opt-In Read-Only `--rpc-url` Enrichment and CAP-85 Resolution (PR #8, `072ded4`):**
  - Added isolated `crates/signcheck-rpc` (`ureq` + pure-Rust `rustls`; zero `tokio`, zero `openssl-sys`), keeping `signcheck-xdr`, `signcheck-policy`, and `signcheck-report` 100% synchronous and free of HTTP/TLS/async dependencies (enforced by `core_crates_contain_zero_http_or_async_deps`).
  - Enforced strictly read-only JSON-RPC 2.0 method allowlist (`getNetwork`, `getLatestLedger`, `getLedgerEntries`), HTTPS default, loopback-only `--allow-insecure-http`, `redirects(0)`, `2 MiB` response cap, `25`-key batch cap, `SIGNCHECK_RPC_HEADER` / `--rpc-header` redaction, and fail-closed `getNetwork` passphrase validation.
  - Added two-pass CAP-85 external executable Wasm hash resolution (`LedgerKey::ContractData` with `ScVal::ExecutableTag` and `LedgerKey::ContractCode` XDR hash verification) with additive `[rules.cap85_external_executables]` fields (`on_resolved`, `allowed_owners`, `allowed_wasm_hashes`, `blocked_wasm_hashes`), fail-closed multi-ref precedence, and explicit TOCTOU mutability reporting in human, JSON v1, and SARIF 2.1.0 outputs.
  - Added optional read-only `SetOptions` source account signer/threshold context hydration and hermetic loopback mock RPC integration tests.

## [0.1.0] - 2026-12-25

### Added

- Initial offline-first, read-only pre-signing XDR verifier and TOML v1 policy engine for Stellar Classic and Soroban (Protocol 30, `stellar-xdr = "=30.0.0"`, `stellar-strkey = "=1.0.1"`).
- Bounded XDR ingestion, canonical IR extraction (Classic ops, FeeBump, recursive Soroban auth trees, footprints, CAP-84 `W...` muxed contracts, CAP-85 `ExternalRef` detection), 15 core policy rules, deterministic JSON v1 / human / SARIF 2.1.0 reporting, and 3 `cargo-fuzz` targets.

[0.2.0]: https://github.com/StellarSigncheck/signcheck/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/StellarSigncheck/signcheck/releases/tag/v0.1.0
