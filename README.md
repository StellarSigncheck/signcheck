<p align="center">
  <img src="assets/logo.svg" alt="StellarSigncheck logo" width="96" height="96" />
</p>

<h1 align="center">StellarSigncheck</h1>

<p align="center">
  Offline-first, read-only pre-signing XDR verifier, structural diff engine, and TOML v1 policy gate for Stellar Classic and Soroban (Protocol 30).
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <a href="https://github.com/StellarSigncheck/signcheck/actions/workflows/ci.yml"><img src="https://github.com/StellarSigncheck/signcheck/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/StellarSigncheck/signcheck/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/release-v0.3.0-blue.svg" alt="Release v0.3.0" /></a>
</p>

---

## Why StellarSigncheck

Treasury operators, multisig signers, and CI pipelines often receive unsigned or partially signed Stellar XDR payloads (`TransactionEnvelope` or standalone `SorobanAuthorizationEntry`) before signing. Blindly signing XDR risks hidden `AccountMerge` drains, `SetOptions` signer takeovers, `ChangeTrust` maximum representable limits (`i64::MAX`), nested Soroban sub-invocations, resource/TTL escalations, or unverified CAP-85 external executable references.

`stellar-signcheck` inspects, diffs, and gates XDR payloads **strictly offline and read-only by default** before any signature is produced.

## What It Does (`v0.3.0`)

- **Bounded Protocol 30 XDR Ingestion (`stellar-xdr = "=30.0.0"`, `stellar-strkey = "=1.0.1"`):** Enforces pre-allocation byte limits (`1_398_102` bytes base64 / `1_048_576` bytes binary), `Limits { depth: 32, len: 1_048_576 }`, zero trailing bytes, max 32 recursive auth levels, and max 10,000 semantic `SCVal` nodes.
- **Classic + Soroban + CAP-84/CAP-85 IR:** Decodes Classic operations, FeeBump outer and inner fees, recursive `SorobanAuthorizedInvocation` trees, `LedgerFootprint` read-only/read-write keys, CAP-84 `W...` muxed contract addresses (preserving underlying `C...` and `mux_id`), and CAP-85 `ExternalRef` executables (flagged `UNKNOWN` / `indeterminate` offline).
- **Network-Aware Transaction Hash Calculation:** Supports Level A (network-independent) inspection and Level B (network-aware) transaction hash derivation and cryptographic network pinning (`expected_network` / `expected_network_id`).
- **Strict TOML v1 Policy Engine (`policy.toml`):** `#[serde(deny_unknown_fields)]`, secret-key (`S...`) rejection, tri-state evaluation (`pass | fail | indeterminate`), fail-closed verdicts, 15 core rules (`SC-CLASSIC-001..007`, `SC-SOROBAN-001..005`, `SC-CAP84-001`, `SC-CAP85-001`, `SC-POLICY-001`), additive Protocol 30 offline rules (`soroban_resources`, `soroban_state_lifecycle`, `classic_issuer_controls`), and opt-in contract-instance Wasm hash rules (`soroban_contract_wasm`, `SC-SOROBAN-WASM-001..004`).
- **Policy Diagnostics (`policy validate` and `policy explain`):** Validates TOML v1 policies strictly offline and emits deterministic enabled/disabled rule summaries (`human` and `json`).
- **Offline Structural `diff` (`human`, `json`, `sarif`):** Compares two unsigned envelopes or auth entries offline with risk classification (`INFO`, `LOW`, `ELEVATED`, `CRITICAL`), `--ignore-sequence`, `--ignore-time-bounds-shift`, `--fail-on-change`, `--fail-on-escalation`, `--policy` regression deltas, and deterministic SARIF 2.1.0 (`SC-DIFF-001..004`).
- **Opt-In Read-Only Soroban RPC Enrichment (`crates/signcheck-rpc`):** Strictly opt-in via `--rpc-url` (isolated from core crates `signcheck-xdr`, `signcheck-policy`, `signcheck-report`, which contain zero HTTP/TLS/async dependencies). Supports read-only `getNetwork`, `getLatestLedger`, and `getLedgerEntries` for CAP-85 external executable resolution, invoked contract-instance Wasm hash resolution (`LedgerKeyContractInstance`), and `SetOptions` source account context hydration.
- **Deterministic Reporting:** Canonical JSON (`report_schema_version = "1"`), plain-text human output, and SARIF 2.1.0 (30 check rules + 4 diff rules) with zero wall-clock timestamps and symlink-safe atomic `--out` writing.
- **Native `stellar-cli` Plugin & Companion Ecosystem:** Place `stellar-signcheck` on `$PATH` to invoke it as `stellar signcheck`. Use curated SHA-256-indexed packs from [`StellarSigncheck/signcheck-packs`](https://github.com/StellarSigncheck/signcheck-packs) (`v0.3.0`, 8 packs) and CI gating via [`StellarSigncheck/signcheck-action`](https://github.com/StellarSigncheck/signcheck-action) (`v0.3.0` / `@v0`).

## Non-Goals & Threat Boundary

- Never accepts secret keys (`S...`), seeds, hardware-wallet signing commands, or keystore paths.
- Never submits transactions (`sendTransaction`), simulates transactions (`simulateTransaction`), or mutates XDR.
- Never deploys on-chain contracts, hosted backends, databases, or telemetry.
- Soroban authorization trees record authorized invocation intent only and are **not** complete Wasm execution traces.
- Offline signature counts and 4-byte hints do **not** prove cryptographic validity or account threshold satisfaction.
- On-chain CAP-85 external references and Soroban contract instances remain mutable between `resolved_at_ledger` and transaction execution (TOCTOU boundary).

## Quick Start

Build from a clean clone using locked dependencies:

```bash
git clone https://github.com/StellarSigncheck/signcheck.git
cd signcheck
cargo build --release --locked -p signcheck-cli
./target/release/stellar-signcheck --version
# stellar-signcheck 0.3.0
```

To use as a `stellar-cli` plugin (`stellar signcheck`), copy `./target/release/stellar-signcheck` onto your `$PATH`.

Inspect an XDR payload offline (Level A, network-independent):

```bash
./target/release/stellar-signcheck inspect path/to/clean_classic_bounded.xdr.b64 --format human
```

Example observed `v0.3.0` output on a synthetic bounded `ChangeTrust` V1 envelope:

```text
StellarSigncheck v0.3.0 (offline)
Verdict      : INSPECT_ONLY
Analysis mode: offline
Network      : none (Level A network-independent)
Payload type : transaction_envelope
Envelope     : tx_v1
Tx hash      : not_evaluated
Signatures   : 0 present (presence does not prove validity or threshold satisfaction offline)
Source       : GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H
Fee (stroops): 100
Preconditions: time (min_time=Some(1700000000), max_time=Some(1700001800))
Operations   : 1
  [0] change_trust
      asset=USDC:GABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQHGPC limit=100000 (EXPLICIT_LIMIT)
Unresolved   : 1
  - [signature_threshold_verification] Account signers, weights, and thresholds cannot be verified offline from XDR alone (envelope.signatures)
Note         : Soroban authorization trees record authorized intent only and are not complete execution traces.
```

Validate or explain a TOML v1 policy file:

```bash
./target/release/stellar-signcheck policy validate --policy fuzz/corpus/fuzz_policy_toml/seed_valid.toml
./target/release/stellar-signcheck policy explain --policy fuzz/corpus/fuzz_policy_toml/seed_valid.toml --format json
```

Gate an XDR payload against a policy (Level B, network-aware):

```bash
./target/release/stellar-signcheck check path/to/clean_classic_bounded.xdr.b64 \
  --policy path/to/treasury-strict-testnet/policy.toml \
  --network testnet \
  --format human
# Verdict: PASS (exit 0)
```

To emit SARIF 2.1.0 for CI code scanning, pass `--format sarif --out report.sarif`.

Compare two unsigned XDR payloads offline and gate on risk escalations (supports `--format human|json|sarif`):

```bash
./target/release/stellar-signcheck diff baseline.xdr.b64 candidate.xdr.b64 \
  --policy fuzz/corpus/fuzz_policy_toml/seed_valid.toml \
  --network testnet \
  --fail-on-escalation \
  --format sarif
```

Opt-in read-only Soroban RPC enrichment (for example, to resolve CAP-85 external executable Wasm hashes or invoked contract-instance Wasm hashes against a policy allowlist):

```bash
./target/release/stellar-signcheck check path/to/tx.xdr.b64 \
  --policy path/to/policy.toml \
  --network testnet \
  --rpc-url https://soroban-testnet.stellar.org \
  --format human
```

See [docs/DEMO.md](docs/DEMO.md) for a complete reproducible 6-scenario walkthrough with captured `stellar-signcheck 0.3.0` outputs.

## Release Verification

Verify downloaded `v0.3.0` release tarballs against `SHA256SUMS`:

```bash
grep 'x86_64-unknown-linux-gnu.tar.gz' SHA256SUMS | sha256sum -c -
```

Starting with `v0.3.0`, all 4 release tarballs, `SHA256SUMS`, and `stellar-signcheck-v0.3.0-sbom.cdx.json` carry GitHub SLSA build provenance attestations (`actions/attest`, Sigstore v0.3 bundles). GitHub CLI `v2.49.0` or later (`gh >= 2.49.0`) supports `gh attestation verify` and the `--deny-self-hosted-runners` flag:

```bash
gh attestation verify stellar-signcheck-v0.3.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo StellarSigncheck/signcheck \
  --signer-workflow StellarSigncheck/signcheck/.github/workflows/release.yml \
  --deny-self-hosted-runners
```

`v0.1.0` and `v0.2.0` releases do **not** have SLSA build provenance attestations and are verified via `SHA256SUMS`.

## Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Clean pass (`PASS`, valid `inspect`, valid `policy validate`/`explain`, or non-escalating `diff`) |
| `1` | Runtime or I/O error (including `--out` symlink refusal) |
| `2` | Policy blocked (`BLOCK`, fail-closed `indeterminate`, `warn` promoted via `--fail-on-warn`, or `diff` `--fail-on-change`/`--fail-on-escalation` trigger) |
| `3` | Invalid input or configuration (malformed XDR, trailing bytes, limit exceeded, invalid TOML, conflicting network flags, or missing required network context) |
| `4` | Opt-in `--rpc-url` enrichment transport, protocol, timeout, or network-mismatch failure |

## Documentation Map

- [Reproducible v0.3.0 Demonstration](docs/DEMO.md)
- [Phase 8 Frozen Specification (v0.1)](docs/SPEC.md)
- [v0.2 Specification (Diff & Opt-In RPC)](docs/SPEC_V0_2.md)
- [v0.3 Specification (Policy Diagnostics, Diff SARIF, Protocol 30 & Contract Wasm RPC)](docs/SPEC_V0_3.md)
- [Protocol 30 Pre-Flight Dependency Audit](docs/PROTOCOL_BASELINE.md)
- [TOML v1 Policy Schema](docs/POLICY_SCHEMA.md)
- [Report v1 JSON & SARIF 2.1.0 Schema](docs/REPORT_SCHEMA.md)
- [Release-Mode Offline Latency Benchmarks](docs/BENCHMARKS.md)
- [Public Claims Matrix](docs/CLAIMS_MATRIX.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

## Known Limitations (`v0.3.0`)

- **Offline-by-default resolution boundary:** Offline checks cannot resolve CAP-85 external executable references (`SC-CAP85-001`) or invoked Soroban contract-instance Wasm hashes (`SC-SOROBAN-WASM-004`) and fail closed (`indeterminate`).
- **RPC TOCTOU & provider trust boundary:** Opt-in `--rpc-url` enrichment depends on the accuracy of the user-supplied Soroban RPC provider; on-chain CAP-85 tags and contract instances can be upgraded between `resolved_at_ledger` and transaction execution.
- **No Wasm execution or signature-threshold proof:** Authorization trees reflect authorized intent only, not full Wasm execution traces; offline signature presence does not prove threshold satisfaction.
- **CAP-87 (ML-DSA):** Exists in `stellar-xdr 30.0.0` only as `ContractCostType` entries for Soroban Wasm host-function metering, not as transaction-envelope or authorization XDR variants.
- **Windows release binaries:** Prebuilt `v0.3.0` binaries cover Linux (`x86_64`, `aarch64`) and macOS (`aarch64`, `x86_64`); native Windows builds are tracked in [#16](https://github.com/StellarSigncheck/signcheck/issues/16).
