<p align="center">
  <img src="assets/logo.svg" alt="StellarSigncheck logo" width="96" height="96" />
</p>

<h1 align="center">StellarSigncheck</h1>

<p align="center">
  Offline-first, read-only pre-signing XDR verifier and policy engine for Stellar Classic and Soroban (Protocol 30).
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <a href="https://github.com/StellarSigncheck/signcheck/actions/workflows/ci.yml"><img src="https://github.com/StellarSigncheck/signcheck/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
</p>

---

## Why StellarSigncheck

Treasury operators, multisig signers, and CI pipelines often receive unsigned or partially signed Stellar XDR payloads (`TransactionEnvelope` or standalone `SorobanAuthorizationEntry`) before signing. Blindly signing XDR risks hidden `AccountMerge` drains, `SetOptions` signer takeovers, `ChangeTrust` maximum representable limits (`i64::MAX`), nested Soroban sub-invocations, or unverified CAP-85 external executable references.

`stellar-signcheck` inspects and gates XDR payloads **strictly offline and read-only** before any signature is produced.

## What It Does (v0.1.0)

- **Bounded Protocol 30 XDR Ingestion (`stellar-xdr = "=30.0.0"`, `stellar-strkey = "=1.0.1"`):** Enforces pre-allocation byte limits (`1_398_102` bytes base64 / `1_048_576` bytes binary), `Limits { depth: 32, len: 1_048_576 }`, zero trailing bytes, max 32 recursive auth levels, and max 10,000 semantic `SCVal` nodes.
- **Classic + Soroban + CAP-84/CAP-85 IR:** Decodes Classic operations, FeeBump outer and inner fees, recursive `SorobanAuthorizedInvocation` trees, `LedgerFootprint` read-only/read-write keys, CAP-84 `W...` muxed contract addresses (preserving underlying `C...` and `mux_id`), and CAP-85 `ExternalRef` executables (flagged `UNKNOWN` offline).
- **Strict TOML v1 Policy Engine (`policy.toml`):** `#[serde(deny_unknown_fields)]`, cryptographic network ID pinning (`expected_network` / `expected_network_id`), tri-state evaluation (`pass | fail | indeterminate`), fail-closed verdicts, and all 15 frozen core rules (`SC-CLASSIC-001..007`, `SC-SOROBAN-001..005`, `SC-CAP84-001`, `SC-CAP85-001`, `SC-POLICY-001`).
- **Deterministic Reporting:** Canonical JSON (`report_schema_version = "1"`), plain-text human output, and SARIF 2.1.0 (`--format sarif`) with zero wall-clock timestamps and symlink-safe atomic `--out` writing.
- **Native `stellar-cli` Plugin:** Place `stellar-signcheck` on `$PATH` to invoke it as `stellar signcheck`.

## Non-Goals & Threat Boundary

- Never accepts secret keys (`S...`), seeds, hardware-wallet signing commands, or keystore paths.
- Never submits transactions (`sendTransaction`) or mutates XDR.
- Never deploys on-chain contracts, hosted backends, databases, or telemetry.
- Soroban authorization trees record authorized invocation intent only and are **not** complete Wasm execution traces.
- Offline signature counts and 4-byte hints do **not** prove cryptographic validity or account threshold satisfaction.

## Quick Start

Build from a clean clone using locked dependencies:

```bash
git clone https://github.com/StellarSigncheck/signcheck.git
cd signcheck
cargo build --release --locked -p signcheck-cli
./target/release/stellar-signcheck --version
# stellar-signcheck 0.1.0
```

To use as a `stellar-cli` plugin (`stellar signcheck`), copy `./target/release/stellar-signcheck` onto your `$PATH`.

Inspect an XDR payload offline (Level A, network-independent):

```bash
./target/release/stellar-signcheck inspect path/to/tx.xdr.b64 --format human
```

Example observed output on a minimal synthetic V1 envelope:

```text
StellarSigncheck v0.1.0 (offline)
Verdict      : INSPECT_ONLY
Analysis mode: offline
Network      : none (Level A network-independent)
Payload type : transaction_envelope
Envelope     : tx_v1
Tx hash      : not_evaluated
Signatures   : 0 present (presence does not prove validity or threshold satisfaction offline)
Source       : GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H
Fee (stroops): 100
Preconditions: none (min_time=None, max_time=None)
Operations   : 0
Unresolved   : 1
  - [signature_threshold_verification] Account signers, weights, and thresholds cannot be verified offline from XDR alone (envelope.signatures)
Note         : Soroban authorization trees record authorized intent only and are not complete execution traces.
```

Validate a TOML v1 policy file:

```bash
./target/release/stellar-signcheck policy validate fuzz/corpus/fuzz_policy_toml/seed_valid.toml
# Policy valid : true
# Schema       : 1
# SHA-256      : 613f0f4656af4e326a079d93ee703208e1832fb751bdb1f0c67d164f6758e1f9
# Network pin  : cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472
# Rules        : 3 configured
```

Gate an XDR payload against a policy (Level B, network-aware):

```bash
./target/release/stellar-signcheck check path/to/tx.xdr.b64 \
  --policy fuzz/corpus/fuzz_policy_toml/seed_valid.toml \
  --network testnet \
  --format human
```

Example observed output (`exit 0`, `PASS`):

```text
StellarSigncheck v0.1.0 (offline)
Verdict      : PASS
Analysis mode: offline
Network      : testnet (cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472)
Payload type : transaction_envelope
Envelope     : tx_v1
Tx hash      : 3a4cb4668184e250946e1fab5f75afe4e9dacc1b44a460a646ee39640ecd3bd9
```

To emit SARIF 2.1.0 for CI code scanning, pass `--format sarif --out report.sarif`.

Compare two unsigned XDR payloads offline and gate on risk escalations:

```bash
./target/release/stellar-signcheck diff baseline.xdr.b64 candidate.xdr.b64 \
  --policy fuzz/corpus/fuzz_policy_toml/seed_valid.toml \
  --network testnet \
  --fail-on-escalation \
  --format human
```

Opt-in read-only Soroban RPC enrichment (for example, to resolve CAP-85 external executable Wasm hashes against a policy allowlist):

```bash
./target/release/stellar-signcheck check path/to/cap85_tx.xdr.b64 \
  --policy path/to/policy.toml \
  --network testnet \
  --rpc-url https://soroban-testnet.stellar.org \
  --format human
```

## Release Verification

Verify downloaded release tarballs against `SHA256SUMS`:

```bash
grep 'x86_64-unknown-linux-gnu.tar.gz' SHA256SUMS | sha256sum -c -
```

Starting with `v0.3.0+` releases, verify SLSA build provenance attestations using GitHub CLI (`gh >= 2.97.0`):

```bash
gh attestation verify stellar-signcheck-<version>-<target>.tar.gz \
  --repo StellarSigncheck/signcheck \
  --signer-workflow StellarSigncheck/signcheck/.github/workflows/release.yml \
  --deny-self-hosted-runners
```

`v0.1.0` and `v0.2.0` releases are verified via `SHA256SUMS`; SLSA build provenance attestations activate starting with `v0.3.0`.

## Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Clean pass (`PASS`, valid `inspect`, or valid `policy validate`) |
| `1` | Runtime or I/O error (including `--out` symlink refusal) |
| `2` | Policy blocked (`BLOCK`, fail-closed `indeterminate`, or `warn` promoted via `--fail-on-warn`) |
| `3` | Invalid input or configuration (malformed XDR, trailing bytes, limit exceeded, invalid TOML, conflicting network flags, or missing required network context) |
| `4` | Reserved for v0.2+ opt-in RPC enrichment failures |

## Documentation Map

- [Phase 8 Frozen Specification](docs/SPEC.md)
- [Protocol 30 Pre-Flight Dependency Audit](docs/PROTOCOL_BASELINE.md)
- [TOML v1 Policy Schema](docs/POLICY_SCHEMA.md)
- [Report v1 JSON & SARIF 2.1.0 Schema](docs/REPORT_SCHEMA.md)
- [Release-Mode Offline Latency Benchmarks](docs/BENCHMARKS.md)
- [Public Claims Matrix](docs/CLAIMS_MATRIX.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

## Known Limitations (v0.1.0)

- Strictly offline only (`Cargo.lock` contains zero HTTP client crates); opt-in `--rpc-url` enrichment and `diff` are scheduled for v0.2.
- CAP-85 externally managed executable references (`ContractExecutable::ExternalRef`) cannot be resolved to a Wasm hash offline and remain `UNKNOWN` / `indeterminate`.
- CAP-87 (ML-DSA) exists in `stellar-xdr 30.0.0` only as `ContractCostType` entries for Soroban Wasm host-function metering, not as transaction-envelope or authorization XDR variants.
