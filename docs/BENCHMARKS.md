# StellarSigncheck Offline Latency Benchmarks

This document records the release-mode offline latency baseline for `stellar-signcheck` (`signcheck-xdr` + `signcheck-policy` + `signcheck-report`) with zero external benchmark dependencies.

## How to Reproduce

```bash
cargo bench --locked --bench offline_latency
```

Each workload runs 20 warmup iterations followed by 200 measured iterations in `--release` mode.

## Measurement Environment

- **CPU:** Intel(R) Pentium(R) CPU N3710 @ 1.60GHz
- **OS / Kernel:** Linux 7.0.0-38-generic x86_64
- **Compiler:** `rustc 1.97.1 (8bab26f4f 2026-07-14)`
- **Commit Scope:** Milestone 4 (`feat/m4-fuzz-adversarial-and-bench`)

## Measured Results (Release Mode)

| Workload | Encoded XDR Size | Iterations | Min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) | Target |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `standard_envelope_json` (decode + 15-rule eval + JSON) | 1,980 bytes | 200 | 0.206 | 0.209 | 0.324 | 1.341 | 0.250 | < 50 ms |
| `large_100k_envelope_json_sarif` (decode + 15-rule eval + JSON + SARIF) | 96,972 bytes | 200 | 3.541 | 4.004 | 5.286 | 7.365 | 4.174 | < 50 ms |

## Caveats & Regression Threshold

- Single-machine measurements establish a reproducible local baseline and are not a universal hardware guarantee across all CPUs or CI runners.
- **Regression Alert Threshold:** Investigate if p95 latency exceeds `2x` this baseline on equivalent hardware or exceeds `50 ms` for a ~100 KiB envelope.
