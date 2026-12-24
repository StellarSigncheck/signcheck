# Security Policy

## Reporting a Vulnerability

Do **not** open public GitHub issues for exploitable parser bypasses, resource-exhaustion bugs, trailing-byte smuggling, fail-open policy escapes, or symlink-safety issues.

Report vulnerabilities privately via GitHub Security Advisories / Private Vulnerability Reporting on `StellarSigncheck/signcheck`:
https://github.com/StellarSigncheck/signcheck/security/advisories/new

Include:
- Affected component (`signcheck-xdr`, `signcheck-policy`, `signcheck-report`, or `signcheck-cli`)
- Exact commit SHA or release tag
- Minimal synthetic reproduction payload (never include real secret keys or mainnet credentials)
- Expected fail-closed behavior vs. observed behavior

## Security Boundary Scope

In scope for `StellarSigncheck/signcheck`:
- Offline XDR parser DoS, panics, stack overflows, or unbounded allocations
- Trailing-byte smuggling after valid XDR payloads
- Fail-open policy evaluation or `indeterminate` silently converting to `pass`
- Network-pinning bypasses (`expected_network` / `expected_network_id`)
- Unsafe file writes on `--out` (symlink overwrite or non-atomic writes)

Out of scope:
- Key management, signing, or transaction submission (explicitly unsupported by design)
- Contract-internal Wasm execution behavior not represented in offline XDR

## Dependency Advisory Exception Policy

`cargo-audit` runs in CI against `Cargo.lock`. No RustSec advisory may be silently ignored. Any temporary advisory exception MUST record:
1. **Owner:** Maintainer approving the exception
2. **Reason:** Why the vulnerable code path is unreachable or unexploitable in `stellar-signcheck`
3. **Scope:** Exact crate name, version, and advisory ID (`RUSTSEC-...`)
4. **Review / Expiry Date:** Hard calendar date for re-evaluation
5. **Compensating Control:** Concrete mitigation until an upstream fix is adopted
