# Contributing to StellarSigncheck

Thank you for contributing to `StellarSigncheck/signcheck`.

## Toolchain & Verification Commands

Requires stable Rust (`rustc` and `cargo`) with `rustfmt` and `clippy`. All builds and checks must use `--locked`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo bench --locked --bench offline_latency
cargo build --release --locked -p signcheck-cli
```

## Branching, Commits & Hygiene Rules

- Never commit or push directly to `main`; open pull requests from feature branches.
- Use Conventional Commits (for example: `feat(policy): ...`, `fix(xdr): ...`, `test(cli): ...`, `docs(spec): ...`).
- Do not add AI co-author trailers or attribution footers to commit messages.
- Do not add automated dependency-update bots (Dependabot, Renovate).
- Do not use em dashes in repository documentation, comments, or SVG assets.

## Synthetic Test Fixtures

- All XDR and policy test fixtures MUST be synthetic.
- Never commit real mainnet secret keys (`S...`), seeds, production keystores, or personal data.

## Maintainer Review Capacity

`StellarSigncheck/signcheck` is currently maintained by a solo maintainer (`lockoabosede8-byte`). Pull requests are reviewed sequentially after all CI checks (`ci.yml`, `security.yml`, and `fuzz.yml` where triggered) pass.
