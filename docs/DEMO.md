# StellarSigncheck `v0.3.0` Reproducible Demonstration

All outputs below were captured verbatim from the release-built `stellar-signcheck 0.3.0` binary against synthetic Protocol 30 XDR fixtures from [`StellarSigncheck/signcheck-packs`](https://github.com/StellarSigncheck/signcheck-packs) (`v0.3.0`). No Mainnet activity, real user accounts, or secret keys are used.

## Prerequisites

```bash
git clone https://github.com/StellarSigncheck/signcheck.git
git clone https://github.com/StellarSigncheck/signcheck-packs.git
cd signcheck
cargo build --release --locked -p signcheck-cli
./target/release/stellar-signcheck --version
# stellar-signcheck 0.3.0
```

## 1. Clean Transaction Inspection (Offline, Level A)

```bash
./target/release/stellar-signcheck inspect \
  ../signcheck-packs/fixtures/clean_classic_bounded.xdr.b64 \
  --format human
```

Observed output (`exit 0`):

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

## 2. Passing Transaction Check (Offline, Level B, `exit 0`)

```bash
./target/release/stellar-signcheck check \
  ../signcheck-packs/fixtures/clean_classic_bounded.xdr.b64 \
  --policy ../signcheck-packs/packs/treasury-strict-testnet/policy.toml \
  --network testnet \
  --format human
echo "exit=$?"
```

Observed output (`exit 0`):

```text
StellarSigncheck v0.3.0 (offline)
Verdict      : PASS
Analysis mode: offline
Network      : testnet (cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472)
Payload type : transaction_envelope
Envelope     : tx_v1
Tx hash      : 0a4f2c8521bafe82faceacdbe0dc4c54f1d99562e0f07821d0497ffa22da5258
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
exit=0
```

## 3. Policy Violation and Blocked Transaction (`SC-CLASSIC-001`, `exit 2`)

```bash
./target/release/stellar-signcheck check \
  ../signcheck-packs/fixtures/attack_account_merge.xdr.b64 \
  --policy ../signcheck-packs/packs/treasury-strict-testnet/policy.toml \
  --network testnet \
  --format human
echo "exit=$?"
```

Observed output (`exit 2`):

```text
StellarSigncheck v0.3.0 (offline)
Verdict      : BLOCK
Analysis mode: offline
Network      : testnet (cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472)
Payload type : transaction_envelope
Envelope     : tx_v1
Tx hash      : f96e213af3ca16ef2ab12fc6213092fd1a0d22da889d26064026d19711931e5c
Signatures   : 0 present (presence does not prove validity or threshold satisfaction offline)
Source       : GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H
Fee (stroops): 100
Preconditions: time (min_time=Some(1700000000), max_time=Some(1700001800))
Operations   : 1
  [0] account_merge
      destination=GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA
Findings     : 1
  - [SC-CLASSIC-001|BLOCK|fail] AccountMerge operation present (tx.operations[0])
Unresolved   : 1
  - [signature_threshold_verification] Account signers, weights, and thresholds cannot be verified offline from XDR alone (envelope.signatures)
Note         : Soroban authorization trees record authorized intent only and are not complete execution traces.
exit=2
```

## 4. Structural Diff with SARIF 2.1.0 (`SC-DIFF-001`, `exit 2`)

```bash
./target/release/stellar-signcheck diff \
  ../signcheck-packs/fixtures/diff/soroban_args_left.xdr.b64 \
  ../signcheck-packs/fixtures/diff/soroban_args_right.xdr.b64 \
  --fail-on-escalation \
  --format sarif
echo "exit=$?"
```

Observed SARIF 2.1.0 excerpt (`exit 2`, `highest_risk: "CRITICAL"`):

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [
    {
      "properties": {
        "diffSummary": {
          "counts": {
            "critical": 1,
            "elevated": 0,
            "info": 0,
            "low": 0
          },
          "highest_risk": "CRITICAL",
          "identical": false
        },
        "leftSha256": "ebd42e94964a1c8465123677f82a71f61142aa790327224b6b6eac63695c400a",
        "rightSha256": "1825fde7e780b19cec48e752fd4021640870f15ed58663fc7a96bf00ebd446df"
      },
      "results": [
        {
          "level": "error",
          "locations": [
            {
              "logicalLocations": [
                {
                  "fullyQualifiedName": "tx.operations[0].body.invoke_host_function.args",
                  "kind": "xdr_path"
                }
              ]
            }
          ],
          "message": {
            "text": "Soroban InvokeContract arguments (ScVal) changed"
          },
          "ruleId": "SC-DIFF-001"
        }
      ]
    }
  ],
  "version": "2.1.0"
}
```

## 5. Optional Read-Only Testnet RPC Enrichment (`--rpc-url`)

This example queries public Stellar Testnet Soroban RPC strictly read-only (`getNetwork`, `getLatestLedger`, `getLedgerEntries`) for a synthetic contract ID. Because the synthetic contract is not deployed on Testnet, `stellar-signcheck` reports `status=NOT_FOUND` and explicitly discloses the TOCTOU boundary at the queried ledger:

```bash
./target/release/stellar-signcheck inspect \
  ../signcheck-packs/fixtures/clean_soroban_invoke.xdr.b64 \
  --network testnet \
  --rpc-url https://soroban-testnet.stellar.org \
  --format human
```

Observed output (`exit 0`):

```text
StellarSigncheck v0.3.0 (rpc_enriched)
Verdict      : INSPECT_ONLY
Analysis mode: rpc_enriched
Network      : testnet (cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472)
Payload type : transaction_envelope
Envelope     : tx_v1
Tx hash      : 077a0a7492ea2f6000b584203547d73606626b92c5e773c67b7366a9efb1e205
Signatures   : 0 present (presence does not prove validity or threshold satisfaction offline)
Source       : GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H
Fee (stroops): 1000
Preconditions: time (min_time=Some(1700000000), max_time=Some(1700001800))
Operations   : 1
  [0] invoke_host_function
      host_function=invoke_contract contract=CAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDB3V fn=transfer auth_entries=1
      auth: credentials=source_account exp_ledger=None
    - [depth=1] contract_fn contract=CAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDB3V fn=transfer
Unresolved   : 1
  - [signature_threshold_verification] Account signers, weights, and thresholds cannot be verified offline from XDR alone (envelope.signatures)
RPC Enrichment (Read-Only):
  Endpoint   : https://soroban-testnet.stellar.org
  Ledger     : 6565746
  Contract   : status=NOT_FOUND contract=CAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDB3V wasm_hash=none (mutable contract instance; TOCTOU boundary at ledger 6565746)
Note         : Soroban authorization trees record authorized intent only and are not complete execution traces.
```

## 6. Deterministic Policy Diagnostics (`policy validate` and `policy explain`, `exit 0`)

From the repository root, `policy validate` verifies strict TOML v1 schema conformance (`deny_unknown_fields`, StrKey syntax, Wasm hash format, and network pin derivation) and prints the policy SHA-256 digest, while `policy explain` emits a deterministic summary of every enabled and disabled rule:

```bash
./target/release/stellar-signcheck policy validate \
  --policy fuzz/corpus/fuzz_policy_toml/seed_valid.toml \
  --format json
echo "exit=$?"
```

Observed output (`exit 0`):

```json
{
  "configured_rule_count": 3,
  "expected_network": "testnet",
  "expected_network_id": "cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472",
  "policy_sha256": "613f0f4656af4e326a079d93ee703208e1832fb751bdb1f0c67d164f6758e1f9",
  "schema_version": "1",
  "valid": true
}
```

```bash
./target/release/stellar-signcheck policy explain \
  --policy fuzz/corpus/fuzz_policy_toml/seed_valid.toml \
  --format human
echo "exit=$?"
```

Observed output (`exit 0`):

```text
StellarSigncheck Policy Explanation
Name         : unnamed
Schema       : 1
SHA-256      : 613f0f4656af4e326a079d93ee703208e1832fb751bdb1f0c67d164f6758e1f9
Network pin  : cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472
Enabled      : 3 rules
  - expected_network [Block] alias=testnet, network_id=cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472
  - classic_account_merge [Block] disallow AccountMerge
  - classic_max_fee [Block] max_fee_stroops=10000
Disabled     : 16 rules
  classic_set_options_signers, classic_set_options_flags, classic_change_trust, classic_clawback, classic_time_bounds, soroban_sub_invocations, soroban_contracts, soroban_auth_expiration, soroban_deployments, soroban_footprint_writes, cap84_muxed_contracts, cap85_external_executables, soroban_resources, soroban_state_lifecycle, classic_issuer_controls, soroban_contract_wasm
```
