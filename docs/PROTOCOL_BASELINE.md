# Stellar Protocol 30 Pre-Flight Dependency Audit

This document records the exact, source-verified APIs and XDR type definitions from the pinned crates in `Cargo.lock`:

- `stellar-xdr = "=30.0.0"` (enabled features: `["std"]`)
- `stellar-strkey = "=1.0.1"`
- Toolchain verified on: `rustc 1.97.1` / `cargo 1.97.1`

## 1. Bounded Decoding API (`ReadXdr`, `Limited`, `Limits`)

Verified in `stellar-xdr-30.0.0/src/generated.rs`:

- `pub struct Limits { pub depth: u32, pub len: usize }`
- `pub struct Limited<L> { pub inner: L, pub(crate) limits: Limits }`
- `Limited::new(inner: L, limits: Limits) -> Limited<L>`
- `ReadXdr::read_xdr<R: Read>(r: &mut Limited<R>) -> Result<Self, Error>` reads just enough bytes to construct the type; residual bytes remain in `r.inner`.
- `ReadXdr::from_xdr<B: AsRef<[u8]>>(xdr: B, limits: Limits) -> Result<Self, Error>` decodes from a byte slice under `limits` and rejects trailing unconsumed bytes.
- `signcheck-xdr` enforces `Limits { depth: 32, len: 1_048_576 }` and explicitly verifies zero trailing unconsumed bytes after `read_xdr` on a `Cursor<&[u8]>` so trailing bytes are reported distinctly as `ERR_XDR_TRAILING_BYTES` (exit code `3`).

## 2. Core Envelope, Authorization, and HostFunction Types

Verified in `stellar-xdr-30.0.0/src/generated/`:

- `TransactionEnvelope`:
  - `TxV0(TransactionV0Envelope)`
  - `Tx(TransactionV1Envelope)`
  - `TxFeeBump(FeeBumpTransactionEnvelope)`
- `SorobanAuthorizationEntry`:
  - `pub credentials: SorobanCredentials`
  - `pub root_invocation: SorobanAuthorizedInvocation`
- `SorobanCredentials`:
  - `SourceAccount`
  - `Address(SorobanAddressCredentials)`
  - `AddressV2(SorobanAddressCredentials)`
  - `AddressWithDelegates(SorobanAddressCredentialsWithDelegates)`
- `SorobanAddressCredentials`:
  - `pub address: ScAddress`
  - `pub nonce: i64`
  - `pub signature_expiration_ledger: u32`
  - `pub signature: ScVal`
- `SorobanAddressCredentialsWithDelegates`:
  - `pub address_credentials: SorobanAddressCredentials`
  - `pub delegates: VecM<SorobanDelegateSignature>`
- `SorobanAuthorizedInvocation`:
  - `pub function: SorobanAuthorizedFunction`
  - `pub sub_invocations: VecM<SorobanAuthorizedInvocation>`
- `SorobanAuthorizedFunction`:
  - `ContractFn(InvokeContractArgs)`
  - `CreateContractHostFn(CreateContractArgs)`
  - `CreateContractV2HostFn(CreateContractArgsV2)`
- `HostFunction`:
  - `InvokeContract(InvokeContractArgs)`
  - `CreateContract(CreateContractArgs)`
  - `UploadContractWasm(BytesM)`
  - `CreateContractV2(CreateContractArgsV2)`

## 3. CAP-84 (`W...` Muxed Contract Addresses)

Verified in `stellar-xdr-30.0.0/src/generated/sc_address.rs`, `muxed_contract.rs`, and `stellar-strkey-1.0.1/src/strkey.rs`:

- `ScAddress::MuxedContract(MuxedContract)` exists in `stellar-xdr 30.0.0`.
- `pub struct MuxedContract { pub id: u64, pub contract_id: ContractId }`
- `stellar-strkey 1.0.1` provides `Strkey::MuxedContract(stellar_strkey::MuxedContract { contract_id: [u8; 32], id: u64 })` which encodes/decodes `W...` strkeys, and `Strkey::Contract(stellar_strkey::Contract([u8; 32]))` for the underlying `C...` contract ID.
- `signcheck-xdr` preserves the full `W...` strkey, the underlying `C...` contract ID, the 64-bit `mux_id`, and the exact XDR path wherever `ScAddress::MuxedContract` appears.

## 4. CAP-85 (Externally Managed Contract Executables)

Verified in `stellar-xdr-30.0.0/src/generated/contract_executable.rs` and `contract_executable_external_ref.rs`:

- `ContractExecutable`:
  - `Wasm(Hash)`
  - `StellarAsset`
  - `ExternalRef(ContractExecutableExternalRef)`
- `pub struct ContractExecutableExternalRef { pub executable_owner: ScAddress, pub tag: ScString }`
- `signcheck-xdr` detects `ContractExecutable::ExternalRef` in `CreateContractArgs` / `CreateContractArgsV2` (both in `HostFunction` and `SorobanAuthorizedFunction`) and in `ScVal::ContractInstance`, preserving `executable_owner`, `tag`, XDR path, and marking the resolved executable Wasm hash as `UNKNOWN` in offline mode.

## 5. CAP-87 (ML-DSA) Audit Finding

Verified across the entire `stellar-xdr 30.0.0` source tree:

- Searching all `.rs` files in `stellar-xdr-30.0.0/src` for `mldsa`, `ml_dsa`, `dilithium`, `cap87`, `pqc`, and `post_quantum` yields matches ONLY in `generated/contract_cost_type.rs`:
  - `ContractCostType::MlDsa44DecodeVerifyingKey` (86)
  - `ContractCostType::MlDsa65DecodeVerifyingKey` (87)
  - `ContractCostType::MlDsa87DecodeVerifyingKey` (88)
  - `ContractCostType::MlDsa44DecodeSignature` (89)
  - `ContractCostType::MlDsa65DecodeSignature` (90)
  - `ContractCostType::MlDsa87DecodeSignature` (91)
  - `ContractCostType::VerifyMlDsa44Sig` (92)
  - `ContractCostType::VerifyMlDsa65Sig` (93)
  - `ContractCostType::VerifyMlDsa87Sig` (94)
- **Conclusion:** `stellar-xdr 30.0.0` contains NO transaction-envelope, `HostFunction`, or `SorobanAuthorizationEntry` XDR variants specific to CAP-87 (ML-DSA). CAP-87 exists at the Soroban host-function Wasm import / cost-metering layer, not as a dedicated offline XDR envelope or authorization type. Accordingly, `signcheck-xdr` does NOT invent synthetic CAP-87 XDR variants and never claims independent verification of contract-internal ML-DSA execution.

## 6. Network-Dependent Hash Surfaces

Verified in `stellar-xdr-30.0.0/src/tx_hash.rs` and `src/generated/hash_id_preimage.rs`:

- `TransactionEnvelope::hash(&self, network_id: [u8; 32]) -> Result<[u8; 32], Error>` computes the canonical SHA-256 transaction hash for `TxV0`, `Tx`, and `TxFeeBump` using `TransactionSignaturePayload` and `TransactionSignaturePayloadTaggedTransaction`.
- `HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization)` and `HashIdPreimage::SorobanAuthorizationWithAddress(...)` provide the canonical XDR preimage for computing SHA-256 Soroban authorization payload hashes for `SorobanCredentials::Address` and `SorobanCredentials::AddressV2` / `AddressWithDelegates`.
