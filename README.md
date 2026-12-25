# SolGuard CLI (`v1.3.0`) -- Zero-Dependency Pure-Rust Solana Static Security Analyzer (`56` Rules), Composite GitHub Action & `@solguard/verify` TypeScript/ESM SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP, `0` CDN, Searchable Rule Catalog, `11`-Class Sealevel Diff Lab, Live Pure-JS `140`-Byte Borsh & FIPS 180-4 SHA-256 Attestation Decoder)
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`212/212` offline Cargo unit tests PASS** (`207` `solguard-core` + `5` `solguard-attest`), and **`84/84` self-test corpus (`100.00%` P/R)**.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `212 / 212` (`207` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across all `5/5` v1.2 + `6/6` v1.3 + `1` clean dogfood `140`-byte `SGATTEST` vectors)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`flags = 0x01`, `clean_critical_gate_passed = true`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v1.3.0 (`48 -> 56` Rules, Composite Action & `@solguard/verify` SDK)

### A. Suite 13: `8` High-Impact 2025-2026 Solana Ecosystem Rules (`SG-V13-001..008`)
Implemented in [`crates/solguard-core/src/v13_pinocchio_ecosystem_analyzer.rs`](crates/solguard-core/src/v13_pinocchio_ecosystem_analyzer.rs) with `0` external crates, `#![forbid(unsafe_code)]`, `100.00%` unit precision/recall (`V41..V48` + `C29..C36`), and **`0` cross-contamination across all `68` inherited v1.2 fixtures and `0/11` `sealevel-attacks/recommended/` false positives**:

| Rule ID | Name | Severity | CWE | Target Attack Surface |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V13-001` | `PinocchioBorrowMutAliasing` | `CRITICAL` | `CWE-362` | Pinocchio raw `AccountInfo` multi-account `borrow_mut_*` without key-inequality guard |
| `SG-V13-002` | `PinocchioUncheckedLamportDrain` | `CRITICAL` | `CWE-862` | Pinocchio raw lamport subtraction missing `is_signer()` and `is_owned_by(program_id)` |
| `SG-V13-003` | `Token2022WithheldFeeHarvestBypass` | `HIGH` | `CWE-285` | Token-2022 `TransferFeeConfig` withheld-fee harvest/config missing authority signer & bounds |
| `SG-V13-004` | `Token2022ConfidentialTransferAuthorityEscalation` | `CRITICAL` | `CWE-269` | Token-2022 `ConfidentialTransfer` mint/account missing authority, approval & auditor checks |
| `SG-V13-005` | `AltStaleAccountOrDeactivationSpoofing` | `HIGH` | `CWE-345` | Address Lookup Table (ALT) missing program ownership & `deactivation_slot == u64::MAX` check |
| `SG-V13-006` | `PythPullOracleConfidenceOrStalenessOmission` | `CRITICAL` | `CWE-613` | Pyth Pull-Oracle receiver (`PriceFeedMessage` / `VerificationLevel`) missing `Full`, `max_age`, or `conf` |
| `SG-V13-007` | `SplStakePoolValidatorListIndexConfusion` | `HIGH` | `CWE-843` | SPL StakePool `ValidatorList` missing `stake_pool.validator_list`, `vote_account_address` & `StakeStatus::Active` |
| `SG-V13-008` | `BpfLoaderUpgradeableMissingAuthorityCheck` | `CRITICAL` | `CWE-285` | `bpf_loader_upgradeable` `ProgramData` / `upgrade_authority_address` missing loader ID & signer check |

### B. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Decodes & encodes exact **`140`-byte `SGATTEST`** Borsh state layouts and **`91`-byte `RecordAttestation`** SBF wire instructions bit-for-bit identically to Rust `crates/solguard-attest`.
- Cross-verifies `state_sha256` and `sarif_sha256` with BOTH standard **WebCrypto (`crypto.subtle.digest`)** and pure-JS FIPS 180-4 SHA-256.
- Rejects all structural/cryptographic tampering deterministically (`InvalidAccountDataLen`, `InvalidDiscriminator`, `InvalidRuleCount`, `InvalidFlags`, `StateSHA256Mismatch`, `SarifSHA256Mismatch`, `CleanCriticalGateFailed`, `AttestationRevoked`).

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 56,
  requireCleanGate: true,
});
```

### C. Zero-Injection GitHub Composite Action (`action.yml`)
Root [`action.yml`](action.yml) compiles `solguard-v13-cli` completely offline with `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, path traversal & sensitive-token guards), scans any Solana/Anchor/Pinocchio workspace, and emits both `solguard.sarif.json` (OASIS SARIF v2.1.0) and `solguard.attest.json` (`140`-byte `SGATTEST`).

```yaml
- name: Run SolGuard CLI v1.3.0 Security Gate
  uses: duongynhi000006-tech/solguard-cli@main
  with:
    target-path: programs
    exclude-tests: "true"
    fail-on: critical
    sarif-output: solguard.sarif.json
    emit-attestation: "true"
    attestation-output: solguard.attest.json
```

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks (`1,049` `.rs` Files, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside airgapped Linux `bwrap --ro-bind / / --unshare-net --unshare-user --uid 65534 --gid 65534` (`0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V13_REPORT.md`](BENCHMARK_V13_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v13.json`](benchmarks/real_oss_6repo_benchmark_v13.json)):

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | v1.2 (`48` Rules) Prod Findings | **v1.3 (`56` Rules) Prod Findings** | v1.3 Prod Wall | New v1.3 Suite 13 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | **`15` (`11/11`, `0/11` rec FP)** | `35.23 ms` | `0` (zero regression) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `54` (`-92.77%`) | **`58` (`-92.29%`)** | `241.76 ms` | `+4` (`SG-V13-001:2`, `002:2`) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `21` (`-27.59%`) | **`39` (`-41.79%`)** | `413.52 ms` | `+18` (`SG-V13-003:17`, `004:1`) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `132` (`-4.35%`) | **`134` (`-4.29%`)** | `501.75 ms` | `+2` (`SG-V13-006:2` Pyth Pull) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `95` (`-2.06%`) | **`96` (`-2.04%`)** | `263.90 ms` | `+1` (`SG-V13-008:1` BPF Loader) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `87.87 ms` | `0` (native `validator_list`) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** *(v1.2: `403,343`)* | **`345` (`1.60 s` prod / `2.75 s` raw)** | **`370` (`1.54 s` prod / `2.84 s` raw)** | **`1,544.03 ms`** | **`0` crashes, `+25` exact (`345 + 25 = 370`)** |

> **Candid Audit Triage Note**: Static analysis hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (e.g. cross-function Anchor/custom-macro guards or reference-program internals) -- **not claimed zero-day vulnerabilities**.

---

## 4. Repository Layout & Offline Clean-Room Verification

```text
.
|-- Cargo.toml / Cargo.lock / LICENSE / .gitignore / .solguardignore.example
|-- README.md                                  # Unified v1.3.0 documentation (this file)
|-- BENCHMARK_V13_REPORT.md                    # Complete 6-repo v1.2 -> v1.3 benchmark report
|-- action.yml                                 # Zero-injection GitHub Composite Action (solguard-v13-cli)
|-- ci/solguard-ci.yml                         # Reference CI workflow (kept in ci/ for fine-grained PAT safety)
|-- benchmarks/
|   |-- real_oss_5repo_benchmark_v12.json      # Verbatim pinned v1.2 6-repo baseline telemetry
|   `-- real_oss_6repo_benchmark_v13.json      # Live v1.3 6-repo RO-nobody bwrap telemetry & 140B vectors
|-- crates/
|   |-- solguard-attest/                       # Verbatim 140-byte SBF PDA attestation registry (0 external crates)
|   `-- solguard-core/                         # 56 rules across 13 suites + solguard-v13-cli binary
|-- packages/
|   `-- solguard-verify-ts/                    # @solguard/verify zero-dep ESM/TS WebCrypto verifier SDK
|-- scripts/
|   `-- verify_v13_release.py                  # Fail-closed zero-dep release, CI, action & parity auditor
`-- SHA256SUMS.txt                             # Cryptographic SHA-256 manifest over all release files
```

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 212/212 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v13-cli --offline

# 3. Verify 56-rule catalog & 84-fixture 100% P/R self-test
./target/release/solguard-v13-cli --version
./target/release/solguard-v13-cli --self-test

# 4. Run zero-dependency @solguard/verify ESM/WebCrypto test suite (Node.js v22+)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run fail-closed v1.3 release verification harness (0 writes)
python3 -O -B -W error scripts/verify_v13_release.py
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
