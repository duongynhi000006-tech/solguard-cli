# SolGuard CLI (`v2.5.0`) -- Zero-Dependency Pure-Rust Solana Security Analyzer (`117` Rules / `25` Suites), Suite 25 BPF Loader v3 / ALT / Oracle / Jito-MEV / Bytemuck, Machine-Applicable SARIF 2.1.0 `fixes[]` / `--emit-patch` & `@solguard/verify` SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-a855f7)](deck/solguard_v23_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/Y7F8NCtf-t8)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP `default-src 'self'`, `0` CDN, Searchable Rule Catalog, Interactive Native `--sarif-diff` PR Regression Gate Inspector, Vulnerable vs Hardened Diff Lab, Multi-File Interprocedural Call-Graph & Anchor IDL Comparison, Live Browser `@solguard/verify` `140`-Byte Borsh & WebCrypto/FIPS 180-4 SHA-256 Attestation Decoder)
- **10-Slide `$250k` Accelerator Pitch Deck (PDF)**: **[`deck/solguard_v23_colosseum_accelerator_deck.pdf`](deck/solguard_v23_colosseum_accelerator_deck.pdf)** (live Pages & `300-DPI` figure specification in [`README_V23_PAGES_AND_DECK.md`](README_V23_PAGES_AND_DECK.md))
- **Live Product Demo Video (`150s`, Unlisted)**: **[https://youtu.be/Y7F8NCtf-t8](https://youtu.be/Y7F8NCtf-t8)**
- **Live Founder Pitch Video (`115s`, Unlisted)**: **[https://youtu.be/-sfSrBUHJcA](https://youtu.be/-sfSrBUHJcA)**
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`432 / 432` offline Cargo unit tests PASS** (`427` `solguard-core` + `5` `solguard-attest`), **`206 / 206` curated self-test corpus (`100.00%` P/R; preserves all `196/196` v2.4 fixtures with `0` cross-contamination)**, strict structural Rust schema validation for **GitHub Code Scanning OASIS SARIF 2.1.0 (incl. machine-applicable `results[].fixes[]`)**, **RFC Unified-Diff `--emit-patch` (`6/6` real OSS repos `patch --dry-run -p1` PASS + Suites 19, 20, 21, 22, 23, 24 & 25 real `patch -p1` `5 -> 0` finding elimination)**, **LSP 3.17 JSON**, and **Semantic `--sarif-diff` PR Regression Gate**, and **`5 / 5` `@solguard/verify` WebCrypto tests PASS** across all **`96 / 96`** `140`-byte `SGATTEST` vectors.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `432 / 432` (`427` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across **`96 / 96`** `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 + `7/7` v1.5 + `7/7` v1.6 + `7/7` v1.7 + `7/7` v1.8 + `7/7` v1.9 + `7/7` v2.0 + `7/7` v2.1 + `7/7` v2.2 + `7/7` v2.3 + `7/7` v2.4 + **`7/7` v2.5** incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 117`, `state_sha256 = 44fe47d4bd568f2aa62abc21d8f61c4faf9bcc7774403737879295dc40190d5e`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v2.5.0 (`112 -> 117` Rules / `25` Suites: Suite 25 BPF Loader v3 Upgrade, ALT Poisoning, Oracle Staleness & Jito/MEV Slippage + End-to-End `5 -> 0` SARIF `fixes[]` / `--emit-patch` Across `7/7` Suites)

### A. Suite 25: BPF Loader v3, ALT Stale-Index Swap, Oracle Neg-Exponent/Conf, DEX/Jito MEV & Bytemuck Zero-Copy Realloc (`SG-V25-001..005`)
Implemented in [`crates/solguard-core/src/v25_bpf_alt_oracle_and_mev_analyzer.rs`](crates/solguard-core/src/v25_bpf_alt_oracle_and_mev_analyzer.rs) with `0` external crates and `#![forbid(unsafe_code)]`, advancing atop live `v2.4.0` (`78c81ae238578ded47dc0c04b0803d80064e1ad8`) to **`117` rules across `25` suites** while preserving `100%` of Suites `1..24` (`0` cross-contamination across all `196/196` inherited v2.4 fixtures, **`0` Suite 25 SPL-internal FP on `solana-program/token-2022`**, **`0` Marinade Suite 14..25 FP**, and **`11/11` Sealevel `insecure/` recall with `0/11` `recommended/` FP**). Every rule name and CWE below matches `--rules` and OASIS SARIF 2.1.0 output 1:1:

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V25-001` | `BpfLoaderV3ProgramDataAuthorityRetentionAndCpiTargetSubstitution` | `CRITICAL` | `CWE-284` | BPF Loader v3 upgradeable `ProgramData` mutation or dynamic CPI target dispatch (`dispatch_upgradeable_cpi` / `verify_programdata_authority` / `loader_v3_upgrade_program`) retaining mutable upgrade authority or omitting `.executable` and `LOADER_V3_ID`/PDA validation |
| `SG-V25-002` | `AltUntrustedAuthorityAndStaleIndexCpiAccountSwapBypass` | `CRITICAL` | `CWE-345` | Address Lookup Table (ALT) indexed account resolution (`resolve_alt_cpi_account` / `load_alt_indexed_account` / `alt_lookup_index` / `AddressLookupTableAccount` `.addresses[`) omitting ALT authority immutability/trust, `last_extended_slot` / `deactivation_slot == u64::MAX` freshness, and `expected_cpi_account` key pinning |
| `SG-V25-003` | `OracleStalenessNegativeExponentOverflowAndConfidenceRatioCheck` | `CRITICAL` | `CWE-682` | Pyth or Switchboard oracle pricing (`scale_oracle_price_exponent` / `normalize_pyth_exponent` / `eval_switchboard_oracle_feed` / unchecked `10u64.pow(` on `PriceUpdateV2`/`PullFeedAccountData`/`pyth_price`) omitting `MIN_ORACLE_EXPO` + `checked_pow`, proportional `conf / price <= MAX_CONF_BPS`, and `MAX_ORACLE_AGE` staleness bounds |
| `SG-V25-004` | `DexSwapZeroMinOutMissingDeadlineAndJitoBundleTipSandwich` | `HIGH` | `CWE-362` | DEX swap or liquidation route (`execute_dex_swap_with_tip` / `liquidate_with_jito_bundle` / `swap_exact_in_mev_route` / `jito_tip_lamports` / `min_amount_out == 0`) omitting positive `min_amount_out > 0 && amount_out >= min_amount_out`, `clock.unix_timestamp <= deadline_ts`, and `MAX_JITO_TIP_LAMPORTS` cap |
| `SG-V25-005` | `BytemuckZeroCopyPdaReallocTruncationAndMissingRentTopup` | `HIGH` | `CWE-787` | Zero-copy `bytemuck` or dynamic `Vec` PDA resize (`resize_zero_copy_pda` / `grow_bytemuck_ring_buffer` / `realloc_bytemuck_account` / `bytemuck::from_bytes_mut` with `.realloc(`/`.resize(`) omitting `MAX_ZERO_COPY_BYTES` / `size_of::<T>()` alignment checks and `Rent::get()?.minimum_balance(new_len)` rent top-up |

### A2. Suite 24 Token-2022 Deep Real-OSS Triage (`SG-V24-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v24_token2022_deep_triage_analyzer.rs`](crates/solguard-core/src/v24_token2022_deep_triage_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V24-001` | `Token2022TransferHookSignerPropagationAndExtraMetaListPda` | `CRITICAL` | `CWE-841` | Token-2022 `ExtraAccountMetaList` initialization/update/dispatch omitting canonical `get_extra_account_metas_address` PDA pinning, signer-propagation checks (`authority.is_signer` / `verify_meta_signer_flags`), or `reentrancy_guard` |
| `SG-V24-002` | `Token2022PermanentDelegateAndDefaultStateGovernanceDrain` | `CRITICAL` | `CWE-284` | Token-2022 `PermanentDelegate` or `DefaultAccountState` authority mutation lacking an explicit allowlist or multisig quorum and governance signer/timelock |
| `SG-V24-003` | `Token2022TransferFeeInterestScaledAmountDustTruncation` | `HIGH` | `CWE-682` | Token-2022 `InterestBearingConfig` / `ScaledUiAmountConfig` / scaled fee math truncating dust swaps to zero or overflowing bps without `u128` widening, ceiling round-up / `MAX_FEE_BASIS_POINTS`, and `min_dust_amount` floor |
| `SG-V24-004` | `Token2022RetainedMintCloseOrFreezeAuthorityOnImmutableVault` | `CRITICAL` | `CWE-269` | Live Token-2022 liquidity pool or immutable vault mint setup retaining active close/freeze authority instead of revoking both to `None` (`assert_authorities_revoked`) |
| `SG-V24-005` | `Token2022ConfidentialTransferTlvLengthAndExtensionOrderDesync` | `HIGH` | `CWE-20` | Token-2022 Confidential Transfer / extension TLV parser assuming fixed extension ordering or unchecked offsets without `ExtensionType::try_calculate_account_len` and type-tagged `get_extension::<T>()` lookup |

### B. Machine-Applicable OASIS SARIF v2.1.0 `results[].fixes[]` & `--emit-patch` Verified `5 -> 0` Remediation
Extended in [`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`](crates/solguard-core/src/v18_sarif_fixes_and_patch.rs) and [`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`](crates/solguard-core/src/v15_sarif_lsp_exporter.rs) with `0` external crates:
- **Complete Suite 25 Auto-Fix Coverage (`SG-V25-001..005`)**: Synthesizes deterministic OASIS SARIF 2.1.0 `results[].fixes[]` and RFC unified diffs (`--emit-patch`) across all 5 Suite 25 rules (`.executable` + `LOADER_V3_ID` + immutable authority, frozen ALT authority + `last_extended_slot`/`deactivation_slot` + `expected_cpi_account`, `MIN_ORACLE_EXPO` + `checked_pow` + `MAX_CONF_BPS` + `MAX_ORACLE_AGE`, `min_amount_out > 0` + `amount_out >= min_amount_out` + `deadline_ts` + `MAX_JITO_TIP_LAMPORTS`, and `MAX_ZERO_COPY_BYTES` + `size_of::<u64>()` + `Rent::get()?.minimum_balance(new_len)` top-up).
- **Verified End-to-End Real GNU `patch -p1` Finding Elimination (`5 -> 0` Across ALL `7/7` Suites `19..25`)**: On `fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault`, applying the CLI-emitted `--emit-patch` via real GNU `patch -p1` succeeds (`rc=0`) and drops total workspace findings from **`5` to `0`** on immediate rescan (preserving Suites 19, 20, 21, 22, 23 & 24 `5 -> 0` as well). Across all `6` real Solana OSS repositories, **`266` SARIF `fixes[]` / `235` unified-diff hunks across `88` files** pass `6 / 6` real GNU `patch --dry-run -p1`.
- **Semantic SARIF Diff PR Gate (`--sarif-diff`) & LSP 3.17 (`--format lsp-json`)**: Preserved and upgraded to `117` rules / `25` suites (`v2.5.0`), returning `[0, 1, 0]` across legacy, regression, and remediation gates.

### C. Real Multi-File Vulnerable vs Safe Fixtures (`12` Suites: `14` through `25`)
- **`fixtures/interprocedural/` (Suite 14 preserved bit-exact)**: `vulnerable_cross_file_vault/` catches **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v15_idl_token2022/` (Suite 15 preserved bit-exact)**: `vulnerable_idl_t22_vault/` catches **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v16_defi_oracle_flashloan/` (Suite 16 preserved bit-exact)**: `vulnerable_defi_vault/` catches **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v17_remaining_accounts_cpi_graph/` (Suite 17 preserved bit-exact)**: `vulnerable_remaining_cpi_vault/` catches **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v18_token2022_extensions_and_realloc/` (Suite 18 preserved bit-exact)**: `vulnerable_t22_ext_vault/` catches **`5/5` (`SG-V18-001..005`)** vs `safe_t22_ext_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v19_cpi_taint_and_anchor_v031/` (Suite 19 preserved bit-exact)**: `vulnerable_cpi_anchor_v031_vault/` catches **`5/5` (`SG-V19-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_cpi_anchor_v031_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v20_token2022_hook_pda_alt_sysvar/` (Suite 20 preserved bit-exact)**: `vulnerable_v20_vault/` catches **`5/5` (`SG-V20-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v20_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v21_post_cpi_perm_delegate_remaining_accounts/` (Suite 21 preserved bit-exact)**: `vulnerable_v21_vault/` catches **`5/5` (`SG-V21-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v21_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v22_flashloan_ix_introspection_and_realloc/` (Suite 22 preserved bit-exact)**: `vulnerable_v22_vault/` catches **`5/5` (`SG-V22-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v22_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v23_alt_return_data_nonce_and_transfer_hook/` (Suite 23 preserved bit-exact)**: `vulnerable_v23_vault/` catches **`5/5` (`SG-V23-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v23_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v24_token2022_deep_triage/` (Suite 24 preserved bit-exact)**: `vulnerable_v24_vault/` catches **`5/5` (`SG-V24-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v24_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v25_bpf_alt_oracle_and_mev/` (Suite 25 BPF/ALT/Oracle/Jito-MEV/Bytemuck + `5 -> 0` Patch)**: `vulnerable_v25_vault/` (`3` Rust files, `46` LOC) catches **`5/5` (`SG-V25-001..005`)** and emits **`5/5` SARIF `fixes[]` + `5` unified-diff hunks across `3` files (`patch --dry-run -p1` PASS, real `patch -p1` PASS -> `0` post-patch findings)** vs `safe_v25_vault/` (`3` Rust files, `97` LOC) **`0` findings (`0` FP)**.

### D. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`v2.5.0`, `0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`96 / 96`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules) through `v2.4` (`112` rules) and **`v2.5` (`117` rules)** plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 117,
  requireCleanGate: true,
});
```

### E. Zero-Injection GitHub Composite Action (`action.yml`) With Leading-Slash Normalization, `--emit-patch` & PR Regression Diff Mode
Root [`action.yml`](action.yml) builds `solguard-v25-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, `normalize_leading_slashes` collapsing `//root`/`///run`/`//etc` before lexical prefix + path traversal & sensitive-token guards across `target-path`, `sarif-output`, `base-sarif`, `sarif-diff-output`, `lsp-output`, `patch-output`, and `attestation-output`; `22/22` adversarial bash negatives blocked `rc=2`), scans any Solana/Anchor/Pinocchio workspace across all `25` suites (`117` rules), optionally executes semantic `--sarif-diff` against `base-sarif` and writes deterministic autofix patches via `patch-output`, and emits `solguard.sarif.json` (`117` rules with `results[].fixes[]`), optional `solguard.sarif-diff.json`, optional LSP 3.17 JSON, optional `solguard.patch`, and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks & Suite 25 Real-OSS Triage (`1,049` Discovered / `708` Prod `.rs` Files, `231,127` Prod LOC, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V25_REPORT.md`](BENCHMARK_V25_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v25.json`](benchmarks/real_oss_6repo_benchmark_v25.json)):

| Repository (Pinned Commit) | Files (Disc -> Prod) | Prod LOC | v2.4 (`112` Rules) Prod | **v2.5 (`117` Rules) Prod** | SARIF `fixes[]` / Hunks (`patch -p1`) | v2.5 Prod Wall | New v2.5 Suite 25 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35 -> 35` | `1,134` | `16` (`11/11`, `0/11` rec FP) | **`16` (`11/11`, `0/11` rec FP)** | `7` / `7` (`PASS`) | `40.35 ms` | `0` (`0/11` `recommended/` FP) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `52,132` | `82` (`-91.60%`) | **`82` (`-91.60%`)** | `42` / `35` (`PASS`) | `903.61 ms` | `0` |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `55,566` | `67` (`-56.21%`) | **`67` (`-56.21%`)** | `37` / `36` (`PASS`) | `731.50 ms` | `0` (`0` SPL-internal FP; `clients/rust-legacy/src/token.rs:639` `SG-V23-003` triaged) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `77,140` | `166` (`-3.49%`) | **`167` (`-16.50%`)** | `92` / `86` (`PASS`) | `1,651.36 ms` | `+1` (`SG-V25-003`: `programs/drift/src/state/oracle.rs:425` `get_pyth_price` Pyth negative-exponent scaling surface) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `37,259` | `130` (`-1.52%`) | **`130` (`-1.52%`)** | `67` / `50` (`PASS`) | `829.57 ms` | `0` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `21` / `21` (`PASS`) | `195.56 ms` | `0` (`0` Marinade Suite 14..25 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`231,127`** | **`489`** | **`490` (`-67.44%` vs `1,505` raw)** | **`266` / `235` (`6/6 PASS`)** | **`4,351.95 ms`** | **`0` crashes, `+1` exact (`489 + 1 = 490`)** |

> **Candid Audit Triage Note (Token-2022 & Suite 25 Real-OSS Triage)**: Static, interprocedural, Anchor IDL, Suite 16..24, and Suite 25 hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage -- **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`). Specifically: (1) `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) flags a real Pyth negative-exponent `10u64.pow(...)` scaling helper whose staleness/confidence guardrails live in Drift's upstream `OracleGuardRails` caller layer rather than inline in `get_pyth_price`, (2) `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) is a client-side durable nonce transaction builder (`0` Suite 24/25 SPL-internal FPs), and (3) `orca-so/whirlpools` Suite 24 hits flag custom Pinocchio/v2 TLV parsing and position NFT `MintCloseAuthority`.

---

## 4. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 432/432 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v25-cli --offline --locked

# 3. Verify 117-rule catalog, 206-fixture 100% P/R self-test, SARIF fixes[], --emit-patch & Suite 14..25 fixtures
./target/release/solguard-v25-cli --version
./target/release/solguard-v25-cli --self-test
./target/release/solguard-v25-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault --format sarif
./target/release/solguard-v25-cli --scan-dir fixtures/v15_idl_token2022/vulnerable_idl_t22_vault --format lsp-json
./target/release/solguard-v25-cli --scan-dir fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault --format json
./target/release/solguard-v25-cli --scan-dir fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault --format json
./target/release/solguard-v25-cli --scan-dir fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault --format json
./target/release/solguard-v25-cli --scan-dir fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault --format json
./target/release/solguard-v25-cli --scan-dir fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault --format json
./target/release/solguard-v25-cli --scan-dir fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault --format json
./target/release/solguard-v25-cli --scan-dir fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault --format json
./target/release/solguard-v25-cli --scan-dir fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault --format json
./target/release/solguard-v25-cli --scan-dir fixtures/v24_token2022_deep_triage/vulnerable_v24_vault --format json
./target/release/solguard-v25-cli --scan-dir fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault --sarif-out /tmp/head.sarif.json --emit-patch /tmp/v25.patch --fail-on none
./target/release/solguard-v25-cli --scan-dir fixtures/v25_bpf_alt_oracle_and_mev/safe_v25_vault --sarif-out /tmp/base.sarif.json --fail-on high
./target/release/solguard-v25-cli --sarif-diff /tmp/base.sarif.json /tmp/head.sarif.json --format markdown --fail-on critical

# 4. Run zero-dependency @solguard/verify SDK tests (96/96 SGATTEST vectors)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run full fail-closed release verification harness (96/96 upstream pins, 96/96 SGATTEST vectors, 22/22 action.yml negatives)
python3 -O -B -W error scripts/verify_v25_release.py
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
