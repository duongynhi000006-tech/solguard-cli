# SolGuard CLI (`v2.4.0`) -- Zero-Dependency Pure-Rust Solana Security Analyzer (`112` Rules / `24` Suites), Suite 24 Token-2022 Deep Real-OSS Triage, Machine-Applicable SARIF 2.1.0 `fixes[]` / `--emit-patch` & `@solguard/verify` SDK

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
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`415 / 415` offline Cargo unit tests PASS** (`410` `solguard-core` + `5` `solguard-attest`), **`196 / 196` curated self-test corpus (`100.00%` P/R; preserves all `186/186` v2.3 fixtures with `0` cross-contamination)**, strict structural Rust schema validation for **GitHub Code Scanning OASIS SARIF 2.1.0 (incl. machine-applicable `results[].fixes[]`)**, **RFC Unified-Diff `--emit-patch` (`6/6` real OSS repos `patch --dry-run -p1` PASS + Suites 19, 20, 21, 22, 23 & 24 real `patch -p1` `5 -> 0` finding elimination)**, **LSP 3.17 JSON**, and **Semantic `--sarif-diff` PR Regression Gate**, and **`5 / 5` `@solguard/verify` WebCrypto tests PASS** across all **`89 / 89`** `140`-byte `SGATTEST` vectors.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `415 / 415` (`410` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across **`89 / 89`** `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 + `7/7` v1.5 + `7/7` v1.6 + `7/7` v1.7 + `7/7` v1.8 + `7/7` v1.9 + `7/7` v2.0 + `7/7` v2.1 + `7/7` v2.2 + `7/7` v2.3 + **`7/7` v2.4** incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 112`, `state_sha256 = 5f3f806cca8141ed2cb1b709b22d2694ecba36f6d376a5b84b2a341795c7fe74`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v2.4.0 (`107 -> 112` Rules / `24` Suites: Suite 24 Token-2022 Deep Real-OSS Triage + End-to-End `5 -> 0` SARIF `fixes[]` / `--emit-patch` Across `6/6` Suites)

### A. Suite 24: Token-2022 Deep Real-OSS Triage Rules (`SG-V24-001..005`)
Implemented in [`crates/solguard-core/src/v24_token2022_deep_triage_analyzer.rs`](crates/solguard-core/src/v24_token2022_deep_triage_analyzer.rs) with `0` external crates and `#![forbid(unsafe_code)]`, advancing atop live `v2.3.0` (`21b8ef6484c0356b209a116231c45831a4025bea`) to **`112` rules across `24` suites** while preserving `100%` of Suites `1..23` (`0` cross-contamination across all `186/186` inherited v2.3 fixtures, **`0` Suite 24 SPL-internal FP on `solana-program/token-2022`**, **`0` Marinade Suite 14..24 FP**, and **`11/11` Sealevel `insecure/` recall with `0/11` `recommended/` FP**). Every rule name and CWE below matches `--rules` and OASIS SARIF 2.1.0 output 1:1:

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V24-001` | `Token2022TransferHookSignerPropagationAndExtraMetaListPda` | `CRITICAL` | `CWE-841` | Token-2022 `ExtraAccountMetaList` initialization/update/dispatch (`initialize_extra_account_meta_list` / `update_extra_account_meta_list` / `ExtraAccountMeta::new_with_*`) omitting canonical `get_extra_account_metas_address` PDA pinning, signer-propagation checks (`authority.is_signer` / `verify_meta_signer_flags`), or `reentrancy_guard` |
| `SG-V24-002` | `Token2022PermanentDelegateAndDefaultStateGovernanceDrain` | `CRITICAL` | `CWE-284` | Token-2022 `PermanentDelegate` or `DefaultAccountState` authority mutation (`initialize_permanent_delegate` / `update_default_account_state` / `delegate_drain_transfer` / `thaw_default_frozen_account`) lacking an explicit allowlist or multisig quorum (`is_allowlisted_delegate` / `require_multisig_quorum`) and governance signer/timelock (`governance_signer.is_signer` / `timelock_elapsed`) |
| `SG-V24-003` | `Token2022TransferFeeInterestScaledAmountDustTruncation` | `HIGH` | `CWE-682` | Token-2022 `InterestBearingConfig` / `ScaledUiAmountConfig` / `calculate_inverse_epoch_fee` / `compute_scaled_fee_bps` / `ui_amount_to_amount_scaled` math truncating dust swaps to zero or overflowing bps without `u128` widening, ceiling round-up / `MAX_FEE_BASIS_POINTS`, and `min_dust_amount` floor |
| `SG-V24-004` | `Token2022RetainedMintCloseOrFreezeAuthorityOnImmutableVault` | `CRITICAL` | `CWE-269` | Live Token-2022 liquidity pool or immutable vault mint setup (`initialize_mint_close_authority` / `finalize_immutable_pool_mint` / `launch_lp_mint` / `AuthorityType::{CloseMint,FreezeAccount}`) retaining active close/freeze authority instead of revoking both to `None` (`assert_authorities_revoked`) |
| `SG-V24-005` | `Token2022ConfidentialTransferTlvLengthAndExtensionOrderDesync` | `HIGH` | `CWE-20` | Token-2022 Confidential Transfer / extension TLV parser (`parse_confidential_tlv_slice` / `get_extension_bytes` / raw `tlv_data[...]` slicing) assuming fixed extension ordering or unchecked offsets without `ExtensionType::try_calculate_account_len` (`required_tlv_len`) and type-tagged `get_extension::<T>()` lookup |

### A2. Suite 23 Canonical Catalog Parity (`SG-V23-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v23_alt_return_data_nonce_and_transfer_hook_analyzer.rs`](crates/solguard-core/src/v23_alt_return_data_nonce_and_transfer_hook_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V23-001` | `UnvalidatedCpiReturnDataProgramIdSpoofing` | `CRITICAL` | `CWE-345` | `sol_get_return_data` / `pinocchio::cpi::get_return_data` / `cpi_get_return_data` omitting `require_keys_eq!(ret_program_id, expected_callee_id)` against a pinned program constant |
| `SG-V23-002` | `AddressLookupTableMutableAuthorityOrDeactivationSpoof` | `CRITICAL` | `CWE-345` | Versioned-transaction ALT lookup trusting lookup-table keys without verifying frozen authority (`authority.is_none()`), active slot (`deactivation_slot == u64::MAX`), and canonical `expected_alt_keys` |
| `SG-V23-003` | `DurableNonceAdvanceOrderingOrAuthorityBypass` | `HIGH` | `CWE-362` | Durable nonce handler omitting `system_program::ID` owner verification, `nonce_authority.is_signer` matching `nonce_data.authority`, or instruction-0 ordering (`load_current_index_checked == 0`) |
| `SG-V23-004` | `Token2022TransferHookReentrancyOrExtraAccountMetaSpoof` | `CRITICAL` | `CWE-841` | Token-2022 `TransferHookInstruction::Execute` / `execute_transfer_hook_cpi` dispatch omitting a reentrancy lock or `ExtraAccountMetaList` PDA verification |
| `SG-V23-005` | `AnchorInitIfNeededRevivalOrDustSeedingDos` | `HIGH` | `CWE-665` | Shared non-user-seeded Anchor `#[account(init_if_needed, ...)]` account omitting existing `authority`/`owner` re-verification or closed-revival/dust-seeding protection |

### B. Machine-Applicable OASIS SARIF v2.1.0 `results[].fixes[]` & `--emit-patch` Verified `5 -> 0` Remediation
Extended in [`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`](crates/solguard-core/src/v18_sarif_fixes_and_patch.rs) and [`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`](crates/solguard-core/src/v15_sarif_lsp_exporter.rs) with `0` external crates:
- **Complete Suite 24 Auto-Fix Coverage (`SG-V24-001..005`)**: Synthesizes deterministic OASIS SARIF 2.1.0 `results[].fixes[]` and RFC unified diffs (`--emit-patch`) across all 5 Suite 24 rules (`reentrancy_guard` + `authority.is_signer` + `get_extra_account_metas_address` + `verify_meta_signer_flags`, governance signer/timelock + allowlist, `min_dust_amount` + `MAX_FEE_BASIS_POINTS` + `u128::div_ceil`, `set_authority(..., None)` + `assert_authorities_revoked`, and `ExtensionType::try_calculate_account_len` + `get_extension::<T>()`).
- **Verified End-to-End Real GNU `patch -p1` Finding Elimination (`5 -> 0` Across ALL `6/6` Suites `19..24`)**: On `fixtures/v24_token2022_deep_triage/vulnerable_v24_vault`, applying the CLI-emitted `--emit-patch` via real GNU `patch -p1` succeeds (`rc=0`) and drops total workspace findings from **`5` to `0`** on immediate rescan (preserving Suites 19, 20, 21, 22 & 23 `5 -> 0` as well). Across all `6` real Solana OSS repositories, **`265` SARIF `fixes[]` / `235` unified-diff hunks across `88` files** pass `6 / 6` real GNU `patch --dry-run -p1`.
- **Semantic SARIF Diff PR Gate (`--sarif-diff`) & LSP 3.17 (`--format lsp-json`)**: Preserved and upgraded to `112` rules / `24` suites (`v2.4.0`), returning `[0, 1, 0]` across legacy, regression, and remediation gates.

### C. Real Multi-File Vulnerable vs Safe Fixtures (`11` Suites: `14` through `24`)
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
- **`fixtures/v24_token2022_deep_triage/` (Suite 24 Token-2022 Deep Real-OSS Triage + `5 -> 0` Patch)**: `vulnerable_v24_vault/` (`3` Rust files, `51` LOC) catches **`5/5` (`SG-V24-001..005`)** and emits **`5/5` SARIF `fixes[]` + `5` unified-diff hunks across `3` files (`patch --dry-run -p1` PASS, real `patch -p1` PASS -> `0` post-patch findings)** vs `safe_v24_vault/` (`3` Rust files, `74` LOC) **`0` findings (`0` FP)**.

### D. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`v2.4.0`, `0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`89 / 89`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules) through `v2.3` (`107` rules) and **`v2.4` (`112` rules)** plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 112,
  requireCleanGate: true,
});
```

### E. Zero-Injection GitHub Composite Action (`action.yml`) With Leading-Slash Normalization, `--emit-patch` & PR Regression Diff Mode
Root [`action.yml`](action.yml) builds `solguard-v24-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, `normalize_leading_slashes` collapsing `//root`/`///run`/`//etc` before lexical prefix + path traversal & sensitive-token guards across `target-path`, `sarif-output`, `base-sarif`, `sarif-diff-output`, `lsp-output`, `patch-output`, and `attestation-output`; `22/22` adversarial bash negatives blocked `rc=2`), scans any Solana/Anchor/Pinocchio workspace across all `24` suites (`112` rules), optionally executes semantic `--sarif-diff` against `base-sarif` and writes deterministic autofix patches via `patch-output`, and emits `solguard.sarif.json` (`112` rules with `results[].fixes[]`), optional `solguard.sarif-diff.json`, optional LSP 3.17 JSON, optional `solguard.patch`, and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks & Token-2022 Deep Real-OSS Triage (`1,049` Discovered / `708` Prod `.rs` Files, `231,127` Prod LOC, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V24_REPORT.md`](BENCHMARK_V24_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v24.json`](benchmarks/real_oss_6repo_benchmark_v24.json)):

| Repository (Pinned Commit) | Files (Disc -> Prod) | Prod LOC | v2.3 (`107` Rules) Prod | **v2.4 (`112` Rules) Prod** | SARIF `fixes[]` / Hunks (`patch -p1`) | v2.4 Prod Wall | New v2.4 Suite 24 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35 -> 35` | `1,134` | `16` (`11/11`, `0/11` rec FP) | **`16` (`11/11`, `0/11` rec FP)** | `7` / `7` (`PASS`) | `78.28 ms` | `0` (`0/11` `recommended/` FP) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `52,132` | `75` (`-92.26%`) | **`82` (`-91.60%`)** | `42` / `35` (`PASS`) | `710.22 ms` | `+7` (`SG-V24-005`: 5 Pinocchio/v2 TLV parsers, `SG-V24-004`: 1 position mint close auth, `SG-V24-003`: 1 mint predicate) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `55,566` | `67` (`-56.21%`) | **`67` (`-56.21%`)** | `37` / `36` (`PASS`) | `849.01 ms` | `0` (`0` SPL-internal FP; `clients/rust-legacy/src/token.rs:639` `SG-V23-003` triaged) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `77,140` | `166` (`-3.49%`) | **`166` (`-3.49%`)** | `91` / `86` (`PASS`) | `1,462.44 ms` | `0` |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `37,259` | `130` (`-1.52%`) | **`130` (`-1.52%`)** | `67` / `50` (`PASS`) | `1,164.86 ms` | `0` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `21` / `21` (`PASS`) | `166.95 ms` | `0` (`0` Marinade Suite 14..24 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`231,127`** | **`482`** | **`489` (`-66.89%` vs `1,477` raw)** | **`265` / `235` (`6/6 PASS`)** | **`4,431.76 ms`** | **`0` crashes, `+7` exact (`482 + 7 = 489`)** |

> **Candid Audit Triage Note (Token-2022 Deep Real-OSS Triage)**: Static, interprocedural, Anchor IDL, Suite 16..23, and Suite 24 Token-2022 hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage -- **not claimed zero-day vulnerabilities**. Specifically: (1) `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) is a client-side durable nonce transaction builder rather than an on-chain SBF entrypoint (`0` Suite 24 SPL-internal FPs after excluding SPL's own instruction builders and `_process_*` dispatcher), and (2) `orca-so/whirlpools` Suite 24 hits flag real custom Pinocchio/v2 TLV parsing (`programs/whirlpool/src/pinocchio/state/token/extensions.rs:100`, `util_token.rs:152,224`) and position NFT `MintCloseAuthority` (`util/token_2022.rs:60`, intentionally retained for burned-position rent reclaim).

---

## 4. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 415/415 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v24-cli --offline --locked

# 3. Verify 112-rule catalog, 196-fixture 100% P/R self-test, SARIF fixes[], --emit-patch & Suite 14..24 fixtures
./target/release/solguard-v24-cli --version
./target/release/solguard-v24-cli --self-test
./target/release/solguard-v24-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault --format sarif
./target/release/solguard-v24-cli --scan-dir fixtures/v15_idl_token2022/vulnerable_idl_t22_vault --format lsp-json
./target/release/solguard-v24-cli --scan-dir fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault --format json
./target/release/solguard-v24-cli --scan-dir fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault --format json
./target/release/solguard-v24-cli --scan-dir fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault --format json
./target/release/solguard-v24-cli --scan-dir fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault --format json
./target/release/solguard-v24-cli --scan-dir fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault --format json
./target/release/solguard-v24-cli --scan-dir fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault --format json
./target/release/solguard-v24-cli --scan-dir fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault --format json
./target/release/solguard-v24-cli --scan-dir fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault --format json
./target/release/solguard-v24-cli --scan-dir fixtures/v24_token2022_deep_triage/vulnerable_v24_vault --sarif-out /tmp/head.sarif.json --emit-patch /tmp/v24.patch --fail-on none
./target/release/solguard-v24-cli --scan-dir fixtures/v24_token2022_deep_triage/safe_v24_vault --sarif-out /tmp/base.sarif.json --fail-on high
./target/release/solguard-v24-cli --sarif-diff /tmp/base.sarif.json /tmp/head.sarif.json --format markdown --fail-on critical

# 4. Run zero-dependency @solguard/verify SDK tests (89/89 SGATTEST vectors)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run full fail-closed release verification harness (89/89 upstream pins, 89/89 SGATTEST vectors, 22/22 action.yml negatives)
python3 -O -B -W error scripts/verify_v24_release.py
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
