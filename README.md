# SolGuard CLI (`v1.6.0`) -- Zero-Dependency Pure-Rust Solana Security Analyzer (`72` Rules / `16` Suites), Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA Guard, Native SARIF Diff PR Gate & `@solguard/verify` SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-a855f7)](deck/solguard_v15_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/RmHduZjUdmw)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP `default-src 'self'`, `0` CDN, Searchable Rule Catalog, Sealevel + Suite 13..15 Diff Lab, Multi-File Interprocedural Call-Graph & Anchor IDL Comparison, Live Browser `@solguard/verify` `140`-Byte Borsh & WebCrypto/FIPS 180-4 SHA-256 Attestation Decoder)
- **10-Slide `$250k` Accelerator Pitch Deck (PDF)**: **[`deck/solguard_v15_colosseum_accelerator_deck.pdf`](deck/solguard_v15_colosseum_accelerator_deck.pdf)** (deck & 300-DPI figure specification in [`README_V15_PAGES_AND_DECK.md`](README_V15_PAGES_AND_DECK.md))
- **Live Product Demo Video (`150s`, Unlisted)**: **[https://youtu.be/RmHduZjUdmw](https://youtu.be/RmHduZjUdmw)**
- **Live Founder Pitch Video (`115s`, Unlisted)**: **[https://youtu.be/-sfSrBUHJcA](https://youtu.be/-sfSrBUHJcA)**
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`269 / 269` offline Cargo unit tests PASS** (`264` `solguard-core` + `5` `solguard-attest`), **`116 / 116` curated self-test corpus (`100.00%` P/R; preserves all `106/106` v1.5 fixtures with `0` cross-contamination)**, strict structural Rust schema validation for **GitHub Code Scanning SARIF 2.1.0**, **LSP 3.17 JSON**, and **Semantic `--sarif-diff` PR Regression Gate**, and **`5 / 5` `@solguard/verify` WebCrypto tests PASS** across all **`33 / 33`** `140`-byte `SGATTEST` vectors.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `269 / 269` (`264` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across **`33 / 33`** `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 + `7/7` v1.5 + `7/7` v1.6 incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `15` functions, `11` call edges, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 72`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v1.6.0 (`67 -> 72` Rules: Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA Hardening & Native Semantic `--sarif-diff` PR Regression Gate)

### A. Suite 16: DeFi Oracle Staleness, Flash-Loan Repayment, CEI Reentrancy, AMM Slippage & PDA Seed Collision (`SG-V16-001..005`)
Implemented in [`crates/solguard-core/src/v16_defi_oracle_flashloan_analyzer.rs`](crates/solguard-core/src/v16_defi_oracle_flashloan_analyzer.rs) with `0` external crates and `#![forbid(unsafe_code)]`, preserving `100%` of Suites `1..15` (`0` cross-contamination across all `106/106` inherited v1.5 fixtures, **`0` Marinade Suite 14/15/16 FP**, **`0` Kamino Suite 16 FP**, and `0/11` `sealevel-attacks/recommended/` FP):

| Rule ID | Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V16-001` | `OracleStalenessAndConfidenceBypass` | `CRITICAL` | `CWE-613` | Pyth EMA/Lazer/account feed (`get_ema_price_unchecked`, `price_message.ema_price`, `SolanaPriceAccount`, `PythLazerFeed`) or Switchboard Quote (`SwitchboardQuote`, `OnDemandQuote`) consumed without BOTH freshness/age check AND confidence/deviation bound |
| `SG-V16-002` | `FlashLoanRepaymentIntrospectionBypass` | `CRITICAL` | `CWE-345` | Flash-loan borrow handler introspecting `sysvar::instructions` omits repay discriminator/program check, post-repay balance delta check, or loops without guarding against duplicate/same-tx nested borrows |
| `SG-V16-003` | `CeiStateMutationAfterUncheckedCpi` | `CRITICAL` | `CWE-841` | Value-transferring CPI (`token::transfer`, `invoke_signed`, `transfer_checked`) precedes mutable accounting state updates (shares, debt, balances) without a reentrancy lock or Checks-Effects-Interactions ordering |
| `SG-V16-004` | `AmmSpotPriceAndMissingSlippageFloor` | `HIGH` | `CWE-682` | AMM swap or vault withdrawal/redemption computes spot price from live pool reserves without TWAP/oracle cross-check or omits a positive caller-supplied `min_amount_out` / `max_slippage_bps` floor |
| `SG-V16-005` | `PdaSeedCollisionAndBumpCanonicalization` | `HIGH` | `CWE-345` | `Pubkey::create_program_address` invoked with caller-supplied bump parameter instead of canonical `find_program_address` / Anchor `bump = ...`, or PDA seeds lack domain separation / owner discriminator (stored canonical account fields such as `state.bump_seed` are recognized as safe) |

### B. Native Semantic SARIF 2.1.0 Diff PR Regression Gate (`--sarif-diff`), SARIF 2.1.0 & LSP 3.17 Exporters
Implemented in [`crates/solguard-core/src/v16_sarif_diff_engine.rs`](crates/solguard-core/src/v16_sarif_diff_engine.rs) and [`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`](crates/solguard-core/src/v15_sarif_lsp_exporter.rs) with `0` external crates:
- **Semantic SARIF Diff PR Gate (`--sarif-diff <base.sarif> <head.sarif> [--format json|markdown] [--out <path>] [--fail-on critical|high|medium|low|any|none]`)**: Parses two OASIS SARIF v2.1.0 reports via SolGuard's pure-Rust RFC-8259 parser, matches findings by `(ruleId, partialFingerprints.primaryLocationLineHash)` with line-shift-resilient fallback on `(ruleId, artifact_uri, symbol, snippet)`, emits deterministic JSON or PR-comment Markdown (`new`, `fixed`, `unchanged`, `diff_sha256`), exits **`1` ONLY on newly introduced findings `>= --fail-on`**, exits **`0`** on unchanged legacy audit debt or full remediation, and fails closed (**`exit 2`**) on malformed JSON, path traversal, or sensitive output paths.
- **GitHub Code Scanning SARIF 2.1.0 (`--format sarif`) & LSP 3.17 (`--format lsp-json`)**: Emits all **`72`** rule descriptors (`Suites 1..16`) with `helpUri`, `properties.suite`, `properties.cwe`, `properties.security-severity`, 64-hex `partialFingerprints`, and strict pure-Rust structural validation.

### C. Real Multi-File Vulnerable vs Safe Fixtures (`fixtures/interprocedural/`, `fixtures/v15_idl_token2022/` & `fixtures/v16_defi_oracle_flashloan/`)
- **`fixtures/interprocedural/` (Suite 14 preserved bit-exact)**: `vulnerable_cross_file_vault/` catches **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v15_idl_token2022/` (Suite 15 Anchor IDL + Token-2022 preserved bit-exact)**: `vulnerable_idl_t22_vault/` (`idl/treasury_v15.json` + `2` Rust files) catches **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v16_defi_oracle_flashloan/` (Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA)**: `vulnerable_defi_vault/` (`2` Rust files, `88` LOC) catches **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault/` (`2` Rust files, `102` LOC) **`0` findings (`0` FP)**.

### D. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`v1.6.0`, `0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`33 / 33`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules), `v1.3` (`56` rules), `v1.4` (`62` rules), `v1.5` (`67` rules), and `v1.6` (`72` rules) plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 72,
  requireCleanGate: true,
});
```

### E. Zero-Injection GitHub Composite Action (`action.yml`) With PR Regression Diff Mode
Root [`action.yml`](action.yml) builds `solguard-v16-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, path traversal & sensitive-token guards across `sarif-output`, `base-sarif`, `sarif-diff-output`, `lsp-output`, and `attestation-output`), scans any Solana/Anchor/Pinocchio workspace with Suite 16 + Anchor IDL + interprocedural analysis, optionally executes semantic `--sarif-diff` against `base-sarif` to gate ONLY newly introduced PR regressions, and emits `solguard.sarif.json` (`72` rules), optional `solguard.sarif-diff.json`, optional LSP 3.17 JSON, and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks (`1,049` `.rs` Files, `402,710` LOC, `3.13 s` Prod, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V16_REPORT.md`](BENCHMARK_V16_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v16.json`](benchmarks/real_oss_6repo_benchmark_v16.json)):

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | v1.5 (`67` Rules) Prod | **v1.6 (`72` Rules) Prod** | v1.6 Prod Wall | New v1.6 Suite 16 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | **`15` (`11/11`, `0/11` rec FP)** | `36.08 ms` | `0` (zero regression) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `65` (`-92.70%`) | **`65` (`-92.70%`)** | `596.71 ms` | `0` (`0` CLMM Suite 16 FP) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `40` (`-59.60%`) | **`40` (`-59.60%`)** | `979.78 ms` | `0` (clean reference crate) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `141` (`-4.08%`) | **`143` (`-4.03%`)** | `981.54 ms` | `+2` (`SG-V16-001: 2` Pyth Lazer / TWAP) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `121` (`-1.63%`) | **`121` (`-1.63%`)** | `448.25 ms` | `0` (stored `bump_seed` canonical) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `91.72 ms` | `0` (`0` Marinade Suite 14/15/16 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`410` (`2.20 s` prod / `3.36 s` raw)** | **`412` (`3.13 s` prod / `5.42 s` raw)** | **`3,134.08 ms`** | **`0` crashes, `+2` exact (`410 + 2 = 412`)** |

> **Candid Audit Triage Note**: Static, interprocedural, Anchor IDL, and Suite 16 oracle/DeFi hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (e.g., admin-only Pyth Lazer initialization paths, outer macro guards, auxiliary SDK IDL targets, PDA signer derivations, or reference-program internals) -- **not claimed zero-day vulnerabilities**.

---

## 4. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 269/269 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v16-cli --offline --locked

# 3. Verify 72-rule catalog, 116-fixture 100% P/R self-test, SARIF/LSP export & Suite 14/15/16 fixtures
./target/release/solguard-v16-cli --version
./target/release/solguard-v16-cli --self-test
./target/release/solguard-v16-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault --format sarif
./target/release/solguard-v16-cli --scan-dir fixtures/v15_idl_token2022/vulnerable_idl_t22_vault --format lsp-json
./target/release/solguard-v16-cli --scan-dir fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault --sarif-out /tmp/head.sarif.json --fail-on none
./target/release/solguard-v16-cli --scan-dir fixtures/v16_defi_oracle_flashloan/safe_defi_vault --sarif-out /tmp/base.sarif.json --fail-on high
./target/release/solguard-v16-cli --sarif-diff /tmp/base.sarif.json /tmp/head.sarif.json --format markdown --fail-on critical

# 4. Run zero-dependency @solguard/verify ESM/WebCrypto test suite (Node.js v22+, 5/5 PASS across 33/33 vectors)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run fail-closed v1.6.0 release auditor (read-only by default)
python3 -O -B -W error scripts/verify_v16_release.py
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
