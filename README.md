# SolGuard CLI (`v1.8.0`) -- Zero-Dependency Pure-Rust Solana Security Analyzer (`82` Rules / `18` Suites), Suite 18 Token-2022 Extensions & Realloc Guard, Machine-Applicable SARIF 2.1.0 `fixes[]` / `--emit-patch` & `@solguard/verify` SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-a855f7)](deck/solguard_v16_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/RmHduZjUdmw)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP `default-src 'self'`, `0` CDN, Searchable Rule Catalog, Interactive Native `--sarif-diff` PR Regression Gate Inspector, Vulnerable vs Hardened Diff Lab, Multi-File Interprocedural Call-Graph & Anchor IDL Comparison, Live Browser `@solguard/verify` `140`-Byte Borsh & WebCrypto/FIPS 180-4 SHA-256 Attestation Decoder)
- **10-Slide `$250k` Accelerator Pitch Deck (PDF)**: **[`deck/solguard_v16_colosseum_accelerator_deck.pdf`](deck/solguard_v16_colosseum_accelerator_deck.pdf)** (deck & 300-DPI figure specification in [`README_V16_PAGES_AND_DECK.md`](README_V16_PAGES_AND_DECK.md))
- **Live Product Demo Video (`150s`, Unlisted)**: **[https://youtu.be/RmHduZjUdmw](https://youtu.be/RmHduZjUdmw)**
- **Live Founder Pitch Video (`115s`, Unlisted)**: **[https://youtu.be/-sfSrBUHJcA](https://youtu.be/-sfSrBUHJcA)**
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`314 / 314` offline Cargo unit tests PASS** (`309` `solguard-core` + `5` `solguard-attest`), **`136 / 136` curated self-test corpus (`100.00%` P/R; preserves all `126/126` v1.7 fixtures with `0` cross-contamination)**, strict structural Rust schema validation for **GitHub Code Scanning OASIS SARIF 2.1.0 (incl. machine-applicable `results[].fixes[]`)**, **RFC Unified-Diff `--emit-patch` (`6/6` real OSS repos `patch --dry-run -p1` PASS)**, **LSP 3.17 JSON**, and **Semantic `--sarif-diff` PR Regression Gate**, and **`5 / 5` `@solguard/verify` WebCrypto tests PASS** across all **`47 / 47`** `140`-byte `SGATTEST` vectors.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `314 / 314` (`309` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across **`47 / 47`** `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 + `7/7` v1.5 + `7/7` v1.6 + `7/7` v1.7 + **`7/7` v1.8** incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `15` functions, `11` interproc edges, `14` Suite 17 CPI edges, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 82`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v1.8.0 (`77 -> 82` Rules: Suite 18 Token-2022 Dangerous Extensions & Realloc/Resize Rules + Machine-Applicable SARIF 2.1.0 `results[].fixes[]` & `--emit-patch` Unified-Diff Engine)

### A. Suite 18: Token-2022 Dangerous Extensions & Account `realloc`/`resize` Security Rules (`SG-V18-001..005`)
Implemented in [`crates/solguard-core/src/v18_token2022_extensions_and_realloc_analyzer.rs`](crates/solguard-core/src/v18_token2022_extensions_and_realloc_analyzer.rs) with `0` external crates and `#![forbid(unsafe_code)]`, preserving `100%` of Suites `1..17` (`0` cross-contamination across all `126/126` inherited v1.7 fixtures, **`0` Marinade Suite 14..18 FP**, **`0` Kamino / Token-2022 Suite 17/18 FP**, and `0/11` `sealevel-attacks/recommended/` FP):

| Rule ID | Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V18-001` | `Token2022PermanentDelegateOrFrozenMintAcceptance` | `CRITICAL` | `CWE-284` | Vault, escrow, or AMM Token-2022 mint acceptance allowing `PermanentDelegate` or `DefaultAccountState::Frozen` via permissive match arms or omitted non-None delegate / Frozen state checks |
| `SG-V18-002` | `Token2022TransferFeeActualReceivedMismatch` | `CRITICAL` | `CWE-682` | `TransferFeeConfig` / `transfer_checked_with_fee` deposit or swap crediting raw pre-fee `amount` without computing post-reload balance delta (`balance_after - balance_before`) or deducting withheld fee |
| `SG-V18-003` | `Token2022MintCloseAuthorityOrConfidentialBypass` | `CRITICAL` | `CWE-284` | Collateral or LP accounting trusting Token-2022 plaintext `.amount` / mint state without rejecting both `MintCloseAuthority` (close-and-reinit spoof) and `ConfidentialTransferMint`/`ConfidentialTransferAccount` (ciphertext balance desync) |
| `SG-V18-004` | `Token2022TransferHookCpiReentrancyAndExtraMetas` | `CRITICAL` | `CWE-841` | Token-2022 Transfer-Hook execution (`TransferHookAccount` callback / `invoke_execute` / `add_extra_account_metas_for_execute`) omitting `bool::from(ext.transferring)` spoof verification, hook program-ID + `ExtraAccountMetaList` pinning, or CEI `reentrancy_locked` guard |
| `SG-V18-005` | `AccountReallocRentStaleDataOrLamportDrain` | `HIGH` | `CWE-908` | Solana 2.0+ 1-argument `AccountInfo::resize(new_len)` or shrink `.realloc()` lamport refund omitting `Rent::get()?.minimum_balance(new_len)` floor, `MAX_PERMITTED_DATA_INCREASE` (`10_240`) bound, or stale truncated-tail `.fill(0)` wipe (`Vec::resize(len, val)` excluded with `0` FP) |

### B. Machine-Applicable OASIS SARIF v2.1.0 `results[].fixes[]` & `--emit-patch` Deterministic Unified-Diff Remediation Engine
Implemented in [`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`](crates/solguard-core/src/v18_sarif_fixes_and_patch.rs) and [`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`](crates/solguard-core/src/v15_sarif_lsp_exporter.rs) with `0` external crates:
- **OASIS SARIF 2.1.0 `results[].fixes[]` (GitHub Code Scanning & VS Code SARIF Viewer Native)**: Every finding with a high-confidence deterministic remediation (missing signer, missing owner, unchecked arithmetic / vault rounding / slippage, `TransferFee` balance-delta, Token-2022 extension/hook guards, `realloc`/`resize` zero-init & rent floor, arbitrary CPI target, missing `.reload()`) emits a structurally validated `fix` object (`description.text`, `artifactChanges[].artifactLocation.uri`, 1-based `replacements[].deletedRegion`, `insertedContent.text`).
- **Deterministic RFC Unified-Diff Patches (`--emit-patch <path.patch>`)**: Supported on both `--scan-file` and `--scan-dir` with fail-closed sensitive-path / symlink / traversal guards (`exit 2`), deterministic severity-ordered overlap resolution, 3-line unified context headers (`--- a/...`, `+++ b/...`, `@@ -... +... @@`), and `patch_sha256` digest reporting. Verified **`6 / 6` real Solana OSS repos (`201` SARIF fixes / `177` hunks across `73` files)** + Suite 18 fixture passing real GNU `patch --dry-run -p1`.
- **Semantic SARIF Diff PR Gate (`--sarif-diff`) & LSP 3.17 (`--format lsp-json`)**: Preserved and upgraded to `82` rules / `18` suites (`v1.8.0`).

### C. Real Multi-File Vulnerable vs Safe Fixtures (`5` Suites: `14`, `15`, `16`, `17`, and `18`)
- **`fixtures/interprocedural/` (Suite 14 preserved bit-exact)**: `vulnerable_cross_file_vault/` catches **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v15_idl_token2022/` (Suite 15 preserved bit-exact)**: `vulnerable_idl_t22_vault/` catches **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v16_defi_oracle_flashloan/` (Suite 16 preserved bit-exact)**: `vulnerable_defi_vault/` catches **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v17_remaining_accounts_cpi_graph/` (Suite 17 preserved bit-exact)**: `vulnerable_remaining_cpi_vault/` catches **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v18_token2022_extensions_and_realloc/` (Suite 18 Token-2022 Extensions, Realloc/Resize & `--emit-patch`)**: `vulnerable_t22_ext_vault/` (`2` Rust files, `66` LOC) catches **`5/5` (`SG-V18-001..005`)** and emits **`5/5` SARIF `fixes[]` + `3` unified-diff hunks (`patch --dry-run -p1` PASS)** vs `safe_t22_ext_vault/` (`2` Rust files, `86` LOC) **`0` findings (`0` FP)**.

### D. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`v1.8.0`, `0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`47 / 47`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules), `v1.3` (`56` rules), `v1.4` (`62` rules), `v1.5` (`67` rules), `v1.6` (`72` rules), `v1.7` (`77` rules), and **`v1.8` (`82` rules)** plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 82,
  requireCleanGate: true,
});
```

### E. Zero-Injection GitHub Composite Action (`action.yml`) With `--emit-patch` & PR Regression Diff Mode
Root [`action.yml`](action.yml) builds `solguard-v18-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, path traversal & sensitive-token guards across `sarif-output`, `base-sarif`, `sarif-diff-output`, `lsp-output`, `patch-output`, and `attestation-output`; `15/15` adversarial bash negatives blocked `rc=2`), scans any Solana/Anchor/Pinocchio workspace across all `18` suites, optionally executes semantic `--sarif-diff` against `base-sarif` and writes deterministic autofix patches via `patch-output`, and emits `solguard.sarif.json` (`82` rules with `results[].fixes[]`), optional `solguard.sarif-diff.json`, optional LSP 3.17 JSON, optional `solguard.patch`, and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks (`1,049` `.rs` Files, `402,710` LOC, `3.10 s` Prod, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V18_REPORT.md`](BENCHMARK_V18_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v18.json`](benchmarks/real_oss_6repo_benchmark_v18.json)):

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | v1.7 (`77` Rules) Prod | **v1.8 (`82` Rules) Prod** | SARIF `fixes[]` / Hunks (`patch -p1`) | v1.8 Prod Wall | New v1.8 Suite 18 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | **`15` (`11/11`, `0/11` rec FP)** | `6` / `6` (`PASS`) | `44.74 ms` | `0` (zero regression) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `67` (`-93.01%`) | **`71` (`-92.62%`)** | `31` / `28` (`PASS`) | `446.90 ms` | `+4` (`SG-V18-005: 4` tick-array `.resize()`) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `40` (`-60.00%`) | **`40` (`-60.00%`)** | `10` / `9` (`PASS`) | `651.94 ms` | `0` (SPL runtime/CLI cleanly excluded) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `144` (`-4.00%`) | **`150` (`-3.85%`)** | `75` / `72` (`PASS`) | `1,238.05 ms` | `+6` (`SG-V18-003: 6` LP accounting) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `121` (`-1.63%`) | **`121` (`-1.63%`)** | `58` / `41` (`PASS`) | `627.40 ms` | `0` (`0` Kamino Suite 17/18 FP) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `21` / `21` (`PASS`) | `95.93 ms` | `0` (`0` Marinade Suite 14..18 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`415` (`2.95 s` prod / `5.23 s` raw)** | **`425` (`3.10 s` prod / `4.91 s` raw)** | **`201` / `177` (`6/6 PASS`)** | **`3,104.96 ms`** | **`0` crashes, `+10` exact (`415 + 10 = 425`)** |

> **Candid Audit Triage Note**: Static, interprocedural, Anchor IDL, Suite 16 DeFi, Suite 17 `remaining_accounts` / Transfer-Hook, and Suite 18 Token-2022 / `AccountInfo::resize()` hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (e.g., Whirlpools tick-array `.resize()` rent top-up in outer wrappers, Drift LP mint-listing allowlists, admin-only initialization paths, or auxiliary SDK IDL targets) -- **not claimed zero-day vulnerabilities**.

---

## 4. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 314/314 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v18-cli --offline --locked

# 3. Verify 82-rule catalog, 136-fixture 100% P/R self-test, SARIF fixes[], --emit-patch & Suite 14..18 fixtures
./target/release/solguard-v18-cli --version
./target/release/solguard-v18-cli --self-test
./target/release/solguard-v18-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault --format sarif
./target/release/solguard-v18-cli --scan-dir fixtures/v15_idl_token2022/vulnerable_idl_t22_vault --format lsp-json
./target/release/solguard-v18-cli --scan-dir fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault --format json
./target/release/solguard-v18-cli --scan-dir fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault --format json
./target/release/solguard-v18-cli --scan-dir fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault --sarif-out /tmp/head.sarif.json --emit-patch /tmp/v18.patch --fail-on none
./target/release/solguard-v18-cli --scan-dir fixtures/v18_token2022_extensions_and_realloc/safe_t22_ext_vault --sarif-out /tmp/base.sarif.json --fail-on high
./target/release/solguard-v18-cli --sarif-diff /tmp/base.sarif.json /tmp/head.sarif.json --format markdown --fail-on critical

# 4. Run zero-dependency @solguard/verify ESM/WebCrypto test suite (Node.js v22+, 5/5 PASS across 47/47 vectors)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run fail-closed v1.8.0 release auditor (read-only by default)
python3 -O -B -W error scripts/verify_v18_release.py
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
