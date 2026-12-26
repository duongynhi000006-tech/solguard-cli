# SolGuard CLI (`v2.1.0`) -- Zero-Dependency Pure-Rust Solana Security Analyzer (`97` Rules / `21` Suites), Suite 21 Post-CPI Reload, Token-2022 Permanent Delegate & TransferFee Mint, Remaining-Accounts Escalation, Closure Revival & Oracle Conf-Ratio/Slot Safety, Machine-Applicable SARIF 2.1.0 `fixes[]` / `--emit-patch` & `@solguard/verify` SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-a855f7)](deck/solguard_v19_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/Y7F8NCtf-t8)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP `default-src 'self'`, `0` CDN, Searchable Rule Catalog, Interactive Native `--sarif-diff` PR Regression Gate Inspector, Vulnerable vs Hardened Diff Lab, Multi-File Interprocedural Call-Graph & Anchor IDL Comparison, Live Browser `@solguard/verify` `140`-Byte Borsh & WebCrypto/FIPS 180-4 SHA-256 Attestation Decoder)
- **10-Slide `$250k` Accelerator Pitch Deck (PDF)**: **[`deck/solguard_v19_colosseum_accelerator_deck.pdf`](deck/solguard_v19_colosseum_accelerator_deck.pdf)** (deck & 300-DPI figure specification in [`README_V19_PAGES_AND_DECK.md`](README_V19_PAGES_AND_DECK.md))
- **Live Product Demo Video (`150s`, Unlisted)**: **[https://youtu.be/Y7F8NCtf-t8](https://youtu.be/Y7F8NCtf-t8)**
- **Live Founder Pitch Video (`115s`, Unlisted)**: **[https://youtu.be/-sfSrBUHJcA](https://youtu.be/-sfSrBUHJcA)**
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`369 / 369` offline Cargo unit tests PASS** (`364` `solguard-core` + `5` `solguard-attest`), **`166 / 166` curated self-test corpus (`100.00%` P/R; preserves all `156/156` v2.0 fixtures with `0` cross-contamination)**, strict structural Rust schema validation for **GitHub Code Scanning OASIS SARIF 2.1.0 (incl. machine-applicable `results[].fixes[]`)**, **RFC Unified-Diff `--emit-patch` (`6/6` real OSS repos `patch --dry-run -p1` PASS + Suites 19, 20 & 21 real `patch -p1` `5 -> 0` finding elimination)**, **LSP 3.17 JSON**, and **Semantic `--sarif-diff` PR Regression Gate**, and **`5 / 5` `@solguard/verify` WebCrypto tests PASS** across all **`68 / 68`** `140`-byte `SGATTEST` vectors.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `369 / 369` (`364` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across **`68 / 68`** `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 + `7/7` v1.5 + `7/7` v1.6 + `7/7` v1.7 + `7/7` v1.8 + `7/7` v1.9 + `7/7` v2.0 + **`7/7` v2.1** incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `15` functions, `11` interproc edges, `14` Suite 17 CPI edges, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 97`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v2.1.0 (`92 -> 97` Rules: Suite 21 Post-CPI Account Reload, Token-2022 Permanent Delegate & TransferFee Mint Acceptance, `ctx.remaining_accounts` Escalation, Account Closure Revival & Oracle Conf-Ratio/Slot Staleness + End-to-End `5 -> 0` SARIF `fixes[]` / `--emit-patch`)

### A. Suite 21: Post-CPI Reload, Token-2022 Mint Acceptance, Remaining-Accounts Escalation, Closure Revival & Oracle Conf-Ratio/Slot Rules (`SG-V21-001..005`)
Implemented in [`crates/solguard-core/src/v21_post_cpi_reload_perm_delegate_and_remaining_accounts_analyzer.rs`](crates/solguard-core/src/v21_post_cpi_reload_perm_delegate_and_remaining_accounts_analyzer.rs) with `0` external crates and `#![forbid(unsafe_code)]`, preserving `100%` of Suites `1..20` (`0` cross-contamination across all `156/156` inherited v2.0 fixtures, **`0` Marinade Suite 14..21 FP**, **`0` Whirlpools/Token-2022 Suite 21 FP**, **`0` FP across `70` production post-CPI sites**, and `0/11` `sealevel-attacks/recommended/` FP):

| Rule ID | Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V21-001` | `PostCpiStaleDeserializedAccountMissingReload` | `CRITICAL` | `CWE-662` | Post-CPI read of cached Anchor `Account<T>` state fields (`.total_assets`, `.supply`, `.reserve_balance`, `.delegated_amount`, or non-`SG-CPI-004` `.amount`/`.balance`) after CPI without calling `.reload()?` first |
| `SG-V21-002` | `Token2022PermanentDelegateAndTransferFeeMintAcceptance` | `CRITICAL` | `CWE-269` | Anchor `InterfaceAccount<'info, Mint>` / `TokenInterface` mint acceptance handlers (`enable_*`, `set_*`, `bind_*`, `configure_*`, `update_*`) omitting `PermanentDelegate` rejection or `TransferFeeConfig` validation |
| `SG-V21-003` | `UnvalidatedRemainingAccountsOwnerKeySignerEscalation` | `CRITICAL` | `CWE-863` | Direct privileged authority/admin/treasury/beneficiary/lamport mutation reading `ctx.remaining_accounts` without verifying `.owner`, `.key`/PDA, and `.is_signer` |
| `SG-V21-004` | `AccountClosureRevivalMissingZeroDiscriminatorAndAssign` | `CRITICAL` | `CWE-672` | Manual lamport drainage (`.sub_lamports()` + `.add_lamports()` or partial close) omitting full zeroing (`fill(0)` / `CLOSED_ACCOUNT_DISCRIMINATOR`) and ownership/size retirement (`assign(&system_program::ID)` / `resize(0)`) |
| `SG-V21-005` | `OraclePullFeedMissingConfRatioAndSlotStaleness` | `HIGH` | `CWE-345` | Pyth Pull (`PriceFeedMessage` / `PriceUpdateV2`) or Switchboard On-Demand (`PullFeedAccountData`) consumer omitting proportional `conf / price` integer ratio bounds or `clock.slot.saturating_sub(publish_slot)` staleness checks |

### B. Machine-Applicable OASIS SARIF v2.1.0 `results[].fixes[]` & `--emit-patch` Verified `5 -> 0` Remediation
Extended in [`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`](crates/solguard-core/src/v18_sarif_fixes_and_patch.rs) and [`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`](crates/solguard-core/src/v15_sarif_lsp_exporter.rs) with `0` external crates:
- **Complete Suite 21 Auto-Fix Coverage (`SG-V21-001..005`)**: Synthesizes deterministic OASIS SARIF 2.1.0 `results[].fixes[]` and RFC unified diffs (`--emit-patch`) across all 5 Suite 21 rules (post-CPI `.reload()?;`, `PermanentDelegate` + `TransferFeeConfig` rejection, `ctx.remaining_accounts` `.owner` + `.key()` + `.is_signer` guard, `.try_borrow_mut_data()?.fill(0)` + `.assign(&system_program::ID)` + `.resize(0)?`, and proportional integer `conf * 10_000 <= price * MAX_CONF_BPS` + `clock.slot.saturating_sub(publish_slot) <= MAX_STALE_SLOTS`).
- **Verified End-to-End Real GNU `patch -p1` Finding Elimination (`5 -> 0`)**: On `fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault`, applying the CLI-emitted `--emit-patch` via real GNU `patch -p1` succeeds (`rc=0`) and drops total workspace findings from **`5` to `0`** on immediate rescan (preserving Suites 19 & 20 `5 -> 0` as well). Across all `6` real Solana OSS repositories, **`242` SARIF `fixes[]` / `214` unified-diff hunks across `82` files** pass `6 / 6` real GNU `patch --dry-run -p1`.
- **Semantic SARIF Diff PR Gate (`--sarif-diff`) & LSP 3.17 (`--format lsp-json`)**: Preserved and upgraded to `97` rules / `21` suites (`v2.1.0`).

### C. Real Multi-File Vulnerable vs Safe Fixtures (`8` Suites: `14`, `15`, `16`, `17`, `18`, `19`, `20`, and `21`)
- **`fixtures/interprocedural/` (Suite 14 preserved bit-exact)**: `vulnerable_cross_file_vault/` catches **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v15_idl_token2022/` (Suite 15 preserved bit-exact)**: `vulnerable_idl_t22_vault/` catches **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v16_defi_oracle_flashloan/` (Suite 16 preserved bit-exact)**: `vulnerable_defi_vault/` catches **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v17_remaining_accounts_cpi_graph/` (Suite 17 preserved bit-exact)**: `vulnerable_remaining_cpi_vault/` catches **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v18_token2022_extensions_and_realloc/` (Suite 18 preserved bit-exact)**: `vulnerable_t22_ext_vault/` catches **`5/5` (`SG-V18-001..005`)** vs `safe_t22_ext_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v19_cpi_taint_and_anchor_v031/` (Suite 19 preserved bit-exact)**: `vulnerable_cpi_anchor_v031_vault/` catches **`5/5` (`SG-V19-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_cpi_anchor_v031_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v20_token2022_hook_pda_alt_sysvar/` (Suite 20 preserved bit-exact)**: `vulnerable_v20_vault/` catches **`5/5` (`SG-V20-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v20_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v21_post_cpi_perm_delegate_remaining_accounts/` (Suite 21 Post-CPI Reload / Token-2022 Mint / Remaining-Accounts / Closure Revival / Oracle Conf-Ratio + `5 -> 0` Patch)**: `vulnerable_v21_vault/` (`3` Rust files, `84` LOC) catches **`5/5` (`SG-V21-001..005`)** and emits **`5/5` SARIF `fixes[]` + `4` unified-diff hunks across `3` files (`patch --dry-run -p1` PASS, real `patch -p1` PASS -> `0` post-patch findings)** vs `safe_v21_vault/` (`3` Rust files, `114` LOC) **`0` findings (`0` FP)**.

### D. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`v2.1.0`, `0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`68 / 68`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules), `v1.3` (`56` rules), `v1.4` (`62` rules), `v1.5` (`67` rules), `v1.6` (`72` rules), `v1.7` (`77` rules), `v1.8` (`82` rules), `v1.9` (`87` rules), `v2.0` (`92` rules), and **`v2.1` (`97` rules)** plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 97,
  requireCleanGate: true,
});
```

### E. Zero-Injection GitHub Composite Action (`action.yml`) With `--emit-patch` & PR Regression Diff Mode
Root [`action.yml`](action.yml) builds `solguard-v21-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, lexical `/root`/`/run`/`/etc` prefix + path traversal & sensitive-token guards across `target-path`, `sarif-output`, `base-sarif`, `sarif-diff-output`, `lsp-output`, `patch-output`, and `attestation-output`; `18/18` adversarial bash negatives blocked `rc=2`), scans any Solana/Anchor/Pinocchio workspace across all `21` suites, optionally executes semantic `--sarif-diff` against `base-sarif` and writes deterministic autofix patches via `patch-output`, and emits `solguard.sarif.json` (`97` rules with `results[].fixes[]`), optional `solguard.sarif-diff.json`, optional LSP 3.17 JSON, optional `solguard.patch`, and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks (`1,049` `.rs` Files, `402,710` LOC, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V21_REPORT.md`](BENCHMARK_V21_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v21.json`](benchmarks/real_oss_6repo_benchmark_v21.json)):

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | v2.0 (`92` Rules) Prod | **v2.1 (`97` Rules) Prod** | SARIF `fixes[]` / Hunks (`patch -p1`) | v2.1 Prod Wall | New v2.1 Suite 21 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | **`16` (`11/11`, `0/11` rec FP)** | `7` / `7` (`PASS`) | `73.53 ms` | `+1` (`SG-V21-004: 1` `9-closing-accounts/secure/src/lib.rs:47` `force_defund`; `0/11` `recommended/` FP) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `73` (`-92.44%`) | **`73` (`-92.44%`)** | `33` / `28` (`PASS`) | `423.31 ms` | `0` (`0` Whirlpools Suite 21 FP) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `63` (`-57.43%`) | **`63` (`-57.43%`)** | `33` / `32` (`PASS`) | `1,394.02 ms` | `0` (`0` Token-2022 Suite 21 FP) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `158` (`-3.66%`) | **`159` (`-3.64%`)** | `84` / `79` (`PASS`) | `3,119.03 ms` | `+1` (`SG-V21-005: 1` `oracle.rs:424` `get_pyth_price` missing proportional `conf / price` ratio) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `126` (`-1.56%`) | **`127` (`-1.55%`)** | `64` / `47` (`PASS`) | `1,437.13 ms` | `+1` (`SG-V21-004: 1` `token_transfer.rs:479` `destination_ata_rent_refund_transfer` closure revival) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `21` / `21` (`PASS`) | `282.75 ms` | `0` (`0` Marinade Suite 14..21 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`463` (`2.74 s` prod / `5.33 s` raw)** | **`466` (`6.73 s` prod / `10.44 s` raw)** | **`242` / `214` (`6/6 PASS`)** | **`6,729.77 ms`** | **`0` crashes, `+3` exact (`463 + 3 = 466`)** |

> **Candid Audit Triage Note**: Static, interprocedural, Anchor IDL, Suite 16 DeFi, Suite 17 `remaining_accounts` / Transfer-Hook, Suite 18 Token-2022 / `AccountInfo::resize()`, Suite 19 Cross-Program CPI Taint / Anchor v0.30/v0.31 `AccountLoader`, Suite 20 Token-2022 Transfer-Hook / Confidential-Transfer / PDA / ALT / Sysvar `Instructions`, and Suite 21 Post-CPI Reload / Token-2022 Permanent Delegate & TransferFee Mint / Remaining-Accounts Escalation / Closure Revival / Oracle Conf-Ratio & Slot Staleness hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (e.g., `drift-labs/protocol-v2`'s `get_pyth_price` helper whose callers enforce downstream confidence bounds, `kamino-finance/klend`'s `destination_ata_rent_refund_transfer` rent-refund helper, or `coral-xyz/sealevel-attacks`'s pre-Anchor `9-closing-accounts/secure/src/lib.rs` `force_defund` helper) -- **not claimed zero-day vulnerabilities**.

---

## 4. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 369/369 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v21-cli --offline --locked

# 3. Verify 97-rule catalog, 166-fixture 100% P/R self-test, SARIF fixes[], --emit-patch & Suite 14..21 fixtures
./target/release/solguard-v21-cli --version
./target/release/solguard-v21-cli --self-test
./target/release/solguard-v21-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault --format sarif
./target/release/solguard-v21-cli --scan-dir fixtures/v15_idl_token2022/vulnerable_idl_t22_vault --format lsp-json
./target/release/solguard-v21-cli --scan-dir fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault --format json
./target/release/solguard-v21-cli --scan-dir fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault --format json
./target/release/solguard-v21-cli --scan-dir fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault --format json
./target/release/solguard-v21-cli --scan-dir fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault --format json
./target/release/solguard-v21-cli --scan-dir fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault --format json
./target/release/solguard-v21-cli --scan-dir fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault --sarif-out /tmp/head.sarif.json --emit-patch /tmp/v21.patch --fail-on none
./target/release/solguard-v21-cli --scan-dir fixtures/v21_post_cpi_perm_delegate_remaining_accounts/safe_v21_vault --sarif-out /tmp/base.sarif.json --fail-on high
./target/release/solguard-v21-cli --sarif-diff /tmp/base.sarif.json /tmp/head.sarif.json --format markdown --fail-on critical

# 4. Run zero-dependency @solguard/verify ESM/WebCrypto test suite (Node.js v22+, 5/5 PASS across 68/68 vectors)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run fail-closed v2.1.0 release auditor (read-only by default)
python3 -O -B -W error scripts/verify_v21_release.py
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
