# SolGuard CLI (`v1.9.0`) -- Zero-Dependency Pure-Rust Solana Security Analyzer (`87` Rules / `19` Suites), Suite 19 Interprocedural Cross-Program CPI Taint & Anchor `0.30/0.31` Safety, Machine-Applicable SARIF 2.1.0 `fixes[]` / `--emit-patch` & `@solguard/verify` SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-a855f7)](deck/solguard_v18_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/Y7F8NCtf-t8)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP `default-src 'self'`, `0` CDN, Searchable Rule Catalog, Interactive Native `--sarif-diff` PR Regression Gate Inspector, Vulnerable vs Hardened Diff Lab, Multi-File Interprocedural Call-Graph & Anchor IDL Comparison, Live Browser `@solguard/verify` `140`-Byte Borsh & WebCrypto/FIPS 180-4 SHA-256 Attestation Decoder)
- **10-Slide `$250k` Accelerator Pitch Deck (PDF)**: **[`deck/solguard_v18_colosseum_accelerator_deck.pdf`](deck/solguard_v18_colosseum_accelerator_deck.pdf)** (deck & 300-DPI figure specification in [`README_V18_PAGES_AND_DECK.md`](README_V18_PAGES_AND_DECK.md))
- **Live Product Demo Video (`150s`, Unlisted)**: **[https://youtu.be/Y7F8NCtf-t8](https://youtu.be/Y7F8NCtf-t8)**
- **Live Founder Pitch Video (`115s`, Unlisted)**: **[https://youtu.be/-sfSrBUHJcA](https://youtu.be/-sfSrBUHJcA)**
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`342 / 342` offline Cargo unit tests PASS** (`337` `solguard-core` + `5` `solguard-attest`), **`146 / 146` curated self-test corpus (`100.00%` P/R; preserves all `136/136` v1.8 fixtures with `0` cross-contamination)**, strict structural Rust schema validation for **GitHub Code Scanning OASIS SARIF 2.1.0 (incl. machine-applicable `results[].fixes[]`)**, **RFC Unified-Diff `--emit-patch` (`6/6` real OSS repos `patch --dry-run -p1` PASS + Suite 19 real `patch -p1` `5 -> 0` finding elimination)**, **LSP 3.17 JSON**, and **Semantic `--sarif-diff` PR Regression Gate**, and **`5 / 5` `@solguard/verify` WebCrypto tests PASS** across all **`54 / 54`** `140`-byte `SGATTEST` vectors.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `342 / 342` (`337` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across **`54 / 54`** `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 + `7/7` v1.5 + `7/7` v1.6 + `7/7` v1.7 + `7/7` v1.8 + **`7/7` v1.9** incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `15` functions, `11` interproc edges, `14` Suite 17 CPI edges, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 87`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v1.9.0 (`82 -> 87` Rules: Suite 19 Interprocedural Cross-Program CPI `remaining_accounts` Taint & Anchor `0.30/0.31` Zero-Copy `AccountLoader`/`InterfaceAccount` Safety + End-to-End `5 -> 0` SARIF `fixes[]` / `--emit-patch`)

### A. Suite 19: Interprocedural Cross-Program CPI Taint & Anchor v0.30/v0.31 Safety Rules (`SG-V19-001..005`)
Implemented in [`crates/solguard-core/src/v19_cpi_taint_and_anchor_v031_analyzer.rs`](crates/solguard-core/src/v19_cpi_taint_and_anchor_v031_analyzer.rs) with `0` external crates and `#![forbid(unsafe_code)]`, preserving `100%` of Suites `1..18` (`0` cross-contamination across all `136/136` inherited v1.8 fixtures, **`0` Marinade Suite 14..19 FP**, **`0` Whirlpools Suite 19 FP**, **`0` Token-2022 Suite 17..19 FP**, and `0/11` `sealevel-attacks/recommended/` FP):

| Rule ID | Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V19-001` | `InterproceduralRemainingAccountsCpiPrivilegeTaint` | `CRITICAL` | `CWE-269` | Multi-hop interprocedural dataflow (`depth <= 6`, `MAX_V19_TAINT_DEPTH=6`, cross-file) propagating `ctx.remaining_accounts` into dynamic CPI `Instruction`/`AccountMeta`/`invoke`/`invoke_signed` without verifying owner, signer privilege, and pinned CPI program ID |
| `SG-V19-002` | `AnchorV031AccountLoaderZeroCopyUncheckedAuth` | `CRITICAL` | `CWE-863` | Anchor `0.30/0.31` zero-copy `AccountLoader<'info, T>` mutated via `.load_mut()`/`.load_init()` without `has_one`/`constraint`/`seeds` authority binding or caller `Signer<'info>` verification |
| `SG-V19-003` | `AnchorV031InterfaceAccountUncheckedProgramOrAuthority` | `CRITICAL` | `CWE-345` | Anchor `0.30/0.31` `InterfaceAccount<'info, Mint/TokenAccount>` used in `token_interface::*` CPI without `Interface<'info, TokenInterface>` program pinning (`mint::token_program`/`token::token_program`) and explicit authority binding |
| `SG-V19-004` | `InvokeSignedPdaSeedBumpCanonicalizationTaint` | `CRITICAL` | `CWE-345` | `invoke_signed` or `CpiContext::new_with_signer` PDA signer seeds embedding a caller-supplied `u8` bump parameter without verifying canonical derivation via `Pubkey::find_program_address` (non-canonical bump PDA hijacking) |
| `SG-V19-005` | `AnchorV031InterfaceReloadOrInitIfNeededDesync` | `HIGH` | `CWE-362` | Anchor `0.30/0.31` `InterfaceAccount` reading `.amount`/`.supply` after mutating CPI without `.reload()?`, or `#[account(init_if_needed)]` zero-copy `AccountLoader` missing an explicit `is_initialized` re-init guard |

### B. Machine-Applicable OASIS SARIF v2.1.0 `results[].fixes[]` & `--emit-patch` Verified `5 -> 0` Remediation
Extended in [`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`](crates/solguard-core/src/v18_sarif_fixes_and_patch.rs) and [`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`](crates/solguard-core/src/v15_sarif_lsp_exporter.rs) with `0` external crates:
- **Complete Suite 19 Auto-Fix Coverage (`SG-V19-001..005`)**: Synthesizes deterministic OASIS SARIF 2.1.0 `results[].fixes[]` and RFC unified diffs (`--emit-patch`) across all 5 Suite 19 rules (owner/signer + `EXPECTED_CPI_PROGRAM_ID` guard, `AccountLoader` `authority` key/signer assertion, `InterfaceAccount` `spl_token_2022::ID` + mint authority pin, canonical `Pubkey::find_program_address` bump check, and post-CPI `.reload()?` / `is_initialized` guard).
- **Verified End-to-End Real GNU `patch -p1` Finding Elimination (`5 -> 0`)**: On `fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault`, applying the CLI-emitted `--emit-patch` via real GNU `patch -p1` succeeds (`rc=0`) and drops total workspace findings from **`5` to `0`** on immediate rescan. Across all `6` real Solana OSS repositories, **`212` SARIF `fixes[]` / `188` unified-diff hunks across `76` files** pass `6 / 6` real GNU `patch --dry-run -p1`.
- **Semantic SARIF Diff PR Gate (`--sarif-diff`) & LSP 3.17 (`--format lsp-json`)**: Preserved and upgraded to `87` rules / `19` suites (`v1.9.0`).

### C. Real Multi-File Vulnerable vs Safe Fixtures (`6` Suites: `14`, `15`, `16`, `17`, `18`, and `19`)
- **`fixtures/interprocedural/` (Suite 14 preserved bit-exact)**: `vulnerable_cross_file_vault/` catches **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v15_idl_token2022/` (Suite 15 preserved bit-exact)**: `vulnerable_idl_t22_vault/` catches **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v16_defi_oracle_flashloan/` (Suite 16 preserved bit-exact)**: `vulnerable_defi_vault/` catches **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v17_remaining_accounts_cpi_graph/` (Suite 17 preserved bit-exact)**: `vulnerable_remaining_cpi_vault/` catches **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v18_token2022_extensions_and_realloc/` (Suite 18 preserved bit-exact)**: `vulnerable_t22_ext_vault/` catches **`5/5` (`SG-V18-001..005`)** vs `safe_t22_ext_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v19_cpi_taint_and_anchor_v031/` (Suite 19 Interprocedural CPI Taint & Anchor v0.30/v0.31 + `5 -> 0` Patch)**: `vulnerable_cpi_anchor_v031_vault/` (`3` Rust files, `141` LOC) catches **`5/5` (`SG-V19-001..005`)** and emits **`5/5` SARIF `fixes[]` + `5` unified-diff hunks (`patch --dry-run -p1` PASS, real `patch -p1` PASS -> `0` post-patch findings)** vs `safe_cpi_anchor_v031_vault/` (`4` Rust files, `166` LOC) **`0` findings (`0` FP)**.

### D. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`v1.9.0`, `0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`54 / 54`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules), `v1.3` (`56` rules), `v1.4` (`62` rules), `v1.5` (`67` rules), `v1.6` (`72` rules), `v1.7` (`77` rules), `v1.8` (`82` rules), and **`v1.9` (`87` rules)** plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 87,
  requireCleanGate: true,
});
```

### E. Zero-Injection GitHub Composite Action (`action.yml`) With `--emit-patch` & PR Regression Diff Mode
Root [`action.yml`](action.yml) builds `solguard-v19-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, path traversal & sensitive-token guards across `sarif-output`, `base-sarif`, `sarif-diff-output`, `lsp-output`, `patch-output`, and `attestation-output`; `15/15` adversarial bash negatives blocked `rc=2`), scans any Solana/Anchor/Pinocchio workspace across all `19` suites, optionally executes semantic `--sarif-diff` against `base-sarif` and writes deterministic autofix patches via `patch-output`, and emits `solguard.sarif.json` (`87` rules with `results[].fixes[]`), optional `solguard.sarif-diff.json`, optional LSP 3.17 JSON, optional `solguard.patch`, and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks (`1,049` `.rs` Files, `402,710` LOC, `3.39 s` Prod, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V19_REPORT.md`](BENCHMARK_V19_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v19.json`](benchmarks/real_oss_6repo_benchmark_v19.json)):

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | v1.8 (`82` Rules) Prod | **v1.9 (`87` Rules) Prod** | SARIF `fixes[]` / Hunks (`patch -p1`) | v1.9 Prod Wall | New v1.9 Suite 19 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | **`15` (`11/11`, `0/11` rec FP)** | `6` / `6` (`PASS`) | `59.04 ms` | `0` (zero regression) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `71` (`-92.62%`) | **`71` (`-92.62%`)** | `31` / `28` (`PASS`) | `463.76 ms` | `0` (`0` Whirlpools Suite 19 FP) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `40` (`-60.00%`) | **`40` (`-60.00%`)** | `10` / `9` (`PASS`) | `817.20 ms` | `0` (`0` Token-2022 Suite 17..19 FP) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `150` (`-3.85%`) | **`156` (`-3.70%`)** | `81` / `78` (`PASS`) | `1,417.66 ms` | `+6` (`SG-V19-001: 1` 3-hop cross-file CPI taint; `SG-V19-002: 5` `AccountLoader`) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `121` (`-1.63%`) | **`126` (`-1.56%`)** | `63` / `46` (`PASS`) | `552.33 ms` | `+5` (`SG-V19-002: 5` zero-copy `AccountLoader` handlers) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `21` / `21` (`PASS`) | `82.79 ms` | `0` (`0` Marinade Suite 14..19 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`425` (`3.10 s` prod / `4.91 s` raw)** | **`436` (`3.39 s` prod / `5.98 s` raw)** | **`212` / `188` (`6/6 PASS`)** | **`3,392.78 ms`** | **`0` crashes, `+11` exact (`425 + 11 = 436`)** |

> **Candid Audit Triage Note**: Static, interprocedural, Anchor IDL, Suite 16 DeFi, Suite 17 `remaining_accounts` / Transfer-Hook, Suite 18 Token-2022 / `AccountInfo::resize()`, and Suite 19 Cross-Program CPI Taint / Anchor v0.30/v0.31 `AccountLoader` hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (e.g., Drift transfer-hook extra accounts validated by SPL Token-2022 runtime, admin-gated `AccountLoader` updates, Kamino one-time market init handlers, Whirlpools tick-array `.resize()` outer wrappers, or auxiliary SDK IDL targets) -- **not claimed zero-day vulnerabilities**.

---

## 4. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 342/342 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v19-cli --offline --locked

# 3. Verify 87-rule catalog, 146-fixture 100% P/R self-test, SARIF fixes[], --emit-patch & Suite 14..19 fixtures
./target/release/solguard-v19-cli --version
./target/release/solguard-v19-cli --self-test
./target/release/solguard-v19-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault --format sarif
./target/release/solguard-v19-cli --scan-dir fixtures/v15_idl_token2022/vulnerable_idl_t22_vault --format lsp-json
./target/release/solguard-v19-cli --scan-dir fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault --format json
./target/release/solguard-v19-cli --scan-dir fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault --format json
./target/release/solguard-v19-cli --scan-dir fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault --format json
./target/release/solguard-v19-cli --scan-dir fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault --sarif-out /tmp/head.sarif.json --emit-patch /tmp/v19.patch --fail-on none
./target/release/solguard-v19-cli --scan-dir fixtures/v19_cpi_taint_and_anchor_v031/safe_cpi_anchor_v031_vault --sarif-out /tmp/base.sarif.json --fail-on high
./target/release/solguard-v19-cli --sarif-diff /tmp/base.sarif.json /tmp/head.sarif.json --format markdown --fail-on critical

# 4. Run zero-dependency @solguard/verify ESM/WebCrypto test suite (Node.js v22+, 5/5 PASS across 54/54 vectors)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run fail-closed v1.9.0 release auditor (read-only by default)
python3 -O -B -W error scripts/verify_v19_release.py
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
