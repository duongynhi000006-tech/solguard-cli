# SolGuard CLI (`v1.7.0`) -- Zero-Dependency Pure-Rust Solana Security Analyzer (`77` Rules / `17` Suites), Suite 17 `remaining_accounts` & Multi-Hop CPI Call-Graph Guard, Native SARIF Diff PR Gate & `@solguard/verify` SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-a855f7)](deck/solguard_v17_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/RmHduZjUdmw)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP `default-src 'self'`, `0` CDN, `77`-Rule Searchable Catalog, Suite 17 `remaining_accounts` & Multi-Hop CPI Call-Graph Explorer, Interactive Native `--sarif-diff` PR Regression Gate Inspector, `30`-Class Vulnerable vs Hardened Diff Lab, Live Browser `@solguard/verify` `40/40` `140`-Byte Borsh & WebCrypto/FIPS 180-4 SHA-256 Attestation Decoder)
- **10-Slide `$250k` Accelerator Pitch Deck (PDF)**: **[`deck/solguard_v17_colosseum_accelerator_deck.pdf`](deck/solguard_v17_colosseum_accelerator_deck.pdf)** (deck & `300`-DPI figure specification in [`README_V17_PAGES_AND_DECK.md`](README_V17_PAGES_AND_DECK.md))
- **Live Product Demo Video (`150s`, Unlisted)**: **[https://youtu.be/RmHduZjUdmw](https://youtu.be/RmHduZjUdmw)**
- **Live Founder Pitch Video (`115s`, Unlisted)**: **[https://youtu.be/-sfSrBUHJcA](https://youtu.be/-sfSrBUHJcA)**
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`287 / 287` offline Cargo unit tests PASS** (`282` `solguard-core` + `5` `solguard-attest`), **`126 / 126` curated self-test corpus (`100.00%` P/R; preserves all `116/116` v1.6 fixtures with `0` cross-contamination)**, strict structural Rust schema validation for **GitHub Code Scanning SARIF 2.1.0**, **LSP 3.17 JSON**, and **Semantic `--sarif-diff` PR Regression Gate**, and **`5 / 5` `@solguard/verify` WebCrypto tests PASS** across all **`40 / 40`** `140`-byte `SGATTEST` vectors.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `287 / 287` (`282` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across **`40 / 40`** `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 + `7/7` v1.5 + `7/7` v1.6 + `7/7` v1.7 incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `15` functions, `11` interproc edges, `14` Suite 17 CPI edges, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 77`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v1.7.0 (`72 -> 77` Rules: Suite 17 `remaining_accounts` Owner/Signer/Writable & Multi-Hop Inter-Program CPI Call-Graph Analyzer)

### A. Suite 17: `remaining_accounts` Safety, Arbitrary CPI Target Confusion, Multi-Hop Transitive Signer Escalation & Token-2022 Transfer-Hook `extra_account_metas` (`SG-V17-001..005`)
Implemented in [`crates/solguard-core/src/v17_remaining_accounts_cpi_graph_analyzer.rs`](crates/solguard-core/src/v17_remaining_accounts_cpi_graph_analyzer.rs) with `0` external crates and `#![forbid(unsafe_code)]`, preserving `100%` of Suites `1..16` (`0` cross-contamination across all `116/116` inherited v1.6 fixtures, **`0` Marinade Suite 14/15/16/17 FP**, **`0` Kamino / Token-2022 Suite 17 FP**, and `0/11` `sealevel-attacks/recommended/` FP):

| Rule ID | Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V17-001` | `RemainingAccountsUnvalidatedIterationStateAccess` | `HIGH` | `CWE-284` | Iterating or indexing `ctx.remaining_accounts` and performing raw state deserialization/data borrow (`try_borrow_data`, `try_deserialize`, `bytemuck`) without validating BOTH account `owner` / program ID AND expected key/PDA/discriminator constraints |
| `SG-V17-002` | `RemainingAccountsMutBorrowOrLamportAliasing` | `CRITICAL` | `CWE-362` | Mutable data borrow or lamport transfer (`try_borrow_mut_data`, `try_borrow_mut_lamports`) on `remaining_accounts` without BOTH `is_writable`/`is_signer` privilege verification AND duplicate-account key-aliasing guard (`BTreeSet`/`HashSet`/`key !=`) |
| `SG-V17-003` | `RemainingAccountsArbitraryCpiProgramTarget` | `CRITICAL` | `CWE-863` | Extracting a CPI target program account or `Instruction.program_id` from `remaining_accounts` (`invoke`/`invoke_signed`/`CpiContext::new*`) without pinning its key against an explicit constant program ID or allowlist (`.executable` / BPF loader owner alone is insufficient) |
| `SG-V17-004` | `TransitiveMultiHopSignerPrivilegeEscalation` | `CRITICAL` | `CWE-269` | Multi-hop interprocedural CPI call graph (`depth >= 2`, cycle-safe up to depth `8`) forwarding caller `Signer` or PDA `signer_seeds` authority across helper layers into an unpinned downstream CPI sink without downstream program-ID pinning |
| `SG-V17-005` | `Token2022TransferHookExtraAccountMetasUnverified` | `CRITICAL` | `CWE-345` | Token-2022 Transfer-Hook `extra_account_metas` / `ExtraAccountMetaList` or hook `remaining_accounts` handling omitting canonical `[b"extra-account-metas", mint.key()]` PDA seed derivation (`get_extra_account_metas_address` / `find_program_address`) or mint/hook-program ownership verification |

### B. Native Semantic SARIF 2.1.0 Diff PR Regression Gate (`--sarif-diff`), SARIF 2.1.0 & LSP 3.17 Exporters
Implemented in [`crates/solguard-core/src/v16_sarif_diff_engine.rs`](crates/solguard-core/src/v16_sarif_diff_engine.rs) and [`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`](crates/solguard-core/src/v15_sarif_lsp_exporter.rs) with `0` external crates:
- **Semantic SARIF Diff PR Gate (`--sarif-diff <base.sarif> <head.sarif> [--format json|markdown] [--out <path>] [--fail-on critical|high|medium|low|any|none]`)**: Parses two OASIS SARIF v2.1.0 reports via SolGuard's pure-Rust RFC-8259 parser, matches findings by `(ruleId, partialFingerprints.primaryLocationLineHash)` with line-shift-resilient fallback, emits deterministic JSON or PR-comment Markdown (`new`, `fixed`, `unchanged`, `diff_sha256`), exits **`1` ONLY on newly introduced findings `>= --fail-on`**, exits **`0`** on unchanged legacy audit debt or full remediation, and fails closed (**`exit 2`**) on malformed JSON, path traversal, or sensitive output paths.
- **GitHub Code Scanning SARIF 2.1.0 (`--format sarif`) & LSP 3.17 (`--format lsp-json`)**: Emits all **`77`** rule descriptors (`Suites 1..17`) with `helpUri`, `properties.suite`, `properties.cwe`, `properties.security-severity`, 64-hex `partialFingerprints`, and strict pure-Rust structural validation.

### C. Real Multi-File Vulnerable vs Safe Fixtures (`4` Suites: `14`, `15`, `16`, and `17`)
- **`fixtures/interprocedural/` (Suite 14 preserved bit-exact)**: `vulnerable_cross_file_vault/` catches **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v15_idl_token2022/` (Suite 15 Anchor IDL + Token-2022 preserved bit-exact)**: `vulnerable_idl_t22_vault/` (`idl/treasury_v15.json` + `2` Rust files) catches **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v16_defi_oracle_flashloan/` (Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA preserved bit-exact)**: `vulnerable_defi_vault/` (`2` Rust files, `88` LOC) catches **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v17_remaining_accounts_cpi_graph/` (Suite 17 `remaining_accounts` & Multi-Hop CPI Call-Graph)**: `vulnerable_remaining_cpi_vault/` (`3` Rust files, `105` LOC, cross-file 2-hop CPI escalation) catches **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault/` (`4` Rust files, `131` LOC, `guards/account_guards.rs`) **`0` findings (`0` FP)**.

### D. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`v1.7.0`, `0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`40 / 40`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules), `v1.3` (`56` rules), `v1.4` (`62` rules), `v1.5` (`67` rules), `v1.6` (`72` rules), and **`v1.7` (`77` rules)** plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 77,
  requireCleanGate: true,
});
```

### E. Zero-Injection GitHub Composite Action (`action.yml`) With PR Regression Diff Mode
Root [`action.yml`](action.yml) builds `solguard-v17-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, path traversal & sensitive-token guards across `sarif-output`, `base-sarif`, `sarif-diff-output`, `lsp-output`, and `attestation-output`; `13/13` adversarial bash negatives blocked `rc=2`), scans any Solana/Anchor/Pinocchio workspace across all `17` suites, optionally executes semantic `--sarif-diff` against `base-sarif` to gate ONLY newly introduced PR regressions, and emits `solguard.sarif.json` (`77` rules), optional `solguard.sarif-diff.json`, optional LSP 3.17 JSON, and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks (`1,049` `.rs` Files, `402,710` LOC, `2.95 s` Prod, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V17_REPORT.md`](BENCHMARK_V17_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v17.json`](benchmarks/real_oss_6repo_benchmark_v17.json)):

![SolGuard v1.7.0 6-Repository OSS & Suite 17 CPI Call-Graph Benchmark (300 DPI)](media/fig1_solguard_v17_6repo_and_suite17_cpi_graph_300dpi.png)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | v1.6 (`72` Rules) Prod | **v1.7 (`77` Rules) Prod** | v1.7 Prod Wall | New v1.7 Suite 17 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | **`15` (`11/11`, `0/11` rec FP)** | `31.77 ms` | `0` (zero regression) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `65` (`-92.70%`) | **`67` (`-93.01%`)** | `475.42 ms` | `+2` (`SG-V17-005: 2` T22 Transfer-Hook `v2/token.rs`) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `40` (`-59.60%`) | **`40` (`-60.00%`)** | `665.57 ms` | `0` (offchain async builders excluded) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `143` (`-4.03%`) | **`144` (`-4.00%`)** | `1,147.62 ms` | `+1` (`SG-V17-001: 1` `handle_update_pyth_lazer_oracle`) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `121` (`-1.63%`) | **`121` (`-1.63%`)** | `496.72 ms` | `0` (typed SPL CPIs & call-graph clean) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `135.13 ms` | `0` (`0` Marinade Suite 14/15/16/17 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`412` (`3.13 s` prod / `5.42 s` raw)** | **`415` (`2.95 s` prod / `5.23 s` raw)** | **`2,952.23 ms`** | **`0` crashes, `+3` exact (`412 + 3 = 415`)** |

![SolGuard v1.7.0 Suite 17 Rules, Native SARIF Diff PR Gate & 40-Vector SGATTEST Parity (300 DPI)](media/fig2_solguard_v17_suite17_sarif_diff_40vectors_300dpi.png)

> **Candid Audit Triage Note**: Static, interprocedural, Anchor IDL, Suite 16 DeFi, and Suite 17 `remaining_accounts` / Transfer-Hook hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (e.g., Whirlpools Transfer-Hook runtime resolution in `v2/token.rs`, Drift `pyth_lazer_oracle.rs` outer helper validation, admin-only initialization paths, or auxiliary SDK IDL targets) -- **not claimed zero-day vulnerabilities**.

---

## 4. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 287/287 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v17-cli --offline --locked

# 3. Verify 77-rule catalog, 126-fixture 100% P/R self-test, SARIF/LSP export & Suite 14/15/16/17 fixtures
./target/release/solguard-v17-cli --version
./target/release/solguard-v17-cli --self-test
./target/release/solguard-v17-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault --format sarif
./target/release/solguard-v17-cli --scan-dir fixtures/v15_idl_token2022/vulnerable_idl_t22_vault --format lsp-json
./target/release/solguard-v17-cli --scan-dir fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault --format json
./target/release/solguard-v17-cli --scan-dir fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault --sarif-out /tmp/head.sarif.json --fail-on none
./target/release/solguard-v17-cli --scan-dir fixtures/v17_remaining_accounts_cpi_graph/safe_remaining_cpi_vault --sarif-out /tmp/base.sarif.json --fail-on high
./target/release/solguard-v17-cli --sarif-diff /tmp/base.sarif.json /tmp/head.sarif.json --format markdown --fail-on critical

# 4. Run zero-dependency @solguard/verify ESM/WebCrypto test suite (Node.js v22+, 5/5 PASS across 40/40 vectors)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run fail-closed v1.7.0 release & Pages/Deck auditors (read-only by default)
python3 -O -B -W error scripts/verify_v17_release.py
python3 -O -B -W error scripts/verify_v17_pages_and_deck.py
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
