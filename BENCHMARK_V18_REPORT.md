# SolGuard CLI v1.8.0 -- 6-Repository Real Solana OSS Benchmark (`82` Rules, `18` Suites, Suite 18 Token-2022 Dangerous Extensions & Realloc Guard + Machine-Applicable OASIS SARIF 2.1.0 `results[].fixes[]` & `--emit-patch` Unified-Diff Engine)

- **Tool**: `solguard-v18-cli` (`v1.8.0`, `82` rules across `18` suites, `0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`)
- **Offline Workspace Unit Tests**: **`314 / 314` PASS** (`309` `solguard-core` + `5` `solguard-attest`, `0` warnings)
- **Built-In Curated Self-Test**: `136` fixtures (`74` vulnerable + `62` hardened clean; preserves all `126/126` inherited `v1.7` fixtures at `100.00%` P/R with `0` cross-contamination) -> **`TP=74`, `FP=0`, `FN=0`, `TN=62`, `100.00%` Precision & Recall** (`sarif_sha256 = 32681a645cda071f...`, `corpus_benchmark_sha256 = 0ee2398feb8e1878...`)
- **Multi-File Fixtures Verified Cleanly (`5` Suites)**:
  - Suite 14 Interprocedural (`fixtures/interprocedural/`): `vulnerable_cross_file_vault` **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault` **`0` findings**
  - Suite 15 Anchor IDL + Token-2022 (`fixtures/v15_idl_token2022/`): `vulnerable_idl_t22_vault` **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault` **`0` findings**
  - Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA (`fixtures/v16_defi_oracle_flashloan/`): `vulnerable_defi_vault` **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault` **`0` findings**
  - Suite 17 `remaining_accounts` & Multi-Hop CPI Call-Graph (`fixtures/v17_remaining_accounts_cpi_graph/`): `vulnerable_remaining_cpi_vault` **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault` **`0` findings**
  - **Suite 18 Token-2022 Dangerous Extensions & Realloc/Resize + SARIF `fixes[]` / `--emit-patch` (`fixtures/v18_token2022_extensions_and_realloc/`)**:
    - `vulnerable_t22_ext_vault` (`2` Rust files, `66` LOC): **`5/5` (`SG-V18-001..005`) detected** (`4` CRITICAL, `1` HIGH), **`5/5` machine-applicable SARIF `results[].fixes[]`**, `3` RFC unified-diff hunks across `2` files (`patch --dry-run -p1` **`PASS`**, `patch_sha256 = 590a735c61e1d4d2...`), `sarif_sha256 = d10e485c9dd4abf9...`, `lsp_sha256 = 60507cb377606c01...`
    - `safe_t22_ext_vault` (`2` Rust files, `86` LOC): **`0` findings (`0` false positives)**, `sarif_sha256 = 22d3d6a7df0ff565...`
- **Native `--sarif-diff` PR Regression Gate Benchmark on Suite 18 (Isolated Sandbox)**:
  - Identical legacy debt (`vuln` vs `vuln`, `--fail-on critical`): **`rc=0` PASS** (`unchanged=5`, `new=0`, `diff_sha256 = 40f44fb2b2f887b1...`, `57.20 ms`)
  - Newly introduced Suite 18 regressions (`safe` vs `vuln`, `--fail-on critical`): **`rc=1` FAIL_REGRESSION** (`new=5`: `4` CRIT / `1` HIGH, `gate_breaching=4`, `diff_sha256 = c3841a0b2d22082a...`, `41.53 ms`)
  - Full remediation (`vuln` vs `safe`, `--fail-on any`): **`rc=0` PASS** (`fixed=5`, `new=0`, `diff_sha256 = db0ba398eddb5056...`, `29.88 ms`)
- **Dogfood Self-Scan (`crates/solguard-attest`)**: **`0` findings** (`1` file, `772` LOC, `15` functions, `11` interprocedural edges, `14` Suite 17 CPI graph edges, `clean_critical_gate_passed = true`, `flags = 0x01`, `rule_count = 82`, `state_sha256 = 3fe9ebb3e9ebdc20...`, `37.99 ms`)
- **Machine-Readable Telemetry**: [`benchmarks/real_oss_6repo_benchmark_v18.json`](benchmarks/real_oss_6repo_benchmark_v18.json)
- **Sandbox Methodology**: Zero untrusted code executed (`git fetch --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), static scan isolated strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, GID 65534), all temporary clones purged immediately after scan.

---

## 1. Corpus Totals (`6` Production Solana OSS Repositories, `1,049` `.rs` Files, `402,710` LOC, `0` Crashes)

| Metric | Pinned v1.6 (`72` rules) | Pinned v1.7 (`77` rules) | **Live v1.8 (`82` rules)** | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Repositories Scanned** | `6` | `6` | **`6`** | Identical pinned Git commits |
| **Total `.rs` Files** | `1,049` | `1,049` | **`1,049`** | `0` crashes (`100%` clean parse + call graph + IDL + fixes) |
| **Total Lines of Code** | `402,710` | `402,710` | **`402,710`** | Exact Rust `str::lines().count()` |
| **Total `--exclude-tests` Wall Time** | `3.13 s` | `2.95 s` | **`3.10 s` (`3,104.96 ms`)** | Single-process pure-Rust under `nice -n 19` |
| **Total Raw Scan Wall Time** | `5.42 s` | `5.23 s` | **`4.91 s` (`4,905.08 ms`)** | `214` files/s, `82,101` LOC/s under `nice -n 19` |
| **Raw -> `--exclude-tests` Findings** | `1,305 -> 412` | `1,374 -> 415` | **`1,384 -> 425` (`-69.29%`)** | Exact `+10` new Suite 18 prod candidates (`415 + 10 = 425`) |
| **SARIF 2.1.0 `results[].fixes[]` Emitted** | -- | -- | **`201` prod fixes** | Directly consumable by GitHub Code Scanning & VS Code |
| **`--emit-patch` RFC Unified Diffs** | -- | -- | **`177` hunks / `73` files** | **`6 / 6` repos verified `patch --dry-run -p1` PASS** |
| **`sealevel-attacks` `insecure/` Recall** | `11 / 11` | `11 / 11` | **`11 / 11` (`100.0%`)** | Zero regression preserved |
| **`sealevel-attacks` `recommended/` FP** | `0 / 11` | `0 / 11` | **`0 / 11` (`0.0%`)** | **Zero false positives preserved** |
| **Marinade Suite 14 / 15 / 16 / 17 / 18 FP** | `0` | `0` | **`0`** | **Zero false positives on Marinade (`28 -> 28`)** |

---

## 2. Per-Repository Breakdown (v1.8 Isolated Read-Only Measurements)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | Raw -> Prod Findings | SARIF `fixes[]` / Patch Hunks (`patch -p1`) | Prod Wall (ms) | New v1.8 Suite 18 Production Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | `6` / `6` (`PASS`) | `44.74` | `0` (clean zero-regression on classic Sealevel) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `962 -> 71` (`-92.62%`) | `31` / `28` (`PASS`) | `446.90` | **`+4`** (`SG-V18-005: 4` -- `tick_array_manager.rs` & Pinocchio port `.resize()`) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `100 -> 40` (`-60.00%`) | `10` / `9` (`PASS`) | `651.94` | `0` (SPL internal runtime & CLI builders cleanly excluded) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `156 -> 150` (`-3.85%`) | `75` / `72` (`PASS`) | `1,238.05` | **`+6`** (`SG-V18-003: 6` -- `lp_pool.rs`, `lp_admin.rs`, `keeper.rs` Token-2022 LP accounting) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `123 -> 121` (`-1.63%`) | `58` / `41` (`PASS`) | `627.40` | `0` (`0` Kamino Suite 17/18 FP preserved) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28 -> 28` (`0.00%`) | `21` / `21` (`PASS`) | `95.93` | `0` (`0` Marinade Suite 14/15/16/17/18 FP preserved) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`1,384 -> 425` (`-69.29%`)** | **`201` / `177` (`6/6 PASS`)** | **`3,104.96`** | **`10` exact Suite 18 candidates (`415 + 10 = 425`)** |

> **Candid Audit Triage Note**: All static, interprocedural, Anchor IDL, Suite 16 DeFi, Suite 17 `remaining_accounts` / Transfer-Hook, and Suite 18 Token-2022 / `AccountInfo::resize()` findings reported on mature, third-party audited Solana codebases (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (for example, Whirlpools delegating rent-topup for tick-array `.resize()` to outer instruction helpers, or Drift LP pool instructions relying on mint-listing allowlists rather than inline `MintCloseAuthority`/`ConfidentialTransferMint` guards) -- **not claimed zero-day exploits**. This benchmark verifies real-world parser, call-graph, Anchor IDL, Suite 16/17/18 resilience (`0` crashes across `402,710` LOC), `0` Marinade Suite 14..18 FP, `0` Kamino/Token-2022 Suite 17/18 FP, `0/11` `sealevel-attacks/recommended/` false positives, `6/6` `patch --dry-run -p1` applicability of emitted unified-diff patches, and deterministic GitHub Code Scanning OASIS SARIF v2.1.0 (with `results[].fixes[]`) + Semantic SARIF Diff + LSP 3.17 JSON + `140`-byte `SGATTEST` generation.

---

## 3. Verified `140`-Byte `SGATTEST` Receipt Vectors (`rule_count=82`, Bit-Exact in Rust & `@solguard/verify` WebCrypto)

| Target | `critical` / `high` | `flags` | `sarif_sha256` (Prefix) | `lsp_sha256` (Prefix) | `state_sha256` (Prefix) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `crates/solguard-attest` (Dogfood Clean) | `0 / 0` | `0x01` (`PASS`) | `22d3d6a7df0ff565...` | `189d908d92baa42c...` | `3fe9ebb3e9ebdc20...` |
| `coral-xyz/sealevel-attacks @24555d04` | `11 / 4` | `0x00` | `a9e1c83c915f2ffd...` | `552383dfda4d5814...` | `b865338990f5a9af...` |
| `orca-so/whirlpools @044d0828` | `40 / 31` | `0x00` | `98e0e48b584612e6...` | `d5c4f12641491715...` | `d8b8cbfb21e59d3d...` |
| `solana-program/token-2022 @23050008` | `19 / 21` | `0x00` | `e7b081a478e8580a...` | `5356abd9020b1a43...` | `186fae9a3bc357f8...` |
| `drift-labs/protocol-v2 @13e8e9b8` | `79 / 71` | `0x00` | `6206c094cc98ea4d...` | `4af2cb01ec3c064a...` | `e9d34fb8a0a8db88...` |
| `kamino-finance/klend @412225a7` | `81 / 40` | `0x00` | `f98261cef3118c0d...` | `3ec08e7346a5c7b4...` | `d3d195543717c0ed...` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `19 / 9` | `0x00` | `9602c1e06cf02f95...` | `7f93f57bda133d2b...` | `354865fc5be2af21...` |

*(Additionally, `benchmarks/real_oss_6repo_benchmark_v18.json` preserves all `5/5` historical v1.2 `rule_count=48`, `7/7` historical v1.3 `rule_count=56`, `7/7` historical v1.4 `rule_count=62`, `7/7` historical v1.5 `rule_count=67`, `7/7` historical v1.6 `rule_count=72`, and `7/7` historical v1.7 `rule_count=77` reference vectors for **`47/47`** total cryptographic regression parity in `@solguard/verify`.)*

## 4. Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey prepared: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`
- No fabricated Devnet TX hashes or mainnet deployment claims are made anywhere in this repository.
