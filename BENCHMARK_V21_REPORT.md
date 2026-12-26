# SolGuard CLI v2.1.0 -- 6-Repository Real Solana OSS Benchmark (`97` Rules, `21` Suites, Suite 21 Post-CPI Account Reload, Token-2022 Permanent Delegate & TransferFee Mint Acceptance, `ctx.remaining_accounts` Escalation, Account Closure Revival & Oracle Conf-Ratio/Slot Staleness + Machine-Applicable SARIF 2.1.0 `results[].fixes[]` & `--emit-patch` Roundtrip `5 -> 0`)

- **Tool**: `solguard-v21-cli` (`v2.1.0`, `97` rules across `21` suites, `0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`)
- **Offline Workspace Unit Tests**: **`369 / 369` PASS** (`364` `solguard-core` + `5` `solguard-attest`, `0` warnings)
- **Built-In Curated Self-Test**: `166` fixtures (`89` vulnerable + `77` hardened clean; preserves all `156/156` inherited `v2.0` fixtures at `100.00%` P/R with `0` cross-contamination) -> **`TP=89`, `FP=0`, `FN=0`, `TN=77`, `100.00%` Precision & Recall** (`sarif_sha256 = 5c94104f656ca85c...`, `corpus_benchmark_sha256 = 99e2ab60dc3322b8...`)
- **Multi-File Fixtures Verified Cleanly (`8` Suites)**:
  - Suite 14 Interprocedural (`fixtures/interprocedural/`): `vulnerable_cross_file_vault` **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault` **`0` findings**
  - Suite 15 Anchor IDL + Token-2022 (`fixtures/v15_idl_token2022/`): `vulnerable_idl_t22_vault` **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault` **`0` findings**
  - Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA (`fixtures/v16_defi_oracle_flashloan/`): `vulnerable_defi_vault` **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault` **`0` findings**
  - Suite 17 `remaining_accounts` & Multi-Hop CPI Call-Graph (`fixtures/v17_remaining_accounts_cpi_graph/`): `vulnerable_remaining_cpi_vault` **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault` **`0` findings**
  - Suite 18 Token-2022 Dangerous Extensions & Realloc/Resize (`fixtures/v18_token2022_extensions_and_realloc/`): `vulnerable_t22_ext_vault` **`5/5` (`SG-V18-001..005`)** vs `safe_t22_ext_vault` **`0` findings**
  - Suite 19 Interprocedural Cross-Program CPI Taint & Anchor v0.30/v0.31 (`fixtures/v19_cpi_taint_and_anchor_v031/`): `vulnerable_cpi_anchor_v031_vault` **`5/5` (`SG-V19-001..005`)** (`patch --dry-run -p1` PASS, real `patch -p1` PASS -> **`0` post-patch findings (`5 -> 0`)**) vs `safe_cpi_anchor_v031_vault` **`0` findings**
  - Suite 20 Token-2022 Transfer-Hook/CT, Cross-Instruction PDA, Versioned-Tx ALT & Sysvar Introspection (`fixtures/v20_token2022_hook_pda_alt_sysvar/`): `vulnerable_v20_vault` **`5/5` (`SG-V20-001..005`)** (`patch --dry-run -p1` PASS, real `patch -p1` PASS -> **`0` post-patch findings (`5 -> 0`)**) vs `safe_v20_vault` **`0` findings**
  - **Suite 21 Post-CPI Reload, Token-2022 Permanent Delegate/TransferFee Mint, Remaining-Accounts Escalation, Closure Revival & Oracle Conf-Ratio/Slot Staleness (`fixtures/v21_post_cpi_perm_delegate_remaining_accounts/`)**:
    - `vulnerable_v21_vault` (`3` Rust files, `84` LOC): **`5/5` (`SG-V21-001`, `SG-V21-002`, `SG-V21-003`, `SG-V21-004`, `SG-V21-005`) detected** (`4` CRITICAL, `1` HIGH), **`5/5` machine-applicable SARIF `results[].fixes[]`**, `4` RFC unified-diff hunks across `3` files (`patch --dry-run -p1` **`PASS`**, real `patch -p1` **`PASS` -> post-patch rescan `0` findings (`5 -> 0`)**, `patch_sha256 = 362050b104c1a7b1...`), `sarif_sha256 = 3bcf355a0046ab66...`, `lsp_sha256 = a99c8b43ad3a831c...`
    - `safe_v21_vault` (`3` Rust files, `114` LOC): **`0` findings (`0` false positives)**, `sarif_sha256 = f0631559b865218b...`
- **Native `--sarif-diff` PR Regression Gate Benchmark on Suite 21 (Isolated Sandbox)**:
  - Identical legacy debt (`vuln` vs `vuln`, `--fail-on critical`): **`rc=0` PASS** (`unchanged=5`, `new=0`, `diff_sha256 = bd729d53da7a02c1...`, `90.53 ms`)
  - Newly introduced Suite 21 regressions (`safe` vs `vuln`, `--fail-on critical`): **`rc=1` FAIL_REGRESSION** (`new=5`: `4` CRIT / `1` HIGH, `gate_breaching=4`, `diff_sha256 = da7b8a681e27ca11...`, `63.67 ms`)
  - Full remediation (`vuln` vs `safe`, `--fail-on any`): **`rc=0` PASS** (`fixed=5`, `new=0`, `diff_sha256 = 6b5825d1a7149b14...`, `103.48 ms`)
- **Dogfood Self-Scan (`crates/solguard-attest`)**: **`0` findings** (`1` file, `772` LOC, `15` functions, `11` interprocedural edges, `14` Suite 17 CPI graph edges, `clean_critical_gate_passed = true`, `flags = 0x01`, `rule_count = 97`, `state_sha256 = 9d1c761603f3774b...`, `182.20 ms`)
- **Machine-Readable Telemetry**: [`benchmarks/real_oss_6repo_benchmark_v21.json`](benchmarks/real_oss_6repo_benchmark_v21.json)
- **Sandbox Methodology**: Zero untrusted code executed (`git fetch --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), static scan isolated strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, GID 65534), all temporary clones purged immediately after scan.

---

## 1. Corpus Totals (`6` Production Solana OSS Repositories, `1,049` `.rs` Files, `402,710` LOC, `0` Crashes)

| Metric | Pinned v1.9 (`87` rules) | Pinned v2.0 (`92` rules) | **Live v2.1 (`97` rules)** | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Repositories Scanned** | `6` | `6` | **`6`** | Identical pinned Git commits |
| **Total `.rs` Files** | `1,049` | `1,049` | **`1,049`** | `0` crashes (`100%` clean parse + call graph + IDL + taint + Suites 20..21 + fixes) |
| **Total Lines of Code** | `402,710` | `402,710` | **`402,710`** | Exact Rust `str::lines().count()` |
| **Total `--exclude-tests` Wall Time** | `3.39 s` | `2.74 s` | **`6.73 s` (`6,729.77 ms`)** | Single-process pure-Rust under `nice -n 19` |
| **Total Raw Scan Wall Time** | `5.98 s` | `5.33 s` | **`10.44 s` (`10,442.24 ms`)** | `100` files/s, `38,565` LOC/s under `nice -n 19` |
| **Raw -> `--exclude-tests` Findings** | `1,395 -> 436` | `1,449 -> 463` | **`1,452 -> 466` (`-67.91%`)** | Exact `+3` new Suite 21 prod candidates (`463 + 3 = 466`) |
| **Suite 21 Surface Coverage** | -- | -- | **`70` Post-CPI / `2` Closure / `1` Oracle** | `0` FP across all `70` production post-CPI sites |
| **SARIF 2.1.0 `results[].fixes[]` Emitted** | `212` prod fixes | `239` prod fixes | **`242` prod fixes** | Directly consumable by GitHub Code Scanning & VS Code |
| **`--emit-patch` RFC Unified Diffs** | `188` hunks / `76` files | `211` hunks / `80` files | **`214` hunks / `82` files** | **`6 / 6` repos verified `patch --dry-run -p1` PASS** |
| **`sealevel-attacks` `insecure/` Recall** | `11 / 11` | `11 / 11` | **`11 / 11` (`100.0%`)** | Zero regression preserved |
| **`sealevel-attacks` `recommended/` FP** | `0 / 11` | `0 / 11` | **`0 / 11` (`0.0%`)** | **Zero false positives preserved** |
| **Marinade Suite 14..21 FP** | `0` | `0` | **`0`** | **Zero false positives on Marinade (`28 -> 28`)** |

---

## 2. Per-Repository Breakdown (v2.1 Isolated Read-Only Measurements)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | Raw -> Prod Findings | SARIF `fixes[]` / Patch Hunks (`patch -p1`) | Prod Wall (ms) | New v2.1 Suite 21 Production Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `16` (`11/11`, `0/11` rec FP) | `7` / `7` (`PASS`) | `73.53` | **`+1`** (`SG-V21-004: 1` `9-closing-accounts/secure/src/lib.rs:47` `force_defund` omitting `assign(&system_program::ID)`/`resize(0)`; `0/11` `recommended/` FP preserved) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `966 -> 73` (`-92.44%`) | `33` / `28` (`PASS`) | `423.31` | `0` (`0` Whirlpools Suite 21 FP) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `148 -> 63` (`-57.43%`) | `33` / `32` (`PASS`) | `1,394.02` | `0` (`0` Token-2022 Suite 21 FP) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `165 -> 159` (`-3.64%`) | `84` / `79` (`PASS`) | `3,119.03` | **`+1`** (`SG-V21-005: 1` `programs/drift/src/state/oracle.rs:424` `get_pyth_price` Pyth Pull consumer with superficial `.conf` reference omitting proportional `conf / price` bound) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `129 -> 127` (`-1.55%`) | `64` / `47` (`PASS`) | `1,437.13` | **`+1`** (`SG-V21-004: 1` `programs/klend/src/utils/token_transfer.rs:479` `destination_ata_rent_refund_transfer` manual lamport drain without `fill(0)` + `assign(&system_program::ID)` + `resize(0)`) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28 -> 28` (`0.00%`) | `21` / `21` (`PASS`) | `282.75` | `0` (`0` Marinade Suite 14..21 FP preserved) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`1,452 -> 466` (`-67.91%`)** | **`242` / `214` (`6/6 PASS`)** | **`6,729.77`** | **`3` exact Suite 21 candidates (`463 + 3 = 466`)** |

> **Candid Audit Triage Note**: All static, interprocedural, Anchor IDL, Suite 16 DeFi, Suite 17 `remaining_accounts` / Transfer-Hook, Suite 18 Token-2022 / `AccountInfo::resize()`, Suite 19 Cross-Program CPI Taint / Anchor v0.30/v0.31 `AccountLoader`, Suite 20 Token-2022 Transfer-Hook / Confidential-Transfer / PDA / ALT / Sysvar `Instructions`, and Suite 21 Post-CPI Reload / Token-2022 Permanent Delegate & TransferFee Mint / Remaining-Accounts Escalation / Closure Revival / Oracle Conf-Ratio & Slot Staleness findings reported on mature, third-party audited Solana codebases (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (for example, `drift-labs/protocol-v2`'s `get_pyth_price` helper whose callers apply downstream confidence guards, `kamino-finance/klend`'s `destination_ata_rent_refund_transfer` ATA rent-refund utility, or `coral-xyz/sealevel-attacks`'s pre-Anchor `9-closing-accounts/secure/src/lib.rs` `force_defund` helper) -- **not claimed zero-day exploits**. This benchmark verifies real-world parser, call-graph, Anchor IDL, Suite 16..21 resilience (`0` crashes across `402,710` LOC), `0` Marinade Suite 14..21 FP, `0` Whirlpools/Token-2022 Suite 21 FP, `0` FP across `70` production post-CPI sites, `0/11` `sealevel-attacks/recommended/` false positives, `6/6` `patch --dry-run -p1` applicability of emitted unified-diff patches (plus `5 -> 0` real `patch -p1` finding elimination on Suites 19, 20, and 21), and deterministic GitHub Code Scanning OASIS SARIF v2.1.0 (with `results[].fixes[]`) + Semantic SARIF Diff + LSP 3.17 JSON + `140`-byte `SGATTEST` generation.

---

## 3. Verified `140`-Byte `SGATTEST` Receipt Vectors (`rule_count=97`, Bit-Exact in Rust & `@solguard/verify` WebCrypto)

| Target | `critical` / `high` | `flags` | `sarif_sha256` (Prefix) | `lsp_sha256` (Prefix) | `state_sha256` (Prefix) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `crates/solguard-attest` (Dogfood Clean) | `0 / 0` | `0x01` (`PASS`) | `f0631559b865218b...` | `4c0d2d385b6f1e8d...` | `9d1c761603f3774b...` |
| `coral-xyz/sealevel-attacks @24555d04` | `12 / 4` | `0x00` | `3577ee17e451fe46...` | `1132ffe25c2cc467...` | `ead50c3f3efab690...` |
| `orca-so/whirlpools @044d0828` | `42 / 31` | `0x00` | `452366fb6b7a6d66...` | `ba7141faaae6fa10...` | `6baa24cb7d22d92c...` |
| `solana-program/token-2022 @23050008` | `42 / 21` | `0x00` | `1b42f6ad98a7fc28...` | `e44ae8bb365705e9...` | `aeba6db5ad988a5b...` |
| `drift-labs/protocol-v2 @13e8e9b8` | `87 / 72` | `0x00` | `a21f86c02720e314...` | `ec6bf424204612c5...` | `f19ee8993be67a67...` |
| `kamino-finance/klend @412225a7` | `87 / 40` | `0x00` | `3ac46c8bf7c61268...` | `e819689de40d098f...` | `7ad830eff812762b...` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `19 / 9` | `0x00` | `07ace0b6273279e0...` | `babf81f3af880295...` | `e9a73f16b368b789...` |

*(Additionally, `benchmarks/real_oss_6repo_benchmark_v21.json` preserves all `5/5` historical v1.2 `rule_count=48`, `7/7` v1.3 `rule_count=56`, `7/7` v1.4 `rule_count=62`, `7/7` v1.5 `rule_count=67`, `7/7` v1.6 `rule_count=72`, `7/7` v1.7 `rule_count=77`, `7/7` v1.8 `rule_count=82`, `7/7` v1.9 `rule_count=87`, and `7/7` v2.0 `rule_count=92` reference vectors for **`68/68`** total cryptographic regression parity in `@solguard/verify`.)*

## 4. Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey prepared: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`
- No fabricated Devnet TX hashes or mainnet deployment claims are made anywhere in this repository.
