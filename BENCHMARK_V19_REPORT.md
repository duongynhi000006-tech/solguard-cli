# SolGuard CLI v1.9.0 -- 6-Repository Real Solana OSS Benchmark (`87` Rules, `19` Suites, Suite 19 Interprocedural Cross-Program CPI `remaining_accounts` Taint & Anchor `0.30/0.31` `AccountLoader`/`InterfaceAccount` Safety + Machine-Applicable SARIF 2.1.0 `results[].fixes[]` & `--emit-patch` Roundtrip `5 -> 0`)

- **Tool**: `solguard-v19-cli` (`v1.9.0`, `87` rules across `19` suites, `0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`)
- **Offline Workspace Unit Tests**: **`342 / 342` PASS** (`337` `solguard-core` + `5` `solguard-attest`, `0` warnings)
- **Built-In Curated Self-Test**: `146` fixtures (`79` vulnerable + `67` hardened clean; preserves all `136/136` inherited `v1.8` fixtures at `100.00%` P/R with `0` cross-contamination) -> **`TP=79`, `FP=0`, `FN=0`, `TN=67`, `100.00%` Precision & Recall** (`sarif_sha256 = cc2847661a4843a0...`, `corpus_benchmark_sha256 = 12a6268b1322c8e2...`)
- **Multi-File Fixtures Verified Cleanly (`6` Suites)**:
  - Suite 14 Interprocedural (`fixtures/interprocedural/`): `vulnerable_cross_file_vault` **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault` **`0` findings**
  - Suite 15 Anchor IDL + Token-2022 (`fixtures/v15_idl_token2022/`): `vulnerable_idl_t22_vault` **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault` **`0` findings**
  - Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA (`fixtures/v16_defi_oracle_flashloan/`): `vulnerable_defi_vault` **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault` **`0` findings**
  - Suite 17 `remaining_accounts` & Multi-Hop CPI Call-Graph (`fixtures/v17_remaining_accounts_cpi_graph/`): `vulnerable_remaining_cpi_vault` **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault` **`0` findings**
  - Suite 18 Token-2022 Dangerous Extensions & Realloc/Resize (`fixtures/v18_token2022_extensions_and_realloc/`): `vulnerable_t22_ext_vault` **`5/5` (`SG-V18-001..005`)** vs `safe_t22_ext_vault` **`0` findings**
  - **Suite 19 Interprocedural Cross-Program CPI Taint & Anchor v0.30/v0.31 `AccountLoader`/`InterfaceAccount` + SARIF `fixes[]` / `--emit-patch` Roundtrip (`fixtures/v19_cpi_taint_and_anchor_v031/`)**:
    - `vulnerable_cpi_anchor_v031_vault` (`3` Rust files, `141` LOC): **`5/5` (`SG-V19-001`, `SG-V19-002`, `SG-V19-003`, `SG-V19-004`, `SG-V19-005`) detected** (`4` CRITICAL, `1` HIGH; `1` cross-file `remaining_accounts` CPI taint path), **`5/5` machine-applicable SARIF `results[].fixes[]`**, `5` RFC unified-diff hunks across `2` files (`patch --dry-run -p1` **`PASS`**, real `patch -p1` **`PASS` -> post-patch rescan `0` findings (`5 -> 0`)**, `patch_sha256 = 348a1837ccadc0f0...`), `sarif_sha256 = 7938c952fb5a1555...`, `lsp_sha256 = c6d73b124953add9...`
    - `safe_cpi_anchor_v031_vault` (`4` Rust files, `166` LOC): **`0` findings (`0` false positives)**, `sarif_sha256 = 450bf7caa75d74f6...`
- **Native `--sarif-diff` PR Regression Gate Benchmark on Suite 19 (Isolated Sandbox)**:
  - Identical legacy debt (`vuln` vs `vuln`, `--fail-on critical`): **`rc=0` PASS** (`unchanged=5`, `new=0`, `diff_sha256 = ca546ccfbdf30856...`, `41.46 ms`)
  - Newly introduced Suite 19 regressions (`safe` vs `vuln`, `--fail-on critical`): **`rc=1` FAIL_REGRESSION** (`new=5`: `4` CRIT / `1` HIGH, `gate_breaching=4`, `diff_sha256 = 042e384e7ca9e32b...`, `38.74 ms`)
  - Full remediation (`vuln` vs `safe`, `--fail-on any`): **`rc=0` PASS** (`fixed=5`, `new=0`, `diff_sha256 = a1ec678dcf3dd776...`, `32.38 ms`)
- **Dogfood Self-Scan (`crates/solguard-attest`)**: **`0` findings** (`1` file, `772` LOC, `15` functions, `11` interprocedural edges, `14` Suite 17 CPI graph edges, `clean_critical_gate_passed = true`, `flags = 0x01`, `rule_count = 87`, `state_sha256 = c92b0c394261b053...`, `53.40 ms`)
- **Machine-Readable Telemetry**: [`benchmarks/real_oss_6repo_benchmark_v19.json`](benchmarks/real_oss_6repo_benchmark_v19.json)
- **Sandbox Methodology**: Zero untrusted code executed (`git fetch --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), static scan isolated strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, GID 65534), all temporary clones purged immediately after scan.

---

## 1. Corpus Totals (`6` Production Solana OSS Repositories, `1,049` `.rs` Files, `402,710` LOC, `0` Crashes)

| Metric | Pinned v1.7 (`77` rules) | Pinned v1.8 (`82` rules) | **Live v1.9 (`87` rules)** | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Repositories Scanned** | `6` | `6` | **`6`** | Identical pinned Git commits |
| **Total `.rs` Files** | `1,049` | `1,049` | **`1,049`** | `0` crashes (`100%` clean parse + call graph + IDL + taint + fixes) |
| **Total Lines of Code** | `402,710` | `402,710` | **`402,710`** | Exact Rust `str::lines().count()` |
| **Total `--exclude-tests` Wall Time** | `2.95 s` | `3.10 s` | **`3.39 s` (`3,392.78 ms`)** | Single-process pure-Rust under `nice -n 19` |
| **Total Raw Scan Wall Time** | `5.23 s` | `4.91 s` | **`5.98 s` (`5,978.61 ms`)** | `175` files/s, `67,343` LOC/s under `nice -n 19` |
| **Raw -> `--exclude-tests` Findings** | `1,374 -> 415` | `1,384 -> 425` | **`1,395 -> 436` (`-68.75%`)** | Exact `+11` new Suite 19 prod candidates (`425 + 11 = 436`) |
| **Suite 19 Anchor v0.30/v0.31 Coverage** | -- | -- | **`153` Loaders / `466` Interfaces** | Plus `1` 3-hop cross-file `remaining_accounts` CPI taint path |
| **SARIF 2.1.0 `results[].fixes[]` Emitted** | -- | `201` prod fixes | **`212` prod fixes** | Directly consumable by GitHub Code Scanning & VS Code |
| **`--emit-patch` RFC Unified Diffs** | -- | `177` hunks / `73` files | **`188` hunks / `76` files** | **`6 / 6` repos verified `patch --dry-run -p1` PASS** |
| **`sealevel-attacks` `insecure/` Recall** | `11 / 11` | `11 / 11` | **`11 / 11` (`100.0%`)** | Zero regression preserved |
| **`sealevel-attacks` `recommended/` FP** | `0 / 11` | `0 / 11` | **`0 / 11` (`0.0%`)** | **Zero false positives preserved** |
| **Marinade Suite 14..19 FP** | `0` | `0` | **`0`** | **Zero false positives on Marinade (`28 -> 28`)** |

---

## 2. Per-Repository Breakdown (v1.9 Isolated Read-Only Measurements)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | Raw -> Prod Findings | SARIF `fixes[]` / Patch Hunks (`patch -p1`) | Prod Wall (ms) | New v1.9 Suite 19 Production Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | `6` / `6` (`PASS`) | `59.04` | `0` (clean zero-regression on classic Sealevel) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `962 -> 71` (`-92.62%`) | `31` / `28` (`PASS`) | `463.76` | `0` (`0` Whirlpools Suite 19 FP) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `100 -> 40` (`-60.00%`) | `10` / `9` (`PASS`) | `817.20` | `0` (`0` Token-2022 Suite 17..19 FP) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `162 -> 156` (`-3.70%`) | `81` / `78` (`PASS`) | `1,417.66` | **`+6`** (`SG-V19-001: 1` 3-hop cross-file transfer-hook `remaining_accounts` CPI path in `controller/token.rs`; `SG-V19-002: 5` zero-copy `AccountLoader` `load_mut()` in `lp_admin.rs`/`lp_pool.rs`) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `128 -> 126` (`-1.56%`) | `63` / `46` (`PASS`) | `552.33` | **`+5`** (`SG-V19-002: 5` zero-copy `AccountLoader` `load_init()`/`load_mut()` candidates in `klend` handlers) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28 -> 28` (`0.00%`) | `21` / `21` (`PASS`) | `82.79` | `0` (`0` Marinade Suite 14..19 FP preserved) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`1,395 -> 436` (`-68.75%`)** | **`212` / `188` (`6/6 PASS`)** | **`3,392.78`** | **`11` exact Suite 19 candidates (`425 + 11 = 436`)** |

> **Candid Audit Triage Note**: All static, interprocedural, Anchor IDL, Suite 16 DeFi, Suite 17 `remaining_accounts` / Transfer-Hook, Suite 18 Token-2022 / `AccountInfo::resize()`, and Suite 19 Cross-Program CPI Taint / Anchor v0.30/v0.31 `AccountLoader` findings reported on mature, third-party audited Solana codebases (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (for example, Drift `controller/token.rs` passing transfer-hook extra accounts validated by the SPL Token-2022 runtime, Drift `lp_admin.rs` admin-gated `AccountLoader` instructions checking `state.admin` in outer constraints, or Kamino `InitLendingMarket` one-time initialization handlers) -- **not claimed zero-day exploits**. This benchmark verifies real-world parser, call-graph, Anchor IDL, Suite 16/17/18/19 resilience (`0` crashes across `402,710` LOC), `0` Marinade Suite 14..19 FP, `0` Whirlpools Suite 19 FP, `0` Token-2022 Suite 17..19 FP, `0/11` `sealevel-attacks/recommended/` false positives, `6/6` `patch --dry-run -p1` applicability of emitted unified-diff patches (plus `5 -> 0` real `patch -p1` finding elimination on Suite 19), and deterministic GitHub Code Scanning OASIS SARIF v2.1.0 (with `results[].fixes[]`) + Semantic SARIF Diff + LSP 3.17 JSON + `140`-byte `SGATTEST` generation.

---

## 3. Verified `140`-Byte `SGATTEST` Receipt Vectors (`rule_count=87`, Bit-Exact in Rust & `@solguard/verify` WebCrypto)

| Target | `critical` / `high` | `flags` | `sarif_sha256` (Prefix) | `lsp_sha256` (Prefix) | `state_sha256` (Prefix) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `crates/solguard-attest` (Dogfood Clean) | `0 / 0` | `0x01` (`PASS`) | `450bf7caa75d74f6...` | `3dd10f63ec7dec10...` | `c92b0c394261b053...` |
| `coral-xyz/sealevel-attacks @24555d04` | `11 / 4` | `0x00` | `652bf17bfc7798c4...` | `601fc8274f3264c5...` | `bbd0bf4c069b3f5a...` |
| `orca-so/whirlpools @044d0828` | `40 / 31` | `0x00` | `db9a829b122ab17c...` | `da0774e062368537...` | `f4560a26f7e42a41...` |
| `solana-program/token-2022 @23050008` | `19 / 21` | `0x00` | `a1c5854e352e0539...` | `8fab743c548149ba...` | `2ca5cdd3eeb0ee75...` |
| `drift-labs/protocol-v2 @13e8e9b8` | `85 / 71` | `0x00` | `7e9d7f970c630259...` | `932554f2e5a41382...` | `2b026984429b908f...` |
| `kamino-finance/klend @412225a7` | `86 / 40` | `0x00` | `0690d179110fbd46...` | `823af2b34bb817f6...` | `68dd7f539b296a29...` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `19 / 9` | `0x00` | `116c2a1a82321b05...` | `e5998dd9f2d982ac...` | `33589086a49a47c9...` |

*(Additionally, `benchmarks/real_oss_6repo_benchmark_v19.json` preserves all `5/5` historical v1.2 `rule_count=48`, `7/7` historical v1.3 `rule_count=56`, `7/7` historical v1.4 `rule_count=62`, `7/7` historical v1.5 `rule_count=67`, `7/7` historical v1.6 `rule_count=72`, `7/7` historical v1.7 `rule_count=77`, and `7/7` historical v1.8 `rule_count=82` reference vectors for **`54/54`** total cryptographic regression parity in `@solguard/verify`.)*

## 4. Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey prepared: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`
- No fabricated Devnet TX hashes or mainnet deployment claims are made anywhere in this repository.
