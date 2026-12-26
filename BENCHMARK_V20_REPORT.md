# SolGuard CLI v2.0.0 -- 6-Repository Real Solana OSS Benchmark (`92` Rules, `20` Suites, Suite 20 Token-2022 Transfer-Hook/CT, Cross-Instruction PDA Seed-Prefix Collision, Versioned-Tx ALT Authority & Sysvar Instructions Introspection + Machine-Applicable SARIF 2.1.0 `results[].fixes[]` & `--emit-patch` Roundtrip `5 -> 0`)

- **Tool**: `solguard-v20-cli` (`v2.0.0`, `92` rules across `20` suites, `0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`)
- **Offline Workspace Unit Tests**: **`352 / 352` PASS** (`347` `solguard-core` + `5` `solguard-attest`, `0` warnings)
- **Built-In Curated Self-Test**: `156` fixtures (`84` vulnerable + `72` hardened clean; preserves all `146/146` inherited `v1.9` fixtures at `100.00%` P/R with `0` cross-contamination) -> **`TP=84`, `FP=0`, `FN=0`, `TN=72`, `100.00%` Precision & Recall** (`sarif_sha256 = 02bc5f5af9949b14...`, `corpus_benchmark_sha256 = 4fa393ece39f27cb...`)
- **Multi-File Fixtures Verified Cleanly (`7` Suites)**:
  - Suite 14 Interprocedural (`fixtures/interprocedural/`): `vulnerable_cross_file_vault` **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault` **`0` findings**
  - Suite 15 Anchor IDL + Token-2022 (`fixtures/v15_idl_token2022/`): `vulnerable_idl_t22_vault` **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault` **`0` findings**
  - Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA (`fixtures/v16_defi_oracle_flashloan/`): `vulnerable_defi_vault` **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault` **`0` findings**
  - Suite 17 `remaining_accounts` & Multi-Hop CPI Call-Graph (`fixtures/v17_remaining_accounts_cpi_graph/`): `vulnerable_remaining_cpi_vault` **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault` **`0` findings**
  - Suite 18 Token-2022 Dangerous Extensions & Realloc/Resize (`fixtures/v18_token2022_extensions_and_realloc/`): `vulnerable_t22_ext_vault` **`5/5` (`SG-V18-001..005`)** vs `safe_t22_ext_vault` **`0` findings**
  - Suite 19 Interprocedural Cross-Program CPI Taint & Anchor v0.30/v0.31 (`fixtures/v19_cpi_taint_and_anchor_v031/`): `vulnerable_cpi_anchor_v031_vault` **`5/5` (`SG-V19-001..005`)** (`patch --dry-run -p1` PASS, real `patch -p1` PASS -> **`0` post-patch findings (`5 -> 0`)**) vs `safe_cpi_anchor_v031_vault` **`0` findings**
  - **Suite 20 Token-2022 Transfer-Hook/CT, Cross-Instruction PDA Seed-Prefix Collision, Versioned-Tx ALT Authority & Sysvar Instructions Introspection (`fixtures/v20_token2022_hook_pda_alt_sysvar/`)**:
    - `vulnerable_v20_vault` (`3` Rust files, `55` LOC): **`5/5` (`SG-V20-001`, `SG-V20-002`, `SG-V20-003`, `SG-V20-004`, `SG-V20-005`) detected** (`3` CRITICAL, `2` HIGH; `1` cross-instruction PDA seed-prefix collision), **`5/5` machine-applicable SARIF `results[].fixes[]`**, `3` RFC unified-diff hunks across `3` files (`patch --dry-run -p1` **`PASS`**, real `patch -p1` **`PASS` -> post-patch rescan `0` findings (`5 -> 0`)**, `patch_sha256 = 8c6d279cf496b3f6...`), `sarif_sha256 = 8552ec7f8343f329...`, `lsp_sha256 = 459e98496b6d1b7a...`
    - `safe_v20_vault` (`3` Rust files, `77` LOC): **`0` findings (`0` false positives)**, `sarif_sha256 = 667d92d1482feab8...`
- **Native `--sarif-diff` PR Regression Gate Benchmark on Suite 20 (Isolated Sandbox)**:
  - Identical legacy debt (`vuln` vs `vuln`, `--fail-on critical`): **`rc=0` PASS** (`unchanged=5`, `new=0`, `diff_sha256 = e20f6d66a0e196b7...`, `20.39 ms`)
  - Newly introduced Suite 20 regressions (`safe` vs `vuln`, `--fail-on critical`): **`rc=1` FAIL_REGRESSION** (`new=5`: `3` CRIT / `2` HIGH, `gate_breaching=3`, `diff_sha256 = 180d4bf28a98f64a...`, `9.41 ms`)
  - Full remediation (`vuln` vs `safe`, `--fail-on any`): **`rc=0` PASS** (`fixed=5`, `new=0`, `diff_sha256 = 964ca5a81ff8dbd1...`, `10.83 ms`)
- **Dogfood Self-Scan (`crates/solguard-attest`)**: **`0` findings** (`1` file, `772` LOC, `15` functions, `11` interprocedural edges, `14` Suite 17 CPI graph edges, `clean_critical_gate_passed = true`, `flags = 0x01`, `rule_count = 92`, `state_sha256 = 8fd9d18e33e070c3...`, `32.84 ms`)
- **Machine-Readable Telemetry**: [`benchmarks/real_oss_6repo_benchmark_v20.json`](benchmarks/real_oss_6repo_benchmark_v20.json)
- **Sandbox Methodology**: Zero untrusted code executed (`git fetch --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), static scan isolated strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, GID 65534), all temporary clones purged immediately after scan.

---

## 1. Corpus Totals (`6` Production Solana OSS Repositories, `1,049` `.rs` Files, `402,710` LOC, `0` Crashes)

| Metric | Pinned v1.8 (`82` rules) | Pinned v1.9 (`87` rules) | **Live v2.0 (`92` rules)** | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Repositories Scanned** | `6` | `6` | **`6`** | Identical pinned Git commits |
| **Total `.rs` Files** | `1,049` | `1,049` | **`1,049`** | `0` crashes (`100%` clean parse + call graph + IDL + taint + Suite 20 + fixes) |
| **Total Lines of Code** | `402,710` | `402,710` | **`402,710`** | Exact Rust `str::lines().count()` |
| **Total `--exclude-tests` Wall Time** | `3.10 s` | `3.39 s` | **`2.74 s` (`2,736.85 ms`)** | Single-process pure-Rust under `nice -n 19` |
| **Total Raw Scan Wall Time** | `4.91 s` | `5.98 s` | **`5.33 s` (`5,333.78 ms`)** | `197` files/s, `75,502` LOC/s under `nice -n 19` |
| **Raw -> `--exclude-tests` Findings** | `1,384 -> 425` | `1,395 -> 436` | **`1,449 -> 463` (`-68.05%`)** | Exact `+27` new Suite 20 prod candidates (`436 + 27 = 463`) |
| **Suite 20 Surface Coverage** | -- | -- | **`5` Hook / `21` CT / `53` PDA / `1` Sysvar** | `0` cross-ix PDA FPs across all `53` production PDA derivation sites |
| **SARIF 2.1.0 `results[].fixes[]` Emitted** | `201` prod fixes | `212` prod fixes | **`239` prod fixes** | Directly consumable by GitHub Code Scanning & VS Code |
| **`--emit-patch` RFC Unified Diffs** | `177` hunks / `73` files | `188` hunks / `76` files | **`211` hunks / `80` files** | **`6 / 6` repos verified `patch --dry-run -p1` PASS** |
| **`sealevel-attacks` `insecure/` Recall** | `11 / 11` | `11 / 11` | **`11 / 11` (`100.0%`)** | Zero regression preserved |
| **`sealevel-attacks` `recommended/` FP** | `0 / 11` | `0 / 11` | **`0 / 11` (`0.0%`)** | **Zero false positives preserved** |
| **Marinade Suite 14..20 FP** | `0` | `0` | **`0`** | **Zero false positives on Marinade (`28 -> 28`)** |

---

## 2. Per-Repository Breakdown (v2.0 Isolated Read-Only Measurements)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | Raw -> Prod Findings | SARIF `fixes[]` / Patch Hunks (`patch -p1`) | Prod Wall (ms) | New v2.0 Suite 20 Production Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | `6` / `6` (`PASS`) | `44.19` | `0` (clean zero-regression on classic Sealevel) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `966 -> 73` (`-92.44%`) | `33` / `28` (`PASS`) | `460.34` | **`+2`** (`SG-V20-001: 2` Token-2022 transfer-hook execute dispatch sites) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `148 -> 63` (`-57.43%`) | `33` / `32` (`PASS`) | `558.10` | **`+23`** (`SG-V20-001: 1` transfer-hook execute; `SG-V20-002: 21` confidential-transfer instruction handlers; `SG-V20-005: 1` `get_instruction_relative` sysvar introspection site) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `164 -> 158` (`-3.66%`) | `83` / `78` (`PASS`) | `934.37` | **`+2`** (`SG-V20-001: 2` Token-2022 transfer-hook CPI wrappers) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `128 -> 126` (`-1.56%`) | `63` / `46` (`PASS`) | `662.04` | `0` (`0` Kamino Suite 20 FP preserved) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28 -> 28` (`0.00%`) | `21` / `21` (`PASS`) | `77.81` | `0` (`0` Marinade Suite 14..20 FP preserved) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`1,449 -> 463` (`-68.05%`)** | **`239` / `211` (`6/6 PASS`)** | **`2,736.85`** | **`27` exact Suite 20 candidates (`436 + 27 = 463`)** |

> **Candid Audit Triage Note**: All static, interprocedural, Anchor IDL, Suite 16 DeFi, Suite 17 `remaining_accounts` / Transfer-Hook, Suite 18 Token-2022 / `AccountInfo::resize()`, Suite 19 Cross-Program CPI Taint / Anchor v0.30/v0.31 `AccountLoader`, and Suite 20 Token-2022 Transfer-Hook / Confidential-Transfer / PDA / ALT / Sysvar `Instructions` findings reported on mature, third-party audited Solana codebases (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (for example, `solana-program/token-2022`'s own internal confidential-transfer instruction builders/processors that verify ZK ElGamal proofs in adjacent helper modules, Whirlpools/Drift outer transfer-hook wrappers relying on SPL Token-2022 runtime validation, or `token-2022`'s internal `get_instruction_relative` helper used for split proof-context verification) -- **not claimed zero-day exploits**. This benchmark verifies real-world parser, call-graph, Anchor IDL, Suite 16..20 resilience (`0` crashes across `402,710` LOC), `0` Marinade Suite 14..20 FP, `0` Kamino Suite 20 FP, `0` cross-instruction PDA FPs across `53` production PDA derivation sites, `0/11` `sealevel-attacks/recommended/` false positives, `6/6` `patch --dry-run -p1` applicability of emitted unified-diff patches (plus `5 -> 0` real `patch -p1` finding elimination on Suites 19 and 20), and deterministic GitHub Code Scanning OASIS SARIF v2.1.0 (with `results[].fixes[]`) + Semantic SARIF Diff + LSP 3.17 JSON + `140`-byte `SGATTEST` generation.

---

## 3. Verified `140`-Byte `SGATTEST` Receipt Vectors (`rule_count=92`, Bit-Exact in Rust & `@solguard/verify` WebCrypto)

| Target | `critical` / `high` | `flags` | `sarif_sha256` (Prefix) | `lsp_sha256` (Prefix) | `state_sha256` (Prefix) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `crates/solguard-attest` (Dogfood Clean) | `0 / 0` | `0x01` (`PASS`) | `667d92d1482feab8...` | `542643ae91a53ebd...` | `8fd9d18e33e070c3...` |
| `coral-xyz/sealevel-attacks @24555d04` | `11 / 4` | `0x00` | `c782032dfb28e86f...` | `1c2438af6e6d682a...` | `6edc974cc341e389...` |
| `orca-so/whirlpools @044d0828` | `42 / 31` | `0x00` | `152cefc93c81350b...` | `05690fd3059a9715...` | `27d1b0d66ceaaf30...` |
| `solana-program/token-2022 @23050008` | `42 / 21` | `0x00` | `3062aaa163c3d5db...` | `7118d422254ff03e...` | `908c9729db12b865...` |
| `drift-labs/protocol-v2 @13e8e9b8` | `87 / 71` | `0x00` | `1c4217af99afcad0...` | `c68a9ec90d8873cf...` | `ddc4f363d75ec5c9...` |
| `kamino-finance/klend @412225a7` | `86 / 40` | `0x00` | `1090cf3ddbf4003a...` | `aa124f3ec7368c6a...` | `298563078bea3e69...` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `19 / 9` | `0x00` | `a0340afe7918faa6...` | `31b8f319283aeb47...` | `810e31abc81f9a61...` |

*(Additionally, `benchmarks/real_oss_6repo_benchmark_v20.json` preserves all `5/5` historical v1.2 `rule_count=48`, `7/7` v1.3 `rule_count=56`, `7/7` v1.4 `rule_count=62`, `7/7` v1.5 `rule_count=67`, `7/7` v1.6 `rule_count=72`, `7/7` v1.7 `rule_count=77`, `7/7` v1.8 `rule_count=82`, and `7/7` v1.9 `rule_count=87` reference vectors for **`61/61`** total cryptographic regression parity in `@solguard/verify`.)*

## 4. Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey prepared: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`
- No fabricated Devnet TX hashes or mainnet deployment claims are made anywhere in this repository.
