# SolGuard CLI v1.6.0 -- 6-Repository Real Solana OSS Benchmark (`72` Rules, `16` Suites, Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA + Native SARIF Diff PR Gate)

- **Tool**: `solguard-v16-cli` (`v1.6.0`, `72` rules across `16` suites, `0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`)
- **Offline Workspace Unit Tests**: **`269 / 269` PASS** (`264` `solguard-core` + `5` `solguard-attest`, `0` warnings)
- **Built-In Curated Self-Test**: `116` fixtures (`64` vulnerable + `52` hardened clean; preserves all `106/106` inherited `v1.5` fixtures at `100.00%` P/R with `0` cross-contamination) -> **`TP=64`, `FP=0`, `FN=0`, `TN=52`, `100.00%` Precision & Recall** (`sarif_sha256 = e47268ab3856c7d3...`, `corpus_benchmark_sha256 = da5ecf14925c70d4...`)
- **Multi-File Fixtures Verified Cleanly**:
  - Suite 14 Interprocedural (`fixtures/interprocedural/`): `vulnerable_cross_file_vault` **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault` **`0` findings**
  - Suite 15 Anchor IDL + Token-2022 (`fixtures/v15_idl_token2022/`): `vulnerable_idl_t22_vault` **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault` **`0` findings**
  - **Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA (`fixtures/v16_defi_oracle_flashloan/`)**:
    - `vulnerable_defi_vault` (`2` Rust files, `88` LOC): **`5/5` (`SG-V16-001..005`) detected** (`3` CRITICAL, `2` HIGH), `sarif_sha256 = 61e5462e5b0f76e2...`, `lsp_sha256 = 91ec001292996445...`
    - `safe_defi_vault` (`2` Rust files, `102` LOC): **`0` findings (`0` false positives)**, `sarif_sha256 = fd6d4686736174a0...`
- **Native `--sarif-diff` PR Regression Gate Benchmark (Isolated Sandbox)**:
  - Identical legacy debt (`vuln` vs `vuln`, `--fail-on critical`): **`rc=0` PASS** (`unchanged=5`, `new=0`, `diff_sha256 = bc40fae3347f8796...`, `65.37 ms`)
  - Newly introduced Suite 16 regressions (`safe` vs `vuln`, `--fail-on critical`): **`rc=1` FAIL_REGRESSION** (`new=5`: `3` CRIT / `2` HIGH, `gate_breaching=3`, `diff_sha256 = f5dfdb9705b7af19...`, `25.36 ms`)
  - Full remediation (`vuln` vs `safe`, `--fail-on any`): **`rc=0` PASS** (`fixed=5`, `new=0`, `diff_sha256 = fd7040dabd993929...`, `19.88 ms`)
- **Dogfood Self-Scan (`crates/solguard-attest`)**: **`0` findings** (`1` file, `772` LOC, `15` functions, `11` call edges, `clean_critical_gate_passed = true`, `flags = 0x01`, `rule_count = 72`, `state_sha256 = eac8b83bc6717805...`, `26.34 ms`)
- **Machine-Readable Telemetry**: [`benchmarks/real_oss_6repo_benchmark_v16.json`](benchmarks/real_oss_6repo_benchmark_v16.json)
- **Sandbox Methodology**: Zero untrusted code executed (`git fetch --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), static scan isolated strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, GID 65534), all temporary clones purged immediately after scan.

---

## 1. Corpus Totals (`6` Production Solana OSS Repositories, `1,049` `.rs` Files, `402,710` LOC, `0` Crashes)

| Metric | Pinned v1.4 (`62` rules) | Pinned v1.5 (`67` rules) | **Live v1.6 (`72` rules)** | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Repositories Scanned** | `6` | `6` | **`6`** | Identical pinned Git commits |
| **Total `.rs` Files** | `1,049` | `1,049` | **`1,049`** | `0` crashes (`100%` clean parse + call graph + IDL) |
| **Total Lines of Code** | `402,710` | `402,710` | **`402,710`** | Exact Rust `str::lines().count()` |
| **Total `--exclude-tests` Wall Time** | `2.20 s` | `2.20 s` | **`3.13 s` (`3,134.08 ms`)** | Single-process pure-Rust under `nice -n 19` |
| **Total Raw Scan Wall Time** | `3.48 s` | `3.36 s` | **`5.42 s` (`5,416.44 ms`)** | `194` files/s, `74,350` LOC/s under `nice -n 19` |
| **Prod Call Graph Indexed** | `4,558` / `5,664` | `4,558` / `5,664` | **`4,558` fns / `5,664` edges** | Includes **`3,154` cross-file call edges** |
| **Live Anchor IDLs Cross-Checked** | -- | `8` IDLs / `124` ix / `610` accs | **`8` IDLs / `124` ix / `610` accs** | Pure-stdlib O(N) RFC-8259 JSON parser |
| **Raw -> `--exclude-tests` Findings** | `1,125 -> 395` | `1,303 -> 410` | **`1,305 -> 412` (`-68.43%`)** | Exact `+2` new Suite 16 prod candidates (`410 + 2 = 412`) |
| **`sealevel-attacks` `insecure/` Recall** | `11 / 11` | `11 / 11` | **`11 / 11` (`100.0%`)** | Zero regression preserved |
| **`sealevel-attacks` `recommended/` FP** | `0 / 11` | `0 / 11` | **`0 / 11` (`0.0%`)** | **Zero false positives preserved** |
| **Marinade Suite 14 / 15 / 16 FP** | `0` | `0` | **`0`** | **Zero false positives on Marinade (`28 -> 28`)** |

---

## 2. Per-Repository Breakdown (v1.6 Isolated Read-Only Measurements)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | Prod Call Graph (`fns / edges / x-file`) | Raw -> Prod Findings | Noise Cut | Prod Wall (ms) | New v1.6 Suite 16 Production Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `40 / 0 / 0` | `15` (`11/11`, `0/11` rec FP) | -- | `36.08` | `0` (clean zero-regression on classic Sealevel) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `643 / 712 / 471` | `891 -> 65` | `-92.70%` | `596.71` | `0` (`0` Suite 16 FP on CLMM production handlers) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `910 / 1,612 / 541` | `99 -> 40` | `-59.60%` | `979.78` | `0` (clean zero-noise on reference Token-2022 crate) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `1,628 / 1,771 / 1,165` | `149 -> 143` | `-4.03%` | `981.54` | **`+2`** (`SG-V16-001: 2` -- `handle_initialize_pyth_lazer_oracle`, `get_pyth_twap`) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `1,146 / 1,464 / 949` | `123 -> 121` | `-1.63%` | `448.25` | `0` (stored `lending_market.bump_seed` properly recognized as canonical) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `191 / 105 / 28` | `28 -> 28` | `0.00%` | `91.72` | `0` (`0` Marinade Suite 14/15/16 FP preserved) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`4,558 / 5,664 / 3,154`** | **`1,305 -> 412`** | **`-68.43%`** | **`3,134.08`** | **`2` exact Suite 16 candidates (`410 + 2 = 412`)** |

> **Candid Audit Triage Note**: All static, interprocedural, Anchor IDL, and Suite 16 oracle/DeFi findings reported on mature, third-party audited Solana codebases (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (for example, admin-only Pyth Lazer initialization paths, outer instruction macro guards, auxiliary SDK IDL artifacts, or reference-program helpers) -- **not claimed zero-day exploits**. This benchmark verifies real-world parser, call-graph, Anchor IDL & Suite 16 resilience (`0` crashes across `402,710` LOC), `0` Marinade Suite 14/15/16 FP, `0/11` `sealevel-attacks/recommended/` false positives, and deterministic GitHub Code Scanning OASIS SARIF v2.1.0 + Semantic SARIF Diff + LSP 3.17 JSON + `140`-byte `SGATTEST` generation.

---

## 3. Verified `140`-Byte `SGATTEST` Receipt Vectors (`rule_count=72`, Bit-Exact in Rust & `@solguard/verify` WebCrypto)

| Target | `critical` / `high` | `flags` | `sarif_sha256` (Prefix) | `lsp_sha256` (Prefix) | `state_sha256` (Prefix) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `crates/solguard-attest` (Dogfood Clean) | `0 / 0` | `0x01` (`PASS`) | `fd6d4686736174a0...` | `6ce38cc39996aa56...` | `eac8b83bc6717805...` |
| `coral-xyz/sealevel-attacks @24555d04` | `11 / 4` | `0x00` | `e2d89f32d2e626cb...` | `5b98addc86da5033...` | `4de9e4031c8b4a93...` |
| `orca-so/whirlpools @044d0828` | `38 / 27` | `0x00` | `01ad2f366b313a23...` | `644e85e9397abc72...` | `bcab84cdf30f7ecd...` |
| `solana-program/token-2022 @23050008` | `19 / 21` | `0x00` | `719dab9379107a1a...` | `ecfaa8fb8527e146...` | `2dfac7473854e713...` |
| `drift-labs/protocol-v2 @13e8e9b8` | `73 / 70` | `0x00` | `67f10f6dcdf000df...` | `58f65ee38f10465d...` | `ce1e71f086047bbd...` |
| `kamino-finance/klend @412225a7` | `81 / 40` | `0x00` | `f792b71fbf4ed3b7...` | `e40044a638749767...` | `934d40f2b85c20fb...` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `19 / 9` | `0x00` | `0a6cce925c2eb178...` | `75509fb176955280...` | `b5f6c02b2fd5ae2d...` |

*(Additionally, `benchmarks/real_oss_6repo_benchmark_v16.json` preserves all `5/5` historical v1.2 `rule_count=48`, `7/7` historical v1.3 `rule_count=56`, `7/7` historical v1.4 `rule_count=62`, and `7/7` historical v1.5 `rule_count=67` reference vectors for **`33/33`** total cryptographic regression parity in `@solguard/verify`.)*

## 4. Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey prepared: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`
- No fabricated Devnet TX hashes or mainnet deployment claims are made anywhere in this repository.
