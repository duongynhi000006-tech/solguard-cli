# SolGuard CLI v1.7.0 -- 6-Repository Real Solana OSS Benchmark (`77` Rules, `17` Suites, Suite 17 `remaining_accounts` & Multi-Hop CPI Call-Graph + Token-2022 Transfer-Hook Guard)

- **Tool**: `solguard-v17-cli` (`v1.7.0`, `77` rules across `17` suites, `0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`)
- **Offline Workspace Unit Tests**: **`287 / 287` PASS** (`282` `solguard-core` + `5` `solguard-attest`, `0` warnings)
- **Built-In Curated Self-Test**: `126` fixtures (`69` vulnerable + `57` hardened clean; preserves all `116/116` inherited `v1.6` fixtures at `100.00%` P/R with `0` cross-contamination) -> **`TP=69`, `FP=0`, `FN=0`, `TN=57`, `100.00%` Precision & Recall** (`sarif_sha256 = 1887d98227d00800...`, `corpus_benchmark_sha256 = 6057cf7839445711...`)
- **Multi-File Fixtures Verified Cleanly (`4` Suites)**:
  - Suite 14 Interprocedural (`fixtures/interprocedural/`): `vulnerable_cross_file_vault` **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault` **`0` findings**
  - Suite 15 Anchor IDL + Token-2022 (`fixtures/v15_idl_token2022/`): `vulnerable_idl_t22_vault` **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault` **`0` findings**
  - Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA (`fixtures/v16_defi_oracle_flashloan/`): `vulnerable_defi_vault` **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault` **`0` findings**
  - **Suite 17 `remaining_accounts` & Multi-Hop CPI Call-Graph (`fixtures/v17_remaining_accounts_cpi_graph/`)**:
    - `vulnerable_remaining_cpi_vault` (`3` Rust files, `105` LOC, `2` CPI edges, `1` cross-file edge, `max_depth=2`): **`5/5` (`SG-V17-001..005`) detected** (`4` CRITICAL, `1` HIGH), `sarif_sha256 = b1c1e34c5ce8536c...`, `lsp_sha256 = f4bda4e776944b1e...`
    - `safe_remaining_cpi_vault` (`4` Rust files, `131` LOC, `4` CPI edges, `3` cross-file edges): **`0` findings (`0` false positives)**, `sarif_sha256 = 2db0b8065c39944f...`
- **Native `--sarif-diff` PR Regression Gate Benchmark on Suite 17 (Isolated Sandbox)**:
  - Identical legacy debt (`vuln` vs `vuln`, `--fail-on critical`): **`rc=0` PASS** (`unchanged=5`, `new=0`, `diff_sha256 = 8ffdaa10d53f3eea...`, `27.87 ms`)
  - Newly introduced Suite 17 regressions (`safe` vs `vuln`, `--fail-on critical`): **`rc=1` FAIL_REGRESSION** (`new=5`: `4` CRIT / `1` HIGH, `gate_breaching=4`, `diff_sha256 = 09ab40fbc29feb11...`, `36.32 ms`)
  - Full remediation (`vuln` vs `safe`, `--fail-on any`): **`rc=0` PASS** (`fixed=5`, `new=0`, `diff_sha256 = fcd4e944ead147d6...`, `36.23 ms`)
- **Dogfood Self-Scan (`crates/solguard-attest`)**: **`0` findings** (`1` file, `772` LOC, `15` functions, `11` interprocedural edges, `14` Suite 17 CPI graph edges, `clean_critical_gate_passed = true`, `flags = 0x01`, `rule_count = 77`, `state_sha256 = 0137e75bd5a51ddb...`, `38.58 ms`)
- **Machine-Readable Telemetry**: [`benchmarks/real_oss_6repo_benchmark_v17.json`](benchmarks/real_oss_6repo_benchmark_v17.json)
- **Sandbox Methodology**: Zero untrusted code executed (`git fetch --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), static scan isolated strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, GID 65534), all temporary clones purged immediately after scan.

---

## 1. Corpus Totals (`6` Production Solana OSS Repositories, `1,049` `.rs` Files, `402,710` LOC, `0` Crashes)

| Metric | Pinned v1.5 (`67` rules) | Pinned v1.6 (`72` rules) | **Live v1.7 (`77` rules)** | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Repositories Scanned** | `6` | `6` | **`6`** | Identical pinned Git commits |
| **Total `.rs` Files** | `1,049` | `1,049` | **`1,049`** | `0` crashes (`100%` clean parse + call graph + IDL) |
| **Total Lines of Code** | `402,710` | `402,710` | **`402,710`** | Exact Rust `str::lines().count()` |
| **Total `--exclude-tests` Wall Time** | `2.20 s` | `3.13 s` | **`2.95 s` (`2,952.23 ms`)** | Single-process pure-Rust under `nice -n 19` |
| **Total Raw Scan Wall Time** | `3.36 s` | `5.42 s` | **`5.23 s` (`5,233.18 ms`)** | `200` files/s, `76,953` LOC/s under `nice -n 19` |
| **Suite 14 Prod Call Graph Indexed** | `4,558` / `5,664` | `4,558` / `5,664` | **`4,558` fns / `5,664` edges** | Includes **`3,154` cross-file call edges** |
| **Suite 17 CPI Graph & Handlers** | -- | -- | **`12,305` edges (`9,228` x-file)** | Max depth **`5`**, **`163`** `remaining_accounts` handlers |
| **Live Anchor IDLs Cross-Checked** | `8` IDLs / `124` ix / `610` accs | `8` IDLs / `124` ix / `610` accs | **`8` IDLs / `124` ix / `610` accs** | Pure-stdlib O(N) RFC-8259 JSON parser |
| **Raw -> `--exclude-tests` Findings** | `1,303 -> 410` | `1,305 -> 412` | **`1,374 -> 415` (`-69.80%`)** | Exact `+3` new Suite 17 prod candidates (`412 + 3 = 415`) |
| **`sealevel-attacks` `insecure/` Recall** | `11 / 11` | `11 / 11` | **`11 / 11` (`100.0%`)** | Zero regression preserved |
| **`sealevel-attacks` `recommended/` FP** | `0 / 11` | `0 / 11` | **`0 / 11` (`0.0%`)** | **Zero false positives preserved** |
| **Marinade Suite 14 / 15 / 16 / 17 FP** | `0` | `0` | **`0`** | **Zero false positives on Marinade (`28 -> 28`)** |

---

## 2. Per-Repository Breakdown (v1.7 Isolated Read-Only Measurements)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | Suite 17 CPI Graph (`edges / x-file / depth / rem`) | Raw -> Prod Findings | Noise Cut | Prod Wall (ms) | New v1.7 Suite 17 Production Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `4 / 0 / 0 / 0` | `15` (`11/11`, `0/11` rec FP) | -- | `31.77` | `0` (clean zero-regression on classic Sealevel) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `1,221 / 875 / 3 / 19` | `958 -> 67` | `-93.01%` | `475.42` | **`+2`** (`SG-V17-005: 2` -- `transfer_from_owner_to_vault_v2`, `transfer_from_vault_to_owner_v2`) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `1,955 / 722 / 0 / 2` | `100 -> 40` | `-60.00%` | `665.57` | `0` (offchain async builders cleanly excluded) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `6,149 / 5,380 / 5 / 92` | `150 -> 144` | `-4.00%` | `1,147.62` | **`+1`** (`SG-V17-001: 1` -- `handle_update_pyth_lazer_oracle`) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `2,779 / 2,140 / 3 / 49` | `123 -> 121` | `-1.63%` | `496.72` | `0` (same-file call disambiguation + typed SPL CPIs zero-FP) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `197 / 111 / 0 / 1` | `28 -> 28` | `0.00%` | `135.13` | `0` (`0` Marinade Suite 14/15/16/17 FP preserved) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`12,305 / 9,228 / max 5 / 163`** | **`1,374 -> 415`** | **`-69.80%`** | **`2,952.23`** | **`3` exact Suite 17 candidates (`412 + 3 = 415`)** |

> **Candid Audit Triage Note**: All static, interprocedural, Anchor IDL, Suite 16 DeFi, and Suite 17 `remaining_accounts` / Transfer-Hook findings reported on mature, third-party audited Solana codebases (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (for example, Whirlpools `v2/token.rs` delegating Transfer-Hook extra-account resolution to runtime SPL validation, Drift `pyth_lazer_oracle.rs` validating Pyth Lazer update accounts via outer helper paths, or auxiliary SDK IDL artifacts) -- **not claimed zero-day exploits**. This benchmark verifies real-world parser, call-graph, Anchor IDL, Suite 16 & Suite 17 resilience (`0` crashes across `402,710` LOC), `0` Marinade Suite 14/15/16/17 FP, `0` Kamino/Token-2022 Suite 17 FP, `0/11` `sealevel-attacks/recommended/` false positives, and deterministic GitHub Code Scanning OASIS SARIF v2.1.0 + Semantic SARIF Diff + LSP 3.17 JSON + `140`-byte `SGATTEST` generation.

---

## 3. Verified `140`-Byte `SGATTEST` Receipt Vectors (`rule_count=77`, Bit-Exact in Rust & `@solguard/verify` WebCrypto)

| Target | `critical` / `high` | `flags` | `sarif_sha256` (Prefix) | `lsp_sha256` (Prefix) | `state_sha256` (Prefix) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `crates/solguard-attest` (Dogfood Clean) | `0 / 0` | `0x01` (`PASS`) | `2db0b8065c39944f...` | `5d9f7ed91e84e191...` | `0137e75bd5a51ddb...` |
| `coral-xyz/sealevel-attacks @24555d04` | `11 / 4` | `0x00` | `e4be0c68f4918cd0...` | `70234165f63fad37...` | `c36ad05cd1547843...` |
| `orca-so/whirlpools @044d0828` | `40 / 27` | `0x00` | `ab59d843819b4126...` | `377652b003604db9...` | `50a9bc0ab9719982...` |
| `solana-program/token-2022 @23050008` | `19 / 21` | `0x00` | `a015c761ff7f2f6b...` | `49ca918c08854c90...` | `3f2aa0c7975b53ba...` |
| `drift-labs/protocol-v2 @13e8e9b8` | `73 / 71` | `0x00` | `1816e7c420cc1dd8...` | `61b3b68dc6a5b4aa...` | `016a2188959dd43e...` |
| `kamino-finance/klend @412225a7` | `81 / 40` | `0x00` | `9a673e4e501acbef...` | `46850b4028eea71d...` | `60222f3f65df980c...` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `19 / 9` | `0x00` | `c8d775654a4075bc...` | `465b88e39f7cc1ff...` | `10715d54e0f18fcd...` |

*(Additionally, `benchmarks/real_oss_6repo_benchmark_v17.json` preserves all `5/5` historical v1.2 `rule_count=48`, `7/7` historical v1.3 `rule_count=56`, `7/7` historical v1.4 `rule_count=62`, `7/7` historical v1.5 `rule_count=67`, and `7/7` historical v1.6 `rule_count=72` reference vectors for **`40/40`** total cryptographic regression parity in `@solguard/verify`.)*

## 4. Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey prepared: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`
- No fabricated Devnet TX hashes or mainnet deployment claims are made anywhere in this repository.
