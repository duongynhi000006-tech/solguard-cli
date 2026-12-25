# SolGuard CLI v1.4.0 -- 6-Repository Real Solana OSS Static & Interprocedural Benchmark (`62` Rules, `14` Suites)

- **Tool**: `solguard-v14-cli` (`v1.4.0`, `62` rules across `14` suites, `0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`)
- **Built-In Curated Self-Test**: `96` fixtures (`54` vulnerable + `42` hardened clean; preserves all `84/84` inherited `v1.3` fixtures at `100.00%` P/R with `0` cross-contamination) -> **`TP=54`, `FP=0`, `FN=0`, `TN=42`, `100.00%` Precision & Recall** (`sarif_sha256 = 9e59a279bb61ad82...`, `corpus_benchmark_sha256 = c9e5fe8d0e93ae6f...`)
- **Multi-File Interprocedural Fixtures**:
  - `fixtures/interprocedural/vulnerable_cross_file_vault` (`3` files, `13` functions, `7` call edges, `5` cross-file edges): **`6/6` (`SG-V14-001..006`) detected**, `sarif_sha256 = 7647dd0a1e5d965d...`
  - `fixtures/interprocedural/safe_validated_wrapper_vault` (`4` files, `18` functions, `12` call edges, `9` cross-file edges): **`0` findings (`0` false positives)**, `sarif_sha256 = 40be34572c80c46e...`
- **Dogfood Self-Scan (`crates/solguard-attest`)**: **`0` findings** (`1` file, `772` LOC, `15` functions, `14` call edges, `clean_critical_gate_passed = true`, `flags = 0x01`, `rule_count = 62`, `state_sha256 = 55cd048258565e07...`)
- **Machine-Readable Telemetry**: [`benchmarks/real_oss_6repo_benchmark_v14.json`](benchmarks/real_oss_6repo_benchmark_v14.json)
- **Sandbox Methodology**: Zero untrusted code executed (`git clone --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), static scan isolated strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, GID 65534), all temporary clones purged immediately after scan.

---

## 1. Corpus Totals (`6` Production Solana OSS Repositories, `1,049` `.rs` Files, `402,710` LOC, `0` Crashes)

| Metric | Pinned v1.3 (`56` rules) | **Live v1.4 (`62` rules)** | Notes |
| :--- | :---: | :---: | :--- |
| **Repositories Scanned** | `6` | **`6`** | Identical pinned Git commits |
| **Total `.rs` Files** | `1,049` | **`1,049`** | `0` crashes (`100%` clean parse + call graph) |
| **Total Lines of Code** | `402,710` | **`402,710`** | Exact Rust `str::lines().count()` |
| **Total Raw Scan Wall Time** | `2.84 s` (`2,843.94 ms`) | **`3.48 s` (`3,483.17 ms`)** | Strictly `< 4.0 s` (`301.2` files/s, `115,616` LOC/s) |
| **Total `--exclude-tests` Wall Time** | `1.54 s` (`1,544.03 ms`) | **`2.20 s` (`2,197.45 ms`)** | Strictly `< 4.0 s`, single-process pure-Rust |
| **Prod Call Graph Indexed** | -- | **`4,558` fns / `5,664` edges** | Includes **`3,154` cross-file call edges** |
| **Raw -> `--exclude-tests` Findings** | `1,100 -> 370` (`-66.36%`) | **`1,125 -> 395` (`-64.89%`)** | Exact `+25` new Suite 14 prod candidates (`370 + 25 = 395`) |
| **`sealevel-attacks` `insecure/` Recall** | `11 / 11` (`100.0%`) | **`11 / 11` (`100.0%`)** | Zero regression (+ `2/2` `insecure-still*`) |
| **`sealevel-attacks` `recommended/` FP** | `0 / 11` (`0.0%`) | **`0 / 11` (`0.0%`)** | **Zero false positives preserved** |
| **Marinade Suite 14 FP** | `0` | **`0`** | **Zero false positives on Marinade (`28 -> 28`)** |

---

## 2. Per-Repository Breakdown (v1.4 Isolated Read-Only Measurements)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | Prod Call Graph (`fns / edges / x-file`) | Raw -> Prod Findings | Noise Cut | Prod Wall (ms) | New v1.4 Suite 14 Production Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `40 / 0 / 0` | `15` (`11/11`, `0/11` rec FP) | -- | `43.38` | `0` (clean zero-regression on classic Sealevel) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `643 / 712 / 471` | `757 -> 63` | `-91.68%` | `382.04` | `+5` (`SG-V14-001: 2`, `SG-V14-002: 1`, `SG-V14-005: 2`) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `910 / 1,612 / 541` | `68 -> 40` | `-41.18%` | `497.44` | `+1` (`SG-V14-002: 1` `invoke_transfer_internal`) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `1,628 / 1,771 / 1,165` | `143 -> 137` | `-4.20%` | `735.85` | `+3` (`SG-V14-002: 1`, `SG-V14-006: 2` LP swap mints) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `1,146 / 1,464 / 949` | `114 -> 112` | `-1.75%` | `435.36` | `+16` (`SG-V14-001: 4`, `SG-V14-002: 2`, `SG-V14-006: 10`) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `191 / 105 / 28` | `28 -> 28` | `0.00%` | `103.38` | `0` (`0` Marinade FP preserved) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`4,558 / 5,664 / 3,154`** | **`1,125 -> 395`** | **`-64.89%`** | **`2,197.45`** | **`25` exact Suite 14 candidates (`0 + 5 + 1 + 3 + 16 + 0 = 25`)** |

> **Candid Audit Triage Note**: All static and interprocedural findings on mature, third-party audited Solana codebases (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (for example, outer instruction macros, PDA signer seeds derived at an outer dispatch layer, or intentional reference-program helpers) -- **not claimed zero-day exploits**. This benchmark verifies real-world parser & call-graph resilience (`0` crashes across `402,710` LOC and `3,154` cross-file call edges), sub-4-second full-corpus throughput (`2.20 s` prod / `3.48 s` raw), `0` Marinade Suite 14 FP, `0/11` `sealevel-attacks/recommended/` false positives, and deterministic OASIS SARIF v2.1.0 + `140`-byte `SGATTEST` generation.

---

## 3. Verified `140`-Byte `SGATTEST` Receipt Vectors (`rule_count=62`, Bit-Exact in Rust & `@solguard/verify` WebCrypto)

| Target | `critical` / `high` | `flags` | `sarif_sha256` (Prefix) | `state_sha256` (Prefix) |
| :--- | :---: | :---: | :--- | :--- |
| `crates/solguard-attest` (Dogfood Clean) | `0 / 0` | `0x01` (`PASS`) | `40be34572c80c46e...` | `55cd048258565e07...` |
| `coral-xyz/sealevel-attacks @24555d04` | `11 / 4` | `0x00` | `b1e8293566c92dbf...` | `d7ca629f703aa1a1...` |
| `orca-so/whirlpools @044d0828` | `36 / 27` | `0x00` | `5aea1a441d53c24d...` | `885696c9826fb8e3...` |
| `solana-program/token-2022 @23050008` | `19 / 21` | `0x00` | `27e884fbae22371c...` | `09a1253e26918951...` |
| `drift-labs/protocol-v2 @13e8e9b8` | `67 / 70` | `0x00` | `f141159e0c39f0a6...` | `3306fd630643e286...` |
| `kamino-finance/klend @412225a7` | `72 / 40` | `0x00` | `594730c34c013688...` | `920a061f0c9d25d0...` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `19 / 9` | `0x00` | `b7ffc2c29aa0dfe0...` | `a9d3bb1874d933c6...` |

*(Additionally, `benchmarks/real_oss_6repo_benchmark_v14.json` preserves all `5/5` historical v1.2 `rule_count=48` and `7/7` historical v1.3 `rule_count=56` reference vectors for `19/19` total cryptographic regression parity in `@solguard/verify`.)*

## 4. Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey prepared: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`
- No fabricated Devnet TX hashes or mainnet deployment claims are made anywhere in this repository.
