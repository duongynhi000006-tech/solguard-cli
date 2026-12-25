# SolGuard CLI v1.5.0 -- 6-Repository Real Solana OSS Benchmark (`67` Rules, `15` Suites, Anchor IDL + SARIF 2.1.0 + LSP 3.17)

- **Tool**: `solguard-v15-cli` (`v1.5.0`, `67` rules across `15` suites, `0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`)
- **Built-In Curated Self-Test**: `106` fixtures (`59` vulnerable + `47` hardened clean; preserves all `96/96` inherited `v1.4` fixtures at `100.00%` P/R with `0` cross-contamination) -> **`TP=59`, `FP=0`, `FN=0`, `TN=47`, `100.00%` Precision & Recall** (`sarif_sha256 = 05385df0ef935678...`, `corpus_benchmark_sha256 = a2160d8c94256530...`)
- **Multi-File Suite 14 Interprocedural Fixtures (`fixtures/interprocedural/`)**:
  - `vulnerable_cross_file_vault` (`3` files, `13` functions, `7` call edges, `5` cross-file edges): **`6/6` (`SG-V14-001..006`) detected**, `sarif_sha256 = 1011e4ab64ddd25d...`
  - `safe_validated_wrapper_vault` (`4` files, `18` functions, `12` call edges, `9` cross-file edges): **`0` findings (`0` false positives)**, `sarif_sha256 = d4b9830db87a1ddd...`
- **Multi-File Suite 15 Anchor IDL + Token-2022 Fixtures (`fixtures/v15_idl_token2022/`)**:
  - `vulnerable_idl_t22_vault` (`2` Rust files + `idl/treasury_v15.json` Anchor `0.30+` IDL, `1` instruction / `2` accounts checked): **`5/5` (`SG-V15-001..005`) detected**, `sarif_sha256 = 1f4e019d81c8c414...`, `lsp_sha256 = de40aebc638acc54...`
  - `safe_idl_t22_vault` (`2` Rust files + `idl/treasury_v15.json`, `1` instruction / `2` accounts checked): **`0` findings (`0` false positives)**, `sarif_sha256 = d4b9830db87a1ddd...`
- **Dogfood Self-Scan (`crates/solguard-attest`)**: **`0` findings** (`1` file, `772` LOC, `15` functions, `11` call edges, `clean_critical_gate_passed = true`, `flags = 0x01`, `rule_count = 67`, `state_sha256 = d47f2d0c1b49000e...`)
- **Machine-Readable Telemetry**: [`benchmarks/real_oss_6repo_benchmark_v15.json`](benchmarks/real_oss_6repo_benchmark_v15.json)
- **Sandbox Methodology**: Zero untrusted code executed (`git clone --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), static scan isolated strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, GID 65534), all temporary clones purged immediately after scan.

---

## 1. Corpus Totals (`6` Production Solana OSS Repositories, `1,049` `.rs` Files, `402,710` LOC, `0` Crashes)

| Metric | Pinned v1.3 (`56` rules) | Pinned v1.4 (`62` rules) | **Live v1.5 (`67` rules)** | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Repositories Scanned** | `6` | `6` | **`6`** | Identical pinned Git commits |
| **Total `.rs` Files** | `1,049` | `1,049` | **`1,049`** | `0` crashes (`100%` clean parse + call graph + IDL) |
| **Total Lines of Code** | `402,710` | `402,710` | **`402,710`** | Exact Rust `str::lines().count()` |
| **Total Raw Scan Wall Time** | `2.84 s` | `3.48 s` | **`3.36 s` (`3,362.71 ms`)** | Strictly `< 4.0 s` (`312.0` files/s, `119,758` LOC/s) |
| **Total `--exclude-tests` Wall Time** | `1.54 s` | `2.20 s` | **`2.20 s` (`2,203.54 ms`)** | Strictly `< 4.0 s`, single-process pure-Rust |
| **Prod Call Graph Indexed** | -- | `4,558` / `5,664` | **`4,558` fns / `5,664` edges** | Includes **`3,154` cross-file call edges** |
| **Live Anchor IDLs Cross-Checked** | -- | -- | **`8` IDLs / `124` ix / `610` accs** | Pure-stdlib O(N) RFC-8259 JSON parser |
| **Raw -> `--exclude-tests` Findings** | `1,100 -> 370` | `1,125 -> 395` | **`1,303 -> 410` (`-68.53%`)** | Exact `+15` new Suite 15 prod candidates (`395 + 15 = 410`) |
| **`sealevel-attacks` `insecure/` Recall** | `11 / 11` | `11 / 11` | **`11 / 11` (`100.0%`)** | Zero regression (+ `2/2` `insecure-still*`) |
| **`sealevel-attacks` `recommended/` FP** | `0 / 11` | `0 / 11` | **`0 / 11` (`0.0%`)** | **Zero false positives preserved** |
| **Marinade Suite 14 & Suite 15 FP** | `0` | `0` | **`0`** | **Zero false positives on Marinade (`28 -> 28`)** |

---

## 2. Per-Repository Breakdown (v1.5 Isolated Read-Only Measurements)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | Prod Call Graph (`fns / edges / x-file`) | Raw -> Prod Findings | Noise Cut | Prod Wall (ms) | New v1.5 Suite 15 Production Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `40 / 0 / 0` | `15` (`11/11`, `0/11` rec FP) | -- | `65.15` | `0` (clean zero-regression on classic Sealevel) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `643 / 712 / 471` | `891 -> 65` | `-92.70%` | `310.90` | `+2` (`SG-V15-003: 2`) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `910 / 1,612 / 541` | `99 -> 40` | `-59.60%` | `400.35` | `0` (clean zero-noise on reference Token-2022 crate) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `1,628 / 1,771 / 1,165` | `147 -> 141` | `-4.08%` | `729.84` | `+4` (`SG-V15-001: 2` across `8` IDLs/`124` ix/`610` accs, `SG-V15-002: 1`, `SG-V15-003: 1`) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `1,146 / 1,464 / 949` | `123 -> 121` | `-1.63%` | `544.29` | `+9` (`SG-V15-003: 2`, `SG-V15-005: 7`) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `191 / 105 / 28` | `28 -> 28` | `0.00%` | `153.01` | `0` (`0` Marinade Suite 14/15 FP preserved) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`4,558 / 5,664 / 3,154`** | **`1,303 -> 410`** | **`-68.53%`** | **`2,203.54`** | **`15` exact Suite 15 candidates (`0 + 2 + 0 + 4 + 9 + 0 = 15`)** |

> **Candid Audit Triage Note**: All static, interprocedural, and Anchor IDL cross-verification findings reported on mature, third-party audited Solana codebases (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (for example, outer instruction macros, SDK-side IDL artifacts targeting auxiliary crates, PDA signer seeds derived at an outer dispatch layer, or intentional reference-program helpers) -- **not claimed zero-day exploits**. This benchmark verifies real-world parser, call-graph & Anchor IDL resilience (`0` crashes across `402,710` LOC, `3,154` cross-file call edges, and `8` production IDL JSONs), sub-4-second full-corpus throughput (`2.20 s` prod / `3.36 s` raw), `0` Marinade Suite 14/15 FP, `0/11` `sealevel-attacks/recommended/` false positives, and deterministic GitHub Code Scanning OASIS SARIF v2.1.0 + LSP 3.17 JSON + `140`-byte `SGATTEST` generation.

---

## 3. Verified `140`-Byte `SGATTEST` Receipt Vectors (`rule_count=67`, Bit-Exact in Rust & `@solguard/verify` WebCrypto)

| Target | `critical` / `high` | `flags` | `sarif_sha256` (Prefix) | `lsp_sha256` (Prefix) | `state_sha256` (Prefix) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `crates/solguard-attest` (Dogfood Clean) | `0 / 0` | `0x01` (`PASS`) | `d4b9830db87a1ddd...` | `bdb2cf76cd6a180c...` | `d47f2d0c1b49000e...` |
| `coral-xyz/sealevel-attacks @24555d04` | `11 / 4` | `0x00` | `d04f986245ebb399...` | `821bd4cca05d080c...` | `94424fb7694ad8b0...` |
| `orca-so/whirlpools @044d0828` | `38 / 27` | `0x00` | `41a0f7ac76d62cf8...` | `6212988adfe1dc41...` | `216393d776602908...` |
| `solana-program/token-2022 @23050008` | `19 / 21` | `0x00` | `e7c9232714e998e4...` | `014904ec9a3f383b...` | `02dce3de7d021fbd...` |
| `drift-labs/protocol-v2 @13e8e9b8` | `71 / 70` | `0x00` | `cf0f367248eb9025...` | `f2e12def5d16b0b1...` | `b1c3c8bdf41314ed...` |
| `kamino-finance/klend @412225a7` | `81 / 40` | `0x00` | `af0f86f18b15f283...` | `68fc0e8b70c7c2be...` | `103aad7380a59794...` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `19 / 9` | `0x00` | `1967264839192d0b...` | `ee7298a2475b5a92...` | `2908ba6312dd0713...` |

*(Additionally, `benchmarks/real_oss_6repo_benchmark_v15.json` preserves all `5/5` historical v1.2 `rule_count=48`, `7/7` historical v1.3 `rule_count=56`, and `7/7` historical v1.4 `rule_count=62` reference vectors for **`26/26`** total cryptographic regression parity in `@solguard/verify`.)*

## 4. Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey prepared: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`
- No fabricated Devnet TX hashes or mainnet deployment claims are made anywhere in this repository.
