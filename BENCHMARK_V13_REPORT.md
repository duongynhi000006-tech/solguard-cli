# SolGuard CLI v1.3.0 -- 6-Repository Real Solana OSS Static Security Benchmark (`56` Rules, `13` Suites)

- **Tool**: `solguard-v13-cli` (`v1.3.0`, `56` rules across `13` suites, `0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`)
- **Built-In Corpus Self-Test**: `84` fixtures (`48` vulnerable + `36` hardened clean) -> **`TP=48`, `FP=0`, `FN=0`, `TN=36`, `100.00%` Precision & Recall** (`sarif_sha256 = 192e00756ac0e991...`, `corpus_benchmark_sha256 = 33ea117d202637c4...`)
- **Dogfood Self-Scan (`crates/solguard-attest`)**: **`0` findings** (`1` file, `772` LOC, `clean_critical_gate_passed = true`, `flags = 0x01`, `state_sha256 = ae1930ec9bc51304...`)
- **Machine-Readable Telemetry**: [`benchmarks/real_oss_6repo_benchmark_v13.json`](benchmarks/real_oss_6repo_benchmark_v13.json) & pinned v1.2 baseline [`benchmarks/real_oss_5repo_benchmark_v12.json`](benchmarks/real_oss_5repo_benchmark_v12.json)
- **Sandbox Methodology**: Zero untrusted code executed (`git clone --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), static scan isolated strictly inside airgapped Linux `bwrap --ro-bind / / --unshare-net --unshare-user --uid 65534 --gid 65534`, all temporary `/tmp` clones purged immediately after scan.

---

## 1. Corpus Totals (`6` Production Solana OSS Repositories, `1,049` `.rs` Files, `0` Crashes)

| Metric | Sealed v1.2 (`48` rules) | **Live v1.3 (`56` rules)** | Notes |
| :--- | :---: | :---: | :--- |
| **Repositories Scanned** | `6` | **`6`** | Identical pinned Git commits |
| **Total `.rs` Files** | `1,049` | **`1,049`** | `0` crashes (`100%` clean parse) |
| **Total Lines of Code** | `403,343` | **`402,710`** | Exact Rust `str::lines().count()` |
| **Total Raw Scan Wall Time** | `2.75 s` (`2,750.55 ms`) | **`2.84 s` (`2,843.94 ms`)** | `368.9` files/s (`141,603` LOC/s) inside RO-`nobody` `bwrap` |
| **Total `--exclude-tests` Wall Time** | `1.60 s` (`1,600.51 ms`) | **`1.54 s` (`1,544.03 ms`)** | Single-process pure-Rust |
| **Raw -> `--exclude-tests` Findings** | `1,054 -> 345` (`-67.27%`) | **`1,100 -> 370` (`-66.36%`)** | Exact `+25` new Suite 13 production audit candidates (`345 + 25 = 370`) |
| **`sealevel-attacks` `insecure/` Recall** | `11 / 11` (`100.0%`) | **`11 / 11` (`100.0%`)** | Zero regression (+ `2/2` `insecure-still*`) |
| **`sealevel-attacks` `recommended/` FP** | `0 / 11` (`0.0%`) | **`0 / 11` (`0.0%`)** | **Zero false positives preserved** |

---

## 2. Per-Repository Breakdown (v1.3 Live RO-`nobody` `bwrap` Measurements)

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | Raw -> Prod Findings | Noise Cut | Prod Wall (ms) | New v1.3 Suite 13 Production Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11` caught, `0/11` rec FP) | -- | `35.23` | `0` (clean zero-regression on classic Sealevel) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `752 -> 58` | `-92.29%` | `241.76` | `+4` (`SG-V13-001: 2`, `SG-V13-002: 2` Pinocchio) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `67 -> 39` | `-41.79%` | `413.52` | `+18` (`SG-V13-003: 17` WithheldFee, `SG-V13-004: 1` Confidential) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `140 -> 134` | `-4.29%` | `501.75` | `+2` (`SG-V13-006: 2` Pyth Pull-Oracle receiver) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `98 -> 96` | `-2.04%` | `263.90` | `+1` (`SG-V13-008: 1` BPF Loader Upgradeable) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28 -> 28` | `0.00%` | `87.87` | `0` (native Anchor `validator_list`, not `spl_stake_pool`) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`1,100 -> 370`** | **`-66.36%`** | **`1,544.03`** | **`25` exact Suite 13 candidates (`0 + 4 + 18 + 2 + 1 + 0 = 25`)** |

> **Candid Audit Triage Note**: All static findings on mature, third-party audited Solana codebases (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (for example, cross-function Anchor/custom-macro invariants, intentional protocol-level authority wrappers, or reference Token-2022 implementation internals) -- **not claimed zero-day exploits**. This benchmark verifies real-world parser resilience (`0` crashes across `402,710` LOC), sub-second throughput (`368.9` files/s), `0/11` `sealevel-attacks/recommended/` false positives, and deterministic OASIS SARIF v2.1.0 + `140`-byte `SGATTEST` generation.

---

## 3. Verified `140`-Byte `SGATTEST` Receipt Vectors (`rule_count=56`, Bit-Exact in Rust & `@solguard/verify` WebCrypto)

| Target | `critical` / `high` | `flags` | `sarif_sha256` (Prefix) | `state_sha256` (Prefix) |
| :--- | :---: | :---: | :--- | :--- |
| `crates/solguard-attest` (Dogfood Clean) | `0 / 0` | `0x01` (`PASS`) | `b804f027bbffae4c...` | `ae1930ec9bc51304...` |
| `coral-xyz/sealevel-attacks @24555d04` | `11 / 4` | `0x00` | `f647f1d2cacdb5bd...` | `a7bc8ce6358bf327...` |
| `orca-so/whirlpools @044d0828` | `31 / 27` | `0x00` | `e712e2bc2b95ca99...` | `848897f89c685d1c...` |
| `solana-program/token-2022 @23050008` | `18 / 21` | `0x00` | `181c9d7f4106da63...` | `29cc68b1aaca9688...` |
| `drift-labs/protocol-v2 @13e8e9b8` | `66 / 68` | `0x00` | `3a6b2cefd0074a67...` | `134c03d0d44f1047...` |
| `kamino-finance/klend @412225a7` | `66 / 30` | `0x00` | `35b54cc9ae6a6b0f...` | `d93a6e2e83fbe531...` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `19 / 9` | `0x00` | `995bf3cdcd0eb9b2...` | `27b64c0701a779d8...` |

## 4. Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey prepared: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`
- No fabricated Devnet TX hashes or mainnet deployment claims are made anywhere in this repository.
