# SolGuard CLI (`v9.0.0`) -- `327`-Rule Pure-Rust Solana Security Auditor (`67` Suites, `V90SbfInvariantEngine` 7-Bit `0x7f` CEI & Account-Lifecycle Provenance + `18` Structural Detectors, `SGATTEST-W2-V90` & `@solguard/verify v9.0.0`)

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-14f195)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-38bdf8)](deck/solguard_v90_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/Y7F8NCtf-t8)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![Week-1 Sprint 60s](https://img.shields.io/badge/Week_1_Sprint-60s_YouTube-fb923c)](https://youtu.be/jffP7NqfvQo)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **LIVE v9.0.0 Core Commit**: `7b7e1b1323aec4b57e09a31b8e51e6108dadba60` (`duongynhi000006-tech/solguard-cli` `main`)
- **Live `$0` Strict-CSP Interactive Workbench**: **<https://duongynhi000006-tech.github.io/solguard-cli/>** (in-browser WebCrypto `@solguard/verify v9.0.0` `140`-byte `SGATTEST-W2-V90` verifier, 7-bit `0x7f` provenance explorer, 18 AST/CFG/CEI/Lifecycle hazard catalog, 6-repo live OSS telemetry)
- **10-Slide Pure-Vector Pitch Deck (PDF, `0` Rasters)**: **[`deck/solguard_v90_colosseum_accelerator_deck.pdf`](deck/solguard_v90_colosseum_accelerator_deck.pdf)**
- **Full v9.0.0 Technical Docs**: [`README_V90_CORE.md`](README_V90_CORE.md) | [`BENCHMARK_V90_REPORT.md`](BENCHMARK_V90_REPORT.md)
- **Colosseum Eternal Hackathon Project**: <https://colosseum.com/arena/projects/solguard-cli> | **Author**: Nguyen Quang Huy | **License**: Apache-2.0

## Verified v9.0.0 Mega-Milestone Proof (`LIVE Core 7b7e1b1323`)

| Verification Surface | Measured Result |
| --- | --- |
| Cumulative Rule Suite | **`327` Rules / `67` Suites** (`+25` new Real-API Solana rules in Suites `63..67`: `SG-V63-001..SG-V67-005`) |
| 7-Bit SBF CEI & Lifecycle Engine | **`V90SbfInvariantEngine` (`0x7f`)**: `V90_PROV_AUTHORITY_PIN`, `V90_PROV_PROTOCOL_INVARIANT`, `V90_PROV_CHECKED_U128_MATH`, `V90_PROV_SIGNER_REPLAY_LOCK`, `V90_PROV_AST_HAZARD_FREE` (`18` detectors: `10` AST + `4` CFG + `4` CEI/Lifecycle), `V90_PROV_CFG_ORDER_VERIFIED`, `V90_PROV_CEI_AND_LIFECYCLE_VERIFIED` |
| Offline Cargo Unit Tests | **`926 / 926` PASS** (`25` `solguard-attest` + `901` `solguard-core`, `RUSTFLAGS="-D warnings"`, `0` warnings, `0` external crates, `#![forbid(unsafe_code)]`) |
| Curated Self-Test Corpus (`--self-test`) | **`626 / 626`** (`TP=319`, `TN=307`, `FP=0`, `FN=0`, `100.00%` P/R, `sarif_sha256 = 34d433f45d33653c44797ab9f42bbd6549bdb68e31310be869b41e4e463fb7fe`) |
| Live `6`-Repo Real Solana OSS Benchmark | **`231,127` prod LOC (`708` `.rs` files)**: **`490` prod vs `1,581` raw (`-69.01%`)**, **`58` live V90 7-bit paths (`58` checked-`u128`)** alongside preserved V80 (`115`), V70 (`193`), V60 (`303`) (`0` Suites `63..67` FP, `0` crashes, `6/6` `patch --dry-run -p1` PASS) |
| Multi-File GNU `patch -p1` & `--sarif-diff` | **`25 / 25`** multi-file suites remediate cleanly to `0` findings (`v90_suites63_67_vault`: `25 -> 0`, `20` safe `0` FP); semantic `--sarif-diff` PR gate **`[0, 1, 0]`** |
| Deterministic Week-2 Bundle (`SGATTEST-W2-V90`) | `artifact_bundle_sha256 = 81f16e277ffb21560ae84f4ce0f5c958c74e7bc8b67932444962c5dde943220c` (`7/7` live `140`-byte records, clean dogfood `crates/solguard-attest` `0` findings `flags=0x01`, **`222 / 222`** vectors verified by `@solguard/verify v9.0.0` `13/13 PASS`, `0` npm runtime deps) |

## Publication Figures (`300 DPI`)

![SolGuard CLI v9.0 327-Rule Expansion & 4-Layer Live Multi-Hop Paths](media/fig1_solguard_v90_327rule_sbf_18hazards_300dpi.png)

![SolGuard CLI v9.0 6-Repo Real Solana OSS Benchmark & Verification Depth](media/fig2_solguard_v90_6repo_oss_week2_222vec_300dpi.png)

## Honest Solana Devnet Scope Disclosure

- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
- Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (offline registry domain ID `48cfb5b467b957633cca15970faea559bc649c446f6fc3391dee31d1644fec80`).
- Live Devnet deployment awaits free Devnet SOL faucet funding; zero Mainnet or Devnet transaction receipts are fabricated. All static findings across third-party Solana OSS repositories are heuristic triage candidates, not claimed zero-days.
