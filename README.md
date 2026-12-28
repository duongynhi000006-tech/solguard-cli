# SolGuard CLI (`v8.0.0`) -- Landmark `302`-Rule Pure-Rust Solana Security Auditor (`62` Suites, `V80CfgDataflowProvenanceEngine` 6-Bit `0x3f` CFG-Order & `14`-Detector AST/CFG Hazard Engine, `SGATTEST-W2-V80` & `@solguard/verify v8.0.0`)

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-14f195)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-38bdf8)](deck/solguard_v80_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/Y7F8NCtf-t8)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![Week-1 Sprint 60s](https://img.shields.io/badge/Week_1_Sprint-60s_YouTube-fb923c)](https://youtu.be/jffP7NqfvQo)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **LIVE v8.0.0 Core Commit**: `9150770f51570afad70e453f1973f23666bd1199` (`duongynhi000006-tech/solguard-cli` `main`)
- **Live `$0` Strict-CSP Interactive Workbench**: **<https://duongynhi000006-tech.github.io/solguard-cli/>** (in-browser WebCrypto `@solguard/verify v8.0.0` `140`-byte `SGATTEST-W2-V80` verifier, 6-bit `0x3f` provenance explorer, 14 AST/CFG hazard catalog, 6-repo live OSS telemetry)
- **10-Slide Pure-Vector Pitch Deck (PDF, `0` Rasters)**: **[`deck/solguard_v80_colosseum_accelerator_deck.pdf`](deck/solguard_v80_colosseum_accelerator_deck.pdf)**
- **Full v8.0.0 Technical Docs**: [`README_V80_CORE.md`](README_V80_CORE.md) | [`BENCHMARK_V80_REPORT.md`](BENCHMARK_V80_REPORT.md)
- **Colosseum Eternal Hackathon Project**: <https://colosseum.com/arena/projects/solguard-cli> | **Author**: Nguyen Quang Huy | **License**: Apache-2.0

## Verified v8.0.0 Landmark Proof (`LIVE Core 9150770f51`)

| Verification Surface | Measured Result |
| --- | --- |
| Landmark Rule Suite | **`302` Rules / `62` Suites** (`+25` new Real-API Solana rules in Suites `58..62`: `SG-V58-001..SG-V62-005`) |
| 6-Bit CFG+AST Provenance Engine | **`V80CfgDataflowProvenanceEngine` (`0x3f`)**: `V80_PROV_AUTHORITY_PIN`, `V80_PROV_PROTOCOL_INVARIANT`, `V80_PROV_CHECKED_U128_MATH`, `V80_PROV_SIGNER_REPLAY_LOCK`, `V80_PROV_AST_HAZARD_FREE` (`14` detectors: `10` V7.0 AST + `4` V8.0 CFG/dataflow), `V80_PROV_CFG_ORDER_VERIFIED` |
| Offline Cargo Unit Tests | **`890 / 890` PASS** (`20` `solguard-attest` + `870` `solguard-core`, `RUSTFLAGS="-D warnings"`, `0` warnings, `0` external crates, `#![forbid(unsafe_code)]`) |
| Curated Self-Test Corpus (`--self-test`) | **`576 / 576`** (`TP=294`, `TN=282`, `FP=0`, `FN=0`, `100.00%` P/R, `sarif_sha256 = 244296da2d96539622905d4ae7c0245336eb9422e164a2e2da3299ea017d2515`) |
| Live `6`-Repo Real Solana OSS Benchmark | **`231,127` prod LOC (`708` `.rs` files)**: **`490` prod vs `1,580` raw (`-68.99%`)**, **`115` live multi-hop / `115` 6-bit proven / `113` checked-`u128`** paths (`0` Suites `58..62` FP, `0` crashes, `6/6` `patch --dry-run -p1` PASS) |
| Multi-File GNU `patch -p1` & `--sarif-diff` | **`24 / 24`** multi-file suites remediate cleanly to `0` findings (`v80_suites58_62_vault`: `25 -> 0`, `20` safe `0` FP); semantic `--sarif-diff` PR gate **`[0, 1, 0]`** |
| Deterministic Week-2 Bundle (`SGATTEST-W2-V80`) | `artifact_bundle_sha256 = 1966da4393cdaae20fa2140027b2cf163f613e7c8b4e8a4ddc33fedcb88a527c` (`7/7` live `140`-byte records, clean dogfood `crates/solguard-attest` `0` findings `flags=0x01`, **`215 / 215`** vectors verified by `@solguard/verify v8.0.0` `11/11 PASS`, `0` npm runtime deps) |

## Publication Figures (`300 DPI`)

![SolGuard CLI v8.0 302-Rule Expansion & Live Multi-Hop Paths](media/fig1_solguard_v80_302rule_cfg_14hazards_300dpi.png)

![SolGuard CLI v8.0 6-Repo Real Solana OSS Benchmark & Verification Depth](media/fig2_solguard_v80_6repo_oss_week2_215vec_300dpi.png)

## Honest Solana Devnet Scope Disclosure

- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
- Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (offline registry domain ID `48cfb5b467b957633cca15970faea559bc649c446f6fc3391dee31d1644fec80`).
- Live Devnet deployment awaits free Devnet SOL faucet funding; zero Mainnet or Devnet transaction receipts are fabricated. All static findings across third-party Solana OSS repositories are heuristic triage candidates, not claimed zero-days.
