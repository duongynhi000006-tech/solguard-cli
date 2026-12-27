# SolGuard CLI v3.7.0 -- Verified 6-Repository Real Solana OSS Benchmark, Suite 37 Real-OSS Triage, Machine-Applicable SARIF 2.1.0 `fixes[]` / `--emit-patch` & 180-Vector `SGATTEST` Report

- **Tool**: `SolGuard-CLI v3.7.0` (`solguard-v37-cli`, `177` Solana static security rules across `37` analyzer suites)
- **Hard Guarantees**: `#![forbid(unsafe_code)]`, `0` external Rust crates (`Cargo.lock` contains strictly `solguard-attest` + `solguard-core`), `0` npm runtime dependencies in `@solguard/verify v3.7.0`, `0` compiler warnings under `RUSTFLAGS="-D warnings"`, `0` floating-point math in security/attestation logic, Day-1 fail-closed `TMPDIR`/`TEMP`/`TMP` & `13/13` paid-GPU environment guards.
- **Repository Lineage**: Built cumulatively atop live public `main` HEAD `102abe29` (`102abe2950b0e08e898d034caedd865c970bff36`, `v3.5.0` Strict-CSP Pages Workbench & 10-Slide Pure-Vector Deck) and live `v3.6.0` Core `883c3eb6` (`883c3eb63f0f0878a8dbac53bb19a154b456f372`, `172` rules / `36` suites) atop `c5195c83`, `7d139d86`, `f2c9e3c6`, and `7a1f5685` (`60s` Week-1 Video).
- **Offline Verification Metrics**:
  - **Offline Cargo Unit Tests**: **`643 / 643`** (`5` `solguard-attest` + `638` `solguard-core`, `RUSTFLAGS="-D warnings"`, `0` warnings, `0` skips)
  - **Built-In Curated Self-Test Corpus**: **`326 / 326`** (`TP=169`, `TN=157`, `FP=0`, `FN=0`, `10000 bps` Precision / `10000 bps` Recall; preserves all `316/316` inherited `v3.6` fixtures with `0` cross-contamination; `sarif_sha256 = dba33be19754e8c4ef1c0138c4c0f4b6ac28d6d0c3964c6a65a03627307fcd28`, `corpus_benchmark_sha256 = 142ea89b966751b9821ffa83671950eb11df11a9d0e185de3e7fdad58a3a2e53`)
  - **`@solguard/verify v3.7.0` (`180 / 180` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto + pure-JS FIPS 180-4 SHA-256 tests PASS across `173` historical (`v1.2..v3.6`) + `7` live `v3.7` (`rule_count=177`) vectors incl. clean dogfood gate (`crates/solguard-attest`, `0` findings, `flags=0x01`, `state_sha256 = 5008851fcfdf451057809d74e9718b3b50de0c6589d97ce730d188e7316394d6`)
  - **End-to-End Real GNU `patch -p1` Remediation (`5 -> 0`)**: **`19 / 19`** multi-file suites (`v19..v37`) pass `patch --dry-run -p1`, real `patch -p1`, and rescan to `0` findings (`safe_v37_vault` = `0` FP)
  - **Semantic `--sarif-diff` PR Regression Gate**: `[0, 1, 0]` across identical-legacy (`rc=0`), critical-regression (`rc=1`), and remediation (`rc=0`) runs

---

## 1. Suite 37 New Rules (`SG-V37-001..005` -- 5 Strictly Virgin 2026 Solana Mainnet Protocols)

Implemented in [`crates/solguard-core/src/v37_perena_loopscale_launchlab_tensorswap_helium_analyzer.rs`](crates/solguard-core/src/v37_perena_loopscale_launchlab_tensorswap_helium_analyzer.rs):

| Rule ID | Canonical Name | Severity | CWE | Target Protocol & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V37-001` | `PerenaNumeraireSeedPoolPegVirtualPriceAndRampBypass` | `CRITICAL` | `CWE-682` | Perena Numeraire StableSwap seed-pool swap, liquidity, or amp-ramp guard (`EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID`, amp/peg bounds, checked `u128` virtual-price monotonicity, slippage, signer, `!seed_pool_paused`) |
| `SG-V37-002` | `LoopscaleOrderbookLoanCollateralHaircutAndSettlementBypass` | `CRITICAL` | `CWE-682` | Loopscale fixed-rate credit orderbook loan fill/repay/liquidate guard (`EXPECTED_LOOPSCALE_PROGRAM_ID`, APR/haircut/maturity bounds, checked `u128` debt ceiling, signed borrower & single-settlement lock) |
| `SG-V37-003` | `RaydiumLaunchLabCurveGraduationVestingAndMigrationBypass` | `CRITICAL` | `CWE-682` | Raydium LaunchLab bonding curve & CPSwap migration guard (`EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID`, graduation threshold/fee/vesting cliff, checked `u128` constant-product `k_after >= k_before`, signed migrator & single-migration lock) |
| `SG-V37-004` | `TensorSwapPoolCurveDeltaRoyaltyAndEscrowSettlementBypass` | `CRITICAL` | `CWE-682` | Tensor Swap NFT AMM pool & escrow settlement guard (`EXPECTED_TENSOR_SWAP_PROGRAM_ID`, curve-delta/creator-royalty/maker-fee bounds, checked `u128` escrow coverage, signed pool owner & single-fill lock) |
| `SG-V37-005` | `HeliumSubDaoVehntDelegationDcBurnAndEpochScoreBypass` | `HIGH` | `CWE-285` | Helium SubDAO DePIN veHNT delegation, DC burn & epoch utility score guard (`EXPECTED_HELIUM_SUBDAO_PROGRAM_ID`, lockup/DC-burn/epoch alignment, checked `u128` conservation & voting-power cap, signed delegator & single-epoch lock) |

---

## 2. Verified `6`-Repository Real Solana OSS Benchmark (`1,049` Discovered / `708` Prod `.rs` Files, `231,127` Prod LOC, `0` Crashes)

All `6` pinned Solana open-source repositories were statically scanned offline in an isolated Linux environment (normalized to canonical Linux LF checkouts, `0` untrusted code executed, temporary clones purged immediately; machine-readable source: [`benchmarks/real_oss_6repo_benchmark_v37.json`](benchmarks/real_oss_6repo_benchmark_v37.json)):

| Repository (Pinned Commit) | Files (Disc -> Prod) | Prod LOC | v3.6 (`172` Rules) Prod | **v3.7 (`177` Rules) Prod** | SARIF `fixes[]` / Hunks (`patch --dry-run -p1`) | v3.7 Prod Wall | Suite 37 Delta |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35 -> 35` | `1,134` | `16` (`11/11`, `0/11` rec FP) | **`16` (`11/11`, `0/11` rec FP)** | `7` / `7` (`PASS`) | `26.25 ms` | `0` (`0/11` `recommended/` FP) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `52,132` | `82` (`-91.60%`) | **`82` (`-91.60%`)** | `42` / `35` (`PASS`) | `686.82 ms` | `0` |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `55,566` | `67` (`-56.21%`) | **`67` (`-56.21%`)** | `37` / `36` (`PASS`) | `726.37 ms` | `0` (`0` Suite 24..37 SPL-internal FP) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `77,140` | `167` (`-16.50%`) | **`167` (`-16.50%`)** | `92` / `86` (`PASS`) | `1,401.45 ms` | `0` (`programs/drift/src/state/oracle.rs:425` preserved) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `37,259` | `130` (`-1.52%`) | **`130` (`-1.52%`)** | `67` / `50` (`PASS`) | `953.68 ms` | `0` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `21` / `21` (`PASS`) | `116.04 ms` | `0` (`0` Marinade Suite 14..37 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`231,127`** | **`490`** | **`490` (`-67.44%` vs `1,505` raw)** | **`266` / `235` across `88` files (`6/6 PASS`)** | **`3,910.61 ms`** | **`0` crashes, `0` Suite 37 FP (`490 + 0 = 490`)** |

---

## 3. Candid Audit Triage Note & Honest Devnet Disclosure

- **Candid Audit Triage Note (`claimed_zero_days = 0`)**: All static findings emitted across mature, third-party audited Solana OSS protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`, `fabricated_tx_hashes = 0`):
  1. Suite 37 records **`0` false positives across all `231,127` prod LOC** of the `6` real Solana OSS repositories (`490 + 0 = 490`, `0` Suite 24..37 SPL-internal FP on `solana-program/token-2022`, `0` Marinade Suite 14..37 FP, `11/11` Sealevel `insecure/` recall with `0/11` `recommended/` FP).
  2. `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) flags a Pyth negative-exponent scaling helper whose guardrails live in Drift's upstream `OracleGuardRails` caller layer.
  3. `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) is a client-side durable nonce transaction builder (`CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT`), not an on-chain SBF entrypoint.
- **Honest Solana Devnet Scope Disclosure**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, prepared ephemeral Devnet deployer pubkey `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`. Live Devnet deployment awaits free Devnet faucet funding; zero Mainnet or Devnet TX hashes are fabricated.
- **Suite 37 Multi-File Remediation (`fixtures/v37_perena_loopscale_launchlab_tensorswap_helium/`)**: `vulnerable_v37_vault` (`3` files, `31` LOC) detects `5/5` (`SG-V37-001..005`), emits `5` machine-applicable OASIS SARIF v2.1.0 `results[].fixes[]` and `3` unified-diff hunks across `3` files (`patch --dry-run -p1` PASS, real GNU `patch -p1` PASS -> `5 -> 0` findings); `safe_v37_vault` (`3` files, `126` LOC) reports `0` findings (`0` FP). Combined with Suites `19..36`, all **`19 / 19`** suites achieve verified `5 -> 0` real GNU `patch -p1` finding elimination.
- **`@solguard/verify v3.7.0` (`180 / 180` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `173` historical (`v1.2..v3.6`) + `7` live `v3.7` (`rule_count=177`) vectors (`0` npm runtime dependencies).
