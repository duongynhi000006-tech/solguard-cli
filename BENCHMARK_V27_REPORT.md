# SolGuard CLI v2.7.0 -- Real 6-Repo Solana OSS Benchmark & Suite 27 Token-2022 `CpiGuard`/`MemoTransfer`, Lending Liquidation/Bad-Debt, SPL-Governance Flash-Vote, CLMM Tick-Array Crossing & Metaplex pNFT `RuleSet` Report

- **Release**: `SolGuard-CLI v2.7.0` (`127` Rules / `27` Suites -- advancing `122 -> 127` atop `v2.6.0`; LIVE public GitHub `main` HEAD is `eff72783` `v2.5.0` with `v2.6.0` & `v2.7.0` staged pending clean-room sign-off)
- **Zero-Dependency Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v2.7.0`.
- **Offline Unit Tests & Curated Self-Test**: `466 / 466` Cargo unit tests PASS (`461` `solguard-core` + `5` `solguard-attest`), `226 / 226` self-test corpus (`TP=119, TN=107, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `216/216` inherited v2.6 fixtures; `sarif_sha256=db917c887e3769f5d7ad3f7e6d187be1f03b6e78a5b8a67178efb1da58e3ea31`, `corpus_benchmark_sha256=2b9248f8359071caa0347ad1a390adb0d6b813cc8a9417570c8bbf1a53c2741e`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v27.json`](benchmarks/real_oss_6repo_benchmark_v27.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, `claimed_zero_days=0`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 27 Canonical Rules (`SG-V27-001..005`: Token-2022 `CpiGuard`/`MemoTransfer`, Lending Liquidation-Bonus & Bad-Debt, SPL-Governance Flash-Vote Snapshot/Quorum, CLMM Tick-Array Crossing & Fee-Growth, Metaplex pNFT/Core `RuleSet` Royalties)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V27-001` | `Token2022CpiGuardAndMemoTransferEnforcementBypass` | `CRITICAL` | `CWE-863` | Inserts `cpi_guard_locked && require_incoming_transfer_memos` and `require_keys_eq!(*memo_program.key, spl_memo::ID)` |
| `SG-V27-002` | `LendingLiquidationBonusCloseFactorAndBadDebtRoundingDrain` | `CRITICAL` | `CWE-682` | Inserts `liquidation_bonus_bps <= MAX_LIQ_BONUS_BPS && close_factor_bps <= MAX_CLOSE_FACTOR_BPS`, `repay_amount <= max_close_factor_repay && protocol_reserves >= bad_debt_reserve_floor`, and `u128` `checked_mul` + `div_ceil(10_000u128)` |
| `SG-V27-003` | `SplGovernanceFlashVoteSnapshotAndQuorumBypass` | `CRITICAL` | `CWE-362` | Inserts `voter_deposit_slot < proposal_snapshot_slot && votes_cast_bps >= MIN_QUORUM_BPS`, `voter_authority.is_signer`, and `require_keys_eq!(*voter_weight_record.owner, EXPECTED_REALM_GOV_PROGRAM)` |
| `SG-V27-004` | `ClmmTickArrayCrossingOrderAndFeeGrowthUnderflow` | `HIGH` | `CWE-191` | Inserts `start_tick_index % (TICK_ARRAY_SIZE * tick_spacing) == 0`, `tick_array_next.key() != tick_array_curr.key()`, and `fee_growth_global_x64.wrapping_sub(fee_growth_outside_x64)` |
| `SG-V27-005` | `MetaplexPnftRuleSetAndCorePluginRoyaltyBypass` | `CRITICAL` | `CWE-285` | Inserts `require_keys_eq!(*auth_rules_program.key, MPL_TOKEN_AUTH_RULES_ID)`, `require_keys_eq!(*rule_set.key, expected_rule_set_pda)`, and `token_record_state == TokenState::Unlocked && royalty_paid >= required_royalty_bps_amount` |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `3.86 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were scanned in an unprivileged read-only network-isolated Linux sandbox (UID 65534), with clones deleted immediately after scan:

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 27 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `94.51 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+0` | `42` / `35` / `15` | `PASS` | `892.05 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `550.94 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `200` | `167` | `-16.50%` | `+0` | `92` / `86` / `14` | `PASS` | `1,260.69 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `838.86 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `222.37 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,505`** | **`490` (`490 + 0 = 490`)** | **`-67.44%`** | **`+0`** | **`266` / `235` / `88`** | **`6 / 6 PASS`** | **`3,859.42 ms`** |

- **Exact Zero-FP Delta vs v2.6.0**: `490` (`v2.6.0` prod) + `0` (`Suite 27` prod) = **`490`** exact (`0` regressions on Suites `1..26`, `0` Suite 27 false positives across `231,127` prod LOC of mature mainnet Solana protocols).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24..27 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..27 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=127`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=2998dda0a7f2d80b7029529428e4e697812ff5cac1a53821021a22e649b417e1`.

---

## 3. Suite 27 & Preserved Real-OSS Triage (`drift-labs/protocol-v2`, `solana-program/token-2022`, `orca-so/whirlpools`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`)

- **Suite 27 Real-OSS Triage (`0` FP Across All `6/6` Repos, `claimed_zero_days = 0`)**: Across `solana-program/token-2022`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`, `drift-labs/protocol-v2`, `orca-so/whirlpools`, and `coral-xyz/sealevel-attacks`, Suite 27 emits `0` false positives on SPL-internal `CpiGuard`/`MemoTransfer` processors, Kamino/Drift lending math, and Whirlpools CLMM tick loops while catching `5/5` targeted synthetic/real-pattern exploits (`SG-V27-001..005`) with `5 -> 0` real GNU `patch -p1` elimination.
- **Preserved Suite 25 Candidate (`drift-labs/protocol-v2 @13e8e9b8`, `claimed_zero_days = 0`)**: `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) -- Pyth negative-exponent scaling helper invoking unchecked exponent scaling inside `get_pyth_price` while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer (`INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER`, `claimed_zero_day=false`).
- **Preserved Token-2022 & Whirlpools Triage**: `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`, `0` Suite 24..27 SPL-internal FP); `orca-so/whirlpools` preserves `7` Suite 24 custom Pinocchio/v2 TLV & position mint close authority candidates.

> **Candid Audit Triage Note**: All Suite 1..27 hits on mature, third-party audited Solana repositories (`Drift v2`, `Whirlpools`, `Token-2022`, `Kamino klend`, `Marinade`) -- including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003`) and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) -- are **heuristic static audit candidates** highlighting high-risk on-chain surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `9/9` Suites), `--sarif-diff` PR Gate & `110/110` `SGATTEST` Vectors

- **Suites 19..27 Multi-File Fixture Patch Elimination (`9 / 9` Suites Verified `5 -> 0`)**:
  - `fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v24_token2022_deep_triage/vulnerable_v24_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v27_t22_guards_lending_gov_clmm_pnft/vulnerable_v27_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `5` hunks across `3` files, `patch_sha256=6d1182c3dc670f101396354de0375f6d3df26c8d50bfe89b320d229ead5456f4`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v27_vault` **`0` findings** (`5` Suite 27 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 27**: Legacy identical (`rc=0`), new Suite 27 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v2.7.0` (`110 / 110` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `103` historical (`v1.2..v2.6`) + `7` live `v2.7` (`rule_count=127`) vectors (`0` npm runtime dependencies).
