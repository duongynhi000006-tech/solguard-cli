# SolGuard CLI v3.6.0 -- Real 6-Repo Solana OSS Benchmark & Suite 36 Kamino Multiply, Meteora DAMM v2, Solayer sUSD, Exponent PT/YT & Squads Smart Account Report

- **Release**: `SolGuard-CLI v3.6.0` (`172` Rules / `36` Suites -- Landmark `170+` Rules Milestone! | `623` Offline Rust Tests | `316/316` Self-Test Corpus, advancing `167 -> 172` cumulatively atop `v3.5.0`; LIVE public GitHub `main` HEAD is `c5195c83` `c5195c83b6a9051cb02093cd65071616a0994969` `v3.5.0` Core atop `v3.4.0` Strict-CSP Pages Workbench & 10-Slide Pure-Vector Deck `7d139d86` `7d139d86289d9df984a46dc8bbbd9911d1d23419` atop `v3.4.0` Core `f2c9e3c6` `f2c9e3c6975af954fba65e2286d776d1187ba3d6` atop `v3.3.0` `60s` Week-1 Video `7a1f5685` `7a1f5685ada019a451dab80bd9870c4341b10ecb`; `v3.6.0` is staged pending clean-room sign-off)
- **Zero-Dependency & Day-1 Env-Guard Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v3.6.0`, and Day-1 fail-closed `TMPDIR`/`TEMP`/`TMP` environment validation across `solguard-v36-cli`, `action.yml`, and `scripts/verify_v36_release.py`.
- **Offline Unit Tests & Curated Self-Test**: `623 / 623` Cargo unit tests PASS (`618` `solguard-core` + `5` `solguard-attest`), `316 / 316` self-test corpus (`TP=164, TN=152, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `306/306` inherited v3.5 fixtures; `sarif_sha256=9404d6d682682890e963ad3728f34cb5ac2c6e401792d36786a7bbe7e8f5d991`, `corpus_benchmark_sha256=04d526c580477a6a4997e6984405a63fca20a40b63d930c85ee5c1a6a49b72a3`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v36.json`](benchmarks/real_oss_6repo_benchmark_v36.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, `claimed_zero_days=0`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo videos `https://youtu.be/Y7F8NCtf-t8` (`150s`), `https://youtu.be/-sfSrBUHJcA` (`115s`), & `https://youtu.be/jffP7NqfvQo` (`60s` Week-1 Sprint).

---

## 1. Suite 36 Canonical Rules (`SG-V36-001..005`: Kamino Multiply Flash-Loop LTV / Slippage & Rebalance Guard, Meteora DAMM v2 Dynamic Fee-Scheduler / Sqrt-Price & Position Split, Solayer sUSD T-Bill Yield Rebase / Mint-Redeem & Epoch Cap, Exponent PT/YT Fixed-Yield Maturity Strip & Implied Rate, and Squads Smart Account Policy / Spending Limit & Session Scope)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V36-001` | `KaminoMultiplyFlashLoopLtvSlippageAndRebalanceGuardBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID)`, `multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS`, checked `u128` `checked_mul` debt bound `leveraged_debt_u128 <= max_leveraged_debt_u128`, and `multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused` |
| `SG-V36-002` | `MeteoraDammV2FeeSchedulerSqrtPriceAndPositionSplitBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*meteora_damm_program.key, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID)`, `damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts`, checked `u128` `checked_mul` with `[min_damm_v2_sqrt_x64, max_damm_v2_sqrt_x64]` + `split_numerator_bps <= 10_000`, and `damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked` |
| `SG-V36-003` | `SolayerSusdTbillYieldRebaseMintRedeemAndEpochCapBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*solayer_susd_program.key, EXPECTED_SOLAYER_SUSD_PROGRAM_ID)`, monotonic yield index & epoch cap `susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap`, checked `u128` `checked_mul` reserve solvency `susd_backing_u128 >= susd_liability_u128`, and `susd_holder_authority.is_signer && !susd_epoch_settled` + `susd_epoch_settled = true` |
| `SG-V36-004` | `ExponentPtYtFixedYieldMaturityStripAndImpliedRateBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*exponent_pt_yt_program.key, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID)`, `(current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS`, checked `u128` `checked_mul` conservation `pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out`, and `exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip` |
| `SG-V36-005` | `SquadsSmartAccountPolicySpendingLimitAndSessionScopeBypass` | `HIGH` | `CWE-285` | Inserts `require_keys_eq!(*squads_smart_acct_program.key, EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID)`, `smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen`, checked `u128` `checked_mul`/`checked_add` period ceiling `smart_acct_spent_u128 <= smart_acct_period_cap`, and `current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted` |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `4.03 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were statically scanned in an isolated Linux environment (`0` untrusted code executed, temporary clones deleted immediately after scan):

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 36 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `36.13 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+0` | `42` / `35` / `15` | `PASS` | `852.68 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `834.79 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `200` | `167` | `-16.50%` | `+0` | `92` / `86` / `14` | `PASS` | `1,538.71 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `645.01 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `120.81 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,505`** | **`490` (`490 + 0 = 490`)** | **`-67.44%`** | **`+0`** | **`266` / `235` / `88`** | **`6 / 6 PASS`** | **`4,028.13 ms`** |

- **Exact Zero-FP Delta vs v3.5.0**: `490` (`v3.5.0` prod) + `0` (`Suite 36` prod) = **`490`** exact (`0` regressions on Suites `1..35`, `0` Suite 36 false positives across `231,127` prod LOC of mature mainnet Solana protocols -- including `0` Kamino Multiply FP on `kamino-finance/klend`!).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24..36 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..36 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=172`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=ffbe41cc2a22e566f255b2b98c0f37028443d4c5aea2553ff178b5d7dac1ca47`.

---

## 3. Suite 36 & Preserved Real-OSS Triage (`kamino-finance/klend`, `drift-labs/protocol-v2`, `solana-program/token-2022`, `orca-so/whirlpools`, `marinade-finance/liquid-staking-program`)

- **Suite 36 Real-OSS Triage (`0` FP Across All `6/6` Repos, `claimed_zero_days = 0`)**: Across `kamino-finance/klend`, `solana-program/token-2022`, `marinade-finance/liquid-staking-program`, `drift-labs/protocol-v2`, `orca-so/whirlpools`, and `coral-xyz/sealevel-attacks`, Suite 36 emits `0` false positives on mature audited mainnet Solana code while catching `5/5` targeted 2026 Solana DeFi & smart-account exploits (`SG-V36-001..005`) with `5 -> 0` real GNU `patch -p1` elimination.
- **Preserved Suite 25 Candidate (`drift-labs/protocol-v2 @13e8e9b8`, `claimed_zero_days = 0`)**: `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) -- Pyth negative-exponent scaling helper invoking unchecked exponent scaling inside `get_pyth_price` while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer (`INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER`, `claimed_zero_day=false`).
- **Preserved Token-2022 & Whirlpools Triage**: `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`, `0` Suite 24..36 SPL-internal FP); `orca-so/whirlpools` preserves `7` Suite 24 custom Pinocchio/v2 TLV & position mint close authority candidates.

> **Candid Audit Triage Note**: All Suite 1..36 hits on mature, third-party audited Solana repositories (`Drift v2`, `Whirlpools`, `Token-2022`, `Kamino klend`, `Marinade`) -- including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003`) and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) -- are **heuristic static audit candidates** highlighting high-risk on-chain surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `18 / 18` Suites), `--sarif-diff` PR Gate & `173 / 173` `SGATTEST` Vectors

- **Suites 19..36 Multi-File Fixture Patch Elimination (`18 / 18` Suites Verified `5 -> 0`)**:
  - `fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v24_token2022_deep_triage/vulnerable_v24_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v27_t22_guards_lending_gov_clmm_pnft/vulnerable_v27_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v28_passkey_multisig_airdrop_curve_zk/vulnerable_v28_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v29_vrf_session_dlmm_stake_crank/vulnerable_v29_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v30_restaking_cctp_wsol_acl_futarchy/vulnerable_v30_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v31_ephemeral_paymaster_clob_vesting_auction/vulnerable_v31_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v32_sanctum_mplcore_perp_group_loaderv4/vulnerable_v32_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v33_surge_kvault_dca_dln_emode/vulnerable_v33_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/vulnerable_v34_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/vulnerable_v35_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/vulnerable_v36_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `3` hunks across `3` files, `patch_sha256=bd4fe465a088722528ea2c3f4dd945c653f3047d73c68cb9871aa941587adc43`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v36_vault` **`0` findings** (`5` Suite 36 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 36**: Legacy identical (`rc=0`), new Suite 36 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v3.6.0` (`173 / 173` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `166` historical (`v1.2..v3.5`) + `7` live `v3.6` (`rule_count=172`) vectors (`0` npm runtime dependencies).
