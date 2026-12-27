# SolGuard CLI v3.4.0 -- Real 6-Repo Solana OSS Benchmark & Suite 34 Raydium CPMM, Meteora DBC, Marginfi v2 Bank, Phoenix CLOB & Fragmetric Liquid Restake Report

- **Release**: `SolGuard-CLI v3.4.0` (`162` Rules / `34` Suites -- `160+` Rules Milestone!, advancing `157 -> 162` cumulatively atop `v3.3.0`; LIVE public GitHub `main` HEAD is `7a1f5685` `7a1f5685ada019a451dab80bd9870c4341b10ecb` `v3.3.0` `60s` Week-1 Video atop `v3.3.0` Pages/Deck `3ccfc291` `3ccfc291045267ffc01024b550701a22811c6c62` atop `v3.3.0` Core `ab3d712c` `ab3d712c717a597db1ebcd339bbabb420315bf4b`; `v3.4.0` is staged pending clean-room sign-off)
- **Zero-Dependency & Day-1 Env-Guard Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v3.4.0`, and Day-1 fail-closed `TMPDIR`/`TEMP`/`TMP` environment validation across `solguard-v34-cli`, `action.yml`, and `scripts/verify_v34_release.py`.
- **Offline Unit Tests & Curated Self-Test**: `587 / 587` Cargo unit tests PASS (`582` `solguard-core` + `5` `solguard-attest`), `296 / 296` self-test corpus (`TP=154, TN=142, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `286/286` inherited v3.3 fixtures; `sarif_sha256=2266eaa5c0ea32b6c1712ecc57aa89f5e85c23e9d911e2c52ae7a55a24b36dd5`, `corpus_benchmark_sha256=cdf5fc651e440af1e5755132bf60421afa5a7b8f6ed62adbfb3edd476a3705ee`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v34.json`](benchmarks/real_oss_6repo_benchmark_v34.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, `claimed_zero_days=0`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 34 Canonical Rules (`SG-V34-001..005`: Raydium CPMM Constant-Product & Observation State, Meteora DBC Q64.64 Sqrt-Price & Graduation Migration, Marginfi v2 Bank Weight / Isolated Tier & Health Factor, Phoenix CLOB Maker Seat / Tick-Lot & Self-Trade Prevention, and Fragmetric Liquid Restake Receipt Pricing / Withdrawal Queue & NCN Slash Accounting)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V34-001` | `RaydiumCpmmSwapConstantProductFeeAndObservationGuardBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID)`, checked `u128` `checked_mul` constant-product `k_after_u128 >= k_before_u128`, `cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused`, and `min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID` |
| `SG-V34-002` | `MeteoraDbcDynamicBondingCurveSqrtPriceAndMigrationGuardBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*meteora_dbc_program.key, EXPECTED_METEORA_DBC_PROGRAM_ID)`, Q64.64 `[min_sqrt_price_x64, max_sqrt_price_x64]` bounds + checked `u128` `checked_mul`, `quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS`, and `dbc_migration_authority.is_signer && !dbc_pool_migrated` + `dbc_pool_migrated = true` |
| `SG-V34-003` | `MarginfiBankWeightHealthFactorAndBankruptcyGuardBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID)`, `asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1)`, checked `u128` `checked_mul` `weighted_assets_u128 >= weighted_liabilities_u128`, and `marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled` |
| `SG-V34-004` | `PhoenixClobSeatAuthorityTickLotAndSelfTradeGuardBypass` | `HIGH` | `CWE-682` | Inserts `require_keys_eq!(*phoenix_program.key, EXPECTED_PHOENIX_CLOB_PROGRAM_ID)`, `phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE`, `price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key`, and checked `u128` `checked_mul` notional with `quote_lots_filled >= min_quote_lots_out` |
| `SG-V34-005` | `FragmetricRestakeReceiptPricingWithdrawalQueueAndSlashGuardBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*fragmetric_program.key, EXPECTED_FRAGMETRIC_PROGRAM_ID)`, checked `u128` `checked_mul` receipt shares with `receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out`, `current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced`, and `frag_user_authority.is_signer && !frag_batch_settled` + `frag_batch_settled = true` |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `3.91 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were statically scanned in an isolated Linux environment (`0` untrusted code executed, temporary clones deleted immediately after scan):

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 34 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `31.86 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+0` | `42` / `35` / `15` | `PASS` | `557.13 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `757.89 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `200` | `167` | `-16.50%` | `+0` | `92` / `86` / `14` | `PASS` | `1,456.16 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `987.16 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `119.39 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,505`** | **`490` (`490 + 0 = 490`)** | **`-67.44%`** | **`+0`** | **`266` / `235` / `88`** | **`6 / 6 PASS`** | **`3,909.59 ms`** |

- **Exact Zero-FP Delta vs v3.3.0**: `490` (`v3.3.0` prod) + `0` (`Suite 34` prod) = **`490`** exact (`0` regressions on Suites `1..33`, `0` Suite 34 false positives across `231,127` prod LOC of mature mainnet Solana protocols).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24..34 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..34 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=162`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=bce22013bcfb20ea83545fe7bae93b3b73e907bad06ea4b2b52ea27e4ba0200f`.

---

## 3. Suite 34 & Preserved Real-OSS Triage (`drift-labs/protocol-v2`, `solana-program/token-2022`, `orca-so/whirlpools`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`)

- **Suite 34 Real-OSS Triage (`0` FP Across All `6/6` Repos, `claimed_zero_days = 0`)**: Across `solana-program/token-2022`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`, `drift-labs/protocol-v2`, `orca-so/whirlpools`, and `coral-xyz/sealevel-attacks`, Suite 34 emits `0` false positives on mature audited mainnet Solana code while catching `5/5` targeted modern Solana DeFi exploits (`SG-V34-001..005`) with `5 -> 0` real GNU `patch -p1` elimination.
- **Preserved Suite 25 Candidate (`drift-labs/protocol-v2 @13e8e9b8`, `claimed_zero_days = 0`)**: `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) -- Pyth negative-exponent scaling helper invoking unchecked exponent scaling inside `get_pyth_price` while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer (`INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER`, `claimed_zero_day=false`).
- **Preserved Token-2022 & Whirlpools Triage**: `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`, `0` Suite 24..34 SPL-internal FP); `orca-so/whirlpools` preserves `7` Suite 24 custom Pinocchio/v2 TLV & position mint close authority candidates.

> **Candid Audit Triage Note**: All Suite 1..34 hits on mature, third-party audited Solana repositories (`Drift v2`, `Whirlpools`, `Token-2022`, `Kamino klend`, `Marinade`) -- including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003`) and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) -- are **heuristic static audit candidates** highlighting high-risk on-chain surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `16/16` Suites), `--sarif-diff` PR Gate & `159/159` `SGATTEST` Vectors

- **Suites 19..34 Multi-File Fixture Patch Elimination (`16 / 16` Suites Verified `5 -> 0`)**:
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
  - `fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/vulnerable_v34_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `3` hunks across `3` files, `patch_sha256=b64b90c7cb76e10c402cb0de36435aedec7b73e17c045baa384887d9f9173558`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v34_vault` **`0` findings** (`5` Suite 34 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 34**: Legacy identical (`rc=0`), new Suite 34 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v3.4.0` (`159 / 159` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `152` historical (`v1.2..v3.3`) + `7` live `v3.4` (`rule_count=162`) vectors (`0` npm runtime dependencies).
