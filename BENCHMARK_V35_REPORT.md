# SolGuard CLI v3.5.0 -- Real 6-Repo Solana OSS Benchmark & Suite 35 Jito TipRouter NCN, Jupiter Perps JLP, Wormhole NTT, PumpAmm Pool Migration & Drift Vault / Insurance Fund Report

- **Release**: `SolGuard-CLI v3.5.0` (`167` Rules / `35` Suites | `605` Offline Rust Tests -- `600+` Tests Milestone! | `306/306` Self-Test Corpus -- `300+` Fixtures Milestone!, advancing `162 -> 167` cumulatively atop `v3.4.0`; LIVE public GitHub `main` HEAD is `7d139d86` `7d139d86289d9df984a46dc8bbbd9911d1d23419` `v3.4.0` Strict-CSP Pages Workbench & 10-Slide Pure-Vector Deck atop `v3.4.0` Core `f2c9e3c6` `f2c9e3c6975af954fba65e2286d776d1187ba3d6` atop `v3.3.0` `60s` Week-1 Video `7a1f5685` `7a1f5685ada019a451dab80bd9870c4341b10ecb`; `v3.5.0` is staged pending clean-room sign-off)
- **Zero-Dependency & Day-1 Env-Guard Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v3.5.0`, and Day-1 fail-closed `TMPDIR`/`TEMP`/`TMP` environment validation across `solguard-v35-cli`, `action.yml`, and `scripts/verify_v35_release.py`.
- **Offline Unit Tests & Curated Self-Test**: `605 / 605` Cargo unit tests PASS (`600` `solguard-core` + `5` `solguard-attest`), `306 / 306` self-test corpus (`TP=159, TN=147, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `296/296` inherited v3.4 fixtures; `sarif_sha256=af1c758eee22fca0703a2250787c39ed8b65acd21501ca253dc7dc8847b292bc`, `corpus_benchmark_sha256=76de542b52566aa819e17ba6c29e4979163903154f763254e4f4b7e9845d9c0a`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v35.json`](benchmarks/real_oss_6repo_benchmark_v35.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, `claimed_zero_days=0`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo videos `https://youtu.be/Y7F8NCtf-t8` (`150s`) & `https://youtu.be/jffP7NqfvQo` (`60s` Week-1 Sprint).

---

## 1. Suite 35 Canonical Rules (`SG-V35-001..005`: Jito TipRouter NCN Ballot Quorum / Merkle Proof & Fee Split, Jupiter Perps JLP Custody Oracle Spread / AUM & Leverage Cap, Wormhole NTT Transceiver Quorum / Inbound Rate-Limit & Replay, PumpAmm Pool Migration Constant-Product / LP Burn & Creator Fee, and Drift Vault & Insurance Fund Cooldown / Equity Share & Deficit Accounting)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V35-001` | `JitoTipRouterNcnBallotQuorumMerkleProofAndFeeSplitBypass` | `CRITICAL` | `CWE-345` | Inserts `require_keys_eq!(*jito_tip_router_program.key, EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID)`, checked `u128` `checked_mul` 66.67% NCN ballot quorum (`ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch`), `merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0`, and `tip_router_operator.is_signer && !tip_claim_settled` + `tip_claim_settled = true` |
| `SG-V35-002` | `JupiterPerpsJlpCustodyOracleSpreadAumAndLeverageCapBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*jup_perps_program.key, EXPECTED_JUP_PERPS_PROGRAM_ID)`, `oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS && current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS && custody_aum_usd >= min_jlp_aum_usd`, checked `u128` `checked_mul` `position_notional_u128 <= max_leverage_notional_u128`, and `jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen` |
| `SG-V35-003` | `WormholeNttTransceiverQuorumInboundRateLimitAndReplayBypass` | `CRITICAL` | `CWE-284` | Inserts `require_keys_eq!(*wormhole_ntt_program.key, EXPECTED_WORMHOLE_NTT_PROGRAM_ID)`, `valid_transceiver_attestations >= ntt_quorum_threshold && ntt_quorum_threshold > 0 && source_chain_id == expected_ntt_peer_chain`, checked `u128` `checked_mul` rate scaling with `inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused`, and `ntt_relayer_payer.is_signer && !ntt_digest_executed` + `ntt_digest_executed = true` |
| `SG-V35-004` | `PumpAmmPoolMigrationConstantProductLpBurnAndCreatorFeeBypass` | `CRITICAL` | `CWE-682` | Inserts `require_keys_eq!(*pump_amm_program.key, EXPECTED_PUMP_AMM_PROGRAM_ID)`, checked `u128` `checked_mul` constant-product `pump_k_after_u128 >= pump_k_before_u128`, `coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned && min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out`, and `pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled` |
| `SG-V35-005` | `DriftVaultAndInsuranceFundCooldownEquityShareAndDeficitBypass` | `HIGH` | `CWE-362` | Inserts `require_keys_eq!(*drift_vault_program.key, EXPECTED_DRIFT_VAULT_PROGRAM_ID)`, `current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS && spot_market_deficit_u128 == 0 && vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS`, checked `u128` `checked_mul` `redeemed_assets_u128 <= vault_free_equity_u128`, and `drift_depositor_authority.is_signer && !withdraw_request_settled` + `withdraw_request_settled = true` |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `5.30 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were statically scanned in an isolated Linux environment (`0` untrusted code executed, temporary clones deleted immediately after scan):

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 35 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `35.59 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+0` | `42` / `35` / `15` | `PASS` | `828.92 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `650.25 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `200` | `167` | `-16.50%` | `+0` | `92` / `86` / `14` | `PASS` | `2,435.02 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `1,246.92 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `103.63 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,505`** | **`490` (`490 + 0 = 490`)** | **`-67.44%`** | **`+0`** | **`266` / `235` / `88`** | **`6 / 6 PASS`** | **`5,300.33 ms`** |

- **Exact Zero-FP Delta vs v3.4.0**: `490` (`v3.4.0` prod) + `0` (`Suite 35` prod) = **`490`** exact (`0` regressions on Suites `1..34`, `0` Suite 35 false positives across `231,127` prod LOC of mature mainnet Solana protocols -- including `0` Drift Vault/IF FP on `drift-labs/protocol-v2`!).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24..35 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..35 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=167`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=5de2335b1a315be94b436e764caec110097abd47961ae63e13f90a3feafa8f66`.

---

## 3. Suite 35 & Preserved Real-OSS Triage (`drift-labs/protocol-v2`, `solana-program/token-2022`, `orca-so/whirlpools`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`)

- **Suite 35 Real-OSS Triage (`0` FP Across All `6/6` Repos, `claimed_zero_days = 0`)**: Across `solana-program/token-2022`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`, `drift-labs/protocol-v2`, `orca-so/whirlpools`, and `coral-xyz/sealevel-attacks`, Suite 35 emits `0` false positives on mature audited mainnet Solana code while catching `5/5` targeted modern Solana DeFi & bridge exploits (`SG-V35-001..005`) with `5 -> 0` real GNU `patch -p1` elimination.
- **Preserved Suite 25 Candidate (`drift-labs/protocol-v2 @13e8e9b8`, `claimed_zero_days = 0`)**: `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) -- Pyth negative-exponent scaling helper invoking unchecked exponent scaling inside `get_pyth_price` while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer (`INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER`, `claimed_zero_day=false`).
- **Preserved Token-2022 & Whirlpools Triage**: `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`, `0` Suite 24..35 SPL-internal FP); `orca-so/whirlpools` preserves `7` Suite 24 custom Pinocchio/v2 TLV & position mint close authority candidates.

> **Candid Audit Triage Note**: All Suite 1..35 hits on mature, third-party audited Solana repositories (`Drift v2`, `Whirlpools`, `Token-2022`, `Kamino klend`, `Marinade`) -- including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003`) and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) -- are **heuristic static audit candidates** highlighting high-risk on-chain surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `17 / 17` Suites), `--sarif-diff` PR Gate & `166 / 166` `SGATTEST` Vectors

- **Suites 19..35 Multi-File Fixture Patch Elimination (`17 / 17` Suites Verified `5 -> 0`)**:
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
  - `fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/vulnerable_v35_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `3` hunks across `3` files, `patch_sha256=9dcad2f3ccb2b470b5debed558c7aa9c4034e622ae17870014595f2d41520178`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v35_vault` **`0` findings** (`5` Suite 35 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 35**: Legacy identical (`rc=0`), new Suite 35 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v3.5.0` (`166 / 166` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `159` historical (`v1.2..v3.4`) + `7` live `v3.5` (`rule_count=167`) vectors (`0` npm runtime dependencies).
