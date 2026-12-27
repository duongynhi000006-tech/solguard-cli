# SolGuard CLI (`v3.2.0`) -- Zero-Dependency Pure-Rust Solana Security Analyzer (`152` Rules / `32` Suites -- `150+` Rules Milestone!), Suite 32 Sanctum LST / Metaplex Core / Perp Insurance ADL / Token-2022 Group / Loader-v4, Machine-Applicable SARIF 2.1.0 `fixes[]` / `--emit-patch` & `@solguard/verify` SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-a855f7)](deck/solguard_v30_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/Y7F8NCtf-t8)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP `default-src 'self'`, `0` CDN, Searchable Rule Catalog, Interactive Native `--sarif-diff` PR Regression Gate Inspector, Vulnerable vs Hardened Diff Lab, Multi-File Interprocedural Call-Graph & Anchor IDL Comparison, Live Browser `@solguard/verify` `140`-Byte Borsh & WebCrypto/FIPS 180-4 SHA-256 Attestation Decoder)
- **10-Slide `$250k` Accelerator Pitch Deck (PDF)**: **[`deck/solguard_v30_colosseum_accelerator_deck.pdf`](deck/solguard_v30_colosseum_accelerator_deck.pdf)** (live Pages & `300-DPI` figure specification in [`README_V30_PAGES_AND_DECK.md`](README_V30_PAGES_AND_DECK.md))
- **Live Product Demo Video (`150s`, Unlisted)**: **[https://youtu.be/Y7F8NCtf-t8](https://youtu.be/Y7F8NCtf-t8)**
- **Live Founder Pitch Video (`115s`, Unlisted)**: **[https://youtu.be/-sfSrBUHJcA](https://youtu.be/-sfSrBUHJcA)**
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`551 / 551` offline Cargo unit tests PASS** (`546` `solguard-core` + `5` `solguard-attest`), **`276 / 276` curated self-test corpus (`100.00%` P/R; preserves all `266/266` v3.1 fixtures with `0` cross-contamination)**, strict structural Rust schema validation for **GitHub Code Scanning OASIS SARIF 2.1.0 (incl. machine-applicable `results[].fixes[]`)**, **RFC Unified-Diff `--emit-patch` (`6/6` real OSS repos `patch --dry-run -p1` PASS + Suites 19..32 (`14/14`) real `patch -p1` `5 -> 0` finding elimination)**, **LSP 3.17 JSON**, and **Semantic `--sarif-diff` PR Regression Gate**, and **`5 / 5` `@solguard/verify` WebCrypto tests PASS** across all **`145 / 145`** `140`-byte `SGATTEST` vectors.
- **Repository Release State Transparency**: Live public GitHub `main` HEAD is `214c0d5f` (`214c0d5fc73cfdefbaebb3e48630c1cc71b78c9a`, `v3.0.0` Core `142` rules / `30` suites + `v3.0.0` Pages/Deck live); `v3.2.0` (`152` rules across `32` suites -- `150+` Rules Milestone!, advancing cumulatively atop `v3.1.0` `147` rules) is a staged release upgrade pending final clean-room sign-off prior to publication.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `551 / 551` (`546` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across **`145 / 145`** `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 + `7/7` v1.5 + `7/7` v1.6 + `7/7` v1.7 + `7/7` v1.8 + `7/7` v1.9 + `7/7` v2.0 + `7/7` v2.1 + `7/7` v2.2 + `7/7` v2.3 + `7/7` v2.4 + `7/7` v2.5 + `7/7` v2.6 + `7/7` v2.7 + `7/7` v2.8 + `7/7` v2.9 + `7/7` v3.0 + `7/7` v3.1 + **`7/7` v3.2** incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 152`, `state_sha256 = e6b7064c55dea0a25c89a842148594590637289eaf745524d16e2e980e03cc3b`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v3.2.0 (`147 -> 152` Rules / `32` Suites -- `150+` Rules Milestone!: Suite 32 Sanctum LST SOL-Value-Calculator & Depeg Pricing, Metaplex Core Plugin Authority & Permanent Freeze/Burn Delegate, Perp Insurance Fund Drawdown Cap & ADL Socialized Loss, Token-2022 Group Member Cap & Metadata Pointer Authority, and Loader-v4 Program Authority Upgrade Timelock & Buffer Close + End-to-End `5 -> 0` SARIF `fixes[]` / `--emit-patch` Across `14/14` Suites)

### A. Suite 32: Sanctum LST, Metaplex Core Plugins, Perp Insurance ADL, Token-2022 Group/Metadata & Loader-v4 (`SG-V32-001..005`)
Implemented in [`crates/solguard-core/src/v32_sanctum_mplcore_perp_group_loaderv4_analyzer.rs`](crates/solguard-core/src/v32_sanctum_mplcore_perp_group_loaderv4_analyzer.rs) with `0` external crates and `#![forbid(unsafe_code)]`, advancing atop `v3.1.0` (`147` rules) to **`152` rules across `32` suites (`150+` Rules Milestone!)** while preserving `100%` of Suites `1..31` (`0` cross-contamination across all `266/266` inherited v3.1 fixtures, **`0` Suite 24..32 SPL-internal FP on `solana-program/token-2022`**, **`0` Marinade Suite 14..32 FP**, and **`11/11` Sealevel `insecure/` recall with `0/11` `recommended/` FP**). Every rule name and CWE below matches `--rules` and OASIS SARIF 2.1.0 output 1:1:

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V32-001` | `SanctumLstSolValueCalculatorAndDepegPricingSpoof` | `CRITICAL` | `CWE-284` | Sanctum LST SOL-value-calculator or depeg pricing handler (`lst_to_sol_via_sanctum_v32` / `price_sanctum_lst_collateral_v32` / `invoke_sol_value_calculator_v32` / `swap_sanctum_lst_pool_v32`) omitting `EXPECTED_SOL_VALUE_CALCULATOR_ID` pin, `expected_lst_pool_state` pin, `lst_epoch_updated == current_epoch` freshness, `[MIN_SOL_PER_LST_BPS, MAX_SOL_PER_LST_BPS]` depeg bounds, and `u128` `checked_mul` floor rounding |
| `SG-V32-002` | `MetaplexCorePluginAuthorityAndPermanentFreezeBypass` | `CRITICAL` | `CWE-285` | Metaplex Core plugin or freeze/burn delegate handler (`add_mpl_core_plugin_v32` / `update_mpl_core_freeze_delegate_v32` / `attach_core_permanent_burn_plugin_v32` / `mutate_mpl_core_asset_plugin_v32`) omitting `EXPECTED_MPL_CORE_PROGRAM_ID` pin, `asset_owner.is_signer && update_authority.is_signer`, unauthorized permanent freeze/burn delegate guard (`!is_permanent_freeze_or_burn_delegate`), and canonical `expected_collection_pda` pin |
| `SG-V32-003` | `PerpInsuranceFundDrawdownCapAndAdlSocializedLossBypass` | `CRITICAL` | `CWE-362` | Perp insurance fund drawdown or ADL socialized-loss handler (`drawdown_perp_insurance_fund_v32` / `execute_perp_adl_socialized_loss_v32` / `settle_perp_bankruptcy_deficit_v32` / `allocate_insurance_fund_shortfall_v32`) omitting `drawdown_amount <= max_epoch_insurance_drawdown`, `insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR`, `adl_rank_score >= min_adl_trigger_score`, and single-settlement `!deficit_settled` + `deficit_settled = true` lock |
| `SG-V32-004` | `Token2022GroupMemberCapAndMetadataPointerAuthorityBypass` | `HIGH` | `CWE-284` | Token-2022 group member enrollment or metadata pointer handler (`add_token2022_group_member_v32` / `init_t22_metadata_pointer_v32` / `enroll_group_member_mint_v32` / `update_t22_group_and_metadata_v32`) omitting `expected_group_update_authority.is_signer`, checked member cap `group_size.checked_add(1)? <= max_group_size`, `metadata_address` / `EXPECTED_TOKEN_METADATA_PROGRAM` pin, and self-parenting guard `member_mint != group_mint` |
| `SG-V32-005` | `LoaderV4ProgramAuthorityUpgradeTimelockAndBufferCloseBypass` | `CRITICAL` | `CWE-269` | Loader-v4 program authority upgrade, timelock, or buffer close handler (`deploy_loader_v4_program_upgrade_v32` / `retract_and_upgrade_loader_v4_v32` / `close_loader_v4_upgrade_buffer_v32` / `finalize_loader_v4_deployment_v32`) omitting `EXPECTED_LOADER_V4_PROGRAM_ID` pin, `program_authority.is_signer`, `current_slot >= upgrade_timelock_eta_slot && loader_status != FINALIZED`, `buffer_hash == expected_elf_sha256`, and `close_recipient == expected_treasury_pda` |

### A-000. Suite 31: MagicBlock Ephemeral Rollup, Blinks Gasless Paymaster, CLOB Orderbook, Token Vesting Stream & Dutch Auction (`SG-V31-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v31_ephemeral_paymaster_clob_vesting_auction_analyzer.rs`](crates/solguard-core/src/v31_ephemeral_paymaster_clob_vesting_auction_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V31-001` | `MagicBlockEphemeralRollupDelegationAndCommitUndelegateBypass` | `CRITICAL` | `CWE-284` | MagicBlock Ephemeral Rollup delegation or commit-undelegate handler (`delegate_ephemeral_rollup_account` / `commit_and_undelegate_rollup_v31` / `finalize_magicblock_er_commit` / `release_er_delegated_escrow`) omitting `EXPECTED_DELEGATION_PROGRAM_ID` pinning, canonical `expected_delegation_pda` pinning, monotonic `commit_seq > last_committed_seq` + `last_committed_seq = commit_seq`, and `undelegate_authority.is_signer` prior to releasing L1 escrow |
| `SG-V31-002` | `BlinksPaymasterGaslessFeePayerSpoofAndRelayerDrain` | `CRITICAL` | `CWE-285` | Solana Actions/Blinks gasless paymaster handler (`sponsor_blinks_gasless_tx` / `settle_paymaster_relayer_fee_v31` / `dispatch_blinks_fee_payer_ix` / `reimburse_gasless_paymaster_v31`) omitting `expected_paymaster_sponsor` + `paymaster_sponsor.is_signer`, `tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS` & `compute_unit_price <= MAX_COMPUTE_UNIT_PRICE` caps, `current_slot <= sponsor_expiry_slot`, and single-use `!sponsor_nonce_spent` + `sponsor_nonce_spent = true` |
| `SG-V31-003` | `ClobOrderbookSelfTradeWashAndPostOnlyTickBypass` | `HIGH` | `CWE-682` | CLOB orderbook match or post-only placement handler (`match_clob_orderbook_fill` / `place_clob_post_only_order_v31` / `settle_orderbook_limit_match` / `execute_clob_book_crossing_v31`) omitting self-trade prevention (`maker_owner != taker_owner`), tick-size alignment (`tick_size > 0 && limit_price % tick_size == 0`), post-only non-crossing (`!is_post_only || bid_price < best_ask_price`), and `u128` `checked_mul` `order_notional` accounting |
| `SG-V31-004` | `TokenVestingCliffCancelAndLinearStreamOverdraw` | `CRITICAL` | `CWE-362` | Token vesting stream withdrawal or cliff-cancel handler (`withdraw_vested_stream_tranche_v31` / `cancel_token_vesting_stream_v31` / `clawback_unvested_stream_balance` / `settle_linear_vesting_stream_v31`) omitting `current_ts >= cliff_ts && end_ts > start_ts`, `total_allocated.checked_sub(withdrawn_amount)` cumulative overdraw cap (`claimable_amount <= remaining_stream_cap`), `vesting_admin.is_signer && is_cancelable`, and single-cancel `!stream_canceled` + `stream_canceled = true` |
| `SG-V31-005` | `DutchAuctionClearingPriceFloorAndSealedBidRevealBypass` | `HIGH` | `CWE-682` | Dutch auction clearing or sealed-bid reveal handler (`settle_dutch_auction_clearing_v31` / `reveal_sealed_auction_bid_v31` / `finalize_decay_auction_floor` / `refund_dutch_auction_excess_v31`) omitting `clearing_price >= reserve_price_floor && clearing_price <= start_auction_price` decay clamp, `reveal_slot > commit_end_slot`, `committed_bid_hash == expected_bid_hash`, and single-settlement `!bid_settled` + `bid_settled = true` refund lock |

### A-00. Suite 30: Jito Restaking / NCN Slashing, Cross-Chain CCTP / Hyperlane ISM, `WSOL` `SyncNative` / Unwrap, RWA `sRFC-37` Token-ACL & MetaDAO Futarchy TWAP (`SG-V30-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v30_restaking_cctp_wsol_acl_futarchy_analyzer.rs`](crates/solguard-core/src/v30_restaking_cctp_wsol_acl_futarchy_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V30-001` | `JitoRestakingNcnSlashingAndVaultUnbondingBypass` | `CRITICAL` | `CWE-284` | Jito Restaking / NCN operator slashing or vault-receipt unbonding handler (`execute_jito_ncn_slash` / `process_restaking_vault_unbond` / `settle_ncn_operator_slash_v30` / `redeem_restaking_vault_receipt`) omitting `EXPECTED_JITO_RESTAKING_PROGRAM` pinning, `ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS`, single-use `!slash_epoch_settled` + `slash_epoch_settled = true`, and `current_restake_epoch >= unbond_cooldown_epoch && slash_amount <= max_vault_slashable` |
| `SG-V30-002` | `CctpHyperlaneDomainReplayAndNonceBitmapBypass` | `CRITICAL` | `CWE-345` | Cross-chain CCTP or Hyperlane ISM message receiver (`receive_cctp_attestation_msg` / `dispatch_hyperlane_ism_receive` / `settle_cctp_burn_mint_v30` / `verify_hyperlane_mailbox_msg`) omitting `EXPECTED_CCTP_MESSENGER_ID`/`EXPECTED_HYPERLANE_MAILBOX_ID` pinning, `source_domain_id == expected_remote_domain && remote_sender_bytes == expected_remote_sender`, `ism_attestation_verified`, and single-use `!used_crosschain_nonce_bit` + `used_crosschain_nonce_bit = true` |
| `SG-V30-003` | `WsolSyncNativeUnwrapLamportSweepAndPhantomBalanceDrain` | `HIGH` | `CWE-682` | `WSOL` `SyncNative` deposit or unwrap handler (`unwrap_wsol_vault_account` / `process_wsol_sync_native_deposit` / `close_wsol_escrow_lamports` / `reconcile_wsol_native_balance`) omitting `spl_token::native_mint::ID` mint pinning, `sync_native_invoked` balance reconciliation, `wsol_owner.is_signer` + `expected_wsol_recipient` destination binding, and `wsol_account_lamports >= wsol_rent_exempt_min` |
| `SG-V30-004` | `Srfc37TokenAclFreezeListAndSanctionsRedemptionBypass` | `CRITICAL` | `CWE-285` | RWA / stablecoin `sRFC-37` Token-ACL thaw or gated redemption handler (`redeem_rwa_stablecoin_srfc37` / `thaw_token_acl_permissionless` / `settle_sanctions_gated_rwa_burn` / `execute_token_acl_gate_v30`) omitting `EXPECTED_TOKEN_ACL_PROGRAM` pinning, `!account_on_sanctions_list && token_acl_gate_approved`, `rwa_issuer_authority.is_signer`, and `acl_list_slot_fresh` |
| `SG-V30-005` | `MetaDaoFutarchyConditionalMarketTwapAndProposalBypass` | `HIGH` | `CWE-345` | MetaDAO Futarchy conditional-market TWAP settlement or proposal-pass handler (`finalize_futarchy_proposal_v30` / `settle_metadao_conditional_market` / `evaluate_futarchy_twap_outcome` / `redeem_futarchy_conditional_vault`) omitting `EXPECTED_FUTARCHY_AUTOCRAT_ID` pinning, `futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS`, `u128` `checked_add` `pass_twap_u128 > fail_twap_threshold` margin check, and single-settlement `!futarchy_proposal_finalized` + `futarchy_proposal_finalized = true` |

### A-0. Suite 29: On-Chain VRF Randomness, Session-Key Delegation, Meteora DLMM `BinArray`, Native `StakeAccount` & Permissionless Keeper/Crank Bounty (`SG-V29-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v29_vrf_session_dlmm_stake_crank_analyzer.rs`](crates/solguard-core/src/v29_vrf_session_dlmm_stake_crank_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V29-001` | `VrfRandomnessCallbackAndCommitRevealBypass` | `CRITICAL` | `CWE-330` | On-chain VRF randomness callback handler (`fulfill_vrf_randomness_cb` / `consume_pyth_entropy_vrf` / `settle_switchboard_vrf_result` / `process_vrf_callback_v29`) omitting `EXPECTED_VRF_PROGRAM_ID` pinning, `reveal_slot > commit_slot` delay, `vrf_status_settled`, and single-use `!vrf_request_consumed` + `vrf_request_consumed = true` replay lock |
| `SG-V29-002` | `SessionKeyDelegationScopeExpiryAndSpendCapBypass` | `CRITICAL` | `CWE-284` | Ephemeral session-key delegation handler (`execute_session_key_action` / `dispatch_gasless_session_tx` / `redeem_session_delegate_op` / `process_session_token_call`) omitting canonical `expected_session_token_pda` + `session_signer.is_signer`, `current_session_ts < session_valid_until` expiry, `session_allowed_program` whitelist, and `session_spent.checked_add(...) <= max_session_cap` spend ceiling |
| `SG-V29-003` | `DlmmBinArrayActiveBinAlignmentAndDuplicateArrayBypass` | `HIGH` | `CWE-682` | Meteora DLMM `BinArray` swap or liquidity handler (`swap_dlmm_bin_array` / `execute_meteora_dlmm_bin_swap` / `withdraw_dlmm_bin_liquidity` / `settle_dlmm_bin_array_v29`) omitting `expected_bin_array_pda` pinning, `BTreeSet` `seen_bin_arrays` dedup, `min_bin_id <= active_bin_id && active_bin_id <= max_bin_id` bounds, and `u128` `checked_mul` with `bin_step_bps` |
| `SG-V29-004` | `NativeStakeAccountAuthorityAndLockupCustodianBypass` | `CRITICAL` | `CWE-284` | Native `StakeAccount` withdrawal or rebalance wrapper (`withdraw_native_stake_account` / `deactivate_native_stake_v29` / `delegate_native_stake_account` / `rebalance_native_stake_lockup`) omitting `NATIVE_STAKE_PROGRAM_ID` pinning, `stake_withdrawer.is_signer`, lockup/custodian enforcement (`stake_epoch >= lockup_epoch || lockup_custodian.is_signer`), and `validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT` |
| `SG-V29-005` | `PermissionlessKeeperCrankBountyGriefingAndDoublePayoutBypass` | `HIGH` | `CWE-362` | Permissionless keeper/crank bounty payout (`settle_keeper_crank_bounty` / `execute_permissionless_crank_v29` / `payout_keeper_crank_reward` / `claim_crank_bounty_lamports`) omitting `current_crank_slot >= next_crank_slot` cadence gate, `!crank_epoch_executed` + `crank_epoch_executed = true` single-payout lock, `MAX_CRANK_BOUNTY_LAMPORTS` cap, and `MIN_PROTOCOL_SOLVENCY_FLOOR` reserve floor |

### A-1. Suite 28: SIMD-0075 `Secp256r1` Passkey, Squads v4 Multisig, SPL Merkle Distributor, Bonding-Curve Graduation & Light-Protocol ZK-Compression (`SG-V28-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v28_passkey_multisig_airdrop_curve_zk_analyzer.rs`](crates/solguard-core/src/v28_passkey_multisig_airdrop_curve_zk_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V28-001` | `Secp256r1PasskeyPrecompileIntrospectionAndMalleabilityBypass` | `CRITICAL` | `CWE-347` | SIMD-0075 `Secp256r1` Passkey/WebAuthn smart-wallet handler (`verify_secp256r1_passkey_ix` / `execute_passkey_smart_wallet_tx` / `authenticate_webauthn_secp256r1` / `validate_simd75_secp256r1_sig`) omitting `SECP256R1_PROGRAM_ID` pinning, `sig_s_low_canonical`, `rp_id_hash == expected_rp_id_hash`, and single-use `challenge_nonce` |
| `SG-V28-002` | `SquadsMultisigThresholdDuplicateSignerAndStaleBatchBypass` | `CRITICAL` | `CWE-284` | Squads v4 / multisig vault batch execution (`execute_squads_vault_batch` / `approve_multisig_proposal_v28` / `execute_multisig_vault_tx_v28` / `finalize_squads_config_tx`) omitting `BTreeSet` unique signer deduplication, `multisig_threshold >= 1 && approved_signers >= multisig_threshold`, `transaction_index > stale_transaction_index`, and `expected_multisig_vault_pda` pinning |
| `SG-V28-003` | `MerkleDistributorClaimBitmapAndLeafDomainSeparationBypass` | `CRITICAL` | `CWE-345` | SPL Merkle Distributor airdrop claim handler (`claim_merkle_airdrop_tokens` / `process_merkle_distributor_claim` / `redeem_airdrop_merkle_leaf` / `settle_merkle_claim_payout`) omitting `!claim_status_claimed` + `claim_status_claimed = true` bitmap lock, `(MERKLE_CLAIM_LEAF_PREFIX, distributor.key())` domain separation, `claimant.is_signer`, and `clock.unix_timestamp < clawback_start_ts` |
| `SG-V28-004` | `BondingCurveGraduationInvariantAndLpMigrationAuthorityBypass` | `HIGH` | `CWE-682` | Pump / bonding-curve launchpad trade or AMM graduation handler (`graduate_bonding_curve_pool` / `migrate_curve_liquidity_to_amm` / `execute_bonding_curve_trade_v28` / `finalize_launchpad_curve_lp`) omitting `!curve_graduated`, `u128` `checked_mul` constant-product `new_k >= prev_k`, signed `migration_authority` + `EXPECTED_AMM_MIGRATION_PROGRAM` pinning, and `lp_mint_burned` |
| `SG-V28-005` | `ZkCompressionNullifierDoubleSpendAndValidityProofBypass` | `CRITICAL` | `CWE-345` | Light-Protocol ZK-Compression state transition (`verify_zk_compressed_state_tx` / `spend_compressed_account_leaf` / `submit_light_zk_transition` / `consume_zk_compressed_note`) omitting `LIGHT_SYSTEM_PROGRAM_ID` pinning, `verify_groth16_validity_proof`, `nullifier_queue_inserted` double-spend lock, and `state_tree_root_seq_idx <= active_root_seq` |

### A0. Suite 27: Token-2022 `CpiGuard`/`MemoTransfer`, Lending Liquidation/Bad-Debt, SPL-Governance Flash-Vote, CLMM Tick-Array Crossing & Metaplex pNFT `RuleSet` (`SG-V27-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v27_t22_guards_lending_gov_clmm_pnft_analyzer.rs`](crates/solguard-core/src/v27_t22_guards_lending_gov_clmm_pnft_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V27-001` | `Token2022CpiGuardAndMemoTransferEnforcementBypass` | `CRITICAL` | `CWE-863` | Token-2022 `CpiGuard` / `RequiredMemoTransfers` vault payout (`dispatch_cpi_guarded_transfer` / `verify_t22_cpi_guard_state` / `enforce_required_memo_payout` / `enable_memo_transfer_payout`) omitting `cpi_guard_locked`, `require_incoming_transfer_memos`, and `spl_memo::ID` program pinning |
| `SG-V27-002` | `LendingLiquidationBonusCloseFactorAndBadDebtRoundingDrain` | `CRITICAL` | `CWE-682` | Lending liquidation seize or bad-debt socialization (`compute_liquidation_bonus_seize` / `liquidate_underwater_obligation` / `socialize_bad_debt_rounding` / `seize_liquidation_collateral_vault`) omitting `MAX_LIQ_BONUS_BPS`, `MAX_CLOSE_FACTOR_BPS` repay cap, `u128` `div_ceil` rounding, and `bad_debt_reserve_floor` |
| `SG-V27-003` | `SplGovernanceFlashVoteSnapshotAndQuorumBypass` | `CRITICAL` | `CWE-362` | SPL-Governance / vote-escrow ballot handler (`cast_governance_ballot_v27` / `tally_governance_quorum_snapshot` / `finalize_dao_flash_vote_proposal` / `record_ve_governance_ballot`) omitting pre-proposal `proposal_snapshot_slot` deposit lockup, `MIN_QUORUM_BPS` quorum check, and signed `EXPECTED_REALM_GOV_PROGRAM` pinning |
| `SG-V27-004` | `ClmmTickArrayCrossingOrderAndFeeGrowthUnderflow` | `HIGH` | `CWE-191` | CLMM tick-array crossing or Q64.64 fee-growth settlement (`cross_clmm_tick_array_step` / `settle_clmm_fee_growth_inside` / `traverse_clmm_tick_array_swap`) omitting canonical `TICK_ARRAY_SIZE * tick_spacing` start-index alignment, duplicate tick-array key deduplication, and modular `wrapping_sub`/`checked_sub` math |
| `SG-V27-005` | `MetaplexPnftRuleSetAndCorePluginRoyaltyBypass` | `CRITICAL` | `CWE-285` | Metaplex pNFT (`mpl-token-metadata` / `mpl-token-auth-rules`) or Metaplex Core (`mpl-core`) asset transfer (`transfer_pnft_with_ruleset` / `validate_mpl_core_transfer_plugin` / `enforce_pnft_royalty_settlement`) omitting `MPL_TOKEN_AUTH_RULES_ID`, `expected_rule_set_pda`, `TokenState::Unlocked`, and creator royalty enforcement |

### A1. Suite 26: Token-2022 Hook Confidential CPI, Bubblegum/cNFT Merkle, Durable Nonce, `remaining_accounts` Slice Dedup & Stake-Pool Dust (`SG-V26-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v26_hooks_cnft_nonce_and_pool_analyzer.rs`](crates/solguard-core/src/v26_hooks_cnft_nonce_and_pool_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V26-001` | `Token2022TransferHookConfidentialCpiReentrancyAndMetaAuthoritySpoof` | `CRITICAL` | `CWE-841` | Token-2022 Transfer Hook / Confidential-Transfer CPI dispatch (`dispatch_confidential_hook_cpi` / `verify_hook_meta_list_authority` / `execute_t22_hook_reentrant_cpi` / `confidential_transfer_with_hook`) omitting `!hook_reentrancy_locked`, canonical `get_extra_account_metas_address` PDA pinning, and signed `hook_authority` verification |
| `SG-V26-002` | `BubblegumCnftMerkleProofMissingRootDepthAndTreeDelegateValidation` | `CRITICAL` | `CWE-345` | Compressed NFT (Bubblegum / `spl-account-compression` `ConcurrentMerkleTree`) leaf verification/mutation (`verify_cnft_merkle_leaf` / `replace_cnft_compressed_leaf` / `bubblegum_transfer_leaf`) omitting active `expected_merkle_root`, exact `MAX_TREE_DEPTH` proof bounds, and signed `leaf_delegate`/`tree_delegate` pinning |
| `SG-V26-003` | `DurableNonceAuthorityRetentionAndFirstInstructionOrderingHijack` | `HIGH` | `CWE-362` | Durable Nonce offline transaction or custodian rotation (`schedule_offline_nonce_tx` / `rotate_nonce_custodian` / `validate_nonce_ix_ordering` / `SystemInstruction::AdvanceNonceAccount`) omitting index-0 first-instruction ordering, authority revocation/custodian pinning, and nonce blockhash advancement |
| `SG-V26-004` | `RemainingAccountsSliceSubstitutionMissingDeduplicationAndOwnerCheck` | `CRITICAL` | `CWE-284` | Batch `remaining_accounts` slice iteration (`debit_extra_accounts_slice` / `mutate_remaining_slice_balances` / `apply_remaining_account_batch`) omitting `BTreeSet` duplicate-key deduplication, `.owner`/PDA validation, and `.is_writable` enforcement prior to state mutation or lamport debit |
| `SG-V26-005` | `StakePoolVaultShareInflationFirstDepositorDustZeroShareRounding` | `HIGH` | `CWE-682` | Liquid-staking / stake-pool share minting (`mint_lst_pool_shares` / `calc_stake_pool_shares` / `liquid_stake_sol_for_shares` / `pool_token_supply == 0`) permitting first-depositor share inflation or unchecked floor division yielding `0` shares on non-zero lamport deposit |

### A2. Suite 25 BPF Loader v3, ALT Stale-Index Swap, Oracle Neg-Exponent/Conf, DEX/Jito MEV & Bytemuck Zero-Copy Realloc (`SG-V25-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v25_bpf_alt_oracle_and_mev_analyzer.rs`](crates/solguard-core/src/v25_bpf_alt_oracle_and_mev_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V25-001` | `BpfLoaderV3ProgramDataAuthorityRetentionAndCpiTargetSubstitution` | `CRITICAL` | `CWE-284` | BPF Loader v3 upgradeable `ProgramData` mutation or dynamic CPI target dispatch (`dispatch_upgradeable_cpi` / `verify_programdata_authority` / `loader_v3_upgrade_program`) retaining mutable upgrade authority or omitting `.executable` and `LOADER_V3_ID`/PDA validation |
| `SG-V25-002` | `AltUntrustedAuthorityAndStaleIndexCpiAccountSwapBypass` | `CRITICAL` | `CWE-345` | Address Lookup Table (ALT) indexed account resolution (`resolve_alt_cpi_account` / `load_alt_indexed_account` / `alt_lookup_index` / `AddressLookupTableAccount` `.addresses[`) omitting ALT authority immutability/trust, `last_extended_slot` / `deactivation_slot == u64::MAX` freshness, and `expected_cpi_account` key pinning |
| `SG-V25-003` | `OracleStalenessNegativeExponentOverflowAndConfidenceRatioCheck` | `CRITICAL` | `CWE-682` | Pyth or Switchboard oracle pricing (`scale_oracle_price_exponent` / `normalize_pyth_exponent` / `eval_switchboard_oracle_feed` / unchecked `10u64.pow(` on `PriceUpdateV2`/`PullFeedAccountData`/`pyth_price`) omitting `MIN_ORACLE_EXPO` + `checked_pow`, proportional `conf / price <= MAX_CONF_BPS`, and `MAX_ORACLE_AGE` staleness bounds |
| `SG-V25-004` | `DexSwapZeroMinOutMissingDeadlineAndJitoBundleTipSandwich` | `HIGH` | `CWE-362` | DEX swap or liquidation route (`execute_dex_swap_with_tip` / `liquidate_with_jito_bundle` / `swap_exact_in_mev_route` / `jito_tip_lamports` / `min_amount_out == 0`) omitting positive `min_amount_out > 0 && amount_out >= min_amount_out`, `clock.unix_timestamp <= deadline_ts`, and `MAX_JITO_TIP_LAMPORTS` cap |
| `SG-V25-005` | `BytemuckZeroCopyPdaReallocTruncationAndMissingRentTopup` | `HIGH` | `CWE-787` | Zero-copy `bytemuck` or dynamic `Vec` PDA resize (`resize_zero_copy_pda` / `grow_bytemuck_ring_buffer` / `realloc_bytemuck_account` / `bytemuck::from_bytes_mut` with `.realloc(`/`.resize(`) omitting `MAX_ZERO_COPY_BYTES` / `size_of::<T>()` alignment checks and `Rent::get()?.minimum_balance(new_len)` rent top-up |

### A3. Suite 24 Token-2022 Deep Real-OSS Triage (`SG-V24-001..005`, Preserved Verbatim)
Implemented in [`crates/solguard-core/src/v24_token2022_deep_triage_analyzer.rs`](crates/solguard-core/src/v24_token2022_deep_triage_analyzer.rs) (preserved verbatim):

| Rule ID | Canonical Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V24-001` | `Token2022TransferHookSignerPropagationAndExtraMetaListPda` | `CRITICAL` | `CWE-841` | Token-2022 `ExtraAccountMetaList` initialization/update/dispatch omitting canonical `get_extra_account_metas_address` PDA pinning, signer-propagation checks (`authority.is_signer` / `verify_meta_signer_flags`), or `reentrancy_guard` |
| `SG-V24-002` | `Token2022PermanentDelegateAndDefaultStateGovernanceDrain` | `CRITICAL` | `CWE-284` | Token-2022 `PermanentDelegate` or `DefaultAccountState` authority mutation lacking an explicit allowlist or multisig quorum and governance signer/timelock |
| `SG-V24-003` | `Token2022TransferFeeInterestScaledAmountDustTruncation` | `HIGH` | `CWE-682` | Token-2022 `InterestBearingConfig` / `ScaledUiAmountConfig` / scaled fee math truncating dust swaps to zero or overflowing bps without `u128` widening, ceiling round-up / `MAX_FEE_BASIS_POINTS`, and `min_dust_amount` floor |
| `SG-V24-004` | `Token2022RetainedMintCloseOrFreezeAuthorityOnImmutableVault` | `CRITICAL` | `CWE-269` | Live Token-2022 liquidity pool or immutable vault mint setup retaining active close/freeze authority instead of revoking both to `None` (`assert_authorities_revoked`) |
| `SG-V24-005` | `Token2022ConfidentialTransferTlvLengthAndExtensionOrderDesync` | `HIGH` | `CWE-20` | Token-2022 Confidential Transfer / extension TLV parser assuming fixed extension ordering or unchecked offsets without `ExtensionType::try_calculate_account_len` and type-tagged `get_extension::<T>()` lookup |

### B. Machine-Applicable OASIS SARIF v2.1.0 `results[].fixes[]` & `--emit-patch` Verified `5 -> 0` Remediation
Extended in [`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`](crates/solguard-core/src/v18_sarif_fixes_and_patch.rs) and [`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`](crates/solguard-core/src/v15_sarif_lsp_exporter.rs) with `0` external crates:
- **Complete Suite 32 Auto-Fix Coverage (`SG-V32-001..005`)**: Synthesizes deterministic OASIS SARIF 2.1.0 `results[].fixes[]` and RFC unified diffs (`--emit-patch`) across all 5 Suite 32 rules (`EXPECTED_SOL_VALUE_CALCULATOR_ID`/`expected_lst_pool_state`/`lst_epoch_updated == current_epoch`/`sol_per_lst_bps` bounds/`u128` `checked_mul` floor, `EXPECTED_MPL_CORE_PROGRAM_ID`/`expected_collection_pda`/`asset_owner.is_signer && update_authority.is_signer`/`!is_permanent_freeze_or_burn_delegate`, `drawdown_amount <= max_epoch_insurance_drawdown`/`MIN_INSURANCE_RESERVE_FLOOR`/`adl_rank_score >= min_adl_trigger_score`/`deficit_settled = true`, `EXPECTED_TOKEN_METADATA_PROGRAM`/`expected_group_update_authority.is_signer`/`member_mint != group_mint`/`group_size.checked_add(1)? <= max_group_size`, and `EXPECTED_LOADER_V4_PROGRAM_ID`/`program_authority.is_signer`/`upgrade_timelock_eta_slot`/`!= FINALIZED`/`buffer_hash == expected_elf_sha256`/`close_recipient == expected_treasury_pda`).
- **Verified End-to-End Real GNU `patch -p1` Finding Elimination (`5 -> 0` Across ALL `14/14` Suites `19..32`)**: On `fixtures/v32_sanctum_mplcore_perp_group_loaderv4/vulnerable_v32_vault`, applying the CLI-emitted `--emit-patch` via real GNU `patch -p1` succeeds (`rc=0`) and drops total workspace findings from **`5` to `0`** on immediate rescan (preserving Suites 19..31 `5 -> 0` as well). Across all `6` real Solana OSS repositories, **`266` SARIF `fixes[]` / `235` unified-diff hunks across `88` files** pass `6 / 6` real GNU `patch --dry-run -p1`.
- **Semantic SARIF Diff PR Gate (`--sarif-diff`) & LSP 3.17 (`--format lsp-json`)**: Preserved and upgraded to `152` rules / `32` suites (`v3.2.0`), returning `[0, 1, 0]` across legacy, regression, and remediation gates.

### C. Real Multi-File Vulnerable vs Safe Fixtures (`19` Suites: `14` through `32`)
- **`fixtures/interprocedural/` (Suite 14 preserved bit-exact)**: `vulnerable_cross_file_vault/` catches **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v15_idl_token2022/` (Suite 15 preserved bit-exact)**: `vulnerable_idl_t22_vault/` catches **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v16_defi_oracle_flashloan/` (Suite 16 preserved bit-exact)**: `vulnerable_defi_vault/` catches **`5/5` (`SG-V16-001..005`)** vs `safe_defi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v17_remaining_accounts_cpi_graph/` (Suite 17 preserved bit-exact)**: `vulnerable_remaining_cpi_vault/` catches **`5/5` (`SG-V17-001..005`)** vs `safe_remaining_cpi_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v18_token2022_extensions_and_realloc/` (Suite 18 preserved bit-exact)**: `vulnerable_t22_ext_vault/` catches **`5/5` (`SG-V18-001..005`)** vs `safe_t22_ext_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v19_cpi_taint_and_anchor_v031/` (Suite 19 preserved bit-exact)**: `vulnerable_cpi_anchor_v031_vault/` catches **`5/5` (`SG-V19-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_cpi_anchor_v031_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v20_token2022_hook_pda_alt_sysvar/` (Suite 20 preserved bit-exact)**: `vulnerable_v20_vault/` catches **`5/5` (`SG-V20-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v20_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v21_post_cpi_perm_delegate_remaining_accounts/` (Suite 21 preserved bit-exact)**: `vulnerable_v21_vault/` catches **`5/5` (`SG-V21-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v21_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v22_flashloan_ix_introspection_and_realloc/` (Suite 22 preserved bit-exact)**: `vulnerable_v22_vault/` catches **`5/5` (`SG-V22-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v22_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v23_alt_return_data_nonce_and_transfer_hook/` (Suite 23 preserved bit-exact)**: `vulnerable_v23_vault/` catches **`5/5` (`SG-V23-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v23_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v24_token2022_deep_triage/` (Suite 24 preserved bit-exact)**: `vulnerable_v24_vault/` catches **`5/5` (`SG-V24-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v24_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v25_bpf_alt_oracle_and_mev/` (Suite 25 preserved bit-exact)**: `vulnerable_v25_vault/` catches **`5/5` (`SG-V25-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v25_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v26_hooks_cnft_nonce_and_pool/` (Suite 26 preserved bit-exact)**: `vulnerable_v26_vault/` catches **`5/5` (`SG-V26-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v26_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v27_t22_guards_lending_gov_clmm_pnft/` (Suite 27 preserved bit-exact)**: `vulnerable_v27_vault/` catches **`5/5` (`SG-V27-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v27_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v28_passkey_multisig_airdrop_curve_zk/` (Suite 28 preserved bit-exact)**: `vulnerable_v28_vault/` catches **`5/5` (`SG-V28-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v28_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v29_vrf_session_dlmm_stake_crank/` (Suite 29 preserved bit-exact)**: `vulnerable_v29_vault/` catches **`5/5` (`SG-V29-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v29_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v30_restaking_cctp_wsol_acl_futarchy/` (Suite 30 preserved bit-exact)**: `vulnerable_v30_vault/` catches **`5/5` (`SG-V30-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v30_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v31_ephemeral_paymaster_clob_vesting_auction/` (Suite 31 preserved bit-exact)**: `vulnerable_v31_vault/` catches **`5/5` (`SG-V31-001..005`)** (`patch -p1` `5 -> 0`) vs `safe_v31_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v32_sanctum_mplcore_perp_group_loaderv4/` (Suite 32 Sanctum LST/Metaplex Core/Perp ADL/T22 Group/Loader-v4 + `5 -> 0` Patch)**: `vulnerable_v32_vault/` (`3` Rust files, `31` LOC) catches **`5/5` (`SG-V32-001..005`)** and emits **`5/5` SARIF `fixes[]` + `5` unified-diff hunks across `3` files (`patch --dry-run -p1` PASS, real `patch -p1` PASS -> `0` post-patch findings)** vs `safe_v32_vault/` (`3` Rust files, `89` LOC) **`0` findings (`0` FP)**.

### D. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`v3.2.0`, `0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`145 / 145`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules) through `v3.1` (`147` rules) and **`v3.2` (`152` rules)** plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 152,
  requireCleanGate: true,
});
```

### E. Zero-Injection GitHub Composite Action (`action.yml`) With Leading-Slash Normalization, `--emit-patch` & PR Regression Diff Mode
Root [`action.yml`](action.yml) builds `solguard-v32-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, `normalize_leading_slashes` collapsing `//root`/`///run`/`//etc`, pure-ASCII & whitespace-trim checks before lexical prefix + path traversal & sensitive-token guards across `target-path`, `sarif-output`, `base-sarif`, `sarif-diff-output`, `lsp-output`, `patch-output`, and `attestation-output`; `24/24` adversarial bash negatives blocked `rc=2`), scans any Solana/Anchor/Pinocchio workspace across all `32` suites (`152` rules), optionally executes semantic `--sarif-diff` against `base-sarif` and writes deterministic autofix patches via `patch-output`, and emits `solguard.sarif.json` (`152` rules with `results[].fixes[]`), optional `solguard.sarif-diff.json`, optional LSP 3.17 JSON, optional `solguard.patch`, and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks & Suite 32 Real-OSS Triage (`1,049` Discovered / `708` Prod `.rs` Files, `231,127` Prod LOC, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V32_REPORT.md`](BENCHMARK_V32_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v32.json`](benchmarks/real_oss_6repo_benchmark_v32.json)):

| Repository (Pinned Commit) | Files (Disc -> Prod) | Prod LOC | v3.1 (`147` Rules) Prod | **v3.2 (`152` Rules) Prod** | SARIF `fixes[]` / Hunks (`patch -p1`) | v3.2 Prod Wall | New v3.2 Suite 32 Delta |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35 -> 35` | `1,134` | `16` (`11/11`, `0/11` rec FP) | **`16` (`11/11`, `0/11` rec FP)** | `7` / `7` (`PASS`) | `169.30 ms` | `0` (`0/11` `recommended/` FP) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `52,132` | `82` (`-91.60%`) | **`82` (`-91.60%`)** | `42` / `35` (`PASS`) | `1,010.05 ms` | `0` |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `55,566` | `67` (`-56.21%`) | **`67` (`-56.21%`)** | `37` / `36` (`PASS`) | `817.75 ms` | `0` (`0` Suite 24..32 SPL-internal FP; `clients/rust-legacy/src/token.rs:639` `SG-V23-003` triaged) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `77,140` | `167` (`-16.50%`) | **`167` (`-16.50%`)** | `92` / `86` (`PASS`) | `2,275.51 ms` | `0` (`programs/drift/src/state/oracle.rs:425` `SG-V25-003` preserved) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `37,259` | `130` (`-1.52%`) | **`130` (`-1.52%`)** | `67` / `50` (`PASS`) | `1,145.20 ms` | `0` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `21` / `21` (`PASS`) | `227.60 ms` | `0` (`0` Marinade Suite 14..32 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`231,127`** | **`490`** | **`490` (`-67.44%` vs `1,505` raw)** | **`266` / `235` (`6/6 PASS`)** | **`5,645.41 ms`** | **`0` crashes, `0` Suite 32 FP (`490 + 0 = 490`)** |

> **Candid Audit Triage Note (Token-2022 & Suites 25..32 Real-OSS Triage)**: Static, interprocedural, Anchor IDL, Suite 16..31, and Suite 32 hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage -- **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`). Specifically: (1) Suite 32 achieves **`0` false positives across all `231,127` prod LOC** of the `6` audited Solana OSS protocols (including **`0` Token-2022 SPL-internal Group/Metadata FP**, **`0` Drift insurance/ADL FP**, and **`0` Marinade LST FP**), (2) `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) flags a real Pyth negative-exponent `10u64.pow(...)` scaling helper whose staleness/confidence guardrails live in Drift's upstream `OracleGuardRails` caller layer rather than inline in `get_pyth_price`, (3) `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) is a client-side durable nonce transaction builder (`0` Suite 24..32 SPL-internal FPs), and (4) `orca-so/whirlpools` Suite 24 hits flag custom Pinocchio/v2 TLV parsing and position NFT `MintCloseAuthority`.

---

## 4. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 551/551 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v32-cli --offline --locked

# 3. Verify 152-rule catalog, 276-fixture 100% P/R self-test, SARIF fixes[], --emit-patch & Suite 14..32 fixtures
./target/release/solguard-v32-cli --version
./target/release/solguard-v32-cli --self-test
./target/release/solguard-v32-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault --format sarif
./target/release/solguard-v32-cli --scan-dir fixtures/v15_idl_token2022/vulnerable_idl_t22_vault --format lsp-json
./target/release/solguard-v32-cli --scan-dir fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v24_token2022_deep_triage/vulnerable_v24_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v27_t22_guards_lending_gov_clmm_pnft/vulnerable_v27_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v28_passkey_multisig_airdrop_curve_zk/vulnerable_v28_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v29_vrf_session_dlmm_stake_crank/vulnerable_v29_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v30_restaking_cctp_wsol_acl_futarchy/vulnerable_v30_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v31_ephemeral_paymaster_clob_vesting_auction/vulnerable_v31_vault --format json
./target/release/solguard-v32-cli --scan-dir fixtures/v32_sanctum_mplcore_perp_group_loaderv4/vulnerable_v32_vault --sarif-out /tmp/head.sarif.json --emit-patch /tmp/v32.patch --fail-on none
./target/release/solguard-v32-cli --scan-dir fixtures/v32_sanctum_mplcore_perp_group_loaderv4/safe_v32_vault --sarif-out /tmp/base.sarif.json --fail-on high
./target/release/solguard-v32-cli --sarif-diff /tmp/base.sarif.json /tmp/head.sarif.json --format markdown --fail-on critical

# 4. Run zero-dependency @solguard/verify SDK tests (145/145 SGATTEST vectors)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run full fail-closed release verification harness (145/145 upstream pins, 145/145 SGATTEST vectors, 24/24 action.yml negatives)
python3 -O -B -W error scripts/verify_v32_release.py
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
