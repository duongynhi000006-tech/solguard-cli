// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v5.0.0 (`solguard-core`) -- Pure-Rust Interprocedural Call-Graph & Cross-Instruction
//! Solana Static Security Analyzer (`227` Rules / `47` Suites -- Architectural Leap!), adding a
//! Zero-Dependency Whole-Workspace `InterprocCallGraph` Engine (`v50_interproc_callgraph_taint_engine`,
//! bounded depth=8 DFS/BFS, cycle breaking, Anchor `#[derive(Accounts)]` extraction & transitive cross-file
//! guard summary propagation) powering Suites 43..47 (`+25` multi-hop cross-file exploit rules):
//! Suite 43 Multi-Hop CPI Target / PDA Signer Leak / Extra-Accounts Relay / Post-CPI Reload / Return-Data Spoof (`SG-V43-001..005`),
//! Suite 44 Interprocedural PDA Seed Domain / Close Revival / Duplicate Alias / Realloc Resize / Lazy-Init Takeover (`SG-V44-001..005`),
//! Suite 45 Interprocedural Token-2022 Hook Reentrancy / Fee-Transfer Credit / PermanentDelegate / Oracle Confidence / Negative-Exponent Scale (`SG-V45-001..005`),
//! Suite 46 Interprocedural Flash-Loan Introspection / Vault Share Rounding / AMM k-Invariant & Slippage / Perp Margin-Funding / Lending Liquidation (`SG-V46-001..005`),
//! Suite 47 Interprocedural Governance Timelock / Bridge VAA Replay / ZK Nullifier / Blinks Paymaster / Agave v2 ALUT & Upgrade Buffer (`SG-V47-001..005`),
//! atop Suites 1..42 (`202` Rules): Suite 38 Pyth Pull v2 / Wormhole Accumulator VAA / Switchboard On-Demand SGX & VRF / Dual-Oracle (`SG-V38-001..005`),
//! Suite 39 Token-2022 Confidential Transfer v2 / Confidential Mint-Burn / CPI Guard / Required Memo + Scaled-UI / Default-Frozen Group (`SG-V39-001..005`),
//! Suite 40 Metaplex Bubblegum v2 cNFT / Collection Authority / Light Protocol ZK Compression v2 / Compressed Pool / cNFT Escrow (`SG-V40-001..005`),
//! Suite 41 Solana Actions-Blinks Dialect Domain & Durable Nonce / Anchor v0.31 InitSpace / Event-CPI / Remaining-Accounts Cosplay (`SG-V41-001..005`),
//! Suite 42 SVM Agave v2 ALUT Freeze / ComputeBudget Priority Fee / BPF Upgradeable Buffer / Stake-Program v4 Lockup / Loaded-Account Data & CPI Conservation (`SG-V42-001..005`),
//! atop Suites 1..37 (`177` Rules): Suite 37 Perena Numeraire StableSwap Seed-Pool Peg/Virtual-Price/Ramp, Loopscale Fixed-Rate
//! Credit Orderbook Loan/Collateral-Haircut/Settlement, Raydium LaunchLab Bonding Curve
//! Graduation/Vesting-Cliff/CPSwap-Migration, Tensor Swap NFT AMM Curve-Delta/Royalty/Escrow,
//! and Helium SubDAO DePIN veHNT Delegation/Data-Credit Burn/Epoch Score (`SG-V37-001..005`)
//! (`177` Rules / `37` Suites!),
//! Suite 36 Kamino Multiply Flash-Leverage Loop LTV/Slippage/Rebalance, Meteora DAMM v2
//! Dynamic Fee-Scheduler/Sqrt-Price/Position-Split, Solayer sUSD T-Bill Yield Rebase/Epoch-Cap,
//! Exponent Finance PT/YT Maturity Strip/Implied-Rate, and Squads Smart-Account Policy
//! Spending-Limit/Session-Scope (`SG-V36-001..005`) (`172` Rules / `36` Suites -- LANDMARK `170+` Rules Milestone!),
//! Suite 35 Jito TipRouter NCN Ballot Quorum/Merkle/Fee, Jupiter Perps JLP Custody Oracle
//! Spread/AUM/Leverage, Wormhole NTT Transceiver Quorum/Inbound Rate-Limit/Replay, PumpAmm
//! Pool Migration Constant-Product/LP-Burn/Creator-Fee, and Drift Vault / Insurance Fund
//! Cooldown/Equity-Share/Deficit (`SG-V35-001..005`) (`167` Rules / `35` Suites!),
//! Suite 34 Raydium CPMM Swap Constant-Product/Observation, Meteora DBC Q64.64 Sqrt-Price &
//! Graduation Migration, Marginfi v2 Bank Weights/Isolated Tier/Health, Phoenix CLOB Maker Seat &
//! Tick-Lot/STP, and Fragmetric Liquid Restake Receipt Pricing/Withdrawal Queue/NCN Slash
//! (`SG-V34-001..005`) (`162` Rules / `34` Suites -- `160+` Rules Milestone!),
//! Suite 33 SwitchboardSurge TEE Quote Signature & Staleness, Kamino kVault Allocation Cap &
//! Idle Liquidity Drain, Jupiter DCA Keeper Cycle Cadence & Slippage Band, deBridge DLN Order
//! Hash Domain & Cross-Chain Replay, and Lending E-Mode Category LTV Mismatch (`SG-V33-001..005`)
//! (`157` Rules / `33` Suites),
//! Suite 32 Sanctum LST SOL-Value-Calculator & Depeg Pricing, Metaplex Core Plugin Authority &
//! Permanent Freeze/Burn Delegate, Perp Insurance Fund Drawdown Cap & ADL Socialized Loss,
//! Token-2022 Group Member Cap & Metadata Pointer Authority, and Loader-v4 Program Authority
//! Upgrade Timelock & Buffer Close (`SG-V32-001..005`) (`152` Rules / `32` Suites -- `150+` Rules Milestone!),
//! Suite 31 MagicBlock Ephemeral Rollup Delegation & Commit-Undelegate, Solana Actions/Blinks
//! Gasless Paymaster Fee-Payer Spoof & Relayer Drain, CLOB Orderbook Self-Trade Wash &
//! Post-Only Tick-Size, Token Vesting Cliff-Cancel & Linear-Stream Overdraw, and Dutch Auction
//! Clearing-Price Floor & Sealed-Bid Reveal (`SG-V31-001..005`),
//! Suite 30 Jito Restaking / NCN Operator Slashing & Vault-Receipt Unbonding, Cross-Chain
//! CCTP / Hyperlane ISM Domain-Replay & Nonce-Bitmap, `WSOL` `SyncNative` / Unwrap Lamport-Sweep,
//! RWA / Stablecoin `sRFC-37` Token-ACL Freeze-List & Sanctions-Gated Redemption, and MetaDAO
//! Futarchy Conditional-Market TWAP Settlement (`SG-V30-001..005`),
//! Suite 29 On-Chain VRF Randomness Callback & Commit-Reveal, Ephemeral Session-Key
//! Delegation Scope/Expiry/Spend-Cap, Meteora DLMM `BinArray` Active-Bin Alignment &
//! Duplicate-Array Dedup, Native `StakeAccount` Authority/Lockup/Commission Cap, and
//! Permissionless Keeper/Crank Bounty Griefing & Double-Payout (`SG-V29-001..005`),
//! Suite 28 SIMD-0075 `Secp256r1` Passkey/WebAuthn Precompile, Squads v4 Multisig Threshold /
//! Duplicate-Signer / Stale-Batch, SPL Merkle Distributor Claim Bitmap & Leaf Domain Separation,
//! Bonding-Curve Constant-Product Graduation & LP Migration Authority, and Light-Protocol
//! ZK-Compression Nullifier Double-Spend & Groth16 Validity Proof (`SG-V28-001..005`),
//! Suite 27 Token-2022 `CpiGuard`/`RequiredMemoTransfers`, Lending Liquidation-Bonus &
//! Bad-Debt Rounding, SPL-Governance Flash-Vote Snapshot/Quorum, CLMM Tick-Array Crossing &
//! Q64.64 Fee-Growth Underflow, and Metaplex pNFT/Core `RuleSet` Royalty Enforcement
//! (`SG-V27-001..005`),
//! Suite 26 Token-2022 Transfer-Hook Confidential CPI Reentrancy, Bubblegum/cNFT Merkle
//! Root/Depth/Delegate Confusion, Durable Nonce Authority Retention & First-Instruction
//! Ordering Hijack, `remaining_accounts` Slice Substitution Deduplication & Stake-Pool
//! First-Depositor Share-Inflation Dust (`SG-V26-001..005`),
//! Suite 25 BPF Loader v3 Upgrade, ALT Poisoning, Oracle Staleness & Jito/MEV Slippage
//! (`SG-V25-001..005`: BPF Loader v3 `ProgramData` Authority Retention & CPI Executable Pin,
//! Address Lookup Table Stale-Index Account-Swap CPI Bypass, Pyth/Switchboard Negative-Exponent
//! Overflow + Confidence-Interval Width & Staleness, DEX Swap/Liquidation `min_amount_out == 0` /
//! Missing Deadline / Uncapped Jito Bundle Tip Sandwich, and Zero-Copy `bytemuck` PDA Realloc
//! Truncation & Missing Rent-Exemption Top-Up),
//! Suite 24 Token-2022 Deep Real-OSS Triage (`SG-V24-001..005`: Transfer Hook Signer-Propagation &
//! `ExtraAccountMetaList` PDA Pinning, `PermanentDelegate`/`DefaultAccountState` Governance Drain,
//! TransferFee/`InterestBearingConfig`/`ScaledUiAmountConfig` Dust Rounding & BPS Overflow,
//! Retained `MintCloseAuthority`/`FreezeAuthority` on Immutable Pools, and Confidential-Transfer
//! TLV Length & Extension-Order Desync),
//! Suite 23 CPI Return-Data Program-ID Spoof, Versioned-Tx ALT Mutable-Authority/Deactivation,
//! Durable Nonce Advance Ordering/Authority, Token-2022 `spl_transfer_hook_interface`
//! Reentrancy/ExtraAccountMetaList & Shared-PDA Anchor `init_if_needed` Revival/Dust DoS,
//! Suite 22 Flash-Loan Vault/Exchange-Rate Invariant, Checked `sysvar::instructions`
//! Relative-Index/Stack-Height Spoof, Partial Lamport Rent-Exemption, Unbounded Account
//! `realloc()` / Dynamic `Vec` DoS & `Clock` Vesting/Deadline Math,
//! Suite 21 Post-CPI Stale Account Reload, Token-2022 PermanentDelegate/TransferFee Mint
//! Acceptance, Unvalidated `ctx.remaining_accounts` Escalation, Account Closure Revival &
//! Pyth/Switchboard `conf / price` Ratio + Slot-Staleness,
//! Suite 20 Token-2022 Transfer-Hook Reentrancy & ExtraAccountMetas Spoof, Confidential-Transfer
//! Auditor/ElGamal Bypass, Cross-Instruction PDA Seed-Prefix Collision, Versioned-Transaction
//! ALT Authority Spoof & Sysvar Instructions Introspection Bypass,
//! Suite 19 Interprocedural Cross-Program CPI `remaining_accounts` Taint & Anchor v0.30/v0.31
//! Zero-Copy `AccountLoader`/`InterfaceAccount` Security Rules, Suite 18 Token-2022 Dangerous
//! Extensions & Realloc/Resize Security Rules, Machine-Applicable OASIS SARIF v2.1.0
//! `results[].fixes[]` & `--emit-patch` Unified-Diff Remediation Engine,
//! Suite 17 `remaining_accounts` Unchecked Owner/Signer/Writable & Multi-Hop Inter-Program
//! CPI Privilege-Escalation Call-Graph Analyzer, Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA
//! Hardening, Anchor IDL Cross-Verifier, Token-2022 Extension Hardening Suite, Interprocedural
//! Call-Graph & Cross-Function CPI Taint Engine, Production Workspace Scanner, Native GitHub
//! Code Scanning OASIS SARIF v2.1.0 + Semantic SARIF Diff PR Regression Gate + LSP 3.17
//! Diagnostic Exporter, and 140-Byte SBF Attestation Bridge.
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic SHA-256.

pub mod account_lifecycle_analyzer;
pub mod anchor_alt_analyzer;
pub mod cpi_privilege_analyzer;
pub mod flash_loan_analyzer;
pub mod interprocedural_cpi_taint_analyzer;
pub mod modern_solana_exploit_analyzer;
pub mod pda_oracle_analyzer;
pub mod perp_clmm_gov_analyzer;
pub mod reward_callback_bridge_analyzer;
pub mod sarif_benchmark;
pub mod sealevel_analyzer;
pub mod solana_ir;
pub mod token2022_analyzer;
pub mod v13_pinocchio_ecosystem_analyzer;
pub mod v15_idl_token2022_analyzer;
pub mod v15_sarif_lsp_exporter;
pub mod v16_defi_oracle_flashloan_analyzer;
pub mod v16_sarif_diff_engine;
pub mod v17_remaining_accounts_cpi_graph_analyzer;
pub mod v18_sarif_fixes_and_patch;
pub mod v18_token2022_extensions_and_realloc_analyzer;
pub mod v19_cpi_taint_and_anchor_v031_analyzer;
pub mod v20_token2022_transfer_hook_and_pda_collision_analyzer;
pub mod v21_post_cpi_reload_perm_delegate_and_remaining_accounts_analyzer;
pub mod v22_flashloan_ix_introspection_and_realloc_analyzer;
pub mod v23_alt_return_data_nonce_and_transfer_hook_analyzer;
pub mod v24_token2022_deep_triage_analyzer;
pub mod v25_bpf_alt_oracle_and_mev_analyzer;
pub mod v26_hooks_cnft_nonce_and_pool_analyzer;
pub mod v27_t22_guards_lending_gov_clmm_pnft_analyzer;
pub mod v28_passkey_multisig_airdrop_curve_zk_analyzer;
pub mod v29_vrf_session_dlmm_stake_crank_analyzer;
pub mod v30_restaking_cctp_wsol_acl_futarchy_analyzer;
pub mod v31_ephemeral_paymaster_clob_vesting_auction_analyzer;
pub mod v32_sanctum_mplcore_perp_group_loaderv4_analyzer;
pub mod v33_surge_kvault_dca_dln_emode_analyzer;
pub mod v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_analyzer;
pub mod v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_analyzer;
pub mod v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_analyzer;
pub mod v37_perena_loopscale_launchlab_tensorswap_helium_analyzer;
pub mod v38_pyth_pull_switchboard_ondemand_analyzer;
pub mod v39_token2022_confidential_cpi_guard_memo_analyzer;
pub mod v40_bicentennial_fixes_and_corpus;
pub mod v40_cnft_bubblegum_v2_zk_compression_analyzer;
pub mod v41_blinks_actions_anchor_v031_cpi_analyzer;
pub mod v42_svm_agave_v2_alut_priority_fee_bpf_analyzer;
pub mod v43_interproc_cpi_signer_taint_analyzer;
pub mod v44_interproc_pda_lifecycle_aliasing_analyzer;
pub mod v45_interproc_t22_hook_oracle_taint_analyzer;
pub mod v46_interproc_flashloan_vault_amm_taint_analyzer;
pub mod v47_interproc_gov_bridge_zk_svm_taint_analyzer;
pub mod v48_anchor_cpi_account_invariants_v60_analyzer;
pub mod v49_token2022_deep_extensions_v60_analyzer;
pub mod v50_clmm_tick_amm_invariants_v60_analyzer;
pub mod v50_interproc_callgraph_taint_engine;
pub mod v50_interproc_fixes_and_corpus;
pub mod v51_mev_jito_oracle_flashloan_v60_analyzer;
pub mod v52_attestation_gov_svm_v60_analyzer;
pub mod v53_pinocchio_zerocopy_layout_v70_analyzer;
pub mod v54_token2022_extension_composition_v70_analyzer;
pub mod v55_lending_lst_vault_conservation_v70_analyzer;
pub mod v56_perp_clmm_twap_routing_v70_analyzer;
pub mod v57_svm_runtime_vaa_multisig_v70_analyzer;
pub mod v58_cpi_guard_reload_and_cei_v80_analyzer;
pub mod v59_token2022_transfer_fee_interest_scaled_v80_analyzer;
pub mod v60_clock_slot_epoch_vesting_timelock_v80_analyzer;
pub mod v60_fixes_and_corpus;
pub mod v60_symbolic_invariant_engine;
pub mod v61_pda_seed_collision_bump_and_init_v80_analyzer;
pub mod v62_oracle_pyth_v2_jito_alut_and_attest_v80_analyzer;
pub mod v63_token2022_hook_perm_delegate_ct_v90_analyzer;
pub mod v64_amm_clmm_tick_rounding_and_pool_v90_analyzer;
pub mod v65_oracle_manipulation_and_flashloan_drain_v90_analyzer;
pub mod v66_anchor_pinocchio_realloc_and_close_revival_v90_analyzer;
pub mod v67_cpi_reentrancy_cei_and_cross_program_v90_analyzer;
pub mod v68_lut_v0_tx_sysvar_and_cpi_signer_v100_analyzer;
pub mod v69_jito_mev_bundle_tip_and_priority_fee_v100_analyzer;
pub mod v70_ast_hazard_provenance_engine;
pub mod v70_fixes_and_corpus;
pub mod v70_token2022_cpi_guard_transfer_hook_ext_v100_analyzer;
pub mod v71_anchor_pinocchio_zero_copy_close_realloc_v100_analyzer;
pub mod v72_perp_lending_lst_governance_and_attest_v100_analyzer;
pub mod v80_cfg_dataflow_provenance_engine;
pub mod v80_fixes_and_corpus;
pub mod v90_fixes_and_corpus;
pub mod v90_sbf_reentrancy_invariant_engine;
pub mod v100_fixes_and_corpus;
pub mod v100_sbf_cpi_authority_invariant_engine;
pub mod vault_rounding_analyzer;
pub mod workspace_scanner;

pub const BPS_DENOM: u128 = 10_000;

pub use solguard_attest::{sha256_bytes, to_hex_lower};
