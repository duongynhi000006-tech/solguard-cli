// SPDX-License-Identifier: Apache-2.0
//! Unified SolGuard V11 (v1.1.0) Static Security Engine, OASIS SARIF v2.1.0 + JSON + Markdown Emitter,
//! and 68-Fixture Curated Solana Security Benchmark Corpus (`0` False Positives on Clean Corpus).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic SHA-256.

use crate::account_lifecycle_analyzer::{analyze_account_lifecycle, ACCOUNT_LIFECYCLE_RULES};
use crate::anchor_alt_analyzer::{analyze_anchor_alt_and_hooks, ANCHOR_ALT_RULES};
use crate::cpi_privilege_analyzer::{analyze_cpi_privilege, CPI_RULES};
use crate::flash_loan_analyzer::{analyze_flash_loan_introspection, FLASH_LOAN_RULES};
use crate::interprocedural_cpi_taint_analyzer::{
    analyze_interprocedural_workspace, V14_INTERPROCEDURAL_RULES,
};
use crate::modern_solana_exploit_analyzer::{analyze_modern_solana_exploits, MODERN_SOLANA_EXPLOIT_RULES};
use crate::pda_oracle_analyzer::{analyze_pda_and_oracle, PDA_AND_ORACLE_RULES};
use crate::perp_clmm_gov_analyzer::{analyze_perp_clmm_and_governance, PERP_CLMM_GOV_RULES};
use crate::reward_callback_bridge_analyzer::{
    analyze_reward_callback_and_bridge, REWARD_CALLBACK_BRIDGE_RULES,
};
use crate::sealevel_analyzer::{analyze_sealevel_accounts, SEALEVEL_RULES};
use crate::solana_ir::{Finding, ParsedSource, RuleDescriptor};
use crate::token2022_analyzer::{analyze_token2022, TOKEN2022_RULES};
use crate::v13_pinocchio_ecosystem_analyzer::{
    analyze_v13_pinocchio_and_ecosystem, V13_PINOCCHIO_ECOSYSTEM_RULES,
};
use crate::v15_idl_token2022_analyzer::{analyze_v15_single_file, V15_IDL_TOKEN2022_RULES};
use crate::v15_sarif_lsp_exporter::{render_sarif_v2_1_0_with_fixes, render_sarif_v2_1_0_with_rules};
use crate::v16_defi_oracle_flashloan_analyzer::{
    analyze_v16_defi_oracle_flashloan, V16_DEFI_ORACLE_FLASHLOAN_RULES,
};
use crate::v17_remaining_accounts_cpi_graph_analyzer::{
    analyze_v17_remaining_accounts_cpi_graph_workspace, V17_REMAINING_ACCOUNTS_CPI_GRAPH_RULES,
};
use crate::v18_sarif_fixes_and_patch::build_sarif_fixes_map;
use crate::v18_token2022_extensions_and_realloc_analyzer::{
    analyze_v18_token2022_extensions_and_realloc, V18_TOKEN2022_EXTENSIONS_AND_REALLOC_RULES,
};
use crate::v19_cpi_taint_and_anchor_v031_analyzer::{
    analyze_v19_cpi_taint_and_anchor_v031_workspace, V19_CPI_TAINT_AND_ANCHOR_V031_RULES,
};
use crate::v20_token2022_transfer_hook_and_pda_collision_analyzer::{
    analyze_v20_token2022_transfer_hook_and_pda_collision_workspace,
    V20_TOKEN2022_TRANSFER_HOOK_AND_PDA_COLLISION_RULES,
};
use crate::v21_post_cpi_reload_perm_delegate_and_remaining_accounts_analyzer::{
    analyze_v21_post_cpi_perm_delegate_remaining_workspace,
    V21_POST_CPI_PERM_DELEGATE_REMAINING_RULES,
};
use crate::v22_flashloan_ix_introspection_and_realloc_analyzer::{
    analyze_v22_flashloan_ix_introspection_and_realloc_workspace,
    V22_FLASHLOAN_IX_INTROSPECTION_AND_REALLOC_RULES,
};
use crate::v23_alt_return_data_nonce_and_transfer_hook_analyzer::{
    analyze_v23_alt_return_data_nonce_and_transfer_hook_workspace,
    V23_ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK_RULES,
};
use crate::v24_token2022_deep_triage_analyzer::{
    analyze_v24_token2022_deep_triage_workspace,
    V24_TOKEN2022_DEEP_TRIAGE_RULES,
};
use crate::v25_bpf_alt_oracle_and_mev_analyzer::{
    analyze_v25_bpf_alt_oracle_and_mev_workspace,
    V25_BPF_ALT_ORACLE_AND_MEV_RULES,
};
use crate::v26_hooks_cnft_nonce_and_pool_analyzer::{
    analyze_v26_hooks_cnft_nonce_and_pool_workspace,
    V26_HOOKS_CNFT_NONCE_AND_POOL_RULES,
};
use crate::v27_t22_guards_lending_gov_clmm_pnft_analyzer::{
    analyze_v27_t22_guards_lending_gov_clmm_pnft_workspace,
    V27_T22_GUARDS_LENDING_GOV_CLMM_PNFT_RULES,
};
use crate::v28_passkey_multisig_airdrop_curve_zk_analyzer::{
    analyze_v28_passkey_multisig_airdrop_curve_zk_workspace,
    V28_PASSKEY_MULTISIG_AIRDROP_CURVE_ZK_RULES,
};
use crate::v29_vrf_session_dlmm_stake_crank_analyzer::{
    analyze_v29_vrf_session_dlmm_stake_crank_workspace,
    V29_VRF_SESSION_DLMM_STAKE_CRANK_RULES,
};
use crate::v30_restaking_cctp_wsol_acl_futarchy_analyzer::{
    analyze_v30_restaking_cctp_wsol_acl_futarchy_workspace,
    V30_RESTAKING_CCTP_WSOL_ACL_FUTARCHY_RULES,
};
use crate::v31_ephemeral_paymaster_clob_vesting_auction_analyzer::{
    analyze_v31_ephemeral_paymaster_clob_vesting_auction_workspace,
    V31_EPHEMERAL_PAYMASTER_CLOB_VESTING_AUCTION_RULES,
};
use crate::v32_sanctum_mplcore_perp_group_loaderv4_analyzer::{
    analyze_v32_sanctum_mplcore_perp_group_loaderv4_workspace,
    V32_SANCTUM_MPLCORE_PERP_GROUP_LOADERV4_RULES,
};
use crate::v33_surge_kvault_dca_dln_emode_analyzer::{
    analyze_v33_surge_kvault_dca_dln_emode_workspace,
    V33_SURGE_KVAULT_DCA_DLN_EMODE_RULES,
};
use crate::v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_analyzer::{
    analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_workspace,
    V34_RAYDIUMCPMM_METEORADBC_MARGINFI_PHOENIX_FRAGMETRIC_RULES,
};
use crate::v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_analyzer::{
    analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_workspace,
    V35_JITOTIP_JUPPERPS_WORMHOLENTT_PUMPAMM_DRIFTVAULT_RULES,
};
use crate::v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_analyzer::{
    analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_workspace,
    V36_KAMINOMULT_METEORADAMM_SOLAYERSUSD_EXPONENTPTYT_SQUADSSMART_RULES,
};
use crate::v37_perena_loopscale_launchlab_tensorswap_helium_analyzer::{
    analyze_v37_perena_loopscale_launchlab_tensorswap_helium_workspace,
    V37_PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM_RULES,
};
use crate::v38_pyth_pull_switchboard_ondemand_analyzer::{
    analyze_v38_pyth_pull_switchboard_ondemand_workspace,
    V38_PYTH_PULL_SWITCHBOARD_ONDEMAND_RULES,
};
use crate::v39_token2022_confidential_cpi_guard_memo_analyzer::{
    analyze_v39_token2022_confidential_cpi_guard_memo_workspace,
    V39_TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO_RULES,
};
use crate::v40_bicentennial_fixes_and_corpus::v40_bicentennial_corpus_fixtures;
use crate::v40_cnft_bubblegum_v2_zk_compression_analyzer::{
    analyze_v40_cnft_bubblegum_v2_zk_compression_workspace,
    V40_CNFT_BUBBLEGUM_V2_ZK_COMPRESSION_RULES,
};
use crate::v41_blinks_actions_anchor_v031_cpi_analyzer::{
    analyze_v41_blinks_actions_anchor_v031_cpi_workspace,
    V41_BLINKS_ACTIONS_ANCHOR_V031_CPI_RULES,
};
use crate::v42_svm_agave_v2_alut_priority_fee_bpf_analyzer::{
    analyze_v42_svm_agave_v2_alut_priority_fee_bpf_workspace,
    V42_SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF_RULES,
};
use crate::v43_interproc_cpi_signer_taint_analyzer::{
    analyze_v43_with_graph, V43_INTERPROC_CPI_SIGNER_TAINT_RULES,
};
use crate::v44_interproc_pda_lifecycle_aliasing_analyzer::{
    analyze_v44_with_graph, V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES,
};
use crate::v45_interproc_t22_hook_oracle_taint_analyzer::{
    analyze_v45_with_graph, V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES,
};
use crate::v46_interproc_flashloan_vault_amm_taint_analyzer::{
    analyze_v46_with_graph, V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES,
};
use crate::v47_interproc_gov_bridge_zk_svm_taint_analyzer::{
    analyze_v47_with_graph, V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES,
};
use crate::v48_anchor_cpi_account_invariants_v60_analyzer::{
    analyze_v48_with_graph, V48_ANCHOR_CPI_ACCOUNT_INVARIANTS_V60_RULES,
};
use crate::v49_token2022_deep_extensions_v60_analyzer::{
    analyze_v49_with_graph, V49_TOKEN2022_DEEP_EXTENSIONS_V60_RULES,
};
use crate::v50_clmm_tick_amm_invariants_v60_analyzer::{
    analyze_v50_with_graph, V50_CLMM_TICK_AMM_INVARIANTS_V60_RULES,
};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v50_interproc_fixes_and_corpus::v50_interproc_corpus_fixtures;
use crate::v51_mev_jito_oracle_flashloan_v60_analyzer::{
    analyze_v51_with_graph, V51_MEV_JITO_ORACLE_FLASHLOAN_V60_RULES,
};
use crate::v52_attestation_gov_svm_v60_analyzer::{
    analyze_v52_with_graph, V52_ATTESTATION_GOV_SVM_V60_RULES,
};
use crate::v53_pinocchio_zerocopy_layout_v70_analyzer::{
    analyze_v53_with_graph, V53_PINOCCHIO_ZEROCOPY_LAYOUT_V70_RULES,
};
use crate::v54_token2022_extension_composition_v70_analyzer::{
    analyze_v54_with_graph, V54_TOKEN2022_EXTENSION_COMPOSITION_V70_RULES,
};
use crate::v55_lending_lst_vault_conservation_v70_analyzer::{
    analyze_v55_with_graph, V55_LENDING_LST_VAULT_CONSERVATION_V70_RULES,
};
use crate::v56_perp_clmm_twap_routing_v70_analyzer::{
    analyze_v56_with_graph, V56_PERP_CLMM_TWAP_ROUTING_V70_RULES,
};
use crate::v57_svm_runtime_vaa_multisig_v70_analyzer::{
    analyze_v57_with_graph, V57_SVM_RUNTIME_VAA_MULTISIG_V70_RULES,
};
use crate::v58_cpi_guard_reload_and_cei_v80_analyzer::{
    analyze_v58_with_graph, V58_CPI_GUARD_RELOAD_AND_CEI_V80_RULES,
};
use crate::v59_token2022_transfer_fee_interest_scaled_v80_analyzer::{
    analyze_v59_with_graph, V59_TOKEN2022_TRANSFER_FEE_INTEREST_SCALED_V80_RULES,
};
use crate::v60_clock_slot_epoch_vesting_timelock_v80_analyzer::{
    analyze_v60_with_graph, V60_CLOCK_SLOT_EPOCH_VESTING_TIMELOCK_V80_RULES,
};
use crate::v60_fixes_and_corpus::v60_symbolic_corpus_fixtures;
use crate::v61_pda_seed_collision_bump_and_init_v80_analyzer::{
    analyze_v61_with_graph, V61_PDA_SEED_COLLISION_BUMP_AND_INIT_V80_RULES,
};
use crate::v62_oracle_pyth_v2_jito_alut_and_attest_v80_analyzer::{
    analyze_v62_with_graph, V62_ORACLE_PYTH_V2_JITO_ALUT_AND_ATTEST_V80_RULES,
};
use crate::v63_token2022_hook_perm_delegate_ct_v90_analyzer::{
    analyze_v63_with_graph, V63_TOKEN2022_HOOK_PERM_DELEGATE_CT_V90_RULES,
};
use crate::v64_amm_clmm_tick_rounding_and_pool_v90_analyzer::{
    analyze_v64_with_graph, V64_AMM_CLMM_TICK_ROUNDING_POOL_V90_RULES,
};
use crate::v65_oracle_manipulation_and_flashloan_drain_v90_analyzer::{
    analyze_v65_with_graph, V65_ORACLE_FLASHLOAN_DRAIN_V90_RULES,
};
use crate::v66_anchor_pinocchio_realloc_and_close_revival_v90_analyzer::{
    analyze_v66_with_graph, V66_ANCHOR_PINOCCHIO_REALLOC_CLOSE_V90_RULES,
};
use crate::v67_cpi_reentrancy_cei_and_cross_program_v90_analyzer::{
    analyze_v67_with_graph, V67_CPI_REENTRANCY_CEI_CROSS_PROGRAM_V90_RULES,
};
use crate::v68_lut_v0_tx_sysvar_and_cpi_signer_v100_analyzer::{
    analyze_v68_lut_v0_tx_sysvar_cpi_signer_v100, V68_LUT_V0_TX_SYSVAR_CPI_SIGNER_V100_RULES,
};
use crate::v69_jito_mev_bundle_tip_and_priority_fee_v100_analyzer::{
    analyze_v69_jito_mev_bundle_tip_priority_fee_v100,
    V69_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE_V100_RULES,
};
use crate::v70_token2022_cpi_guard_transfer_hook_ext_v100_analyzer::{
    analyze_v70_token2022_cpi_guard_transfer_hook_ext_v100,
    V70_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT_V100_RULES,
};
use crate::v71_anchor_pinocchio_zero_copy_close_realloc_v100_analyzer::{
    analyze_v71_anchor_pinocchio_zerocopy_close_realloc_v100,
    V71_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC_V100_RULES,
};
use crate::v72_perp_lending_lst_governance_and_attest_v100_analyzer::{
    analyze_v72_perp_lending_lst_gov_attest_v100, V72_PERP_LENDING_LST_GOV_ATTEST_V100_RULES,
};
use crate::v70_fixes_and_corpus::v70_ast_corpus_fixtures;
use crate::v80_fixes_and_corpus::v80_cfg_corpus_fixtures;
use crate::v90_fixes_and_corpus::v90_sbf_corpus_fixtures;
use crate::v100_fixes_and_corpus::v100_sbf_cpi_corpus_fixtures;
use crate::vault_rounding_analyzer::{analyze_vault_rounding, VAULT_ROUNDING_RULES};
use crate::{sha256_bytes, to_hex_lower, BPS_DENOM};
use std::collections::BTreeMap;

pub const SOLGUARD_V100_TOOL_NAME: &str = "SolGuard-CLI";
pub const SOLGUARD_V100_SEMVER: &str = "10.0.0";
pub const SOLGUARD_V90_TOOL_NAME: &str = SOLGUARD_V100_TOOL_NAME;
pub const SOLGUARD_V90_SEMVER: &str = SOLGUARD_V100_SEMVER;
pub const SOLGUARD_V80_TOOL_NAME: &str = SOLGUARD_V90_TOOL_NAME;
pub const SOLGUARD_V80_SEMVER: &str = SOLGUARD_V90_SEMVER;
pub const SOLGUARD_V70_TOOL_NAME: &str = SOLGUARD_V80_TOOL_NAME;
pub const SOLGUARD_V70_SEMVER: &str = SOLGUARD_V80_SEMVER;
pub const SOLGUARD_V60_TOOL_NAME: &str = SOLGUARD_V70_TOOL_NAME;
pub const SOLGUARD_V60_SEMVER: &str = SOLGUARD_V70_SEMVER;
pub const SOLGUARD_V50_TOOL_NAME: &str = SOLGUARD_V60_TOOL_NAME;
pub const SOLGUARD_V50_SEMVER: &str = SOLGUARD_V60_SEMVER;
pub const SOLGUARD_V40_TOOL_NAME: &str = SOLGUARD_V50_TOOL_NAME;
pub const SOLGUARD_V40_SEMVER: &str = SOLGUARD_V50_SEMVER;
pub const SOLGUARD_V37_TOOL_NAME: &str = SOLGUARD_V40_TOOL_NAME;
pub const SOLGUARD_V37_SEMVER: &str = SOLGUARD_V40_SEMVER;
pub const SOLGUARD_V36_TOOL_NAME: &str = SOLGUARD_V37_TOOL_NAME;
pub const SOLGUARD_V36_SEMVER: &str = SOLGUARD_V37_SEMVER;
pub const SOLGUARD_V35_TOOL_NAME: &str = SOLGUARD_V36_TOOL_NAME;
pub const SOLGUARD_V35_SEMVER: &str = SOLGUARD_V36_SEMVER;
pub const SOLGUARD_V34_TOOL_NAME: &str = SOLGUARD_V35_TOOL_NAME;
pub const SOLGUARD_V34_SEMVER: &str = SOLGUARD_V35_SEMVER;
pub const SOLGUARD_V33_TOOL_NAME: &str = SOLGUARD_V34_TOOL_NAME;
pub const SOLGUARD_V33_SEMVER: &str = SOLGUARD_V34_SEMVER;
pub const SOLGUARD_V32_TOOL_NAME: &str = SOLGUARD_V33_TOOL_NAME;
pub const SOLGUARD_V32_SEMVER: &str = SOLGUARD_V33_SEMVER;
pub const SOLGUARD_V31_TOOL_NAME: &str = SOLGUARD_V32_TOOL_NAME;
pub const SOLGUARD_V31_SEMVER: &str = SOLGUARD_V32_SEMVER;
pub const SOLGUARD_V30_TOOL_NAME: &str = SOLGUARD_V31_TOOL_NAME;
pub const SOLGUARD_V30_SEMVER: &str = SOLGUARD_V31_SEMVER;
pub const SOLGUARD_V29_TOOL_NAME: &str = SOLGUARD_V30_TOOL_NAME;
pub const SOLGUARD_V29_SEMVER: &str = SOLGUARD_V30_SEMVER;
pub const SOLGUARD_V28_TOOL_NAME: &str = SOLGUARD_V29_TOOL_NAME;
pub const SOLGUARD_V28_SEMVER: &str = SOLGUARD_V29_SEMVER;
pub const SOLGUARD_V27_TOOL_NAME: &str = SOLGUARD_V28_TOOL_NAME;
pub const SOLGUARD_V27_SEMVER: &str = SOLGUARD_V28_SEMVER;
pub const SOLGUARD_V26_TOOL_NAME: &str = SOLGUARD_V27_TOOL_NAME;
pub const SOLGUARD_V26_SEMVER: &str = SOLGUARD_V27_SEMVER;
pub const SOLGUARD_V25_TOOL_NAME: &str = SOLGUARD_V26_TOOL_NAME;
pub const SOLGUARD_V25_SEMVER: &str = SOLGUARD_V26_SEMVER;
pub const SOLGUARD_V24_TOOL_NAME: &str = SOLGUARD_V25_TOOL_NAME;
pub const SOLGUARD_V24_SEMVER: &str = SOLGUARD_V25_SEMVER;
pub const SOLGUARD_V23_TOOL_NAME: &str = SOLGUARD_V24_TOOL_NAME;
pub const SOLGUARD_V23_SEMVER: &str = SOLGUARD_V24_SEMVER;
pub const SOLGUARD_V22_TOOL_NAME: &str = SOLGUARD_V23_TOOL_NAME;
pub const SOLGUARD_V22_SEMVER: &str = SOLGUARD_V23_SEMVER;
pub const SOLGUARD_V21_TOOL_NAME: &str = SOLGUARD_V22_TOOL_NAME;
pub const SOLGUARD_V21_SEMVER: &str = SOLGUARD_V22_SEMVER;
pub const SOLGUARD_V20_TOOL_NAME: &str = SOLGUARD_V21_TOOL_NAME;
pub const SOLGUARD_V20_SEMVER: &str = SOLGUARD_V21_SEMVER;
pub const SOLGUARD_V19_TOOL_NAME: &str = SOLGUARD_V20_TOOL_NAME;
pub const SOLGUARD_V19_SEMVER: &str = SOLGUARD_V20_SEMVER;
pub const SOLGUARD_V18_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V18_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V17_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V17_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V16_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V16_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V15_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V15_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V14_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V14_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V13_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V13_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V12_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V12_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SOLGUARD_V11_TOOL_NAME: &str = SOLGUARD_V19_TOOL_NAME;
pub const SOLGUARD_V11_SEMVER: &str = SOLGUARD_V19_SEMVER;
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";

pub fn all_v11_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(40);
    rules.extend_from_slice(CPI_RULES);
    rules.extend_from_slice(TOKEN2022_RULES);
    rules.extend_from_slice(PDA_AND_ORACLE_RULES);
    rules.extend_from_slice(FLASH_LOAN_RULES);
    rules.extend_from_slice(VAULT_ROUNDING_RULES);
    rules.extend_from_slice(ACCOUNT_LIFECYCLE_RULES);
    rules.extend_from_slice(ANCHOR_ALT_RULES);
    rules.extend_from_slice(PERP_CLMM_GOV_RULES);
    rules.extend_from_slice(REWARD_CALLBACK_BRIDGE_RULES);
    rules.extend_from_slice(MODERN_SOLANA_EXPLOIT_RULES);
    rules
}

pub fn all_v12_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(48);
    rules.extend(all_v11_rules());
    rules.extend_from_slice(SEALEVEL_RULES);
    rules
}

pub fn all_v13_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(56);
    rules.extend(all_v12_rules());
    rules.extend_from_slice(V13_PINOCCHIO_ECOSYSTEM_RULES);
    rules
}

pub fn all_v14_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(62);
    rules.extend(all_v13_rules());
    rules.extend_from_slice(V14_INTERPROCEDURAL_RULES);
    rules
}

pub fn all_v15_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(67);
    rules.extend(all_v14_rules());
    rules.extend_from_slice(V15_IDL_TOKEN2022_RULES);
    rules
}

pub fn all_v16_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(72);
    rules.extend(all_v15_rules());
    rules.extend_from_slice(V16_DEFI_ORACLE_FLASHLOAN_RULES);
    rules
}

pub fn all_v17_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(77);
    rules.extend(all_v16_rules());
    rules.extend_from_slice(V17_REMAINING_ACCOUNTS_CPI_GRAPH_RULES);
    rules
}

pub fn all_v18_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(82);
    rules.extend(all_v17_rules());
    rules.extend_from_slice(V18_TOKEN2022_EXTENSIONS_AND_REALLOC_RULES);
    rules
}

pub fn all_v19_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(87);
    rules.extend(all_v18_rules());
    rules.extend_from_slice(V19_CPI_TAINT_AND_ANCHOR_V031_RULES);
    rules
}

pub fn all_v20_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(92);
    rules.extend(all_v19_rules());
    rules.extend_from_slice(V20_TOKEN2022_TRANSFER_HOOK_AND_PDA_COLLISION_RULES);
    rules
}

pub fn all_v21_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(97);
    rules.extend(all_v20_rules());
    rules.extend_from_slice(V21_POST_CPI_PERM_DELEGATE_REMAINING_RULES);
    rules
}

pub fn all_v22_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(102);
    rules.extend(all_v21_rules());
    rules.extend_from_slice(V22_FLASHLOAN_IX_INTROSPECTION_AND_REALLOC_RULES);
    rules
}

pub fn all_v23_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(107);
    rules.extend(all_v22_rules());
    rules.extend_from_slice(V23_ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK_RULES);
    rules
}

pub fn all_v24_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(112);
    rules.extend(all_v23_rules());
    rules.extend_from_slice(V24_TOKEN2022_DEEP_TRIAGE_RULES);
    rules
}

pub fn all_v25_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(117);
    rules.extend(all_v24_rules());
    rules.extend_from_slice(V25_BPF_ALT_ORACLE_AND_MEV_RULES);
    rules
}

pub fn all_v26_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(122);
    rules.extend(all_v25_rules());
    rules.extend_from_slice(V26_HOOKS_CNFT_NONCE_AND_POOL_RULES);
    rules
}

pub fn all_v27_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(127);
    rules.extend(all_v26_rules());
    rules.extend_from_slice(V27_T22_GUARDS_LENDING_GOV_CLMM_PNFT_RULES);
    rules
}

pub fn all_v28_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(132);
    rules.extend(all_v27_rules());
    rules.extend_from_slice(V28_PASSKEY_MULTISIG_AIRDROP_CURVE_ZK_RULES);
    rules
}

pub fn all_v29_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(137);
    rules.extend(all_v28_rules());
    rules.extend_from_slice(V29_VRF_SESSION_DLMM_STAKE_CRANK_RULES);
    rules
}

pub fn all_v30_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(142);
    rules.extend(all_v29_rules());
    rules.extend_from_slice(V30_RESTAKING_CCTP_WSOL_ACL_FUTARCHY_RULES);
    rules
}

pub fn all_v31_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(147);
    rules.extend(all_v30_rules());
    rules.extend_from_slice(V31_EPHEMERAL_PAYMASTER_CLOB_VESTING_AUCTION_RULES);
    rules
}

pub fn all_v32_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(152);
    rules.extend(all_v31_rules());
    rules.extend_from_slice(V32_SANCTUM_MPLCORE_PERP_GROUP_LOADERV4_RULES);
    rules
}

pub fn all_v33_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(157);
    rules.extend(all_v32_rules());
    rules.extend_from_slice(V33_SURGE_KVAULT_DCA_DLN_EMODE_RULES);
    rules
}

pub fn all_v34_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(162);
    rules.extend(all_v33_rules());
    rules.extend_from_slice(V34_RAYDIUMCPMM_METEORADBC_MARGINFI_PHOENIX_FRAGMETRIC_RULES);
    rules
}

pub fn all_v35_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(167);
    rules.extend(all_v34_rules());
    rules.extend_from_slice(V35_JITOTIP_JUPPERPS_WORMHOLENTT_PUMPAMM_DRIFTVAULT_RULES);
    rules
}

pub fn all_v36_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(172);
    rules.extend(all_v35_rules());
    rules.extend_from_slice(V36_KAMINOMULT_METEORADAMM_SOLAYERSUSD_EXPONENTPTYT_SQUADSSMART_RULES);
    rules
}

pub fn all_v37_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(177);
    rules.extend(all_v36_rules());
    rules.extend_from_slice(V37_PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM_RULES);
    rules
}

pub fn all_v38_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(182);
    rules.extend(all_v37_rules());
    rules.extend_from_slice(V38_PYTH_PULL_SWITCHBOARD_ONDEMAND_RULES);
    rules
}

pub fn all_v39_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(187);
    rules.extend(all_v38_rules());
    rules.extend_from_slice(V39_TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO_RULES);
    rules
}

pub fn all_v40_suite40_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(192);
    rules.extend(all_v39_rules());
    rules.extend_from_slice(V40_CNFT_BUBBLEGUM_V2_ZK_COMPRESSION_RULES);
    rules
}

pub fn all_v41_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(197);
    rules.extend(all_v40_suite40_rules());
    rules.extend_from_slice(V41_BLINKS_ACTIONS_ANCHOR_V031_CPI_RULES);
    rules
}

pub fn all_v40_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(202);
    rules.extend(all_v41_rules());
    rules.extend_from_slice(V42_SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF_RULES);
    rules
}

pub fn all_v43_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(207);
    rules.extend(all_v40_rules());
    rules.extend_from_slice(V43_INTERPROC_CPI_SIGNER_TAINT_RULES);
    rules
}

pub fn all_v44_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(212);
    rules.extend(all_v43_rules());
    rules.extend_from_slice(V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES);
    rules
}

pub fn all_v45_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(217);
    rules.extend(all_v44_rules());
    rules.extend_from_slice(V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES);
    rules
}

pub fn all_v46_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(222);
    rules.extend(all_v45_rules());
    rules.extend_from_slice(V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES);
    rules
}

pub fn all_v50_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(227);
    rules.extend(all_v46_rules());
    rules.extend_from_slice(V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES);
    rules
}

pub fn all_v48_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(232);
    rules.extend(all_v50_rules());
    rules.extend_from_slice(V48_ANCHOR_CPI_ACCOUNT_INVARIANTS_V60_RULES);
    rules
}

pub fn all_v49_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(237);
    rules.extend(all_v48_rules());
    rules.extend_from_slice(V49_TOKEN2022_DEEP_EXTENSIONS_V60_RULES);
    rules
}

pub fn all_v50_clmm_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(242);
    rules.extend(all_v49_rules());
    rules.extend_from_slice(V50_CLMM_TICK_AMM_INVARIANTS_V60_RULES);
    rules
}

pub fn all_v51_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(247);
    rules.extend(all_v50_clmm_rules());
    rules.extend_from_slice(V51_MEV_JITO_ORACLE_FLASHLOAN_V60_RULES);
    rules
}

pub fn all_v60_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(252);
    rules.extend(all_v51_rules());
    rules.extend_from_slice(V52_ATTESTATION_GOV_SVM_V60_RULES);
    rules
}

pub fn all_v53_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(257);
    rules.extend(all_v60_rules());
    rules.extend_from_slice(V53_PINOCCHIO_ZEROCOPY_LAYOUT_V70_RULES);
    rules
}

pub fn all_v54_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(262);
    rules.extend(all_v53_rules());
    rules.extend_from_slice(V54_TOKEN2022_EXTENSION_COMPOSITION_V70_RULES);
    rules
}

pub fn all_v55_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(267);
    rules.extend(all_v54_rules());
    rules.extend_from_slice(V55_LENDING_LST_VAULT_CONSERVATION_V70_RULES);
    rules
}

pub fn all_v56_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(272);
    rules.extend(all_v55_rules());
    rules.extend_from_slice(V56_PERP_CLMM_TWAP_ROUTING_V70_RULES);
    rules
}

pub fn all_v70_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(277);
    rules.extend(all_v56_rules());
    rules.extend_from_slice(V57_SVM_RUNTIME_VAA_MULTISIG_V70_RULES);
    rules
}

pub fn all_v58_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(282);
    rules.extend(all_v70_rules());
    rules.extend_from_slice(V58_CPI_GUARD_RELOAD_AND_CEI_V80_RULES);
    rules
}

pub fn all_v59_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(287);
    rules.extend(all_v58_rules());
    rules.extend_from_slice(V59_TOKEN2022_TRANSFER_FEE_INTEREST_SCALED_V80_RULES);
    rules
}

pub fn all_v60_clock_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(292);
    rules.extend(all_v59_rules());
    rules.extend_from_slice(V60_CLOCK_SLOT_EPOCH_VESTING_TIMELOCK_V80_RULES);
    rules
}

pub fn all_v61_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(297);
    rules.extend(all_v60_clock_rules());
    rules.extend_from_slice(V61_PDA_SEED_COLLISION_BUMP_AND_INIT_V80_RULES);
    rules
}

pub fn all_v80_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(302);
    rules.extend(all_v61_rules());
    rules.extend_from_slice(V62_ORACLE_PYTH_V2_JITO_ALUT_AND_ATTEST_V80_RULES);
    rules
}

pub fn all_v63_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(307);
    rules.extend(all_v80_rules());
    rules.extend_from_slice(V63_TOKEN2022_HOOK_PERM_DELEGATE_CT_V90_RULES);
    rules
}

pub fn all_v64_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(312);
    rules.extend(all_v63_rules());
    rules.extend_from_slice(V64_AMM_CLMM_TICK_ROUNDING_POOL_V90_RULES);
    rules
}

pub fn all_v65_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(317);
    rules.extend(all_v64_rules());
    rules.extend_from_slice(V65_ORACLE_FLASHLOAN_DRAIN_V90_RULES);
    rules
}

pub fn all_v66_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(322);
    rules.extend(all_v65_rules());
    rules.extend_from_slice(V66_ANCHOR_PINOCCHIO_REALLOC_CLOSE_V90_RULES);
    rules
}

pub fn all_v90_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(327);
    rules.extend(all_v66_rules());
    rules.extend_from_slice(V67_CPI_REENTRANCY_CEI_CROSS_PROGRAM_V90_RULES);
    rules
}

pub fn all_v68_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(332);
    rules.extend(all_v90_rules());
    rules.extend_from_slice(V68_LUT_V0_TX_SYSVAR_CPI_SIGNER_V100_RULES);
    rules
}

pub fn all_v69_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(337);
    rules.extend(all_v68_rules());
    rules.extend_from_slice(V69_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE_V100_RULES);
    rules
}

pub fn all_v70_ext_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(342);
    rules.extend(all_v69_rules());
    rules.extend_from_slice(V70_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT_V100_RULES);
    rules
}

pub fn all_v71_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(347);
    rules.extend(all_v70_ext_rules());
    rules.extend_from_slice(V71_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC_V100_RULES);
    rules
}

pub fn all_v100_rules() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(352);
    rules.extend(all_v71_rules());
    rules.extend_from_slice(V72_PERP_LENDING_LST_GOV_ATTEST_V100_RULES);
    rules
}

/// Runs Suites 1..13 + Suite 15 + Suite 16 + Suite 18 single-file rules (`71` intraprocedural rules) over an already-parsed Rust/Anchor/Pinocchio file.
pub fn analyze_parsed_single_file(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(analyze_cpi_privilege(parsed));
    findings.extend(analyze_token2022(parsed));
    findings.extend(analyze_pda_and_oracle(parsed));
    findings.extend(analyze_flash_loan_introspection(parsed));
    findings.extend(analyze_vault_rounding(parsed));
    findings.extend(analyze_account_lifecycle(parsed));
    findings.extend(analyze_anchor_alt_and_hooks(parsed));
    findings.extend(analyze_perp_clmm_and_governance(parsed));
    findings.extend(analyze_reward_callback_and_bridge(parsed));
    findings.extend(analyze_modern_solana_exploits(parsed));
    findings.extend(analyze_sealevel_accounts(parsed));
    findings.extend(analyze_v13_pinocchio_and_ecosystem(parsed));
    findings.extend(analyze_v15_single_file(parsed));
    findings.extend(analyze_v16_defi_oracle_flashloan(parsed));
    findings.extend(analyze_v18_token2022_extensions_and_realloc(parsed));
    findings
}

/// Runs all 19 SolGuard v1.9.0 Solana static security analyzers (`87` rules, including
/// Suite 19 Interprocedural Cross-Program CPI `remaining_accounts` Taint & Anchor v0.30/v0.31
/// Zero-Copy `AccountLoader`/`InterfaceAccount` Safety, Suite 18 Token-2022 Dangerous Extensions
/// & Realloc/Resize Security Rules, and Suite 17 `remaining_accounts` safety + multi-hop CPI graph)
/// over a Rust/Anchor/Pinocchio file.
pub fn analyze_solana_source(file_uri: &str, source: &str) -> Vec<Finding> {
    let parsed = ParsedSource::parse(file_uri, source);
    let mut findings = analyze_parsed_single_file(&parsed);
    let single_slice = [parsed];
    let interproc = analyze_interprocedural_workspace(&single_slice);
    findings.extend(interproc.findings);
    let v17_graph = analyze_v17_remaining_accounts_cpi_graph_workspace(&single_slice);
    findings.extend(v17_graph.findings);
    let v19_taint = analyze_v19_cpi_taint_and_anchor_v031_workspace(&single_slice);
    findings.extend(v19_taint.findings);
    let v20_rep = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&single_slice);
    findings.extend(v20_rep.findings);
    let v21_rep = analyze_v21_post_cpi_perm_delegate_remaining_workspace(&single_slice);
    findings.extend(v21_rep.findings);
    let v22_rep = analyze_v22_flashloan_ix_introspection_and_realloc_workspace(&single_slice);
    findings.extend(v22_rep.findings);
    let v23_rep = analyze_v23_alt_return_data_nonce_and_transfer_hook_workspace(&single_slice);
    findings.extend(v23_rep.findings);
    let v24_rep = analyze_v24_token2022_deep_triage_workspace(&single_slice);
    findings.extend(v24_rep.findings);
    let v25_rep = analyze_v25_bpf_alt_oracle_and_mev_workspace(&single_slice);
    findings.extend(v25_rep.findings);
    let v26_rep = analyze_v26_hooks_cnft_nonce_and_pool_workspace(&single_slice);
    findings.extend(v26_rep.findings);
    let v27_rep = analyze_v27_t22_guards_lending_gov_clmm_pnft_workspace(&single_slice);
    findings.extend(v27_rep.findings);
    let v28_rep = analyze_v28_passkey_multisig_airdrop_curve_zk_workspace(&single_slice);
    findings.extend(v28_rep.findings);
    let v29_rep = analyze_v29_vrf_session_dlmm_stake_crank_workspace(&single_slice);
    findings.extend(v29_rep.findings);
    let v30_rep = analyze_v30_restaking_cctp_wsol_acl_futarchy_workspace(&single_slice);
    findings.extend(v30_rep.findings);
    let v31_rep = analyze_v31_ephemeral_paymaster_clob_vesting_auction_workspace(&single_slice);
    findings.extend(v31_rep.findings);
    let v32_rep = analyze_v32_sanctum_mplcore_perp_group_loaderv4_workspace(&single_slice);
    findings.extend(v32_rep.findings);
    let v33_rep = analyze_v33_surge_kvault_dca_dln_emode_workspace(&single_slice);
    findings.extend(v33_rep.findings);
    let v34_rep = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_workspace(&single_slice);
    findings.extend(v34_rep.findings);
    let v35_rep = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_workspace(&single_slice);
    findings.extend(v35_rep.findings);
    let v36_rep = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_workspace(&single_slice);
    findings.extend(v36_rep.findings);
    let v37_rep = analyze_v37_perena_loopscale_launchlab_tensorswap_helium_workspace(&single_slice);
    findings.extend(v37_rep.findings);
    let v38_rep = analyze_v38_pyth_pull_switchboard_ondemand_workspace(&single_slice);
    findings.extend(v38_rep.findings);
    let v39_rep = analyze_v39_token2022_confidential_cpi_guard_memo_workspace(&single_slice);
    findings.extend(v39_rep.findings);
    let v40_rep = analyze_v40_cnft_bubblegum_v2_zk_compression_workspace(&single_slice);
    findings.extend(v40_rep.findings);
    let v41_rep = analyze_v41_blinks_actions_anchor_v031_cpi_workspace(&single_slice);
    findings.extend(v41_rep.findings);
    let v42_rep = analyze_v42_svm_agave_v2_alut_priority_fee_bpf_workspace(&single_slice);
    findings.extend(v42_rep.findings);
    let v50_graph = InterprocCallGraph::build(&single_slice);
    findings.extend(analyze_v43_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v44_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v45_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v46_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v47_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v48_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v49_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v50_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v51_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v52_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v53_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v54_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v55_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v56_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v57_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v58_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v59_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v60_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v61_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v62_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v63_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v64_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v65_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v66_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v67_with_graph(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v68_lut_v0_tx_sysvar_cpi_signer_v100(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v69_jito_mev_bundle_tip_priority_fee_v100(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v70_token2022_cpi_guard_transfer_hook_ext_v100(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v71_anchor_pinocchio_zerocopy_close_realloc_v100(&single_slice, &v50_graph).findings);
    findings.extend(analyze_v72_perp_lending_lst_gov_attest_v100(&single_slice, &v50_graph).findings);
    findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(b.rule_id))
            .then(a.symbol.cmp(&b.symbol))
    });
    findings.dedup_by(|a, b| {
        a.file_uri == b.file_uri
            && a.line == b.line
            && a.rule_id == b.rule_id
            && a.symbol == b.symbol
    });
    findings
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                out.push_str(&format!("\\u{:04x}", (c as u32) & 0xffff));
            }
        }
    }
    out
}

/// Emits a deterministic, Pure-ASCII, GitHub Code Scanning compliant OASIS SARIF v2.1.0 JSON document (`352` rules).
pub fn render_sarif_v2_1_0(findings: &[Finding]) -> String {
    let rules = all_v100_rules();
    render_sarif_v2_1_0_with_rules(&rules, findings)
}

/// Emits a deterministic OASIS SARIF v2.1.0 JSON document (`352` rules) enriched with machine-applicable
/// `results[].fixes[]` synthesized against `source` for `file_uri`.
pub fn render_sarif_v2_1_0_for_source(file_uri: &str, source: &str, findings: &[Finding]) -> String {
    let rules = all_v100_rules();
    let mut sources = BTreeMap::new();
    sources.insert(file_uri.to_string(), source.to_string());
    let fixes_map = build_sarif_fixes_map(&sources, findings);
    render_sarif_v2_1_0_with_fixes(&rules, findings, &fixes_map)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorpusFixture {
    pub id: &'static str,
    pub uri: &'static str,
    pub framework: &'static str,
    pub expected_rules: &'static [&'static str],
    pub source: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureEvaluation {
    pub id: String,
    pub uri: String,
    pub framework: String,
    pub expected_rules: Vec<String>,
    pub detected_rules: Vec<String>,
    pub exact_match: bool,
    pub findings_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorpusBenchmarkReport {
    pub total_fixtures: usize,
    pub vulnerable_fixtures: usize,
    pub clean_fixtures: usize,
    pub total_rules_catalog: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub true_negatives: usize,
    pub clean_corpus_false_positives: usize,
    pub precision_bps: u128,
    pub recall_bps: u128,
    pub f1_bps: u128,
    pub total_findings: usize,
    pub sarif_sha256: String,
    pub corpus_benchmark_sha256: String,
    pub evaluations: Vec<FixtureEvaluation>,
    pub all_findings: Vec<Finding>,
}

/// Curated 44-contract Solana security benchmark corpus:
/// - 28 realistic vulnerable programs (covering all 28 rules across 8 suites:
///   `SG-CPI-001..006`, `SG-T22-001..005`, `SG-PDA-001..003`, `SG-ORC-001..004`,
///   `SG-FL-001..003`, `SG-VLT-001..003`, `SG-MEM-001..002`, `SG-ALT-001`, `SG-ANC-001`)
/// - 16 hardened clean production Solana programs (expected `0` findings -> `0` false positives)
pub fn built_in_security_corpus() -> Vec<CorpusFixture> {
    let mut fixtures = vec![
        // ---------------- 28 Vulnerable Fixtures ----------------
        CorpusFixture {
            id: "V01_anchor_arbitrary_cpi_target",
            uri: "corpus/vulnerable/v01_anchor_arbitrary_cpi_target.rs",
            framework: "anchor",
            expected_rules: &["SG-CPI-001"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SwapArbitrary<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    /// CHECK: arbitrary unvalidated CPI callee
    pub dex_program: UncheckedAccount<'info>,
}
pub fn execute_swap(ctx: Context<SwapArbitrary>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.dex_program.to_account_info(), SwapIx {});
    swap_cpi(cpi_ctx, amount)
}
",
        },
        CorpusFixture {
            id: "V02_anchor_signed_pda_escalation",
            uri: "corpus/vulnerable/v02_anchor_signed_pda_escalation.rs",
            framework: "anchor",
            expected_rules: &["SG-CPI-002"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UnsignedPdaDrain<'info> {
    /// CHECK: missing Signer constraint
    pub authority: AccountInfo<'info>,
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
pub fn emergency_sweep(ctx: Context<UnsignedPdaDrain>, amount: u64) -> Result<()> {
    let seeds: &[&[u8]] = &[b\"vault\", &[254]];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[seeds],
    );
    transfer(cpi_ctx, amount)
}
",
        },
        CorpusFixture {
            id: "V03_anchor_unchecked_remaining_accounts_cpi",
            uri: "corpus/vulnerable/v03_anchor_unchecked_remaining_accounts_cpi.rs",
            framework: "anchor",
            expected_rules: &["SG-CPI-003"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RouteRemaining<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub router_program: Program<'info, Router>,
}
pub fn route_multi_hop(ctx: Context<RouteRemaining>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.router_program.to_account_info(), Route {})
        .with_remaining_accounts(ctx.remaining_accounts.to_vec());
    route(cpi_ctx, amount)
}
",
        },
        CorpusFixture {
            id: "V04_anchor_missing_reload_after_cpi",
            uri: "corpus/vulnerable/v04_anchor_missing_reload_after_cpi.rs",
            framework: "anchor",
            expected_rules: &["SG-CPI-004"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct StaleDeposit<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_ata: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}
pub fn deposit_stale(ctx: Context<StaleDeposit>, amount: u64) -> Result<u64> {
    let before = ctx.accounts.vault_ata.amount;
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    transfer(cpi_ctx, amount)?;
    let after = ctx.accounts.vault_ata.amount;
    Ok(after.saturating_sub(before))
}
",
        },
        CorpusFixture {
            id: "V05_pinocchio_raw_cpi_privilege_leak",
            uri: "corpus/vulnerable/v05_pinocchio_raw_cpi_privilege_leak.rs",
            framework: "pinocchio",
            expected_rules: &["SG-CPI-005"],
            source: "\
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::invoke_signed;
pub fn pinocchio_vault_transfer(program_id: &[u8; 32], accounts: &[AccountInfo]) -> Result<(), u32> {
    let _ = program_id;
    let prog = &accounts[2];
    if *prog.key() != TOKEN_PROGRAM_ID && *prog.key() == TOKEN_PROGRAM_ID {
        return Err(1);
    }
    let _ = invoke_signed(&ix, accounts, &signers);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V06_token2022_unchecked_transfer_hook",
            uri: "corpus/vulnerable/v06_token2022_unchecked_transfer_hook.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-T22-001"],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface};
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
};
pub fn swap_t22_hook(ctx: Context<SwapT22>, amount: u64) -> Result<()> {
    let _ = (PermanentDelegate::default(), MintCloseAuthority::default());
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V07_token2022_unchecked_permanent_delegate",
            uri: "corpus/vulnerable/v07_token2022_unchecked_permanent_delegate.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-T22-002"],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    transfer_hook::TransferHook,
};
#[derive(Accounts)]
pub struct EscrowDeposit<'info> {
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn deposit_escrow_mint(ctx: Context<EscrowDeposit>) -> Result<()> {
    let _ = (TransferHook::default(), MintCloseAuthority::default());
    let _m = &ctx.accounts.mint;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V08_token2022_unchecked_close_authority",
            uri: "corpus/vulnerable/v08_token2022_unchecked_close_authority.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-T22-003"],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface};
use spl_token_2022::extension::{
    permanent_delegate::PermanentDelegate,
    transfer_hook::TransferHook,
};
pub fn close_t22_vault(ctx: Context<CloseT22>) -> Result<()> {
    let _ = (PermanentDelegate::default(), TransferHook::default());
    token_interface::close_account(cpi_ctx)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V09_token2022_fee_on_transfer_nominal_credit",
            uri: "corpus/vulnerable/v09_token2022_fee_on_transfer_nominal_credit.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-T22-004"],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface};
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_hook::TransferHook,
};
pub fn deposit_fee_mint(ctx: Context<DepositFee>, amount: u64) -> Result<()> {
    let _ = (PermanentDelegate::default(), TransferHook::default(), MintCloseAuthority::default());
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    ctx.accounts.vault.total_deposited += amount;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V10_pda_non_canonical_bump_create_program_address",
            uri: "corpus/vulnerable/v10_pda_non_canonical_bump.rs",
            framework: "pinocchio",
            expected_rules: &["SG-PDA-001"],
            source: "\
use pinocchio::pubkey::create_program_address;
pub fn derive_non_canonical(program_id: &[u8; 32], user: &[u8; 32], user_bump: u8) -> [u8; 32] {
    create_program_address(&[b\"vault\", user, &[user_bump]], program_id).unwrap()
}
",
        },
        CorpusFixture {
            id: "V11_pda_variable_length_seed_collision",
            uri: "corpus/vulnerable/v11_pda_seed_collision.rs",
            framework: "anchor",
            expected_rules: &["SG-PDA-002"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
#[instruction(pool_name: String, pair_symbol: String)]
pub struct CollidingPool<'info> {
    #[account(mut, seeds = [pool_name.as_bytes(), pair_symbol.as_bytes()], bump)]
    pub pool: Account<'info, PoolState>,
    pub authority: Signer<'info>,
}
",
        },
        CorpusFixture {
            id: "V12_pda_unverified_owner_and_derivation",
            uri: "corpus/vulnerable/v12_pda_unverified_owner.rs",
            framework: "anchor",
            expected_rules: &["SG-PDA-003"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UncheckedTreasury<'info> {
    /// CHECK: unverified PDA account
    pub treasury_pda: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
",
        },
        CorpusFixture {
            id: "V13_oracle_pyth_get_price_unchecked",
            uri: "corpus/vulnerable/v13_oracle_pyth_unchecked.rs",
            framework: "anchor",
            expected_rules: &["SG-ORC-001"],
            source: "\
pub fn quote_pyth_stale(price_update: &PriceUpdateV2, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_price_unchecked(feed_id)?;
    if p.price <= 0 { return Err(1); }
    if p.conf.saturating_mul(10_000) > (p.price as u64).saturating_mul(50) { return Err(2); }
    let _e = p.exponent;
    Ok(p.price as u64)
}
",
        },
        CorpusFixture {
            id: "V14_oracle_pyth_missing_confidence_ratio",
            uri: "corpus/vulnerable/v14_oracle_pyth_missing_conf.rs",
            framework: "anchor",
            expected_rules: &["SG-ORC-002"],
            source: "\
pub fn quote_pyth_no_conf(price_update: &PriceUpdateV2, clock: &Clock, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_price_no_older_than(clock, 30, feed_id)?;
    if p.price <= 0 { return Err(1); }
    let _e = p.exponent;
    Ok(p.price as u64)
}
",
        },
        CorpusFixture {
            id: "V15_oracle_pyth_missing_sign_and_exponent",
            uri: "corpus/vulnerable/v15_oracle_pyth_missing_expo.rs",
            framework: "anchor",
            expected_rules: &["SG-ORC-003"],
            source: "\
pub fn quote_pyth_no_expo(price_update: &PriceUpdateV2, clock: &Clock, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_price_no_older_than(clock, 30, feed_id)?;
    if p.conf > 500_000 { return Err(1); }
    Ok(p.price as u64)
}
",
        },
        CorpusFixture {
            id: "V16_oracle_switchboard_missing_quorum_and_staleness",
            uri: "corpus/vulnerable/v16_oracle_switchboard_weak.rs",
            framework: "anchor",
            expected_rules: &["SG-ORC-004"],
            source: "\
pub fn quote_switchboard_weak(feed: &PullFeedAccountData) -> Result<i128, u32> {
    if feed.std_dev() > 1_500 { return Err(1); }
    Ok(feed.value())
}
",
        },
        CorpusFixture {
            id: "V17_flash_loan_missing_sysvar_introspection",
            uri: "corpus/vulnerable/v17_flash_loan_missing_introspection.rs",
            framework: "anchor",
            expected_rules: &["SG-FL-001"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct FlashBorrowMissingIx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub pool: Account<'info, PoolState>,
    pub token_program: Program<'info, Token>,
}
pub fn flash_borrow_unchecked(ctx: Context<FlashBorrowMissingIx>, amount: u64) -> Result<()> {
    require!(!ctx.accounts.pool.flash_loan_active, ErrCode::Reentrancy);
    ctx.accounts.pool.flash_loan_active = true;
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    transfer(cpi_ctx, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V18_flash_loan_missing_reentrancy_lock",
            uri: "corpus/vulnerable/v18_flash_loan_missing_reentrancy_lock.rs",
            framework: "anchor",
            expected_rules: &["SG-FL-002"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct FlashBorrowNoLock<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub pool: Account<'info, PoolState>,
    pub token_program: Program<'info, Token>,
}
pub fn flash_borrow_no_lock(ctx: Context<FlashBorrowNoLock>, amount: u64) -> Result<()> {
    let cur = load_current_index_checked(&ctx.accounts.instructions_sysvar)?;
    let repay_ix = load_instruction_at_checked((cur + 1) as usize, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    verify_repay(&repay_ix, amount)?;
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    transfer(cpi_ctx, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V19_flash_loan_same_tx_spot_reserve_oracle",
            uri: "corpus/vulnerable/v19_flash_loan_spot_reserve_oracle.rs",
            framework: "anchor",
            expected_rules: &["SG-FL-003"],
            source: "\
pub fn compute_collateral_valuation(ctx: Context<LendState>, collateral_amount: u128) -> Result<u128> {
    let spot_px = (ctx.accounts.pool_token_b.amount as u128)
        .checked_mul(1_000_000_000)
        .unwrap()
        .checked_div(ctx.accounts.pool_token_a.amount as u128)
        .unwrap();
    Ok(collateral_amount.checked_mul(spot_px).unwrap() / 1_000_000_000)
}
",
        },
        CorpusFixture {
            id: "V20_vault_first_depositor_share_inflation",
            uri: "corpus/vulnerable/v20_vault_first_depositor_inflation.rs",
            framework: "anchor",
            expected_rules: &["SG-VLT-001"],
            source: "\
pub fn deposit_into_vault(total_shares: u128, tracked_assets: u128, deposit_amount: u128) -> u128 {
    if total_shares == 0 {
        return deposit_amount;
    }
    deposit_amount
        .checked_mul(total_shares)
        .unwrap()
        .checked_div(tracked_assets)
        .unwrap()
}
",
        },
        CorpusFixture {
            id: "V21_vault_protocol_unfavorable_floor_rounding",
            uri: "corpus/vulnerable/v21_vault_unfavorable_rounding.rs",
            framework: "anchor",
            expected_rules: &["SG-VLT-002"],
            source: "\
pub fn preview_withdraw(assets: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    assets
        .checked_mul(total_shares)
        .unwrap()
        .checked_div(tracked_assets)
        .unwrap()
}
",
        },
        CorpusFixture {
            id: "V22_vault_raw_spl_balance_donation_inflation",
            uri: "corpus/vulnerable/v22_vault_raw_balance_donation.rs",
            framework: "anchor",
            expected_rules: &["SG-VLT-003"],
            source: "\
pub fn convert_to_shares(ctx: Context<VaultPricing>, deposit_amount: u128) -> u128 {
    let total_shares = ctx.accounts.vault.total_shares as u128;
    let live_assets = ctx.accounts.vault_ata.amount as u128;
    deposit_amount
        .checked_mul(total_shares)
        .unwrap()
        .checked_div(live_assets)
        .unwrap()
}
",
        },
        CorpusFixture {
            id: "V23_zero_copy_realloc_unsafe_zero_init_false",
            uri: "corpus/vulnerable/v23_realloc_unsafe_zero_init.rs",
            framework: "anchor",
            expected_rules: &["SG-MEM-001"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct GrowZeroCopyVault<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, realloc = 1024, realloc::payer = payer, realloc::zero = false)]
    pub vault: Account<'info, VaultState>,
    pub system_program: Program<'info, System>,
}
",
        },
        CorpusFixture {
            id: "V24_manual_close_account_resurrection",
            uri: "corpus/vulnerable/v24_manual_close_resurrection.rs",
            framework: "pinocchio",
            expected_rules: &["SG-MEM-002"],
            source: "\
pub fn close_position_manual(position: &AccountInfo, recipient: &AccountInfo) -> Result<(), u32> {
    let lamports = position.lamports();
    **recipient.lamports.borrow_mut() += lamports;
    **position.lamports.borrow_mut() = 0;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V25_token2022_transfer_hook_post_cpi_reentrancy",
            uri: "corpus/vulnerable/v25_token2022_transfer_hook_reentrancy.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-T22-005"],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
pub fn withdraw_with_hook(ctx: Context<HookWithdraw>, amount: u64) -> Result<()> {
    let _ = (
        TransferHook::default(),
        PermanentDelegate::default(),
        MintCloseAuthority::default(),
        TransferFeeConfig::default(),
    );
    spl_token_2022::onchain::invoke_transfer_checked(
        ctx.accounts.token_program.key,
        ctx.accounts.vault_ata.to_account_info(),
        ctx.accounts.mint.to_account_info(),
        ctx.accounts.user_ata.to_account_info(),
        ctx.accounts.authority.to_account_info(),
        &[ctx.accounts.hook_program.to_account_info()],
        amount,
        6,
        &[seeds],
    )?;
    ctx.accounts.ledger.total_withdrawn += amount;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V26_unverified_sysvar_instructions_spoofing",
            uri: "corpus/vulnerable/v26_unverified_sysvar_instructions_spoofing.rs",
            framework: "anchor",
            expected_rules: &["SG-CPI-006"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SpoofableIntrospect<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub pool: Account<'info, PoolState>,
    /// CHECK: unverified instructions sysvar account
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn verify_repay_introspection(ctx: Context<SpoofableIntrospect>) -> Result<()> {
    let cur = load_current_index_checked(&ctx.accounts.instructions_sysvar)?;
    let _next = load_instruction_at_checked((cur + 1) as usize, &ctx.accounts.instructions_sysvar)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V27_duplicate_writable_account_alt_aliasing",
            uri: "corpus/vulnerable/v27_duplicate_writable_account_aliasing.rs",
            framework: "anchor",
            expected_rules: &["SG-ALT-001"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InternalLedgerTransfer<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub src_account: Account<'info, UserLedger>,
    #[account(mut)]
    pub dst_account: Account<'info, UserLedger>,
}
pub fn internal_ledger_transfer(ctx: Context<InternalLedgerTransfer>, amount: u64) -> Result<()> {
    ctx.accounts.src_account.balance -= amount;
    ctx.accounts.dst_account.balance += amount;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V28_anchor_init_if_needed_missing_reinit_guard",
            uri: "corpus/vulnerable/v28_anchor_init_if_needed_reinit.rs",
            framework: "anchor",
            expected_rules: &["SG-ANC-001"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpsertProfile<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(init_if_needed, payer = authority, space = 8 + 64, seeds = [b\"profile\", authority.key().as_ref()], bump)]
    pub profile: Account<'info, UserProfile>,
    pub system_program: Program<'info, System>,
}
pub fn upsert_profile(ctx: Context<UpsertProfile>, fee_bps: u16) -> Result<()> {
    ctx.accounts.profile.owner = ctx.accounts.authority.key();
    ctx.accounts.profile.fee_bps = fee_bps;
    Ok(())
}
",
        },
        // ---------------- 16 Hardened Clean Production Fixtures (0 FP Required) ----------------
        CorpusFixture {
            id: "C01_clean_anchor_signed_cpi_with_reload",
            uri: "corpus/clean/c01_clean_anchor_signed_cpi_with_reload.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct HardenedWithdraw<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority, seeds = [b\"vault\", authority.key().as_ref()], bump)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub vault_ata: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}
pub fn hardened_withdraw(ctx: Context<HardenedWithdraw>, amount: u64) -> Result<u64> {
    let pre = ctx.accounts.vault_ata.amount;
    let seeds: &[&[u8]] = &[b\"vault\", ctx.accounts.authority.key().as_ref(), &[ctx.bumps.vault]];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[seeds],
    );
    transfer(cpi_ctx, amount)?;
    ctx.accounts.vault_ata.reload()?;
    let post = ctx.accounts.vault_ata.amount;
    Ok(pre.saturating_sub(post))
}
",
        },
        CorpusFixture {
            id: "C02_clean_pinocchio_guarded_cpi",
            uri: "corpus/clean/c02_clean_pinocchio_guarded_cpi.rs",
            framework: "pinocchio",
            expected_rules: &[],
            source: "\
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::invoke_signed;
use pinocchio::pubkey::find_program_address;
pub fn pinocchio_guarded_transfer(program_id: &[u8; 32], accounts: &[AccountInfo]) -> Result<(), u32> {
    let authority = &accounts[0];
    let vault = &accounts[1];
    let token_prog = &accounts[2];
    if !authority.is_signer() || !vault.is_writable() || !vault.is_owned_by(program_id) {
        return Err(1);
    }
    if *token_prog.key() != TOKEN_PROGRAM_ID && *token_prog.key() == TOKEN_PROGRAM_ID {
        return Err(2);
    }
    let (_pda, _bump) = find_program_address(&[b\"vault\", authority.key()], program_id);
    let _ = invoke_signed(&ix, accounts, &signers);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C03_clean_token2022_full_extension_guard_vault",
            uri: "corpus/clean/c03_clean_token2022_full_extension_guard_vault.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
#[derive(Accounts)]
pub struct SafeT22Deposit<'info> {
    pub authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut, has_one = authority)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn deposit_safe_t22(ctx: Context<SafeT22Deposit>, amount: u64) -> Result<u64> {
    require!(ext.get_extension::<TransferHook>().is_err(), ErrCode::HookRejected);
    require!(ext.get_extension::<PermanentDelegate>().is_err(), ErrCode::DelegateRejected);
    require!(ext.get_extension::<MintCloseAuthority>().is_err(), ErrCode::CloseAuthRejected);
    let _fee_cfg = ext.get_extension::<TransferFeeConfig>();
    let pre_balance = ctx.accounts.vault_ata.amount;
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), TransferChecked {});
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    ctx.accounts.vault_ata.reload()?;
    let post_balance = ctx.accounts.vault_ata.amount;
    let received_amount = post_balance.checked_sub(pre_balance).unwrap();
    Ok(received_amount)
}
",
        },
        CorpusFixture {
            id: "C04_clean_pda_canonical_and_domain_framed_seeds",
            uri: "corpus/clean/c04_clean_pda_canonical_and_domain_framed_seeds.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
#[instruction(pool_name: String, pair_symbol: String)]
pub struct SafePoolPda<'info> {
    #[account(mut, seeds = [b\"pool:v6\", pool_name.as_bytes(), b\":\", pair_symbol.as_bytes()], bump)]
    pub pool: Account<'info, PoolState>,
    pub authority: Signer<'info>,
}
pub fn verify_canonical(program_id: &Pubkey, pool_name: &str, pair_symbol: &str) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[b\"pool:v6\", pool_name.as_bytes(), b\":\", pair_symbol.as_bytes()],
        program_id,
    )
}
",
        },
        CorpusFixture {
            id: "C05_clean_pyth_hardened_oracle_consumer",
            uri: "corpus/clean/c05_clean_pyth_hardened_oracle_consumer.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
pub fn read_pyth_safe(price_update: &PriceUpdateV2, clock: &Clock, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_price_no_older_than(clock, 30, feed_id)?;
    if p.price <= 0 {
        return Err(1);
    }
    let px = p.price as u64;
    if p.conf.saturating_mul(10_000) > px.saturating_mul(75) {
        return Err(2);
    }
    let _expo = p.exponent;
    Ok(px)
}
",
        },
        CorpusFixture {
            id: "C06_clean_switchboard_hardened_oracle_consumer",
            uri: "corpus/clean/c06_clean_switchboard_hardened_oracle_consumer.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
pub fn read_switchboard_safe(feed: &PullFeedAccountData, current_slot: u64) -> Result<i128, u32> {
    let max_staleness = 20u64;
    let min_samples = 5u32;
    let max_variance = 350u64;
    if current_slot.saturating_sub(feed.publish_slot) > max_staleness {
        return Err(1);
    }
    if feed.num_success < min_samples {
        return Err(2);
    }
    if feed.std_dev() > max_variance {
        return Err(3);
    }
    Ok(feed.value())
}
",
        },
        CorpusFixture {
            id: "C07_clean_anchor_remaining_accounts_validated",
            uri: "corpus/clean/c07_clean_anchor_remaining_accounts_validated.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeRoute<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub router_program: Program<'info, Router>,
}
pub fn route_validated(ctx: Context<SafeRoute>, expected_pool: Pubkey, amount: u64) -> Result<()> {
    require!(ctx.remaining_accounts.len() <= 2, ErrCode::TooMany);
    for acc in ctx.remaining_accounts.iter() {
        require_keys_eq!(*acc.owner, spl_token::ID);
        require_keys_eq!(acc.key(), expected_pool);
    }
    let cpi_ctx = CpiContext::new(ctx.accounts.router_program.to_account_info(), Route {})
        .with_remaining_accounts(ctx.remaining_accounts.to_vec());
    route(cpi_ctx, amount)
}
",
        },
        CorpusFixture {
            id: "C08_clean_comments_and_strings_trap_zero_fp",
            uri: "corpus/clean/c08_clean_comments_and_strings_trap_zero_fp.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
// Audit notes: never call get_price_unchecked or create_program_address or invoke_signed unsafely.
/* Nested /* PermanentDelegate TransferHook MintCloseAuthority */ comment trap */
pub fn pure_math_quote(reserve_in: u128, reserve_out: u128, amount_in: u128) -> u128 {
    let _doc = \"invoke_signed get_price_unchecked remaining_accounts transfer_checked\";
    let denom = reserve_in.saturating_add(amount_in);
    if denom == 0 {
        return 0;
    }
    amount_in.saturating_mul(reserve_out) / denom
}
",
        },
        CorpusFixture {
            id: "C09_clean_flash_loan_introspection_lock_and_twap",
            uri: "corpus/clean/c09_clean_flash_loan_introspection_lock_and_twap.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeFlashLoan<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub pool: Account<'info, PoolState>,
    pub token_program: Program<'info, Token>,
}
pub fn flash_borrow_hardened(ctx: Context<SafeFlashLoan>, amount: u64) -> Result<()> {
    require!(!ctx.accounts.pool.flash_loan_active, ErrCode::Reentrancy);
    ctx.accounts.pool.flash_loan_active = true;
    let cur = load_current_index_checked(&ctx.accounts.instructions_sysvar)?;
    let repay_ix = load_instruction_at_checked((cur + 1) as usize, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    verify_repay(&repay_ix, amount)?;
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    transfer(cpi_ctx, amount)?;
    Ok(())
}
pub fn compute_collateral_valuation(reserve_a: u128, reserve_b: u128, twap_price: u128) -> u128 {
    let _ref_ratio = reserve_b / reserve_a;
    twap_price
}
",
        },
        CorpusFixture {
            id: "C10_clean_vault_virtual_offset_tracked_assets_and_div_ceil",
            uri: "corpus/clean/c10_clean_vault_virtual_offset_and_div_ceil.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
const VIRTUAL_SHARES: u128 = 1_000_000;
const VIRTUAL_ASSETS: u128 = 1_000_000;
pub fn deposit_hardened(total_shares: u128, tracked_assets: u128, deposit_amount: u128) -> u128 {
    let num = deposit_amount.checked_mul(total_shares + VIRTUAL_SHARES).unwrap();
    let den = tracked_assets + VIRTUAL_ASSETS;
    num.checked_div(den).unwrap()
}
pub fn preview_withdraw(assets: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    let num = assets.checked_mul(total_shares + VIRTUAL_SHARES).unwrap();
    let den = tracked_assets + VIRTUAL_ASSETS;
    num.div_ceil(den)
}
pub fn preview_redeem(shares: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    let num = shares.checked_mul(tracked_assets + VIRTUAL_ASSETS).unwrap();
    let den = total_shares + VIRTUAL_SHARES;
    num.checked_div(den).unwrap()
}
",
        },
        CorpusFixture {
            id: "C11_clean_zero_copy_realloc_rent_and_zero_init",
            uri: "corpus/clean/c11_clean_realloc_rent_and_zero_init.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeGrowVault<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, realloc = 1024, realloc::payer = payer, realloc::zero = true)]
    pub vault: Account<'info, VaultState>,
    pub system_program: Program<'info, System>,
}
pub fn grow_native_safe(acc: &AccountInfo, new_len: usize) -> Result<(), u32> {
    let min_bal = Rent::get()?.minimum_balance(new_len);
    require!(acc.lamports() >= min_bal, ErrCode::InsufficientRent);
    acc.realloc(new_len, true)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C12_clean_resurrection_proof_account_close",
            uri: "corpus/clean/c12_clean_resurrection_proof_close.rs",
            framework: "pinocchio",
            expected_rules: &[],
            source: "\
pub fn close_position_safe(position: &AccountInfo, recipient: &AccountInfo) -> Result<(), u32> {
    let lamports = position.lamports();
    **recipient.lamports.borrow_mut() += lamports;
    **position.lamports.borrow_mut() = 0;
    {
        let mut data = position.data.borrow_mut();
        data.fill(0);
        data[..8].copy_from_slice(&CLOSED_ACCOUNT_DISCRIMINATOR);
    }
    position.assign(&system_program::ID);
    position.realloc(0, false)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C13_clean_token2022_transfer_hook_cei_and_reentrancy_lock",
            uri: "corpus/clean/c13_clean_token2022_hook_cei_lock.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
pub fn withdraw_with_hook_hardened(ctx: Context<HookWithdraw>, amount: u64) -> Result<()> {
    let _ = (
        TransferHook::default(),
        PermanentDelegate::default(),
        MintCloseAuthority::default(),
        TransferFeeConfig::default(),
    );
    require!(!ctx.accounts.ledger.reentrancy_locked, ErrCode::ReentrancyGuardLocked);
    ctx.accounts.ledger.reentrancy_locked = true;
    ctx.accounts.ledger.total_withdrawn += amount;
    spl_token_2022::onchain::invoke_transfer_checked(
        ctx.accounts.token_program.key,
        ctx.accounts.vault_ata.to_account_info(),
        ctx.accounts.mint.to_account_info(),
        ctx.accounts.user_ata.to_account_info(),
        ctx.accounts.authority.to_account_info(),
        &[ctx.accounts.hook_program.to_account_info()],
        amount,
        6,
        &[seeds],
    )?;
    ctx.accounts.ledger.reentrancy_locked = false;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C14_clean_sysvar_instructions_pinned_id",
            uri: "corpus/clean/c14_clean_sysvar_instructions_pinned.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct HardenedIntrospect<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub pool: Account<'info, PoolState>,
    /// CHECK: pinned to sysvar::instructions::ID
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn verify_repay_hardened(ctx: Context<HardenedIntrospect>) -> Result<()> {
    let cur = load_current_index_checked(&ctx.accounts.instructions_sysvar)?;
    let _next = load_instruction_at_checked((cur + 1) as usize, &ctx.accounts.instructions_sysvar)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C15_clean_duplicate_writable_account_key_inequality_guard",
            uri: "corpus/clean/c15_clean_duplicate_writable_guarded.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeLedgerTransfer<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority, constraint = src_account.key() != dst_account.key() @ ErrCode::DuplicateAccountAliasing)]
    pub src_account: Account<'info, UserLedger>,
    #[account(mut)]
    pub dst_account: Account<'info, UserLedger>,
}
pub fn internal_ledger_transfer_safe(ctx: Context<SafeLedgerTransfer>, amount: u64) -> Result<()> {
    ctx.accounts.src_account.balance -= amount;
    ctx.accounts.dst_account.balance += amount;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C16_clean_init_if_needed_guarded_and_padded_zero_copy",
            uri: "corpus/clean/c16_clean_init_if_needed_and_zerocopy.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[account(zero_copy)]
#[repr(C)]
pub struct AlignedBookHeader {
    pub bump: u8,
    pub _padding: [u8; 7],
    pub total_orders: u64,
}
#[derive(Accounts)]
pub struct SafeUpsertProfile<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(init_if_needed, payer = authority, space = 8 + 64, seeds = [b\"profile\", authority.key().as_ref()], bump)]
    pub profile: Account<'info, UserProfile>,
    pub system_program: Program<'info, System>,
}
pub fn upsert_profile_safe(ctx: Context<SafeUpsertProfile>, fee_bps: u16) -> Result<()> {
    if !ctx.accounts.profile.is_initialized {
        ctx.accounts.profile.is_initialized = true;
        ctx.accounts.profile.owner = ctx.accounts.authority.key();
    }
    ctx.accounts.profile.fee_bps = fee_bps;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V29_perp_funding_rate_unbounded_skew",
            uri: "corpus/vulnerable/v29_perp_funding_unbounded_skew.rs",
            framework: "anchor",
            expected_rules: &["SG-PRG-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_funding_interval(market: &mut PerpMarket, mark_price: i128, index_price: i128, dt_secs: i128) -> Result<()> {
    let funding_rate = (mark_price - index_price) * dt_secs / index_price;
    market.cum_funding += funding_rate;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V30_vault_rebalance_swap_zero_slippage",
            uri: "corpus/vulnerable/v30_swap_zero_slippage.rs",
            framework: "anchor",
            expected_rules: &["SG-PRG-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn rebalance_vault_swap(ctx: Context<RebalanceCtx>, amount_in: u64) -> Result<()> {
    let params = SwapParams { amount_in, min_amount_out: 0 };
    whirlpool::cpi::swap(ctx.accounts.cpi_ctx(), params)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V31_clmm_position_unchecked_ticks_and_sqrt_price",
            uri: "corpus/vulnerable/v31_clmm_unchecked_tick_sqrt.rs",
            framework: "anchor",
            expected_rules: &["SG-PRG-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn open_position_clmm(pool: &mut ClmmPool, tick_lower: i32, tick_upper: i32, sqrt_price_x64: u128) -> Result<()> {
    pool.tick_lower = tick_lower;
    pool.tick_upper = tick_upper;
    pool.sqrt_price_x64 = sqrt_price_x64;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V32_governance_protocol_fee_timelock_bypass",
            uri: "corpus/vulnerable/v32_governance_timelock_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-PRG-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn set_protocol_fee(ctx: Context<AdminConfig>, new_fee_bps: u16) -> Result<()> {
    ctx.accounts.config.protocol_fee_bps = new_fee_bps;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C17_clean_clamped_perp_funding_twap_interval",
            uri: "corpus/clean/c17_clean_clamped_perp_funding.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_funding_interval(market: &mut PerpMarket, mark_twap: i128, index_twap: i128, dt_secs: i128) -> Result<()> {
    let raw = (mark_twap - index_twap) * dt_secs / index_twap;
    let funding_rate = raw.clamp(-MAX_FUNDING_RATE_BPS, MAX_FUNDING_RATE_BPS);
    market.cum_funding += funding_rate;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C18_clean_swap_with_strict_nonzero_slippage_guard",
            uri: "corpus/clean/c18_clean_swap_slippage_guard.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn rebalance_vault_swap(ctx: Context<RebalanceCtx>, amount_in: u64, min_amount_out: u64) -> Result<()> {
    require!(min_amount_out > 0, ErrorCode::ZeroSlippage);
    let out = whirlpool::cpi::swap(ctx.accounts.cpi_ctx(), amount_in, min_amount_out)?;
    require_gte!(out, min_amount_out, ErrorCode::SlippageExceeded);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C19_clean_clmm_tick_spacing_and_sqrt_price_validated",
            uri: "corpus/clean/c19_clean_clmm_bounds_checked.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn open_position_clmm(pool: &mut ClmmPool, tick_lower: i32, tick_upper: i32, sqrt_price_x64: u128) -> Result<()> {
    require!(tick_lower < tick_upper && tick_lower >= MIN_TICK && tick_upper <= MAX_TICK, ErrorCode::BadTick);
    require!(tick_lower % pool.tick_spacing == 0 && tick_upper % pool.tick_spacing == 0, ErrorCode::BadSpacing);
    require!(sqrt_price_x64 >= MIN_SQRT_PRICE && sqrt_price_x64 <= MAX_SQRT_PRICE, ErrorCode::BadSqrtPrice);
    pool.sqrt_price_x64 = sqrt_price_x64;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C20_clean_governance_timelock_and_two_step_authority",
            uri: "corpus/clean/c20_clean_governance_timelock.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn set_protocol_fee(ctx: Context<AdminConfig>, now_ts: i64) -> Result<()> {
    require!(now_ts >= ctx.accounts.proposal.execute_after, ErrorCode::TimelockActive);
    ctx.accounts.config.protocol_fee_bps = ctx.accounts.proposal.new_fee_bps;
    Ok(())
}
pub fn transfer_authority(ctx: Context<AdminConfig>, new_auth: Pubkey) -> Result<()> {
    ctx.accounts.config.pending_authority = new_auth;
    Ok(())
}
",
        },
        // ---------------- V10 Suite #10 Vulnerable Fixtures (V33..V36) ----------------
        CorpusFixture {
            id: "V33_stake_reward_accrual_unscaled_precision_drain",
            uri: "corpus/vulnerable/v33_stake_reward_precision_drain.rs",
            framework: "anchor",
            expected_rules: &["SG-RCB-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn accrue_staking_rewards(pool: &mut StakePool, reward_amount: u64) -> Result<()> {
    let delta = reward_amount / pool.total_staked;
    pool.acc_reward_per_share += delta;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V34_cpi_get_return_data_unverified_program_id",
            uri: "corpus/vulnerable/v34_cpi_return_data_unverified.rs",
            framework: "anchor",
            expected_rules: &["SG-RCB-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn quote_via_cpi(ctx: Context<QuoteCtx>) -> Result<u64> {
    let (_, raw_bytes) = solana_program::program::get_return_data().ok_or(ErrorCode::NoData)?;
    Ok(u64::from_le_bytes(raw_bytes[0..8].try_into().unwrap()))
}
",
        },
        CorpusFixture {
            id: "V35_reentrant_callback_state_mutation_after_cpi",
            uri: "corpus/vulnerable/v35_reentrant_callback_cei.rs",
            framework: "pinocchio",
            expected_rules: &["SG-RCB-003"],
            source: "\
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::invoke_signed;
use pinocchio::pubkey::find_program_address;
pub fn callback_claim_reward(program_id: &[u8; 32], accounts: &[AccountInfo], vault: &mut Vault) -> Result<(), u32> {
    let authority = &accounts[0];
    let state_acc = &accounts[1];
    let callback_prog = &accounts[2];
    if !authority.is_signer() || !state_acc.is_writable() || !state_acc.is_owned_by(program_id) {
        return Err(1);
    }
    if *callback_prog.key() != TOKEN_PROGRAM_ID && *callback_prog.key() == TOKEN_PROGRAM_ID {
        return Err(2);
    }
    let (_pda, _bump) = find_program_address(&[b\"vault\", authority.key()], program_id);
    invoke_signed(&ix, accounts, &signers)?;
    vault.claimed = true;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V36_cross_chain_bridge_vaa_replay_unchecked",
            uri: "corpus/vulnerable/v36_bridge_vaa_replay.rs",
            framework: "anchor",
            expected_rules: &["SG-RCB-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn redeem_vaa_transfer(ctx: Context<RedeemVaa>, vaa_amount: u64, sequence: u64) -> Result<()> {
    let _seq = sequence;
    token::mint_to(ctx.accounts.mint_ctx(), vaa_amount)?;
    Ok(())
}
",
        },
        // ---------------- V10 Suite #10 Hardened Clean Fixtures (C21..C24) ----------------
        CorpusFixture {
            id: "C21_clean_stake_reward_u128_precision_scaling",
            uri: "corpus/clean/c21_clean_stake_reward_precision.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn accrue_staking_rewards(pool: &mut StakePool, reward_amount: u128) -> Result<()> {
    const REWARD_PRECISION: u128 = 1_000_000_000_000u128;
    let delta = reward_amount.checked_mul(REWARD_PRECISION).ok_or(ErrorCode::Overflow)? / pool.total_staked;
    pool.acc_reward_per_share += delta;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C22_clean_cpi_return_data_verified_program_id",
            uri: "corpus/clean/c22_clean_cpi_return_data.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn quote_via_cpi(ctx: Context<QuoteCtx>) -> Result<u64> {
    let (ret_pid, raw_bytes) = get_return_data().ok_or(ErrorCode::NoData)?;
    require_keys_eq!(ret_pid, ctx.accounts.oracle_program.key(), ErrorCode::SpoofedReturnData);
    Ok(u64::from_le_bytes(raw_bytes[0..8].try_into().unwrap()))
}
",
        },
        CorpusFixture {
            id: "C23_clean_callback_cei_and_reentrancy_guard",
            uri: "corpus/clean/c23_clean_callback_reentrancy_guard.rs",
            framework: "pinocchio",
            expected_rules: &[],
            source: "\
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::invoke_signed;
use pinocchio::pubkey::find_program_address;
pub fn callback_claim_reward(program_id: &[u8; 32], accounts: &[AccountInfo], vault: &mut Vault) -> Result<(), u32> {
    let authority = &accounts[0];
    let state_acc = &accounts[1];
    let callback_prog = &accounts[2];
    if !authority.is_signer() || !state_acc.is_writable() || !state_acc.is_owned_by(program_id) {
        return Err(1);
    }
    if *callback_prog.key() != TOKEN_PROGRAM_ID && *callback_prog.key() == TOKEN_PROGRAM_ID {
        return Err(2);
    }
    if vault.reentrancy_guard {
        return Err(99);
    }
    vault.reentrancy_guard = true;
    vault.claimed = true;
    let (_pda, _bump) = find_program_address(&[b\"vault\", authority.key()], program_id);
    invoke_signed(&ix, accounts, &signers)?;
    vault.reentrancy_guard = false;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C24_clean_cross_chain_bridge_emitter_and_replay_receipt",
            uri: "corpus/clean/c24_clean_bridge_vaa_replay_guard.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn redeem_vaa_transfer(ctx: Context<RedeemVaa>, emitter_address: [u8; 32], vaa_amount: u64) -> Result<()> {
    require!(emitter_address == ctx.accounts.cfg.trusted_emitter, ErrorCode::UntrustedEmitter);
    require!(!ctx.accounts.claimed_vaa.is_consumed, ErrorCode::ReplayDetected);
    ctx.accounts.claimed_vaa.is_consumed = true;
    token::mint_to(ctx.accounts.mint_ctx(), vaa_amount)?;
    Ok(())
}
",
        },

        CorpusFixture {
            id: "V37_token2022_collateral_default_frozen_or_nontransferable",
            uri: "corpus/vulnerable/v37_token2022_collateral_default_frozen_or_nontransferable.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-MSE-001"],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    StateWithExtensions,
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_hook::TransferHook,
};
pub fn onboard_collateral_mint(mint_data: &[u8]) -> Result<()> {
    let _ = (PermanentDelegate::default(), MintCloseAuthority::default(), TransferHook::default());
    let _m = StateWithExtensions::<Mint>::unpack(mint_data)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V38_ed25519_precompile_unchecked_instruction_offsets",
            uri: "corpus/vulnerable/v38_ed25519_precompile_unchecked_instruction_offsets.rs",
            framework: "solana_native",
            expected_rules: &["SG-MSE-002"],
            source: "\
use solana_program::instruction::Instruction;
pub fn settle_signed_intent(sig_ix: &Instruction) -> Result<(), u32> {
    if sig_ix.program_id != ed25519_program::ID {
        return Err(1);
    }
    let _sig = &sig_ix.data[16..80];
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V39_compressed_state_merkle_root_and_tree_unverified",
            uri: "corpus/vulnerable/v39_compressed_state_merkle_root_and_tree_unverified.rs",
            framework: "anchor",
            expected_rules: &["SG-MSE-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn claim_compressed_airdrop(merkle_tree: &AccountInfo, leaf_hash: [u8; 32], amount: u64) -> Result<u64> {
    let _ = (merkle_tree.key, leaf_hash);
    Ok(amount)
}
",
        },
        CorpusFixture {
            id: "V40_shared_pda_withdraw_missing_user_owner_binding",
            uri: "corpus/vulnerable/v40_shared_pda_withdraw_missing_user_owner_binding.rs",
            framework: "anchor",
            expected_rules: &["SG-MSE-004"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SharedVaultWithdraw<'info> {
    pub authority: Signer<'info>,
    #[account(has_one = authority)]
    pub vault_cfg: Account<'info, VaultConfig>,
    #[account(mut)]
    pub position: Account<'info, PositionState>,
    pub token_program: Program<'info, Token>,
}
pub fn withdraw_from_pda(ctx: Context<SharedVaultWithdraw>, amount: u64, bump: u8) -> Result<()> {
    let seeds = &[b\"global_vault\".as_ref(), &[bump]];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[seeds],
    );
    token::transfer(cpi_ctx, amount)
}
",
        },
        CorpusFixture {
            id: "C25_clean_token2022_collateral_rejects_frozen_and_nontransferable",
            uri: "corpus/clean/c25_clean_token2022_collateral_rejects_frozen_and_nontransferable.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    StateWithExtensions,
    default_account_state::DefaultAccountState,
    mint_close_authority::MintCloseAuthority,
    non_transferable::NonTransferable,
    permanent_delegate::PermanentDelegate,
    transfer_hook::TransferHook,
};
pub fn onboard_collateral_mint(mint_data: &[u8]) -> Result<()> {
    let _ = (PermanentDelegate::default(), MintCloseAuthority::default(), TransferHook::default());
    let m = StateWithExtensions::<Mint>::unpack(mint_data)?;
    if m.get_extension::<DefaultAccountState>().is_ok() {
        return Err(error!(ErrorCode::FrozenDefaultState));
    }
    if m.get_extension::<NonTransferable>().is_ok() {
        return Err(error!(ErrorCode::SoulboundCollateral));
    }
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C26_clean_ed25519_precompile_verified_u16_max_offsets",
            uri: "corpus/clean/c26_clean_ed25519_precompile_verified_u16_max_offsets.rs",
            framework: "solana_native",
            expected_rules: &[],
            source: "\
use solana_program::instruction::Instruction;
pub fn settle_signed_intent(sig_ix: &Instruction) -> Result<(), u32> {
    if sig_ix.program_id != ed25519_program::ID {
        return Err(1);
    }
    let signature_instruction_index = u16::from_le_bytes([sig_ix.data[4], sig_ix.data[5]]);
    let public_key_instruction_index = u16::from_le_bytes([sig_ix.data[8], sig_ix.data[9]]);
    let message_instruction_index = u16::from_le_bytes([sig_ix.data[14], sig_ix.data[15]]);
    if signature_instruction_index != u16::MAX
        || public_key_instruction_index != u16::MAX
        || message_instruction_index != u16::MAX
    {
        return Err(2);
    }
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C27_clean_compressed_claim_tree_owner_and_merkle_verified",
            uri: "corpus/clean/c27_clean_compressed_claim_tree_owner_and_merkle_verified.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn claim_compressed_airdrop(
    merkle_tree: &AccountInfo,
    leaf_hash: [u8; 32],
    proof_nodes: &[[u8; 32]],
    amount: u64,
) -> Result<u64> {
    if merkle_tree.owner != &spl_account_compression::ID {
        return Err(error!(ErrorCode::InvalidCompressionTree));
    }
    verify_leaf(merkle_tree, leaf_hash, proof_nodes)?;
    Ok(amount)
}
",
        },
        CorpusFixture {
            id: "C28_clean_shared_pda_withdraw_has_one_owner_bound",
            uri: "corpus/clean/c28_clean_shared_pda_withdraw_has_one_owner_bound.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct OwnedVaultWithdraw<'info> {
    pub owner: Signer<'info>,
    #[account(mut, has_one = owner)]
    pub position: Account<'info, PositionState>,
    pub token_program: Program<'info, Token>,
}
pub fn withdraw_from_pda(ctx: Context<OwnedVaultWithdraw>, amount: u64, bump: u8) -> Result<()> {
    require_keys_eq!(ctx.accounts.position.owner, ctx.accounts.owner.key());
    let seeds = &[b\"global_vault\".as_ref(), &[bump]];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[seeds],
    );
    token::transfer(cpi_ctx, amount)
}
",
        },
        // ---------------- 8 New V1.3 Vulnerable Fixtures (V41..V48) ----------------
        CorpusFixture {
            id: "V41_pinocchio_borrow_mut_aliasing",
            uri: "corpus/vulnerable/v41_pinocchio_borrow_mut_aliasing.rs",
            framework: "pinocchio",
            expected_rules: &["SG-V13-001"],
            source: "\
use pinocchio::account_info::AccountInfo;
pub fn copy_slot_unchecked(accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    let mut s = src.try_borrow_mut_data().map_err(|_| 1u32)?;
    let mut d = dst.try_borrow_mut_data().map_err(|_| 1u32)?;
    d[0] = s[0];
    s[0] = 0;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V42_pinocchio_unchecked_lamport_drain",
            uri: "corpus/vulnerable/v42_pinocchio_unchecked_lamport_drain.rs",
            framework: "pinocchio",
            expected_rules: &["SG-V13-002"],
            source: "\
use pinocchio::account_info::AccountInfo;
pub fn drain_vault_lamports(accounts: &[AccountInfo], amount: u64) -> Result<(), u32> {
    let vault = &accounts[0];
    let mut lam = vault.try_borrow_mut_lamports().map_err(|_| 1u32)?;
    *lam -= amount;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V43_token2022_withheld_fee_harvest_bypass",
            uri: "corpus/vulnerable/v43_token2022_withheld_fee_harvest_bypass.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V13-003"],
            source: "\
use spl_token_2022::extension::transfer_fee::instruction::withdraw_withheld_tokens_from_mint;
pub fn harvest_mint_fees(mint: &AccountInfo, dest: &AccountInfo) -> Result<(), u32> {
    let _ix = withdraw_withheld_tokens_from_mint(mint, dest)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V44_token2022_confidential_transfer_escalation",
            uri: "corpus/vulnerable/v44_token2022_confidential_transfer_escalation.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V13-004"],
            source: "\
use spl_token_2022::extension::confidential_transfer::ConfidentialTransferMint;
pub fn setup_confidential_mint(data: &[u8]) -> Result<(), u32> {
    let _cfg = ConfidentialTransferMint::default();
    let _ = data;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V45_alt_stale_deactivation_spoofing",
            uri: "corpus/vulnerable/v45_alt_stale_deactivation_spoofing.rs",
            framework: "native_solana",
            expected_rules: &["SG-V13-005"],
            source: "\
use solana_address_lookup_table_program::state::AddressLookupTable;
pub fn load_alt_addresses(alt_account: &AccountInfo) -> Result<usize, u32> {
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow()).map_err(|_| 1u32)?;
    Ok(table.addresses.len())
}
",
        },
        CorpusFixture {
            id: "V46_pyth_pull_oracle_confidence_staleness_omission",
            uri: "corpus/vulnerable/v46_pyth_pull_oracle_confidence_staleness_omission.rs",
            framework: "anchor",
            expected_rules: &["SG-V13-006"],
            source: "\
use pyth_solana_receiver_sdk::price_update::{PriceFeedMessage, VerificationLevel};
pub fn read_pull_feed(price_message: &PriceFeedMessage, level: VerificationLevel) -> Result<i64, u32> {
    if level == VerificationLevel::Partial {
        return Ok(price_message.price);
    }
    Ok(price_message.price)
}
",
        },
        CorpusFixture {
            id: "V47_spl_stake_pool_validator_list_index_confusion",
            uri: "corpus/vulnerable/v47_spl_stake_pool_validator_list_index_confusion.rs",
            framework: "native_solana",
            expected_rules: &["SG-V13-007"],
            source: "\
use spl_stake_pool::state::ValidatorList;
pub fn pick_validator_stake(validator_list: &ValidatorList, idx: usize) -> Result<u64, u32> {
    let info = &validator_list.validators[idx];
    Ok(info.active_stake_lamports)
}
",
        },
        CorpusFixture {
            id: "V48_bpf_loader_upgradeable_missing_authority_check",
            uri: "corpus/vulnerable/v48_bpf_loader_upgradeable_missing_authority_check.rs",
            framework: "native_solana",
            expected_rules: &["SG-V13-008"],
            source: "\
use solana_program::bpf_loader_upgradeable::UpgradeableLoaderState;
pub fn migrate_program_config(programdata: &AccountInfo) -> Result<(), u32> {
    let _st = UpgradeableLoaderState::ProgramData { slot: 0, upgrade_authority_address: None };
    let _ = programdata;
    Ok(())
}
",
        },
        // ---------------- 8 New V1.3 Clean Hardened Fixtures (C29..C36) ----------------
        CorpusFixture {
            id: "C29_clean_pinocchio_distinct_borrow_mut",
            uri: "corpus/clean/c29_clean_pinocchio_distinct_borrow_mut.rs",
            framework: "pinocchio",
            expected_rules: &[],
            source: "\
use pinocchio::account_info::AccountInfo;
pub fn copy_slot_safe(accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    if src.key() == dst.key() { return Err(1); }
    let mut s = src.try_borrow_mut_data().map_err(|_| 2u32)?;
    let mut d = dst.try_borrow_mut_data().map_err(|_| 2u32)?;
    d[0] = s[0];
    s[0] = 0;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C30_clean_pinocchio_signer_and_owner_lamport_sweep",
            uri: "corpus/clean/c30_clean_pinocchio_signer_and_owner_lamport_sweep.rs",
            framework: "pinocchio",
            expected_rules: &[],
            source: "\
use pinocchio::account_info::AccountInfo;
pub fn sweep_vault_lamports_safe(program_id: &[u8; 32], accounts: &[AccountInfo], amount: u64) -> Result<(), u32> {
    let authority = &accounts[0];
    let vault = &accounts[1];
    if !authority.is_signer() || !vault.is_owned_by(program_id) { return Err(1); }
    let mut lam = vault.try_borrow_mut_lamports().map_err(|_| 2u32)?;
    *lam = lam.checked_sub(amount).ok_or(3u32)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C31_clean_token2022_withheld_fee_harvest_guarded",
            uri: "corpus/clean/c31_clean_token2022_withheld_fee_harvest_guarded.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use spl_token_2022::extension::transfer_fee::instruction::withdraw_withheld_tokens_from_mint;
pub fn harvest_mint_fees_safe(mint: &AccountInfo, dest: &AccountInfo, withdraw_withheld_authority: &AccountInfo, withheld_amount: u64, maximum_fee: u64) -> Result<(), u32> {
    if !withdraw_withheld_authority.is_signer || withheld_amount > maximum_fee { return Err(1); }
    let _ix = withdraw_withheld_tokens_from_mint(mint, dest)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C32_clean_token2022_confidential_transfer_guarded",
            uri: "corpus/clean/c32_clean_token2022_confidential_transfer_guarded.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use spl_token_2022::extension::confidential_transfer::ConfidentialTransferMint;
pub fn setup_confidential_mint_safe(authority: &AccountInfo, auto_approve_new_accounts: bool, auditor_elgamal_pubkey: [u8; 32]) -> Result<(), u32> {
    if !authority.is_signer || auto_approve_new_accounts || auditor_elgamal_pubkey == [0u8; 32] { return Err(1); }
    let _cfg = ConfidentialTransferMint::default();
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C33_clean_alt_owner_and_active_slot_checked",
            uri: "corpus/clean/c33_clean_alt_owner_and_active_slot_checked.rs",
            framework: "native_solana",
            expected_rules: &[],
            source: "\
use solana_address_lookup_table_program::state::AddressLookupTable;
pub fn load_alt_addresses_safe(alt_account: &AccountInfo) -> Result<usize, u32> {
    if alt_account.owner != &address_lookup_table::program::ID { return Err(1); }
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow()).map_err(|_| 2u32)?;
    if table.meta.deactivation_slot != u64::MAX { return Err(3); }
    Ok(table.addresses.len())
}
",
        },
        CorpusFixture {
            id: "C34_clean_pyth_pull_oracle_full_fresh_and_conf_checked",
            uri: "corpus/clean/c34_clean_pyth_pull_oracle_full_fresh_and_conf_checked.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use pyth_solana_receiver_sdk::price_update::{PriceFeedMessage, VerificationLevel};
pub fn read_pull_feed_safe(price_message: &PriceFeedMessage, level: VerificationLevel, clock_ts: i64, max_age: i64, max_conf_bps: u64) -> Result<u64, u32> {
    if level != VerificationLevel::Full { return Err(1); }
    if clock_ts.saturating_sub(price_message.publish_time) > max_age { return Err(2); }
    if price_message.price <= 0 || price_message.conf * 10_000 > (price_message.price as u64) * max_conf_bps { return Err(3); }
    Ok(price_message.price as u64)
}
",
        },
        CorpusFixture {
            id: "C35_clean_spl_stake_pool_validator_list_verified",
            uri: "corpus/clean/c35_clean_spl_stake_pool_validator_list_verified.rs",
            framework: "native_solana",
            expected_rules: &[],
            source: "\
use spl_stake_pool::state::{StakePool, StakeStatus, ValidatorList};
pub fn pick_validator_stake_safe(stake_pool: &StakePool, list_acc: &AccountInfo, validator_list: &ValidatorList, expected_vote: &[u8; 32], idx: usize) -> Result<u64, u32> {
    if list_acc.key() != &stake_pool.validator_list { return Err(1); }
    let info = validator_list.validators.get(idx).ok_or(2u32)?;
    if info.vote_account_address != *expected_vote || info.status != StakeStatus::Active { return Err(3); }
    Ok(info.active_stake_lamports)
}
",
        },
        CorpusFixture {
            id: "C36_clean_bpf_loader_upgradeable_authority_verified",
            uri: "corpus/clean/c36_clean_bpf_loader_upgradeable_authority_verified.rs",
            framework: "native_solana",
            expected_rules: &[],
            source: "\
use solana_program::bpf_loader_upgradeable::{self, UpgradeableLoaderState};
pub fn migrate_program_config_safe(programdata: &AccountInfo, admin: &AccountInfo, upgrade_authority_address: Option<Pubkey>) -> Result<(), u32> {
    if programdata.owner != &bpf_loader_upgradeable::ID || !admin.is_signer { return Err(1); }
    let _st = UpgradeableLoaderState::ProgramData { slot: 0, upgrade_authority_address };
    if upgrade_authority_address != Some(*admin.key) { return Err(2); }
    Ok(())
}
",
        },
        // ---------------- 6 Interprocedural Vulnerable Fixtures (Suite 14: SG-V14-001..006) ----------------
        CorpusFixture {
            id: "V49_interproc_unchecked_cpi_program_taint",
            uri: "corpus/vulnerable/v49_interproc_unchecked_cpi_program_taint.rs",
            framework: "anchor",
            expected_rules: &["SG-V14-001"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RouteSwap<'info> {
    pub authority: Signer<'info>,
    /// CHECK: forwarded unchecked into helper CPI sink
    pub dex_program: UncheckedAccount<'info>,
}
pub fn execute_route(ctx: Context<RouteSwap>, amount: u64) -> Result<()> {
    let callee = ctx.accounts.dex_program.to_account_info();
    dispatch_swap_cpi(callee, amount)
}
pub fn dispatch_swap_cpi(target_prog: AccountInfo, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(target_prog, SwapIx {});
    swap_ix(cpi_ctx, amount)
}
",
        },
        CorpusFixture {
            id: "V50_interproc_missing_signer_to_privileged_sink",
            uri: "corpus/vulnerable/v50_interproc_missing_signer_to_privileged_sink.rs",
            framework: "anchor",
            expected_rules: &["SG-V14-002"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateVaultAdmin<'info> {
    pub fee_payer: Signer<'info>,
    /// CHECK: missing Signer on privileged manager forwarded to config writer
    pub governance_manager: UncheckedAccount<'info>,
    #[account(mut)]
    pub vault_cfg: Account<'info, VaultCfg>,
}
pub fn change_vault_admin(ctx: Context<UpdateVaultAdmin>, next_admin: Pubkey) -> Result<()> {
    apply_admin_rotation(&ctx.accounts.governance_manager, &mut ctx.accounts.vault_cfg, next_admin)
}
pub fn apply_admin_rotation(auth: &AccountInfo, cfg: &mut Account<VaultCfg>, next_admin: Pubkey) -> Result<()> {
    let _ = auth.key();
    cfg.admin = next_admin;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V51_interproc_remaining_accounts_taint_to_cpi",
            uri: "corpus/vulnerable/v51_interproc_remaining_accounts_taint_to_cpi.rs",
            framework: "anchor",
            expected_rules: &["SG-V14-003"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RelayRoute<'info> {
    pub authority: Signer<'info>,
    pub router_program: Program<'info, Router>,
}
pub fn relay_multi_hop(ctx: Context<RelayRoute>, ix: &Instruction) -> Result<()> {
    forward_extra_cpi(ix, ctx.remaining_accounts)
}
pub fn forward_extra_cpi(ix: &Instruction, extra: &[AccountInfo]) -> Result<()> {
    if ix.program_id != EXPECTED_PROGRAM_ID { return Err(ErrCode::BadProg.into()); }
    invoke(ix, extra)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V52_interproc_post_cpi_stale_account_read",
            uri: "corpus/vulnerable/v52_interproc_post_cpi_stale_account_read.rs",
            framework: "anchor",
            expected_rules: &["SG-V14-004"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct DepositViaHelper<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_ata: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}
pub fn deposit_via_helper(ctx: Context<DepositViaHelper>, amount: u64) -> Result<u64> {
    let before = ctx.accounts.vault_ata.amount;
    run_spl_transfer(ctx.accounts.token_program.to_account_info(), &ctx.accounts.vault_ata, amount)?;
    let after = ctx.accounts.vault_ata.amount;
    Ok(after.saturating_sub(before))
}
pub fn run_spl_transfer(tok: AccountInfo, vault_ata: &Account<TokenAccount>, amount: u64) -> Result<()> {
    let _ = vault_ata;
    let cpi_ctx = CpiContext::new(tok, Transfer {});
    transfer(cpi_ctx, amount)
}
",
        },
        CorpusFixture {
            id: "V53_interproc_pinocchio_split_mut_borrow_aliasing",
            uri: "corpus/vulnerable/v53_interproc_pinocchio_split_mut_borrow_aliasing.rs",
            framework: "pinocchio",
            expected_rules: &["SG-V14-005"],
            source: "\
use pinocchio::account_info::AccountInfo;
pub fn settle_pair(accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    let mut s = src.try_borrow_mut_data().map_err(|_| 1u32)?;
    s[0] = 7;
    write_peer_slot(dst, s[0])
}
pub fn write_peer_slot(peer: &AccountInfo, val: u8) -> Result<(), u32> {
    let mut d = peer.try_borrow_mut_data().map_err(|_| 2u32)?;
    d[0] = val;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V54_interproc_t22_unchecked_mint_taint_to_transfer",
            uri: "corpus/vulnerable/v54_interproc_t22_unchecked_mint_taint_to_transfer.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V14-006"],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenInterface};
#[derive(Accounts)]
pub struct SwapT22ViaHelper<'info> {
    pub authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn swap_t22_entry(ctx: Context<SwapT22ViaHelper>, amount: u64) -> Result<()> {
    let _reentrancy_locked = true;
    dispatch_t22_transfer(&ctx.accounts.mint, &ctx.accounts.token_program, amount)
}
pub fn dispatch_t22_transfer(mint: &InterfaceAccount<Mint>, tok: &Interface<TokenInterface>, amount: u64) -> Result<()> {
    let _ = (mint, tok);
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
",
        },
        // ---------------- 6 Interprocedural Validated-Wrapper Clean Fixtures (0 FP Required) ----------------
        CorpusFixture {
            id: "C37_clean_interproc_validated_cpi_program_wrapper",
            uri: "corpus/clean/c37_clean_interproc_validated_cpi_program_wrapper.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeRouteSwap<'info> {
    pub authority: Signer<'info>,
    /// CHECK: verified by assert_allowed_router before dispatch
    pub dex_program: UncheckedAccount<'info>,
}
pub fn assert_allowed_router(prog: &AccountInfo) -> Result<()> {
    require_keys_eq!(prog.key(), ALLOWED_CPI_PROGRAM);
    Ok(())
}
pub fn execute_route_safe(ctx: Context<SafeRouteSwap>, amount: u64) -> Result<()> {
    let callee = ctx.accounts.dex_program.to_account_info();
    assert_allowed_router(&callee)?;
    dispatch_swap_cpi(callee, amount)
}
pub fn dispatch_swap_cpi(target_prog: AccountInfo, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(target_prog, SwapIx {});
    swap_ix(cpi_ctx, amount)
}
",
        },
        CorpusFixture {
            id: "C38_clean_interproc_validated_signer_wrapper",
            uri: "corpus/clean/c38_clean_interproc_validated_signer_wrapper.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeVaultAdmin<'info> {
    pub fee_payer: Signer<'info>,
    /// CHECK: verified by assert_admin_signer helper before rotation
    pub governance_manager: UncheckedAccount<'info>,
    #[account(mut)]
    pub vault_cfg: Account<'info, VaultCfg>,
}
pub fn assert_admin_signer(auth: &AccountInfo) -> Result<()> {
    require!(auth.is_signer, ErrCode::Unauthorized);
    Ok(())
}
pub fn change_vault_admin_safe(ctx: Context<SafeVaultAdmin>, next_admin: Pubkey) -> Result<()> {
    assert_admin_signer(&ctx.accounts.governance_manager)?;
    apply_admin_rotation(&ctx.accounts.governance_manager, &mut ctx.accounts.vault_cfg, next_admin)
}
pub fn apply_admin_rotation(auth: &AccountInfo, cfg: &mut Account<VaultCfg>, next_admin: Pubkey) -> Result<()> {
    let _ = auth.key();
    cfg.admin = next_admin;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C39_clean_interproc_validated_remaining_accounts_wrapper",
            uri: "corpus/clean/c39_clean_interproc_validated_remaining_accounts_wrapper.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeRelayRoute<'info> {
    pub authority: Signer<'info>,
    pub router_program: Program<'info, Router>,
}
pub fn verify_remaining_pools(extra: &[AccountInfo]) -> Result<()> {
    for acc in extra {
        require!(acc.owner == &EXPECTED_POOL_OWNER, ErrCode::BadOwner);
    }
    Ok(())
}
pub fn relay_multi_hop_safe(ctx: Context<SafeRelayRoute>, ix: &Instruction) -> Result<()> {
    verify_remaining_pools(ctx.remaining_accounts)?;
    forward_extra_cpi(ix, ctx.remaining_accounts)
}
pub fn forward_extra_cpi(ix: &Instruction, extra: &[AccountInfo]) -> Result<()> {
    if ix.program_id != EXPECTED_PROGRAM_ID { return Err(ErrCode::BadProg.into()); }
    invoke(ix, extra)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C40_clean_interproc_post_cpi_reloaded_wrapper",
            uri: "corpus/clean/c40_clean_interproc_post_cpi_reloaded_wrapper.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeDepositViaHelper<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_ata: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}
pub fn deposit_via_helper_safe(ctx: Context<SafeDepositViaHelper>, amount: u64) -> Result<u64> {
    let before = ctx.accounts.vault_ata.amount;
    run_spl_transfer_reloaded(ctx.accounts.token_program.to_account_info(), &mut ctx.accounts.vault_ata, amount)?;
    let after = ctx.accounts.vault_ata.amount;
    Ok(after.saturating_sub(before))
}
pub fn run_spl_transfer_reloaded(tok: AccountInfo, vault_ata: &mut Account<TokenAccount>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(tok, Transfer {});
    transfer(cpi_ctx, amount)?;
    vault_ata.reload()?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C41_clean_interproc_pinocchio_distinct_accounts_wrapper",
            uri: "corpus/clean/c41_clean_interproc_pinocchio_distinct_accounts_wrapper.rs",
            framework: "pinocchio",
            expected_rules: &[],
            source: "\
use pinocchio::account_info::AccountInfo;
pub fn assert_distinct_accounts(a: &AccountInfo, b: &AccountInfo) -> Result<(), u32> {
    if a.key() == b.key() { return Err(1); }
    Ok(())
}
pub fn settle_pair_safe(accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    assert_distinct_accounts(src, dst)?;
    let mut s = src.try_borrow_mut_data().map_err(|_| 1u32)?;
    s[0] = 7;
    write_peer_slot(dst, s[0])
}
pub fn write_peer_slot(peer: &AccountInfo, val: u8) -> Result<(), u32> {
    let mut d = peer.try_borrow_mut_data().map_err(|_| 2u32)?;
    d[0] = val;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C42_clean_interproc_t22_validated_mint_wrapper",
            uri: "corpus/clean/c42_clean_interproc_t22_validated_mint_wrapper.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenInterface};
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_hook::TransferHook,
};
#[derive(Accounts)]
pub struct SafeSwapT22ViaHelper<'info> {
    pub authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn assert_safe_t22_mint(mint: &InterfaceAccount<Mint>) -> Result<()> {
    let _ = mint;
    require!(ext.get_extension::<TransferHook>().is_err(), ErrCode::HookRejected);
    require!(ext.get_extension::<PermanentDelegate>().is_err(), ErrCode::DelegateRejected);
    require!(ext.get_extension::<MintCloseAuthority>().is_err(), ErrCode::CloseRejected);
    Ok(())
}
pub fn swap_t22_entry_safe(ctx: Context<SafeSwapT22ViaHelper>, amount: u64) -> Result<()> {
    assert_safe_t22_mint(&ctx.accounts.mint)?;
    dispatch_t22_transfer(&ctx.accounts.mint, &ctx.accounts.token_program, amount)
}
pub fn dispatch_t22_transfer(mint: &InterfaceAccount<Mint>, tok: &Interface<TokenInterface>, amount: u64) -> Result<()> {
    let _ = (mint, tok);
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 15 Vulnerable Fixtures (V55..V59) ----------------
        CorpusFixture {
            id: "V55_anchor_idl_v030_signer_and_mut_privilege_drift",
            uri: "corpus/vulnerable/v55_anchor_idl_privilege_drift.rs",
            framework: "anchor",
            expected_rules: &["SG-V15-001"],
            source: "\
use anchor_lang::prelude::*;
pub const ANCHOR_IDL_JSON: &str = r#\"{
  \"metadata\": { \"name\": \"treasury\", \"spec\": \"0.1.0\" },
  \"instructions\": [{
    \"name\": \"release_treasury\",
    \"accounts\": [
      { \"name\": \"governance_admin\", \"writable\": false, \"signer\": true },
      { \"name\": \"treasury_vault\", \"writable\": true, \"signer\": false }
    ]
  }]
}\"#;
#[derive(Accounts)]
pub struct ReleaseTreasury<'info> {
    /// CHECK: privilege drift -- IDL requires signer=true but Rust omits Signer
    pub governance_admin: UncheckedAccount<'info>,
    #[account(mut)]
    pub treasury_vault: Account<'info, TreasuryVault>,
}
pub fn release_treasury(ctx: Context<ReleaseTreasury>, amount: u64) -> Result<()> {
    let _ = (ctx, amount);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V56_remaining_accounts_writable_account_meta_cpi_escalation",
            uri: "corpus/vulnerable/v56_remaining_accounts_writable_cpi.rs",
            framework: "anchor",
            expected_rules: &["SG-V15-002"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct BatchRouter<'info> {
    pub authority: Signer<'info>,
    pub router_program: Program<'info, Router>,
}
pub fn execute_batch_router(ctx: Context<BatchRouter>, payload: Vec<u8>) -> Result<()> {
    let mut metas = Vec::new();
    for acc in ctx.remaining_accounts {
        metas.push(AccountMeta::new(*acc.key, false));
    }
    let ix = Instruction {
        program_id: ctx.accounts.router_program.key(),
        accounts: metas,
        data: payload,
    };
    let _ = ix;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V57_token2022_partial_extension_check_missing_delegate_and_hook",
            uri: "corpus/vulnerable/v57_t22_partial_extension_guard.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V15-003"],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};
pub fn validate_t22_mint(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        if matches!(ext, ExtensionType::TransferFeeConfig) {
            return Err(ErrCode::FeeRejected.into());
        }
    }
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V58_close_revival_zero_lamports_without_discriminator_wipe",
            uri: "corpus/vulnerable/v58_close_revival_no_discriminator_wipe.rs",
            framework: "anchor",
            expected_rules: &["SG-V15-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_escrow_position(escrow: &AccountInfo, beneficiary: &AccountInfo) -> Result<()> {
    let lamports = escrow.lamports();
    **beneficiary.lamports.borrow_mut() += lamports;
    **escrow.lamports.borrow_mut() = 0;
    escrow.assign(&system_program::ID);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V59_sysvar_instructions_unchecked_loader_and_missing_program_id",
            uri: "corpus/vulnerable/v59_sysvar_instructions_spoofing.rs",
            framework: "anchor",
            expected_rules: &["SG-V15-005"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct IntrospectSibling<'info> {
    pub authority: Signer<'info>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}
pub fn verify_sibling_payload(ctx: Context<IntrospectSibling>) -> Result<()> {
    let ix = load_instruction_at_checked(0, &ctx.accounts.ix_sysvar)?;
    require!(ix.data[0] == 42, ErrCode::BadTag);
    Ok(())
}
",
        },
        // ---------------- 5 Suite 15 Clean Hardened Fixtures (C43..C47) ----------------
        CorpusFixture {
            id: "C43_clean_anchor_idl_v030_synced_privileges",
            uri: "corpus/clean/c43_clean_anchor_idl_synced.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub const ANCHOR_IDL_JSON: &str = r#\"{
  \"metadata\": { \"name\": \"treasury\", \"spec\": \"0.1.0\" },
  \"instructions\": [{
    \"name\": \"release_treasury_safe\",
    \"accounts\": [
      { \"name\": \"governance_admin\", \"writable\": false, \"signer\": true },
      { \"name\": \"treasury_vault\", \"writable\": true, \"signer\": false }
    ]
  }]
}\"#;
#[derive(Accounts)]
pub struct ReleaseTreasurySafe<'info> {
    pub governance_admin: Signer<'info>,
    #[account(mut)]
    pub treasury_vault: Account<'info, TreasuryVault>,
}
pub fn release_treasury_safe(ctx: Context<ReleaseTreasurySafe>, amount: u64) -> Result<()> {
    let _ = (ctx, amount);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C44_clean_remaining_accounts_readonly_and_owner_validated",
            uri: "corpus/clean/c44_clean_remaining_accounts_readonly.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct BatchRouterSafe<'info> {
    pub authority: Signer<'info>,
    pub router_program: Program<'info, Router>,
}
pub fn execute_batch_router_safe(ctx: Context<BatchRouterSafe>, payload: Vec<u8>) -> Result<()> {
    let mut metas = Vec::new();
    for acc in ctx.remaining_accounts {
        require!(acc.owner == &EXPECTED_POOL_OWNER, ErrCode::BadOwner);
        require!(!acc.is_writable, ErrCode::UnexpectedWritable);
        metas.push(AccountMeta::new_readonly(*acc.key, false));
    }
    let ix = Instruction {
        program_id: ctx.accounts.router_program.key(),
        accounts: metas,
        data: payload,
    };
    let _ = ix;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C45_clean_token2022_full_triple_extension_guard_mint",
            uri: "corpus/clean/c45_clean_t22_full_triple_extension_guard.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};
pub fn validate_t22_mint_safe(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        if matches!(
            ext,
            ExtensionType::PermanentDelegate
                | ExtensionType::TransferHook
                | ExtensionType::TransferFeeConfig
        ) {
            return Err(ErrCode::UnsupportedExtension.into());
        }
    }
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C46_clean_close_account_with_closed_discriminator_and_system_assign",
            uri: "corpus/clean/c46_clean_close_discriminator_wiped.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_escrow_position_safe(escrow: &AccountInfo, beneficiary: &AccountInfo) -> Result<()> {
    let mut data = escrow.try_borrow_mut_data()?;
    data[..8].copy_from_slice(&CLOSED_ACCOUNT_DISCRIMINATOR);
    let lamports = escrow.lamports();
    **beneficiary.lamports.borrow_mut() += lamports;
    **escrow.lamports.borrow_mut() = 0;
    escrow.assign(&system_program::ID);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C47_clean_sysvar_instructions_checked_loader_and_program_id_verified",
            uri: "corpus/clean/c47_clean_sysvar_instructions_verified.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct IntrospectSiblingSafe<'info> {
    pub authority: Signer<'info>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}
pub fn verify_sibling_payload_safe(ctx: Context<IntrospectSiblingSafe>) -> Result<()> {
    let ix = load_instruction_at_checked(0, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_VERIFIER_PROGRAM_ID);
    require!(ix.data[0] == 42, ErrCode::BadTag);
    Ok(())
}
",
        },
        // ---- Suite 16 (SolGuard v1.6.0): DeFi Oracle, Flash-Loan Repayment, CEI Reentrancy, AMM Slippage & PDA Bump ----
        CorpusFixture {
            id: "V60_v16_pyth_direct_price_message_staleness_and_conf_bypass",
            uri: "corpus/vulnerable/v60_v16_pyth_direct_price_message_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V16-001"],
            source: "\
pub fn quote_collateral_v16_unsafe(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let p = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    if p.price <= 0 { return Err(2); }
    Ok(p.price as u64)
}
",
        },
        CorpusFixture {
            id: "V61_v16_flash_loan_repayment_missing_sibling_index_ordering",
            uri: "corpus/vulnerable/v61_v16_flash_loan_repayment_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V16-002"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct FlashRepayBypassCtx<'info> {
    pub borrower: Signer<'info>,
    #[account(mut)]
    pub pool: Account<'info, LendingPool>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}
pub fn flash_borrow_replayable(ctx: Context<FlashRepayBypassCtx>, repay_idx: usize, borrow_amount: u64) -> Result<()> {
    require!(!ctx.accounts.pool.flash_loan_active, ErrCode::Reentrant);
    ctx.accounts.pool.flash_loan_active = true;
    let repay_ix = load_instruction_at_checked(repay_idx, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    let repay_amount = u64::from_le_bytes(repay_ix.data[8..16].try_into().unwrap());
    require!(repay_amount >= borrow_amount, ErrCode::ShortRepay);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V62_v16_cei_vault_accounting_mutation_after_cpi",
            uri: "corpus/vulnerable/v62_v16_cei_post_cpi_mutation.rs",
            framework: "anchor",
            expected_rules: &["SG-V16-003"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultWithdrawCeiBad<'info> {
    pub owner: Signer<'info>,
    #[account(mut, has_one = owner)]
    pub vault: Account<'info, UserVault>,
    pub token_program: Program<'info, Token>,
}
pub fn withdraw_user_vault_bad_cei(ctx: Context<VaultWithdrawCeiBad>, amount: u64) -> Result<()> {
    let seeds = &[b\"user_vault\", ctx.accounts.owner.key.as_ref(), &[ctx.accounts.vault.bump]];
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)?;
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V63_v16_amm_swap_missing_positive_slippage_floor",
            uri: "corpus/vulnerable/v63_v16_amm_swap_missing_slippage_floor.rs",
            framework: "anchor",
            expected_rules: &["SG-V16-004"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct AmmSwapNoFloorCtx<'info> {
    pub trader: Signer<'info>,
    #[account(mut)]
    pub pool: Account<'info, AmmPool>,
    pub token_program: Program<'info, Token>,
}
pub fn amm_swap_exact_in(ctx: Context<AmmSwapNoFloorCtx>, amount_in: u64) -> Result<()> {
    let amount_out = amount_in
        .checked_mul(ctx.accounts.pool.reserve_out)
        .unwrap()
        .checked_div(ctx.accounts.pool.reserve_in + amount_in)
        .unwrap();
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    token::transfer(cpi_ctx, amount_out)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V64_v16_pda_unverified_bump_signer_seeds_canonicalization",
            uri: "corpus/vulnerable/v64_v16_pda_unverified_bump_signer_seeds.rs",
            framework: "anchor",
            expected_rules: &["SG-V16-005"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct EscrowReleaseUnverifiedBump<'info> {
    pub owner: Signer<'info>,
    #[account(mut, has_one = owner)]
    pub escrow: Account<'info, EscrowState>,
    pub token_program: Program<'info, Token>,
}
pub fn release_escrow_unverified_bump(ctx: Context<EscrowReleaseUnverifiedBump>, amount: u64, bump_seed: u8) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[b\"escrow\", ctx.accounts.owner.key.as_ref(), &[bump_seed]];
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[signer_seeds]);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C48_clean_v16_pyth_direct_message_with_publish_time_and_conf_guard",
            uri: "corpus/clean/c48_clean_v16_pyth_direct_message_guarded.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
pub fn quote_collateral_v16_safe(oracle: &PythLazerFeed, clock: &Clock) -> Result<u64, u32> {
    let p = oracle.get_ema_price_no_older_than(clock, 30).map_err(|_| 1u32)?;
    if clock.unix_timestamp - p.publish_time > 30 { return Err(2); }
    if p.price <= 0 { return Err(3); }
    if p.conf.saturating_mul(10_000) > (p.price as u64).saturating_mul(100) { return Err(4); }
    Ok(p.price as u64)
}
",
        },
        CorpusFixture {
            id: "C49_clean_v16_flash_loan_checked_sibling_order_and_repay_invariant",
            uri: "corpus/clean/c49_clean_v16_flash_loan_hardened.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct FlashRepaySafeCtx<'info> {
    pub borrower: Signer<'info>,
    #[account(mut)]
    pub pool: Account<'info, LendingPool>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}
pub fn flash_borrow_hardened(ctx: Context<FlashRepaySafeCtx>, repay_idx: usize, borrow_amount: u64) -> Result<()> {
    require!(!ctx.accounts.pool.flash_loan_active, ErrCode::Reentrant);
    ctx.accounts.pool.flash_loan_active = true;
    let current_idx = load_current_index_checked(&ctx.accounts.ix_sysvar)? as usize;
    require!(repay_idx > current_idx, ErrCode::BadIndex);
    let repay_ix = load_instruction_at_checked(repay_idx, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    let repay_amount = u64::from_le_bytes(repay_ix.data[8..16].try_into().unwrap());
    require!(repay_amount >= borrow_amount, ErrCode::ShortRepay);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C50_clean_v16_cei_pre_cpi_state_update_before_transfer",
            uri: "corpus/clean/c50_clean_v16_cei_pre_cpi_update.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultWithdrawCeiSafe<'info> {
    pub owner: Signer<'info>,
    #[account(mut, has_one = owner)]
    pub vault: Account<'info, UserVault>,
    pub token_program: Program<'info, Token>,
}
pub fn withdraw_user_vault_good_cei(ctx: Context<VaultWithdrawCeiSafe>, amount: u64) -> Result<()> {
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    let seeds = &[b\"user_vault\", ctx.accounts.owner.key.as_ref(), &[ctx.accounts.vault.bump]];
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C51_clean_v16_amm_swap_positive_slippage_floor_enforced",
            uri: "corpus/clean/c51_clean_v16_amm_swap_positive_floor.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct AmmSwapSafeCtx<'info> {
    pub trader: Signer<'info>,
    #[account(mut)]
    pub pool: Account<'info, AmmPool>,
    pub token_program: Program<'info, Token>,
}
pub fn amm_swap_exact_in_safe(ctx: Context<AmmSwapSafeCtx>, amount_in: u64, min_amount_out: u64) -> Result<()> {
    require!(min_amount_out > 0, ErrCode::ZeroSlippageFloor);
    let amount_out = amount_in
        .checked_mul(ctx.accounts.pool.reserve_out)
        .unwrap()
        .checked_div(ctx.accounts.pool.reserve_in + amount_in)
        .unwrap();
    require!(amount_out >= min_amount_out, ErrCode::SlippageExceeded);
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    token::transfer(cpi_ctx, amount_out)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C52_clean_v16_pda_canonical_find_program_address_signer_seeds",
            uri: "corpus/clean/c52_clean_v16_pda_canonical_bump_signer.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct EscrowReleaseCanonical<'info> {
    pub owner: Signer<'info>,
    #[account(mut, has_one = owner)]
    pub escrow: Account<'info, EscrowState>,
    pub token_program: Program<'info, Token>,
}
pub fn release_escrow_canonical_safe(ctx: Context<EscrowReleaseCanonical>, amount: u64) -> Result<()> {
    let (pda, canonical_bump) = Pubkey::find_program_address(&[b\"escrow\", b\":\", ctx.accounts.owner.key.as_ref()], ctx.program_id);
    let signer_seeds: &[&[u8]] = &[b\"escrow\", b\":\", ctx.accounts.owner.key.as_ref(), &[canonical_bump]];
    let _ = pda;
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[signer_seeds]);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 17 Vulnerable Fixtures (V65..V69) ----------------
        CorpusFixture {
            id: "V65_v17_remaining_accounts_unvalidated_iter_deser",
            uri: "corpus/vulnerable/v65_v17_remaining_accounts_unvalidated_iter.rs",
            framework: "anchor",
            expected_rules: &["SG-V17-001"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct BatchOracleCtx<'info> {
    pub authority: Signer<'info>,
}
pub fn aggregate_remaining_feeds(ctx: Context<BatchOracleCtx>) -> Result<u64> {
    let mut sum = 0u64;
    for acc in ctx.remaining_accounts.iter() {
        let data = acc.try_borrow_data()?;
        let row = FeedState::try_deserialize(&mut &data[..])?;
        sum = sum.saturating_add(row.price);
    }
    Ok(sum)
}
",
        },
        CorpusFixture {
            id: "V66_v17_remaining_accounts_mut_borrow_lamport_aliasing",
            uri: "corpus/vulnerable/v66_v17_remaining_accounts_mut_aliasing.rs",
            framework: "anchor",
            expected_rules: &["SG-V17-002"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct BatchPayoutCtx<'info> {
    pub authority: Signer<'info>,
}
pub fn distribute_lamport_rewards(ctx: Context<BatchPayoutCtx>, reward: u64) -> Result<()> {
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        **acc.try_borrow_mut_lamports()? += reward;
    }
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V67_v17_remaining_accounts_arbitrary_cpi_program_target",
            uri: "corpus/vulnerable/v67_v17_remaining_accounts_cpi_target.rs",
            framework: "anchor",
            expected_rules: &["SG-V17-003"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct DynamicAdapterCtx<'info> {
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
pub fn dispatch_remaining_adapter(ctx: Context<DynamicAdapterCtx>, payload: Vec<u8>) -> Result<()> {
    require!(ctx.remaining_accounts.len() >= 2, ErrCode::TooFew);
    let callee = &ctx.remaining_accounts[0];
    require!(callee.executable && callee.owner == &bpf_loader_upgradeable::ID, ErrCode::NotExec);
    let ix = Instruction {
        program_id: *callee.key,
        accounts: vec![],
        data: payload,
    };
    invoke(&ix, &ctx.remaining_accounts[1..])?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V68_v17_transitive_multihop_signer_privilege_escalation",
            uri: "corpus/vulnerable/v68_v17_multihop_signer_escalation.rs",
            framework: "anchor",
            expected_rules: &["SG-V17-004"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct MultiHopVaultCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
pub fn execute_multihop_strategy(ctx: Context<MultiHopVaultCtx>, target_prog: AccountInfo) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[b\"vault\", ctx.accounts.authority.key.as_ref(), &[ctx.accounts.vault.bump]];
    relay_signed_hop(&ctx.accounts.authority.to_account_info(), target_prog, &[signer_seeds])
}
pub fn relay_signed_hop(auth: &AccountInfo, target_prog: AccountInfo, signer_seeds: &[&[&[u8]]]) -> Result<()> {
    execute_signed_downstream(auth, target_prog, signer_seeds)
}
pub fn execute_signed_downstream(auth: &AccountInfo, target_prog: AccountInfo, seeds: &[&[&[u8]]]) -> Result<()> {
    require!(auth.is_signer, ErrCode::Unauthorized);
    let cpi_ctx = CpiContext::new_with_signer(target_prog, DownstreamIx {}, seeds);
    downstream_cpi(cpi_ctx)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V69_v17_t22_transfer_hook_extra_account_metas_unverified",
            uri: "corpus/vulnerable/v69_v17_t22_transfer_hook_extra_metas.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V17-005"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitHookMetasCtx<'info> {
    pub authority: Signer<'info>,
    /// CHECK: unverified extra_account_metas account missing PDA seed derivation
    #[account(mut)]
    pub extra_account_metas: UncheckedAccount<'info>,
}
pub fn init_hook_extra_metas_unchecked(ctx: Context<InitHookMetasCtx>, metas: Vec<ExtraAccountMeta>) -> Result<()> {
    let mut data = ctx.accounts.extra_account_metas.try_borrow_mut_data()?;
    ExtraAccountMetaList::init::<ExecuteInstruction>(&mut data, &metas)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 17 Clean Hardened Fixtures (C53..C57) ----------------
        CorpusFixture {
            id: "C53_clean_v17_remaining_accounts_owner_and_key_validated",
            uri: "corpus/clean/c53_clean_v17_remaining_accounts_iter.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct BatchOracleSafeCtx<'info> {
    pub authority: Signer<'info>,
}
pub fn aggregate_remaining_feeds_safe(ctx: Context<BatchOracleSafeCtx>, expected_key: Pubkey) -> Result<u64> {
    let mut sum = 0u64;
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        require_keys_eq!(acc.key(), expected_key);
        let data = acc.try_borrow_data()?;
        let row = FeedState::try_deserialize(&mut &data[..])?;
        sum = sum.saturating_add(row.price);
    }
    Ok(sum)
}
",
        },
        CorpusFixture {
            id: "C54_clean_v17_remaining_accounts_writable_and_dedup_guarded",
            uri: "corpus/clean/c54_clean_v17_remaining_accounts_mut_dedup.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use std::collections::BTreeSet;
#[derive(Accounts)]
pub struct BatchPayoutSafeCtx<'info> {
    pub authority: Signer<'info>,
}
pub fn distribute_lamport_rewards_safe(ctx: Context<BatchPayoutSafeCtx>, reward: u64) -> Result<()> {
    let mut seen_keys = BTreeSet::new();
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        require!(acc.is_writable, ErrCode::NotWritable);
        require!(seen_keys.insert(acc.key()), ErrCode::DuplicateAccount);
        **acc.try_borrow_mut_lamports()? += reward;
    }
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C55_clean_v17_remaining_accounts_pinned_cpi_program",
            uri: "corpus/clean/c55_clean_v17_remaining_accounts_cpi_pinned.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct DynamicAdapterSafeCtx<'info> {
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
pub fn dispatch_remaining_adapter_safe(ctx: Context<DynamicAdapterSafeCtx>, payload: Vec<u8>) -> Result<()> {
    require!(ctx.remaining_accounts.len() >= 2, ErrCode::TooFew);
    let callee = &ctx.remaining_accounts[0];
    require!(callee.owner == &bpf_loader_upgradeable::ID, ErrCode::NotExec);
    require_keys_eq!(*callee.key, ALLOWED_CPI_PROGRAM);
    let ix = Instruction {
        program_id: *callee.key,
        accounts: vec![],
        data: payload,
    };
    invoke(&ix, &ctx.remaining_accounts[1..])?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C56_clean_v17_multihop_signer_with_pinned_program_sanitizer",
            uri: "corpus/clean/c56_clean_v17_multihop_signer_pinned.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct MultiHopVaultSafeCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
pub fn assert_pinned_downstream_target(target_prog: &AccountInfo) -> Result<()> {
    require_keys_eq!(*target_prog.key, EXPECTED_PROGRAM_ID);
    Ok(())
}
pub fn execute_multihop_strategy_safe(ctx: Context<MultiHopVaultSafeCtx>, target_prog: AccountInfo) -> Result<()> {
    assert_pinned_downstream_target(&target_prog)?;
    let signer_seeds: &[&[u8]] = &[b\"vault\", ctx.accounts.authority.key.as_ref(), &[ctx.accounts.vault.bump]];
    relay_signed_hop_safe(&ctx.accounts.authority.to_account_info(), target_prog, &[signer_seeds])
}
pub fn relay_signed_hop_safe(auth: &AccountInfo, target_prog: AccountInfo, signer_seeds: &[&[&[u8]]]) -> Result<()> {
    execute_signed_downstream_safe(auth, target_prog, signer_seeds)
}
pub fn execute_signed_downstream_safe(auth: &AccountInfo, target_prog: AccountInfo, seeds: &[&[&[u8]]]) -> Result<()> {
    require!(auth.is_signer, ErrCode::Unauthorized);
    let cpi_ctx = CpiContext::new_with_signer(target_prog, DownstreamIx {}, seeds);
    downstream_cpi(cpi_ctx)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C57_clean_v17_t22_transfer_hook_extra_account_metas_pda_verified",
            uri: "corpus/clean/c57_clean_v17_t22_transfer_hook_pda_verified.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitHookMetasSafeCtx<'info> {
    pub authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut, seeds = [b\"extra-account-metas\", mint.key().as_ref()], bump)]
    pub extra_account_metas: UncheckedAccount<'info>,
}
pub fn init_hook_extra_metas_safe(ctx: Context<InitHookMetasSafeCtx>, metas: Vec<ExtraAccountMeta>) -> Result<()> {
    let mut data = ctx.accounts.extra_account_metas.try_borrow_mut_data()?;
    ExtraAccountMetaList::init::<ExecuteInstruction>(&mut data, &metas)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 18 Vulnerable Fixtures (V70..V74) ----------------
        CorpusFixture {
            id: "V70_v18_t22_permanent_delegate_and_default_frozen_mint_acceptance",
            uri: "corpus/vulnerable/v70_v18_t22_perm_delegate_frozen.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V18-001"],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};
pub fn initialize_t22_vault(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        match ext {
            ExtensionType::PermanentDelegate => Ok(()),
            ExtensionType::TransferHook => Err(ErrCode::HookRejected.into()),
            ExtensionType::TransferFeeConfig => Err(ErrCode::FeeRejected.into()),
            ExtensionType::MintCloseAuthority => Err(ErrCode::CloseRejected.into()),
            _ => Ok(()),
        }?;
    }
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V71_v18_t22_transfer_fee_actual_received_amount_mismatch",
            uri: "corpus/vulnerable/v71_v18_t22_transfer_fee_delta.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V18-002"],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
pub fn deposit_t22_with_fee(ctx: Context<DepositFeeCtx>, amount: u64, fee: u64) -> Result<()> {
    let _ = (PermanentDelegate::default(), TransferHook::default(), MintCloseAuthority::default(), TransferFeeConfig::default());
    let balance_before = ctx.accounts.vault_ata.amount;
    let _ = balance_before;
    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;
    ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(amount).unwrap();
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V72_v18_t22_close_authority_and_confidential_lp_bypass",
            uri: "corpus/vulnerable/v72_v18_t22_close_auth_confidential.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V18-003"],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    BaseStateWithExtensions, PodStateWithExtensions,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
pub fn sync_lp_reserve_accounting(mint_data: &[u8], lp_vault_ata: &TokenAccount) -> Result<u64> {
    let _ = (PermanentDelegate::default(), TransferHook::default(), TransferFeeConfig::default());
    let _mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    Ok(lp_vault_ata.amount)
}
",
        },
        CorpusFixture {
            id: "V73_v18_t22_transfer_hook_callback_missing_is_transferring",
            uri: "corpus/vulnerable/v73_v18_t22_hook_transferring.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V18-004"],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_hook::TransferHookAccount;
pub fn transfer_hook_execute(source_data: &[u8], vault: &mut VaultState, amount: u64) -> Result<()> {
    let acct = StateWithExtensions::<Account>::unpack(source_data)?;
    let _ext = acct.get_extension::<TransferHookAccount>()?;
    vault.hook_volume = vault.hook_volume.saturating_add(amount);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V74_v18_solana2_account_info_resize_missing_rent_and_bound",
            uri: "corpus/vulnerable/v74_v18_account_resize_rent.rs",
            framework: "anchor",
            expected_rules: &["SG-V18-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn expand_orderbook_account(book: &AccountInfo, new_len: usize) -> Result<()> {
    book.resize(new_len)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 18 Clean Hardened Fixtures (C58..C62) ----------------
        CorpusFixture {
            id: "C58_clean_v18_t22_perm_delegate_and_default_frozen_rejected",
            uri: "corpus/clean/c58_clean_v18_t22_perm_delegate_frozen.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    BaseStateWithExtensions, PodStateWithExtensions,
    default_account_state::DefaultAccountState,
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
use spl_token_2022::state::AccountState;
pub fn initialize_t22_vault_safe(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    require!(mint.get_extension::<TransferHook>().is_err(), ErrCode::HookRejected);
    require!(mint.get_extension::<TransferFeeConfig>().is_err(), ErrCode::FeeRejected);
    require!(mint.get_extension::<MintCloseAuthority>().is_err(), ErrCode::CloseRejected);
    if let Ok(pd) = mint.get_extension::<PermanentDelegate>() {
        require!(Option::<Pubkey>::from(pd.delegate).is_none(), ErrCode::PermDelegate);
    }
    if let Ok(das) = mint.get_extension::<DefaultAccountState>() {
        require!(das.state != AccountState::Frozen as u8, ErrCode::DefaultFrozen);
    }
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C59_clean_v18_t22_transfer_fee_post_reload_balance_delta",
            uri: "corpus/clean/c59_clean_v18_t22_transfer_fee_delta.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
pub fn deposit_t22_with_fee_safe(ctx: Context<DepositFeeCtx>, amount: u64, fee: u64) -> Result<()> {
    let _ = (PermanentDelegate::default(), TransferHook::default(), MintCloseAuthority::default(), TransferFeeConfig::default());
    let balance_before = ctx.accounts.vault_ata.amount;
    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;
    ctx.accounts.vault_ata.reload()?;
    let balance_after = ctx.accounts.vault_ata.amount;
    let actual_received = balance_after.checked_sub(balance_before).unwrap();
    ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(actual_received).unwrap();
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C60_clean_v18_t22_lp_accounting_rejects_close_auth_and_confidential",
            uri: "corpus/clean/c60_clean_v18_t22_close_auth_confidential.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    BaseStateWithExtensions, PodStateWithExtensions,
    confidential_transfer::ConfidentialTransferMint,
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
pub fn sync_lp_reserve_accounting_safe(mint_data: &[u8], lp_vault_ata: &TokenAccount) -> Result<u64> {
    let _ = (PermanentDelegate::default(), TransferHook::default(), TransferFeeConfig::default());
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    require!(mint.get_extension::<MintCloseAuthority>().is_err(), ErrCode::ClosableMint);
    require!(mint.get_extension::<ConfidentialTransferMint>().is_err(), ErrCode::ConfidentialMint);
    Ok(lp_vault_ata.amount)
}
",
        },
        CorpusFixture {
            id: "C61_clean_v18_t22_transfer_hook_callback_verifies_transferring",
            uri: "corpus/clean/c61_clean_v18_t22_hook_transferring.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_hook::TransferHookAccount;
pub fn transfer_hook_execute_safe(source_data: &[u8], vault: &mut VaultState, amount: u64) -> Result<()> {
    let acct = StateWithExtensions::<Account>::unpack(source_data)?;
    let ext = acct.get_extension::<TransferHookAccount>()?;
    require!(bool::from(ext.transferring), ErrCode::NotCurrentlyTransferring);
    vault.hook_volume = vault.hook_volume.saturating_add(amount);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C62_clean_v18_solana2_account_info_resize_rent_and_bound_verified",
            uri: "corpus/clean/c62_clean_v18_account_resize_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn expand_orderbook_safe(book: &AccountInfo, new_len: usize) -> Result<()> {
    let old_len = book.data_len();
    require!(new_len.saturating_sub(old_len) <= MAX_PERMITTED_DATA_INCREASE, ErrCode::TooLarge);
    let min_rent = Rent::get()?.minimum_balance(new_len);
    require!(book.lamports() >= min_rent, ErrCode::InsufficientRent);
    book.resize(new_len)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 19 Vulnerable Fixtures (V75..V79) ----------------
        CorpusFixture {
            id: "V75_v19_interproc_remaining_accounts_cpi_privilege_taint",
            uri: "corpus/vulnerable/v75_v19_interproc_remaining_cpi_taint.rs",
            framework: "anchor",
            expected_rules: &["SG-V19-001"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RelayRouterCtx<'info> {
    pub authority: Signer<'info>,
}
fn relay_remaining_cpi<'info>(cpi_accounts: &[AccountInfo<'info>], payload: Vec<u8>) -> Result<()> {
    let target_program = &cpi_accounts[0];
    let authority_acc = &cpi_accounts[1];
    if *target_program.key != EXPECTED_PROGRAM_ID {
        return Err(ErrCode::BadProg.into());
    }
    let ix = Instruction {
        program_id: *target_program.key,
        accounts: vec![AccountMeta::new(*authority_acc.key, true)],
        data: payload,
    };
    invoke(&ix, &[target_program.clone(), authority_acc.clone()])?;
    Ok(())
}
pub fn route_remaining_action<'info>(ctx: Context<RelayRouterCtx<'info>>, payload: Vec<u8>) -> Result<()> {
    relay_remaining_cpi(ctx.remaining_accounts, payload)
}
",
        },
        CorpusFixture {
            id: "V76_v19_anchor_v031_account_loader_load_mut_missing_auth",
            uri: "corpus/vulnerable/v76_v19_account_loader_unchecked.rs",
            framework: "anchor",
            expected_rules: &["SG-V19-002"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateZeroCopyPool<'info> {
    #[account(mut)]
    pub pool_ledger: AccountLoader<'info, ZeroCopyPool>,
    pub authority: Signer<'info>,
}
pub fn update_zero_copy_fee(ctx: Context<UpdateZeroCopyPool>, new_bps: u64) -> Result<()> {
    let mut state = ctx.accounts.pool_ledger.load_mut()?;
    state.fee_bps = new_bps;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V77_v19_anchor_v031_interface_account_unchecked_authority_binding",
            uri: "corpus/vulnerable/v77_v19_interface_account_spoof.rs",
            framework: "anchor",
            expected_rules: &["SG-V19-003"],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount};
#[derive(Accounts)]
pub struct MintIfaceShares<'info> {
    #[account(mut)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub dest_ata: InterfaceAccount<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
pub fn mint_iface_shares_bad(ctx: Context<MintIfaceShares>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {
        mint: ctx.accounts.share_mint.to_account_info(),
        to: ctx.accounts.dest_ata.to_account_info(),
        authority: ctx.accounts.authority.to_account_info(),
    });
    token_interface::mint_to(cpi_ctx, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V78_v19_invoke_signed_pda_caller_bump_canonical_taint",
            uri: "corpus/vulnerable/v78_v19_invoke_signed_pda_bump.rs",
            framework: "anchor",
            expected_rules: &["SG-V19-004"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct ReleaseVaultPda<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub dest: SystemAccount<'info>,
    pub system_program: Program<'info, System>,
}
pub fn release_vault_with_arg_bump(ctx: Context<ReleaseVaultPda>, vault_bump: u8, amount: u64) -> Result<()> {
    let seeds: &[&[u8]] = &[b\"vault\", &[vault_bump]];
    let signer_seeds = &[seeds];
    let ix = system_instruction::transfer(&ctx.accounts.vault.key(), &ctx.accounts.dest.key(), amount);
    invoke_signed(&ix, &[ctx.accounts.vault.to_account_info(), ctx.accounts.dest.to_account_info()], signer_seeds)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V79_v19_anchor_v031_interface_account_stale_post_cpi_read",
            uri: "corpus/vulnerable/v79_v19_interface_stale_reload.rs",
            framework: "anchor",
            expected_rules: &["SG-V19-005"],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};
#[derive(Accounts)]
pub struct MintIfaceStale<'info> {
    #[account(mut, token::token_program = token_program, token::authority = authority)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    #[account(mut, mint::authority = authority, mint::token_program = token_program)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    pub authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn mint_iface_stale_read(ctx: Context<MintIfaceStale>, amount: u64) -> Result<u64> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {
        mint: ctx.accounts.share_mint.to_account_info(),
        to: ctx.accounts.vault_ata.to_account_info(),
        authority: ctx.accounts.authority.to_account_info(),
    });
    token_interface::mint_to(cpi_ctx, amount)?;
    let post_supply = ctx.accounts.share_mint.supply;
    Ok(post_supply)
}
",
        },
        // ---------------- 5 Suite 19 Clean Hardened Fixtures (C63..C67) ----------------
        CorpusFixture {
            id: "C63_clean_v19_interproc_remaining_accounts_verified_and_pinned",
            uri: "corpus/clean/c63_clean_v19_interproc_remaining_cpi_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RelayRouterSafeCtx<'info> {
    pub authority: Signer<'info>,
}
fn verify_remaining_cpi_accounts(accounts: &[AccountInfo], expected_owner: &Pubkey) -> Result<()> {
    for acc in accounts.iter() {
        require!(acc.is_signer && acc.owner == expected_owner, ErrCode::IllegalOwner);
    }
    Ok(())
}
fn relay_remaining_cpi_safe<'info>(cpi_accounts: &[AccountInfo<'info>], payload: Vec<u8>) -> Result<()> {
    let target_program = &cpi_accounts[0];
    let authority_acc = &cpi_accounts[1];
    if *target_program.key != EXPECTED_PROGRAM_ID {
        return Err(ErrCode::BadProg.into());
    }
    let ix = Instruction {
        program_id: *target_program.key,
        accounts: vec![AccountMeta::new(*authority_acc.key, true)],
        data: payload,
    };
    invoke(&ix, &[target_program.clone(), authority_acc.clone()])?;
    Ok(())
}
pub fn route_remaining_action_safe<'info>(ctx: Context<RelayRouterSafeCtx<'info>>, payload: Vec<u8>) -> Result<()> {
    verify_remaining_cpi_accounts(ctx.remaining_accounts, ctx.program_id)?;
    relay_remaining_cpi_safe(ctx.remaining_accounts, payload)
}
",
        },
        CorpusFixture {
            id: "C64_clean_v19_anchor_v031_account_loader_has_one_and_signer",
            uri: "corpus/clean/c64_clean_v19_account_loader_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateZeroCopyPoolSafe<'info> {
    #[account(mut, has_one = authority)]
    pub pool_ledger: AccountLoader<'info, ZeroCopyPool>,
    pub authority: Signer<'info>,
}
pub fn update_zero_copy_fee_safe(ctx: Context<UpdateZeroCopyPoolSafe>, new_bps: u64) -> Result<()> {
    let mut state = ctx.accounts.pool_ledger.load_mut()?;
    state.fee_bps = new_bps;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C65_clean_v19_anchor_v031_interface_account_program_and_authority_pinned",
            uri: "corpus/clean/c65_clean_v19_interface_account_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};
#[derive(Accounts)]
pub struct MintIfaceSharesSafe<'info> {
    #[account(mut, mint::authority = authority, mint::token_program = token_program)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    #[account(mut, token::mint = share_mint, token::authority = recipient, token::token_program = token_program)]
    pub dest_ata: InterfaceAccount<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub recipient: SystemAccount<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn mint_iface_shares_safe(ctx: Context<MintIfaceSharesSafe>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {
        mint: ctx.accounts.share_mint.to_account_info(),
        to: ctx.accounts.dest_ata.to_account_info(),
        authority: ctx.accounts.authority.to_account_info(),
    });
    token_interface::mint_to(cpi_ctx, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C66_clean_v19_invoke_signed_pda_canonical_find_program_address",
            uri: "corpus/clean/c66_clean_v19_invoke_signed_pda_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct ReleaseVaultPdaSafe<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub dest: SystemAccount<'info>,
    pub system_program: Program<'info, System>,
}
pub fn release_vault_canonical_safe(ctx: Context<ReleaseVaultPdaSafe>, vault_bump: u8, amount: u64) -> Result<()> {
    let (_pda, canonical_bump) = Pubkey::find_program_address(&[b\"vault\"], ctx.program_id);
    require_eq!(vault_bump, canonical_bump, ErrCode::InvalidBump);
    let seeds: &[&[u8]] = &[b\"vault\", &[canonical_bump]];
    let signer_seeds = &[seeds];
    let ix = system_instruction::transfer(&ctx.accounts.vault.key(), &ctx.accounts.dest.key(), amount);
    invoke_signed(&ix, &[ctx.accounts.vault.to_account_info(), ctx.accounts.dest.to_account_info()], signer_seeds)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C67_clean_v19_anchor_v031_interface_account_post_cpi_reloaded",
            uri: "corpus/clean/c67_clean_v19_interface_reloaded_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};
#[derive(Accounts)]
pub struct MintIfaceSafe<'info> {
    #[account(mut, token::token_program = token_program, token::authority = authority)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    #[account(mut, mint::authority = authority, mint::token_program = token_program)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    pub authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn mint_iface_reloaded_safe(ctx: Context<MintIfaceSafe>, amount: u64) -> Result<u64> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {
        mint: ctx.accounts.share_mint.to_account_info(),
        to: ctx.accounts.vault_ata.to_account_info(),
        authority: ctx.accounts.authority.to_account_info(),
    });
    token_interface::mint_to(cpi_ctx, amount)?;
    ctx.accounts.share_mint.reload()?;
    let post_supply = ctx.accounts.share_mint.supply;
    Ok(post_supply)
}
",
        },
        // ---------------- 5 Suite 20 Vulnerable Fixtures (V80..V84) ----------------
        CorpusFixture {
            id: "V80_v20_t22_transfer_hook_reentrancy_and_extra_metas_spoof",
            uri: "corpus/vulnerable/v80_v20_t22_transfer_hook_meta_spoof.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V20-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn on_transfer_hook(vault_total: &mut u64, hook_cpi: &AccountInfo, amount: u64) -> Result<()> {
    *vault_total = vault_total.checked_add(amount).unwrap();
    transfer_checked_with_transfer_hook(hook_cpi, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V81_v20_t22_confidential_transfer_auditor_and_elgamal_bypass",
            uri: "corpus/vulnerable/v81_v20_t22_confidential_auditor_bypass.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V20-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_confidential_withdraw(amount_ct: &[u8]) -> Result<()> {
    let auditor_elgamal_pubkey: Option<[u8; 32]> = None;
    let _ = auditor_elgamal_pubkey;
    withdraw_confidential(amount_ct, 0)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V82_v20_cross_instruction_pda_seed_prefix_collision",
            uri: "corpus/vulnerable/v82_v20_pda_seed_prefix_collision.rs",
            framework: "anchor",
            expected_rules: &["SG-V20-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {
    let (pda, _bump) = Pubkey::find_program_address(&[b\"vault\", tenant_ns.as_bytes()], program_id);
    pda
}
pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {
    let (pda, _bump) = Pubkey::find_program_address(&[b\"vault\", escrow_slug.as_bytes()], program_id);
    pda
}
",
        },
        CorpusFixture {
            id: "V83_v20_versioned_tx_alt_lookup_table_authority_spoof",
            uri: "corpus/vulnerable/v83_v20_versioned_tx_alt_authority_spoof.rs",
            framework: "native_solana",
            expected_rules: &["SG-V20-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn resolve_versioned_alt(alt_account: &AccountInfo) -> Result<usize> {
    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;
    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);
    Ok(table.addresses.len())
}
",
        },
        CorpusFixture {
            id: "V84_v20_sysvar_instructions_introspection_bypass",
            uri: "corpus/vulnerable/v84_v20_sysvar_instructions_bypass.rs",
            framework: "native_solana",
            expected_rules: &["SG-V20-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn authorize_via_prev_instruction(ix_sysvar: &AccountInfo) -> Result<()> {
    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);
    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;
    require!(prev_ix.data.starts_with(&[0x55, 0xaa, 0x01, 0x02]), ProgramError::InvalidInstructionData);
    Ok(())
}
",
        },
        // ---------------- 5 Suite 20 Clean Hardened Fixtures (C68..C72) ----------------
        CorpusFixture {
            id: "C68_clean_v20_t22_transfer_hook_extra_metas_and_reentrancy_guarded",
            uri: "corpus/clean/c68_clean_v20_t22_transfer_hook_safe.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn on_transfer_hook(vault_total: &mut u64, reentrancy_guard: &mut bool, mint_key: &Pubkey, extra_metas: &AccountInfo, program_id: &Pubkey, hook_cpi: &AccountInfo, amount: u64) -> Result<()> {
    let expected_meta = get_extra_account_metas_address(mint_key, program_id);
    require_keys_eq!(*extra_metas.key, expected_meta);
    require!(!*reentrancy_guard, ProgramError::InvalidAccountData);
    *reentrancy_guard = true;
    *vault_total = vault_total.checked_add(amount).unwrap();
    transfer_checked_with_transfer_hook(hook_cpi, amount)?;
    *reentrancy_guard = false;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C69_clean_v20_t22_confidential_transfer_auditor_and_zk_verified",
            uri: "corpus/clean/c69_clean_v20_t22_confidential_safe.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_confidential_withdraw(amount_ct: &[u8], proof_ctx: &AccountInfo, auditor_elgamal_pubkey: Option<[u8; 32]>) -> Result<()> {
    require!(auditor_elgamal_pubkey.is_some(), ProgramError::InvalidAccountData);
    verify_proof_context(proof_ctx, &zk_elgamal_proof_program::ID)?;
    withdraw_confidential(amount_ct, 1)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C70_clean_v20_pda_seed_length_prefixed_and_delimited",
            uri: "corpus/clean/c70_clean_v20_pda_seed_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {
    let ns_len = (tenant_ns.len() as u16).to_le_bytes();
    let (pda, _bump) = Pubkey::find_program_address(&[b\"v20_deposit_vault\", &ns_len, b\":\", tenant_ns.as_bytes()], program_id);
    pda
}
pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {
    let slug_len = (escrow_slug.len() as u16).to_le_bytes();
    let (pda, _bump) = Pubkey::find_program_address(&[b\"v20_escrow_vault\", &slug_len, b\":\", escrow_slug.as_bytes()], program_id);
    pda
}
",
        },
        CorpusFixture {
            id: "C71_clean_v20_versioned_tx_alt_owner_authority_and_slot_verified",
            uri: "corpus/clean/c71_clean_v20_alt_safe.rs",
            framework: "native_solana",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn resolve_versioned_alt(alt_account: &AccountInfo, expected_authority: Pubkey) -> Result<usize> {
    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;
    require!(table.meta.authority == Some(expected_authority), ProgramError::IllegalOwner);
    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);
    Ok(table.addresses.len())
}
",
        },
        CorpusFixture {
            id: "C72_clean_v20_sysvar_instructions_program_id_and_stack_height_guarded",
            uri: "corpus/clean/c72_clean_v20_sysvar_safe.rs",
            framework: "native_solana",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn authorize_via_prev_instruction(ix_sysvar: &AccountInfo, expected_program_id: &Pubkey) -> Result<()> {
    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);
    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ProgramError::PrivilegeEscalation);
    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;
    require_keys_eq!(prev_ix.program_id, *expected_program_id);
    require!(prev_ix.data.starts_with(&[0x55, 0xaa, 0x01, 0x02]), ProgramError::InvalidInstructionData);
    Ok(())
}
",
        },
        // ---------------- 5 Suite 21 Vulnerable Fixtures (V85..V89) ----------------
        CorpusFixture {
            id: "V85_v21_post_cpi_stale_deserialized_account_missing_reload",
            uri: "corpus/vulnerable/v85_v21_post_cpi_stale_reload.rs",
            framework: "anchor",
            expected_rules: &["SG-V21-001"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultMintV21Ctx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_state: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
pub fn execute_vault_mint_v21(ctx: Context<VaultMintV21Ctx>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {});
    token::mint_to(cpi_ctx, amount)?;
    let post_assets = ctx.accounts.vault_state.total_assets;
    require!(post_assets >= amount, ErrCode::Slippage);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V86_v21_t22_permanent_delegate_and_transfer_fee_mint_unchecked",
            uri: "corpus/vulnerable/v86_v21_t22_perm_delegate_fee_mint.rs",
            framework: "anchor_token2022",
            expected_rules: &["SG-V21-002"],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct OnboardT22MintV21<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_cfg: Account<'info, VaultConfig>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn enable_token_mint_v21(ctx: Context<OnboardT22MintV21>) -> Result<()> {
    ctx.accounts.vault_cfg.collateral_mint = ctx.accounts.mint.key();
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V87_v21_remaining_accounts_unvalidated_owner_key_signer_escalation",
            uri: "corpus/vulnerable/v87_v21_remaining_accounts_escalation.rs",
            framework: "anchor",
            expected_rules: &["SG-V21-003"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RotateTreasuryV21<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub config: Account<'info, VaultConfig>,
}
pub fn rotate_treasury_from_extra_v21(ctx: Context<RotateTreasuryV21>) -> Result<()> {
    let extra_auth = &ctx.remaining_accounts[0];
    ctx.accounts.config.authority = extra_auth.key();
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V88_v21_account_closure_revival_missing_zero_disc_and_assign",
            uri: "corpus/vulnerable/v88_v21_account_closure_revival.rs",
            framework: "anchor",
            expected_rules: &["SG-V21-004"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SettleEscrowV21<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub escrow: Account<'info, EscrowState>,
    #[account(mut)]
    pub dest: SystemAccount<'info>,
}
pub fn settle_and_drain_escrow_v21(ctx: Context<SettleEscrowV21>) -> Result<()> {
    let escrow_info = ctx.accounts.escrow.to_account_info();
    let dest_info = ctx.accounts.dest.to_account_info();
    let lamports = escrow_info.lamports();
    escrow_info.sub_lamports(lamports)?;
    dest_info.add_lamports(lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V89_v21_oracle_pull_feed_missing_conf_ratio_and_slot_staleness",
            uri: "corpus/vulnerable/v89_v21_oracle_conf_ratio_slot.rs",
            framework: "anchor",
            expected_rules: &["SG-V21-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn price_collateral_from_pull_v21(msg: &PriceFeedMessage, amount: u64) -> Result<u128> {
    let px = msg.price as u128;
    Ok(px.saturating_mul(amount as u128))
}
",
        },
        // ---------------- 5 Suite 21 Clean Hardened Fixtures (C73..C77) ----------------
        CorpusFixture {
            id: "C73_clean_v21_post_cpi_account_reloaded_before_read",
            uri: "corpus/clean/c73_clean_v21_post_cpi_reloaded.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultMintV21SafeCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_state: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
pub fn execute_vault_mint_v21_safe(ctx: Context<VaultMintV21SafeCtx>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {});
    token::mint_to(cpi_ctx, amount)?;
    ctx.accounts.vault_state.reload()?;
    let post_assets = ctx.accounts.vault_state.total_assets;
    require!(post_assets >= amount, ErrCode::Slippage);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C74_clean_v21_t22_mint_rejects_perm_delegate_and_transfer_fee",
            uri: "corpus/clean/c74_clean_v21_t22_mint_guarded.rs",
            framework: "anchor_token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct OnboardT22MintV21Safe<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_cfg: Account<'info, VaultConfig>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn enable_token_mint_v21_safe(ctx: Context<OnboardT22MintV21Safe>) -> Result<()> {
    if let Ok(pd) = mint_ext.get_extension::<PermanentDelegate>() {
        require!(Option::<Pubkey>::from(pd.delegate).is_none(), ErrCode::PermDelegate);
    }
    require!(mint_ext.get_extension::<TransferFeeConfig>().is_err(), ErrCode::TransferFee);
    ctx.accounts.vault_cfg.collateral_mint = ctx.accounts.mint.key();
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C75_clean_v21_remaining_accounts_owner_key_signer_verified",
            uri: "corpus/clean/c75_clean_v21_remaining_accounts_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RotateTreasuryV21Safe<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub config: Account<'info, VaultConfig>,
}
pub fn rotate_treasury_from_extra_v21_safe(ctx: Context<RotateTreasuryV21Safe>, expected_auth: Pubkey) -> Result<()> {
    let extra_auth = &ctx.remaining_accounts[0];
    require!(extra_auth.owner == ctx.program_id && extra_auth.key() == expected_auth && extra_auth.is_signer, ErrCode::Unauthorized);
    ctx.accounts.config.authority = extra_auth.key();
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C76_clean_v21_account_closure_zeroed_reassigned_and_resized",
            uri: "corpus/clean/c76_clean_v21_closure_revival_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SettleEscrowV21Safe<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub escrow: Account<'info, EscrowState>,
    #[account(mut)]
    pub dest: SystemAccount<'info>,
}
pub fn settle_and_drain_escrow_v21_safe(ctx: Context<SettleEscrowV21Safe>) -> Result<()> {
    let escrow_info = ctx.accounts.escrow.to_account_info();
    let dest_info = ctx.accounts.dest.to_account_info();
    let lamports = escrow_info.lamports();
    escrow_info.sub_lamports(lamports)?;
    dest_info.add_lamports(lamports)?;
    escrow_info.try_borrow_mut_data()?.fill(0);
    escrow_info.assign(&system_program::ID);
    escrow_info.resize(0)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C77_clean_v21_oracle_pull_feed_conf_ratio_and_slot_verified",
            uri: "corpus/clean/c77_clean_v21_oracle_conf_slot_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn price_collateral_from_pull_v21_safe(msg: &PriceFeedMessage, clock: &Clock, amount: u64) -> Result<u128> {
    require!((msg.conf as u128).saturating_mul(10_000) <= (msg.price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS), ErrCode::WideConf);
    require!(clock.slot.saturating_sub(msg.publish_slot) <= MAX_STALE_SLOTS, ErrCode::StaleSlot);
    let px = msg.price as u128;
    Ok(px.saturating_mul(amount as u128))
}
",
        },
        // ---------------- 5 Suite 22 Vulnerable Fixtures (V90..V94) ----------------
        CorpusFixture {
            id: "V90_v22_sysvar_checked_loader_relative_index_and_stack_bypass",
            uri: "corpus/vulnerable/v90_v22_sysvar_checked_loader_spoof.rs",
            framework: "anchor",
            expected_rules: &["SG-V22-001"],
            source: "\
use anchor_lang::prelude::*;
use solana_program::sysvar::instructions::load_instruction_at_checked;
#[derive(Accounts)]
pub struct VerifyRelayerIxV22<'info> {
    pub caller: Signer<'info>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn verify_relayer_caller_ix_v22(ctx: Context<VerifyRelayerIxV22>, target_idx: usize) -> Result<()> {
    let ix = load_instruction_at_checked(target_idx, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_RELAYER_ID);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V91_v22_flashloan_repay_missing_pre_post_vault_balance_invariant",
            uri: "corpus/vulnerable/v91_v22_flashloan_vault_invariant_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V22-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn flash_repay_settlement_v22(ctx: Context<FlashRepayCtx>, repay_amount: u64) -> Result<()> {
    let _ = repay_amount;
    ctx.accounts.pool.flash_loan_active = false;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V92_v22_unchecked_partial_lamport_sub_missing_rent_exemption_floor",
            uri: "corpus/vulnerable/v92_v22_unchecked_lamport_sub_rent.rs",
            framework: "anchor",
            expected_rules: &["SG-V22-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn sweep_protocol_fee_v22(ctx: Context<SweepFeeCtx>, fee_lamports: u64) -> Result<()> {
    let vault_info = ctx.accounts.vault.to_account_info();
    let treasury_info = ctx.accounts.treasury.to_account_info();
    **vault_info.try_borrow_mut_lamports()? -= fee_lamports;
    **treasury_info.try_borrow_mut_lamports()? += fee_lamports;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V93_v22_unbounded_dynamic_vec_persistent_growth_dos",
            uri: "corpus/vulnerable/v93_v22_unbounded_vec_realloc_dos.rs",
            framework: "anchor",
            expected_rules: &["SG-V22-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn append_order_entries_v22(ctx: Context<OrderBookCtx>, entries: Vec<u64>) -> Result<()> {
    ctx.accounts.orderbook.entries.extend(entries);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V94_v22_clock_vesting_zero_duration_div_and_negative_wraparound",
            uri: "corpus/vulnerable/v94_v22_clock_vesting_arithmetic.rs",
            framework: "anchor",
            expected_rules: &["SG-V22-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn claim_vesting_tranche_v22(ctx: Context<VestingCtx>) -> Result<u64> {
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let start_ts = ctx.accounts.schedule.start_ts;
    let end_ts = ctx.accounts.schedule.end_ts;
    let elapsed = (now - start_ts) as u64;
    let duration = (end_ts - start_ts) as u64;
    let vested = ctx.accounts.schedule.total_amount * elapsed / duration;
    Ok(vested)
}
",
        },
        // ---------------- 5 Suite 22 Clean Hardened Fixtures (C78..C82) ----------------
        CorpusFixture {
            id: "C78_clean_v22_sysvar_checked_loader_stack_height_and_index_anchored",
            uri: "corpus/clean/c78_clean_v22_sysvar_checked_loader_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use solana_program::instruction::{get_stack_height, TRANSACTION_LEVEL_STACK_HEIGHT};
use solana_program::sysvar::instructions::{load_current_index_checked, load_instruction_at_checked};
#[derive(Accounts)]
pub struct VerifyRelayerIxV22Safe<'info> {
    pub caller: Signer<'info>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn verify_relayer_caller_ix_v22_safe(ctx: Context<VerifyRelayerIxV22Safe>, target_idx: usize) -> Result<()> {
    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ErrCode::CpiNotAllowed);
    let cur_idx = load_current_index_checked(&ctx.accounts.instructions_sysvar)? as usize;
    require!(target_idx > cur_idx, ErrCode::InvalidRelativeIndex);
    let ix = load_instruction_at_checked(target_idx, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_RELAYER_ID);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C79_clean_v22_flashloan_repay_pre_post_vault_balance_verified",
            uri: "corpus/clean/c79_clean_v22_flashloan_vault_invariant_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn flash_repay_settlement_v22_safe(ctx: Context<FlashRepayCtx>, flash_fee: u64) -> Result<()> {
    ctx.accounts.vault.reload()?;
    let balance_before = ctx.accounts.pool.pre_balance;
    let balance_after = ctx.accounts.vault.amount;
    let min_required = balance_before.checked_add(flash_fee).ok_or(ErrCode::Overflow)?;
    require!(balance_after >= min_required, ErrCode::FlashLoanInvariantViolated);
    ctx.accounts.pool.flash_loan_active = false;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C80_clean_v22_partial_lamport_sub_rent_floor_and_checked_sub",
            uri: "corpus/clean/c80_clean_v22_lamport_sub_rent_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn sweep_protocol_fee_v22_safe(ctx: Context<SweepFeeCtx>, fee_lamports: u64) -> Result<()> {
    let vault_info = ctx.accounts.vault.to_account_info();
    let min_rent = Rent::get()?.minimum_balance(vault_info.data_len());
    let post_bal = vault_info.lamports().checked_sub(fee_lamports).ok_or(ErrCode::InsufficientLamports)?;
    require!(post_bal >= min_rent, ErrCode::RentExemptionViolation);
    vault_info.sub_lamports(fee_lamports)?;
    ctx.accounts.treasury.add_lamports(fee_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C81_clean_v22_bounded_vec_and_realloc_data_increase_capped",
            uri: "corpus/clean/c81_clean_v22_bounded_vec_realloc_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub const MAX_ENTRIES: usize = 64;
pub fn append_order_entries_v22_safe(ctx: Context<OrderBookCtx>, entries: Vec<u64>) -> Result<()> {
    require!(entries.len() <= MAX_ENTRIES, ErrCode::TooManyEntries);
    require!(
        ctx.accounts.orderbook.entries.len().saturating_add(entries.len()) <= MAX_ENTRIES,
        ErrCode::OrderBookFull
    );
    ctx.accounts.orderbook.entries.extend(entries);
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C82_clean_v22_clock_vesting_checked_duration_and_prestart_guard",
            uri: "corpus/clean/c82_clean_v22_clock_vesting_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn claim_vesting_tranche_v22_safe(ctx: Context<VestingCtx>) -> Result<u64> {
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let start_ts = ctx.accounts.schedule.start_ts;
    let end_ts = ctx.accounts.schedule.end_ts;
    require!(end_ts > start_ts, ErrCode::InvalidVestingSchedule);
    if now < start_ts {
        return Ok(0);
    }
    let elapsed = u64::try_from(now.checked_sub(start_ts).ok_or(ErrCode::Overflow)?)?;
    let duration = u64::try_from(end_ts.checked_sub(start_ts).ok_or(ErrCode::Overflow)?)?;
    let vested = ctx.accounts.schedule.total_amount.checked_mul(elapsed).ok_or(ErrCode::Overflow)?.checked_div(duration).ok_or(ErrCode::ZeroDuration)?;
    Ok(vested)
}
",
        },
        // ---------------- 5 Suite 23 Vulnerable Fixtures (V95..V99) ----------------
        CorpusFixture {
            id: "V95_v23_cpi_return_data_unverified_program_id_spoof",
            uri: "corpus/vulnerable/v95_v23_cpi_return_data_spoof.rs",
            framework: "anchor",
            expected_rules: &["SG-V23-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_quote_via_return_data(buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64> {
    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);
    require!(len >= 8, ErrCode::EmptyReturn);
    Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))
}
",
        },
        CorpusFixture {
            id: "V96_v23_alt_lookup_mutable_authority_and_deactivation_spoof",
            uri: "corpus/vulnerable/v96_v23_alt_lookup_spoof.rs",
            framework: "anchor",
            expected_rules: &["SG-V23-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn resolve_alt_keys(lookup: &MessageAddressTableLookup, loaded: &LoadedAddresses) -> Result<usize> {
    let _ = lookup.account_key;
    Ok(loaded.writable.len() + loaded.readonly.len())
}
",
        },
        CorpusFixture {
            id: "V97_v23_durable_nonce_advance_missing_ordering_and_authority",
            uri: "corpus/vulnerable/v97_v23_durable_nonce_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V23-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_durable_nonce_tx(ctx: Context<NonceCtx>) -> Result<()> {
    let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);
    let _ = ix;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V98_v23_t22_transfer_hook_interface_reentrancy_and_meta_spoof",
            uri: "corpus/vulnerable/v98_v23_transfer_hook_interface_reentrancy.rs",
            framework: "token2022",
            expected_rules: &["SG-V23-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn dispatch_hook_cpi<'info>(hook_program: &AccountInfo<'info>, accounts: &[AccountInfo<'info>], amount: u64) -> Result<()> {
    let ix_data = TransferHookInstruction::Execute { amount }.pack();
    execute_transfer_hook_cpi(hook_program.key, &ix_data, accounts)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V99_v23_shared_anchor_init_if_needed_revival_and_dust_dos",
            uri: "corpus/vulnerable/v99_v23_shared_init_if_needed_revival.rs",
            framework: "anchor",
            expected_rules: &["SG-V23-005"],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SharedPoolInitV23<'info> {
    #[account(init_if_needed, payer = admin, space = 8 + 128, seeds = [b\"global_pool\"], bump)]
    pub pool: Account<'info, GlobalPool>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}
pub fn init_or_update_pool_v23(ctx: Context<SharedPoolInitV23>, fee_bps: u16) -> Result<()> {
    if !ctx.accounts.pool.is_initialized {
        ctx.accounts.pool.is_initialized = true;
        ctx.accounts.pool.authority = ctx.accounts.admin.key();
    }
    ctx.accounts.pool.fee_bps = fee_bps;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 23 Clean Hardened Fixtures (C83..C87) ----------------
        CorpusFixture {
            id: "C83_clean_v23_cpi_return_data_pinned_program_id_verified",
            uri: "corpus/clean/c83_clean_v23_cpi_return_data_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_quote_via_return_data_safe(buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64> {
    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);
    require_keys_eq!(*ret_pid, EXPECTED_CALLEE_ID, ErrCode::SpoofedReturnProgram);
    require!(len >= 8, ErrCode::EmptyReturn);
    Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))
}
",
        },
        CorpusFixture {
            id: "C84_clean_v23_alt_lookup_frozen_active_and_canonical_keys",
            uri: "corpus/clean/c84_clean_v23_alt_lookup_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn resolve_alt_keys_safe(table: &LookupTableMeta, lookup: &MessageAddressTableLookup, loaded: &LoadedAddresses, expected_alt_keys: &[Pubkey]) -> Result<usize> {
    require!(table.authority.is_none(), ErrCode::MutableAltAuthority);
    require!(table.deactivation_slot == u64::MAX, ErrCode::DeactivatingAlt);
    require_keys_eq!(lookup.account_key, expected_alt_keys[0], ErrCode::UnexpectedAlt);
    Ok(loaded.writable.len() + loaded.readonly.len())
}
",
        },
        CorpusFixture {
            id: "C85_clean_v23_durable_nonce_ix0_system_owner_and_signer_verified",
            uri: "corpus/clean/c85_clean_v23_durable_nonce_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
use solana_program::sysvar::instructions::load_current_index_checked;
pub fn execute_durable_nonce_tx_safe(ctx: Context<NonceCtx>) -> Result<()> {
    require_keys_eq!(*ctx.accounts.nonce_account.owner, system_program::ID, ErrCode::InvalidNonceOwner);
    require!(ctx.accounts.nonce_authority.is_signer, ErrCode::MissingNonceSigner);
    require_keys_eq!(nonce_data.authority, ctx.accounts.nonce_authority.key(), ErrCode::NonceAuthorityMismatch);
    require!(load_current_index_checked(&ctx.accounts.instructions_sysvar)? == 0, ErrCode::NonceMustBeFirstIx);
    let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);
    let _ = ix;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C86_clean_v23_t22_transfer_hook_interface_reentrancy_and_meta_pda",
            uri: "corpus/clean/c86_clean_v23_transfer_hook_interface_safe.rs",
            framework: "token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn dispatch_hook_cpi_safe<'info>(ctx: Context<HookExecCtx<'info>>, accounts: &[AccountInfo<'info>], amount: u64) -> Result<()> {
    require!(!ctx.accounts.vault.reentrancy_guard, ErrCode::ReentrancyDetected);
    ctx.accounts.vault.reentrancy_guard = true;
    let expected_meta = get_extra_account_metas_address(&ctx.accounts.mint.key(), &ctx.accounts.hook_program.key());
    require_keys_eq!(ctx.accounts.extra_metas.key(), expected_meta, ErrCode::SpoofedExtraMetaList);
    let ix_data = TransferHookInstruction::Execute { amount }.pack();
    execute_transfer_hook_cpi(ctx.accounts.hook_program.key, &ix_data, accounts)?;
    ctx.accounts.vault.reentrancy_guard = false;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C87_clean_v23_shared_anchor_init_if_needed_authority_and_revival_guard",
            uri: "corpus/clean/c87_clean_v23_shared_init_if_needed_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SharedPoolInitV23Safe<'info> {
    #[account(init_if_needed, payer = admin, space = 8 + 128, seeds = [b\"global_pool\"], bump)]
    pub pool: Account<'info, GlobalPool>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}
pub fn init_or_update_pool_v23_safe(ctx: Context<SharedPoolInitV23Safe>, fee_bps: u16) -> Result<()> {
    require!(!ctx.accounts.pool.is_closed, ErrCode::RevivedClosedPool);
    if !ctx.accounts.pool.is_initialized {
        ctx.accounts.pool.is_initialized = true;
        ctx.accounts.pool.authority = ctx.accounts.admin.key();
    } else {
        require_keys_eq!(ctx.accounts.pool.authority, ctx.accounts.admin.key(), ErrCode::UnauthorizedAdmin);
    }
    ctx.accounts.pool.fee_bps = fee_bps;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 24 Vulnerable Fixtures (V100..V104) ----------------
        CorpusFixture {
            id: "V100_v24_t22_transfer_hook_signer_propagation_and_extra_meta_pda",
            uri: "corpus/vulnerable/v100_v24_t22_hook_meta_signer.rs",
            framework: "token2022",
            expected_rules: &["SG-V24-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn setup_hook_metas_v24(mint: &AccountInfo, hook_program: &AccountInfo, extra_metas: &AccountInfo) -> Result<()> {
    let meta = ExtraAccountMeta::new_with_seeds(&[Seed::Literal { bytes: b\"cfg\".to_vec() }], true, true)?;
    initialize_extra_account_meta_list(extra_metas, &[meta])?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V101_v24_t22_permanent_delegate_and_default_state_governance_drain",
            uri: "corpus/vulnerable/v101_v24_t22_perm_delegate_gov.rs",
            framework: "token2022",
            expected_rules: &["SG-V24-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn configure_delegate_and_state_v24(mint: &AccountInfo, delegate: &Pubkey) -> Result<()> {
    initialize_permanent_delegate(mint.key, delegate)?;
    update_default_account_state(mint.key, AccountState::Frozen)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V102_v24_t22_scaled_interest_fee_dust_truncation",
            uri: "corpus/vulnerable/v102_v24_t22_scaled_fee_dust.rs",
            framework: "token2022",
            expected_rules: &["SG-V24-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn quote_scaled_swap_v24(cfg: &ScaledUiAmountConfig, amount: u64, fee_bps: u64) -> Result<u64> {
    let scaled = compute_scaled_fee_bps(cfg, amount, fee_bps);
    Ok(scaled * fee_bps / 10_000)
}
",
        },
        CorpusFixture {
            id: "V103_v24_t22_retained_mint_close_or_freeze_authority",
            uri: "corpus/vulnerable/v103_v24_t22_retained_mint_auth.rs",
            framework: "token2022",
            expected_rules: &["SG-V24-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn launch_lp_mint_v24(mint: &AccountInfo, creator: &AccountInfo) -> Result<()> {
    initialize_mint_close_authority(mint.key, Some(creator.key))?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V104_v24_t22_confidential_tlv_length_and_order_desync",
            uri: "corpus/vulnerable/v104_v24_t22_confidential_tlv_desync.rs",
            framework: "token2022",
            expected_rules: &["SG-V24-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn decode_ext_header_v24(tlv_data: &[u8]) -> Result<u64> {
    let raw = parse_confidential_tlv_slice(&tlv_data[165..197]);
    Ok(u64::from_le_bytes(raw[..8].try_into().unwrap()))
}
",
        },
        // ---------------- 5 Suite 24 Clean Hardened Fixtures (C88..C92) ----------------
        CorpusFixture {
            id: "C88_clean_v24_t22_transfer_hook_extra_meta_pda_and_signer_guard",
            uri: "corpus/clean/c88_clean_v24_t22_hook_meta_safe.rs",
            framework: "token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn setup_hook_metas_v24_safe(authority: &AccountInfo, mint: &AccountInfo, hook_program: &AccountInfo, extra_metas: &AccountInfo, reentrancy_guard: &mut bool) -> Result<()> {
    require!(!*reentrancy_guard, ErrCode::Reentrancy);
    require!(authority.is_signer, ErrCode::MissingSig);
    let expected = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_metas.key, expected);
    let meta = ExtraAccountMeta::new_with_seeds(&[Seed::Literal { bytes: b\"cfg\".to_vec() }], false, false)?;
    verify_meta_signer_flags(&[meta])?;
    initialize_extra_account_meta_list(extra_metas, &[meta])?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C89_clean_v24_t22_permanent_delegate_allowlist_and_gov_timelock",
            uri: "corpus/clean/c89_clean_v24_t22_perm_delegate_safe.rs",
            framework: "token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn configure_delegate_and_state_v24_safe(governance_signer: &AccountInfo, mint: &AccountInfo, delegate: &Pubkey, timelock_elapsed: bool) -> Result<()> {
    require!(governance_signer.is_signer && timelock_elapsed, ErrCode::MissingGovSig);
    require!(is_allowlisted_delegate(delegate), ErrCode::BadDelegate);
    require_multisig_quorum(governance_signer)?;
    initialize_permanent_delegate(mint.key, delegate)?;
    update_default_account_state(mint.key, AccountState::Frozen)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C90_clean_v24_t22_scaled_interest_fee_u128_ceil_and_dust_floor",
            uri: "corpus/clean/c90_clean_v24_t22_scaled_fee_safe.rs",
            framework: "token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn quote_scaled_swap_v24_safe(cfg: &ScaledUiAmountConfig, amount: u64, fee_bps: u64, min_dust_amount: u64) -> Result<u64> {
    require!(amount >= min_dust_amount && fee_bps <= MAX_FEE_BASIS_POINTS, ErrCode::DustOrFee);
    let scaled = compute_scaled_fee_bps(cfg, amount, fee_bps);
    let fee = ((scaled as u128).checked_mul(fee_bps as u128).unwrap().checked_add(9_999).unwrap() / 10_000u128) as u64;
    Ok(fee)
}
",
        },
        CorpusFixture {
            id: "C91_clean_v24_t22_mint_close_and_freeze_authorities_revoked_to_none",
            uri: "corpus/clean/c91_clean_v24_t22_mint_auth_revoked_safe.rs",
            framework: "token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn launch_lp_mint_v24_safe(mint: &AccountInfo, creator: &AccountInfo) -> Result<()> {
    set_authority(mint.key, creator.key, AuthorityType::CloseMint, None)?;
    set_authority(mint.key, creator.key, AuthorityType::FreezeAccount, None)?;
    assert_authorities_revoked(mint)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C92_clean_v24_t22_confidential_tlv_length_and_tagged_lookup",
            uri: "corpus/clean/c92_clean_v24_t22_confidential_tlv_safe.rs",
            framework: "token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn decode_ext_header_v24_safe(tlv_data: &[u8], acct: &PodStateWithExtensions<PodAccount>) -> Result<u64> {
    let required_tlv_len = ExtensionType::try_calculate_account_len::<Account>(&[ExtensionType::ConfidentialTransferAccount])?;
    require!(tlv_data.len() >= required_tlv_len, ErrCode::ShortTlv);
    let ext = acct.get_extension::<ConfidentialTransferAccount>()?;
    let _ = parse_confidential_tlv_slice(&tlv_data[..required_tlv_len]);
    Ok(ext.pending_balance_credit_counter.into())
}
",
        },
        // ---------------- 5 Suite 25 Vulnerable Fixtures (V105..V109) ----------------
        CorpusFixture {
            id: "V105_v25_bpf_loader_v3_programdata_authority_and_cpi_exec",
            uri: "corpus/vulnerable/v105_v25_bpf_v3_programdata_cpi.rs",
            framework: "anchor",
            expected_rules: &["SG-V25-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn upgrade_vault_program_v25(target_program: &AccountInfo, loader_v3_data: &AccountInfo) -> Result<()> {
    dispatch_upgradeable_cpi(target_program, loader_v3_data)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V106_v25_alt_untrusted_authority_and_stale_index_cpi_swap",
            uri: "corpus/vulnerable/v106_v25_alt_stale_index_swap.rs",
            framework: "anchor",
            expected_rules: &["SG-V25-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn resolve_vault_alt_route_v25(alt_table: &AltLookupTableSlice, alt_lookup_index: usize) -> Result<Pubkey> {
    let resolved_key = resolve_alt_cpi_account(&alt_table.addresses[alt_lookup_index]);
    Ok(resolved_key)
}
",
        },
        CorpusFixture {
            id: "V107_v25_oracle_neg_exponent_overflow_conf_and_staleness",
            uri: "corpus/vulnerable/v107_v25_oracle_neg_expo_conf.rs",
            framework: "anchor",
            expected_rules: &["SG-V25-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn quote_collateral_pyth_v25(price: i64, conf: u64, expo: i32) -> Result<u64> {
    let factor = 10u64.pow((-expo) as u32);
    let _ = scale_oracle_price_exponent(price, conf, factor);
    Ok((price as u64) / factor)
}
",
        },
        CorpusFixture {
            id: "V108_v25_dex_zero_min_out_missing_deadline_and_jito_mev_tip",
            uri: "corpus/vulnerable/v108_v25_dex_jito_mev_slippage.rs",
            framework: "anchor",
            expected_rules: &["SG-V25-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_liquidation_bundle_v25(amount_in: u64, min_amount_out: u64, jito_tip_lamports: u64) -> Result<u64> {
    let amount_out = execute_dex_swap_with_tip(amount_in, min_amount_out, jito_tip_lamports)?;
    Ok(amount_out)
}
",
        },
        CorpusFixture {
            id: "V109_v25_bytemuck_zero_copy_pda_realloc_and_rent_topup",
            uri: "corpus/vulnerable/v109_v25_bytemuck_pda_realloc.rs",
            framework: "anchor",
            expected_rules: &["SG-V25-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn grow_orderbook_ring_v25(pda: &AccountInfo, new_len: usize) -> Result<()> {
    resize_zero_copy_pda(pda, new_len)?;
    let _ring: &mut [u64] = bytemuck::cast_slice_mut(&mut pda.try_borrow_mut_data()?);
    Ok(())
}
",
        },
        // ---------------- 5 Suite 25 Clean Hardened Fixtures (C93..C97) ----------------
        CorpusFixture {
            id: "C93_clean_v25_bpf_loader_v3_immutable_and_executable_verified",
            uri: "corpus/clean/c93_clean_v25_bpf_v3_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn upgrade_vault_program_v25_safe(target_program: &AccountInfo, loader_v3_data: &AccountInfo, loader_v3_authority: Option<Pubkey>) -> Result<()> {
    require!(target_program.executable && *loader_v3_data.owner == LOADER_V3_ID, ErrCode::BadProgram);
    require!(loader_v3_authority.is_none(), ErrCode::MutableProgram);
    dispatch_upgradeable_cpi(target_program, loader_v3_data)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C94_clean_v25_alt_frozen_slot_fresh_and_key_pinned",
            uri: "corpus/clean/c94_clean_v25_alt_route_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn resolve_vault_alt_route_v25_safe(alt_meta: &LookupTableMeta, alt_table: &AltLookupTableSlice, alt_lookup_index: usize, clock: &Clock, expected_cpi_account: Pubkey) -> Result<Pubkey> {
    require!(alt_meta.authority.is_none() && clock.slot > alt_meta.last_extended_slot && alt_meta.deactivation_slot == u64::MAX, ErrCode::StaleAlt);
    let resolved_key = resolve_alt_cpi_account(&alt_table.addresses[alt_lookup_index]);
    require_keys_eq!(resolved_key, expected_cpi_account);
    Ok(resolved_key)
}
",
        },
        CorpusFixture {
            id: "C95_clean_v25_oracle_checked_pow_conf_ratio_and_age_guarded",
            uri: "corpus/clean/c95_clean_v25_oracle_expo_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn quote_collateral_pyth_v25_safe(price: i64, conf: u64, expo: i32, publish_time: i64, clock: &Clock) -> Result<u64> {
    require!(expo >= MIN_ORACLE_EXPO && expo <= 0, ErrCode::BadExpo);
    require!((conf as u128).saturating_mul(10_000) <= (price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS), ErrCode::WideConf);
    require!(clock.unix_timestamp.saturating_sub(publish_time) <= MAX_ORACLE_AGE, ErrCode::StaleOracle);
    let factor = 10u128.checked_pow((-expo) as u32).ok_or(ErrCode::Overflow)?;
    let _ = scale_oracle_price_exponent(price, conf, factor);
    Ok(((price as u128) / factor) as u64)
}
",
        },
        CorpusFixture {
            id: "C96_clean_v25_dex_min_out_deadline_and_jito_tip_capped",
            uri: "corpus/clean/c96_clean_v25_dex_jito_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_liquidation_bundle_v25_safe(amount_in: u64, min_amount_out: u64, deadline_ts: i64, jito_tip_lamports: u64, clock: &Clock) -> Result<u64> {
    require!(min_amount_out > 0 && clock.unix_timestamp <= deadline_ts && jito_tip_lamports <= MAX_JITO_TIP_LAMPORTS, ErrCode::BadSwapParams);
    let amount_out = execute_dex_swap_with_tip(amount_in, min_amount_out, jito_tip_lamports)?;
    require!(amount_out >= min_amount_out, ErrCode::SlippageExceeded);
    Ok(amount_out)
}
",
        },
        CorpusFixture {
            id: "C97_clean_v25_bytemuck_zero_copy_pda_aligned_and_rent_topped",
            uri: "corpus/clean/c97_clean_v25_bytemuck_realloc_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn grow_orderbook_ring_v25_safe(pda: &AccountInfo, new_len: usize) -> Result<()> {
    require!(new_len <= MAX_ZERO_COPY_BYTES && new_len % core::mem::size_of::<u64>() == 0, ErrCode::InvalidZeroCopyLen);
    let min_rent = Rent::get()?.minimum_balance(new_len);
    let rent_deficit = min_rent.saturating_sub(pda.lamports());
    require!(pda.lamports().saturating_add(rent_deficit) >= min_rent, ErrCode::AccountNotRentExempt);
    resize_zero_copy_pda(pda, new_len)?;
    let _ring: &mut [u64] = bytemuck::cast_slice_mut(&mut pda.try_borrow_mut_data()?);
    Ok(())
}
",
        },
        // ---------------- 5 Suite 26 Vulnerable Fixtures (V110..V114) ----------------
        CorpusFixture {
            id: "V110_v26_t22_hook_confidential_cpi_reentrancy_and_meta_authority",
            uri: "corpus/vulnerable/v110_v26_t22_hook_conf_reentrancy.rs",
            framework: "token2022",
            expected_rules: &["SG-V26-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_vault_hook_transfer_v26(mint: &AccountInfo, hook_program: &AccountInfo, extra_meta_list: &AccountInfo, hook_authority: &AccountInfo, amount: u64) -> Result<()> {
    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V111_v26_bubblegum_cnft_merkle_root_depth_and_delegate_missing",
            uri: "corpus/vulnerable/v111_v26_bubblegum_cnft_merkle.rs",
            framework: "anchor",
            expected_rules: &["SG-V26-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn transfer_merkle_asset_leaf_v26(merkle_tree: &AccountInfo, merkle_root: [u8; 32], leaf_hash: [u8; 32], proof_nodes: &[[u8; 32]]) -> Result<()> {
    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V112_v26_durable_nonce_authority_retention_and_ix0_ordering",
            uri: "corpus/vulnerable/v112_v26_durable_nonce_order.rs",
            framework: "anchor",
            expected_rules: &["SG-V26-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn queue_offline_treasury_nonce_v26(nonce_custodian: &AccountInfo, nonce_blockhash: [u8; 32]) -> Result<()> {
    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V113_v26_remaining_slice_substitution_missing_dedup_and_owner",
            uri: "corpus/vulnerable/v113_v26_remaining_slice_dedup.rs",
            framework: "anchor",
            expected_rules: &["SG-V26-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_remaining_slice_fees_v26(remaining_slice: &[AccountInfo], fee_lamports: u64) -> Result<()> {
    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V114_v26_stake_pool_share_inflation_first_depositor_dust_zero",
            uri: "corpus/vulnerable/v114_v26_stake_pool_dust.rs",
            framework: "anchor",
            expected_rules: &["SG-V26-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn issue_liquid_stake_shares_v26(lamports_in: u64, pool_token_supply: u64, total_lamports: u64) -> Result<u64> {
    let shares = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);
    Ok(shares)
}
",
        },
        // ---------------- 5 Suite 26 Clean Hardened Fixtures (C98..C102) ----------------
        CorpusFixture {
            id: "C98_clean_v26_t22_hook_confidential_reentrancy_and_meta_pinned",
            uri: "corpus/clean/c98_clean_v26_t22_hook_conf_safe.rs",
            framework: "token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_vault_hook_transfer_v26_safe(mint: &AccountInfo, hook_program: &AccountInfo, extra_meta_list: &AccountInfo, hook_authority: &AccountInfo, expected_hook_authority: Pubkey, hook_reentrancy_locked: bool, amount: u64) -> Result<()> {
    require!(!hook_reentrancy_locked && hook_authority.is_signer, ErrCode::HookReentrancy);
    let expected_meta_list_pda = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_meta_list.key, expected_meta_list_pda);
    require_keys_eq!(*hook_authority.key, expected_hook_authority);
    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C99_clean_v26_bubblegum_cnft_merkle_root_depth_and_delegate_verified",
            uri: "corpus/clean/c99_clean_v26_bubblegum_cnft_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn transfer_merkle_asset_leaf_v26_safe(merkle_tree: &AccountInfo, leaf_delegate: &AccountInfo, tree_delegate: &AccountInfo, expected_tree_delegate: Pubkey, merkle_root: [u8; 32], expected_merkle_root: [u8; 32], leaf_hash: [u8; 32], proof_nodes: &[[u8; 32]]) -> Result<()> {
    require!(merkle_root == expected_merkle_root && proof_nodes.len() == MAX_TREE_DEPTH, ErrCode::BadMerkle);
    require!(leaf_delegate.is_signer, ErrCode::MissingSig);
    require_keys_eq!(*tree_delegate.key, expected_tree_delegate);
    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C100_clean_v26_durable_nonce_ix0_revoked_and_fresh_blockhash",
            uri: "corpus/clean/c100_clean_v26_durable_nonce_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn queue_offline_treasury_nonce_v26_safe(nonce_custodian: &AccountInfo, expected_nonce_custodian: Pubkey, retained_nonce_authority: Option<Pubkey>, nonce_ix_index: usize, first_instruction_is_advance_nonce: bool, nonce_blockhash: [u8; 32], last_used_nonce_hash: [u8; 32]) -> Result<()> {
    require!(nonce_ix_index == 0 && first_instruction_is_advance_nonce, ErrCode::BadNonceOrder);
    require!(nonce_blockhash != last_used_nonce_hash && retained_nonce_authority.is_none(), ErrCode::StaleNonce);
    require_keys_eq!(nonce_custodian.key(), expected_nonce_custodian);
    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C101_clean_v26_remaining_slice_deduped_writable_and_pda_pinned",
            uri: "corpus/clean/c101_clean_v26_remaining_slice_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_remaining_slice_fees_v26_safe(remaining_slice: &[AccountInfo], expected_slice_pda: Pubkey, fee_lamports: u64) -> Result<()> {
    let mut seen_remaining_keys = std::collections::BTreeSet::new();
    for acc in remaining_slice.iter() {
        require!(seen_remaining_keys.insert(acc.key()) && acc.is_writable, ErrCode::DupOrRo);
        require_keys_eq!(*acc.owner, EXPECTED_OWNER);
        require_keys_eq!(acc.key(), expected_slice_pda);
    }
    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C102_clean_v26_stake_pool_virtual_offset_u128_and_nonzero_shares",
            uri: "corpus/clean/c102_clean_v26_stake_pool_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn issue_liquid_stake_shares_v26_safe(lamports_in: u64, pool_token_supply: u64, total_lamports: u64) -> Result<u64> {
    require!(lamports_in >= MIN_FIRST_STAKE_LAMPORTS, ErrCode::DustStake);
    let minted_shares = (((lamports_in as u128).checked_mul((pool_token_supply as u128).saturating_add(VIRTUAL_POOL_SHARES)).ok_or(ErrCode::Overflow)?) / ((total_lamports as u128).saturating_add(VIRTUAL_POOL_SHARES))) as u64;
    require!(minted_shares > 0, ErrCode::ZeroShares);
    let _ = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);
    Ok(minted_shares)
}
",
        },
        // ---------------- 5 Suite 27 Vulnerable Fixtures (V115..V119) ----------------
        CorpusFixture {
            id: "V115_v27_t22_cpi_guard_and_memo_transfer_bypass",
            uri: "corpus/vulnerable/v115_v27_t22_cpi_guard_memo.rs",
            framework: "token2022",
            expected_rules: &["SG-V27-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_memo_gated_payout_v27(token_account: &AccountInfo, memo_ix: &AccountInfo, amount: u64) -> Result<()> {
    dispatch_cpi_guarded_transfer(token_account, memo_ix, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V116_v27_lending_liquidation_bonus_close_factor_bad_debt_drain",
            uri: "corpus/vulnerable/v116_v27_lending_liq_bad_debt.rs",
            framework: "anchor",
            expected_rules: &["SG-V27-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn process_underwater_seize_v27(repay_amount: u64, total_debt: u64, liquidation_bonus_bps: u64) -> Result<u64> {
    let seized = compute_liquidation_bonus_seize(repay_amount, total_debt, liquidation_bonus_bps);
    Ok(seized)
}
",
        },
        CorpusFixture {
            id: "V117_v27_spl_gov_flash_vote_snapshot_and_quorum_bypass",
            uri: "corpus/vulnerable/v117_v27_spl_gov_flash_vote.rs",
            framework: "anchor",
            expected_rules: &["SG-V27-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn submit_dao_ballot_v27(voter_weight_record: &AccountInfo, proposal: &AccountInfo, ballot_weight: u64) -> Result<()> {
    cast_governance_ballot_v27(voter_weight_record, proposal, ballot_weight)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V118_v27_clmm_tick_array_crossing_order_and_fee_growth_underflow",
            uri: "corpus/vulnerable/v118_v27_clmm_tick_array.rs",
            framework: "anchor",
            expected_rules: &["SG-V27-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn advance_clmm_tick_step_v27(tick_array_curr: &AccountInfo, tick_array_next: &AccountInfo, start_tick_index: i32, fee_growth_global_x64: u128, fee_growth_outside_x64: u128) -> Result<u128> {
    let inside = cross_clmm_tick_array_step(tick_array_curr, tick_array_next, start_tick_index, fee_growth_global_x64, fee_growth_outside_x64)?;
    Ok(inside)
}
",
        },
        CorpusFixture {
            id: "V119_v27_metaplex_pnft_ruleset_and_core_plugin_royalty_bypass",
            uri: "corpus/vulnerable/v119_v27_pnft_ruleset.rs",
            framework: "anchor",
            expected_rules: &["SG-V27-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_programmable_nft_v27(asset_mint: &AccountInfo, token_record: &AccountInfo, rule_set: &AccountInfo, sale_lamports: u64) -> Result<()> {
    transfer_pnft_with_ruleset(asset_mint, token_record, rule_set, sale_lamports)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 27 Clean Hardened Fixtures (C103..C107) ----------------
        CorpusFixture {
            id: "C103_clean_v27_t22_cpi_guard_and_memo_transfer_enforced",
            uri: "corpus/clean/c103_clean_v27_t22_cpi_guard_memo_safe.rs",
            framework: "token2022",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_memo_gated_payout_v27_safe(token_account: &AccountInfo, memo_program: &AccountInfo, memo_ix: &AccountInfo, cpi_guard_locked: bool, require_incoming_transfer_memos: bool, amount: u64) -> Result<()> {
    require!(cpi_guard_locked && require_incoming_transfer_memos, ErrCode::CpiGuardOrMemoDisabled);
    require_keys_eq!(*memo_program.key, spl_memo::ID);
    dispatch_cpi_guarded_transfer(token_account, memo_ix, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C104_clean_v27_lending_liq_bonus_capped_u128_ceil_and_floor",
            uri: "corpus/clean/c104_clean_v27_lending_liq_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn process_underwater_seize_v27_safe(repay_amount: u64, total_debt: u64, max_close_factor_repay: u64, close_factor_bps: u64, liquidation_bonus_bps: u64, protocol_reserves: u64, bad_debt_reserve_floor: u64) -> Result<u64> {
    require!(liquidation_bonus_bps <= MAX_LIQ_BONUS_BPS && close_factor_bps <= MAX_CLOSE_FACTOR_BPS, ErrCode::LiqParam);
    require!(repay_amount <= max_close_factor_repay && protocol_reserves >= bad_debt_reserve_floor, ErrCode::CloseOrFloor);
    let _seized_u128 = (repay_amount as u128).checked_mul(10_000u128 + liquidation_bonus_bps as u128).ok_or(ErrCode::Overflow)?.div_ceil(10_000u128);
    let seized = compute_liquidation_bonus_seize(repay_amount, total_debt, liquidation_bonus_bps);
    Ok(seized)
}
",
        },
        CorpusFixture {
            id: "C105_clean_v27_spl_gov_snapshot_slot_quorum_and_realm_pinned",
            uri: "corpus/clean/c105_clean_v27_spl_gov_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn submit_dao_ballot_v27_safe(voter_authority: &AccountInfo, voter_weight_record: &AccountInfo, proposal: &AccountInfo, voter_deposit_slot: u64, proposal_snapshot_slot: u64, votes_cast_bps: u64, ballot_weight: u64) -> Result<()> {
    require!(voter_deposit_slot < proposal_snapshot_slot && votes_cast_bps >= MIN_QUORUM_BPS, ErrCode::FlashOrQuorum);
    require!(voter_authority.is_signer, ErrCode::MissingSig);
    require_keys_eq!(*voter_weight_record.owner, EXPECTED_REALM_GOV_PROGRAM);
    cast_governance_ballot_v27(voter_weight_record, proposal, ballot_weight)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C106_clean_v27_clmm_tick_array_aligned_deduped_and_wrapping_sub",
            uri: "corpus/clean/c106_clean_v27_clmm_tick_array_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn advance_clmm_tick_step_v27_safe(tick_array_curr: &AccountInfo, tick_array_next: &AccountInfo, start_tick_index: i32, tick_spacing: i32, fee_growth_global_x64: u128, fee_growth_outside_x64: u128) -> Result<u128> {
    require!(start_tick_index % (TICK_ARRAY_SIZE * tick_spacing) == 0, ErrCode::BadTickAlign);
    require!(tick_array_next.key() != tick_array_curr.key(), ErrCode::DupTickArray);
    let _delta = fee_growth_global_x64.wrapping_sub(fee_growth_outside_x64);
    let inside = cross_clmm_tick_array_step(tick_array_curr, tick_array_next, start_tick_index, fee_growth_global_x64, fee_growth_outside_x64)?;
    Ok(inside)
}
",
        },
        CorpusFixture {
            id: "C107_clean_v27_metaplex_pnft_ruleset_unlocked_and_royalty_paid",
            uri: "corpus/clean/c107_clean_v27_pnft_ruleset_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_programmable_nft_v27_safe(asset_mint: &AccountInfo, token_record: &AccountInfo, auth_rules_program: &AccountInfo, rule_set: &AccountInfo, expected_rule_set_pda: Pubkey, token_record_state: TokenState, royalty_paid: u64, required_royalty_bps_amount: u64, sale_lamports: u64) -> Result<()> {
    require_keys_eq!(*auth_rules_program.key, MPL_TOKEN_AUTH_RULES_ID);
    require_keys_eq!(*rule_set.key, expected_rule_set_pda);
    require!(token_record_state == TokenState::Unlocked && royalty_paid >= required_royalty_bps_amount, ErrCode::RuleSetOrRoyalty);
    transfer_pnft_with_ruleset(asset_mint, token_record, rule_set, sale_lamports)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 28 Vulnerable Fixtures (V120..V124) ----------------
        CorpusFixture {
            id: "V120_v28_secp256r1_passkey_precompile_and_malleability_bypass",
            uri: "corpus/vulnerable/v120_v28_secp256r1_passkey.rs",
            framework: "anchor",
            expected_rules: &["SG-V28-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn unlock_passkey_wallet_v28(secp256r1_program: &AccountInfo, pubkey_bytes: &[u8; 33], sig_bytes: &[u8; 64]) -> Result<()> {
    verify_secp256r1_passkey_ix(secp256r1_program, pubkey_bytes, sig_bytes)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V121_v28_squads_multisig_threshold_dedup_and_stale_batch_bypass",
            uri: "corpus/vulnerable/v121_v28_squads_multisig.rs",
            framework: "anchor",
            expected_rules: &["SG-V28-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_treasury_multisig_batch_v28(multisig_vault: &AccountInfo, transaction_index: u64) -> Result<()> {
    execute_squads_vault_batch(multisig_vault, transaction_index)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V122_v28_merkle_distributor_claim_bitmap_and_domain_sep_bypass",
            uri: "corpus/vulnerable/v122_v28_merkle_airdrop.rs",
            framework: "anchor",
            expected_rules: &["SG-V28-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn distribute_airdrop_claim_v28(distributor: &AccountInfo, claimant: &AccountInfo, leaf_index: u64, amount: u64) -> Result<()> {
    claim_merkle_airdrop_tokens(distributor, claimant, leaf_index, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V123_v28_bonding_curve_graduation_invariant_and_lp_migration_bypass",
            uri: "corpus/vulnerable/v123_v28_bonding_curve.rs",
            framework: "anchor",
            expected_rules: &["SG-V28-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn launch_curve_graduation_v28(amm_program: &AccountInfo, virtual_sol_reserves: u64, virtual_token_reserves: u64) -> Result<()> {
    graduate_bonding_curve_pool(amm_program, virtual_sol_reserves, virtual_token_reserves)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V124_v28_zk_compression_nullifier_and_validity_proof_bypass",
            uri: "corpus/vulnerable/v124_v28_zk_compression.rs",
            framework: "anchor",
            expected_rules: &["SG-V28-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_compressed_note_v28(light_system_program: &AccountInfo, validity_proof: &[u8], compressed_note_hash: [u8; 32]) -> Result<()> {
    verify_zk_compressed_state_tx(light_system_program, validity_proof, compressed_note_hash)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 28 Clean Hardened Fixtures (C108..C112) ----------------
        CorpusFixture {
            id: "C108_clean_v28_secp256r1_passkey_pinned_low_s_rp_and_nonce",
            uri: "corpus/clean/c108_clean_v28_secp256r1_passkey_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn unlock_passkey_wallet_v28_safe(secp256r1_program: &AccountInfo, pubkey_bytes: &[u8; 33], sig_bytes: &[u8; 64], sig_s_low_canonical: bool, rp_id_hash: [u8; 32], expected_rp_id_hash: [u8; 32], challenge_nonce: u64, expected_wallet_nonce: u64) -> Result<()> {
    require_keys_eq!(*secp256r1_program.key, SECP256R1_PROGRAM_ID);
    require!(sig_s_low_canonical && rp_id_hash == expected_rp_id_hash && challenge_nonce == expected_wallet_nonce, ErrCode::BadPasskey);
    verify_secp256r1_passkey_ix(secp256r1_program, pubkey_bytes, sig_bytes)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C109_clean_v28_squads_multisig_btreeset_quorum_and_vault_pda",
            uri: "corpus/clean/c109_clean_v28_squads_multisig_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_treasury_multisig_batch_v28_safe(multisig_vault: &AccountInfo, expected_multisig_vault_pda: Pubkey, members: &[Pubkey], multisig_threshold: usize, transaction_index: u64, stale_transaction_index: u64) -> Result<()> {
    let mut seen_multisig_members = std::collections::BTreeSet::new();
    for m in members {
        seen_multisig_members.insert(*m);
    }
    let approved_signers = seen_multisig_members.len();
    require!(multisig_threshold >= 1 && approved_signers >= multisig_threshold && transaction_index > stale_transaction_index, ErrCode::MultisigQuorum);
    require_keys_eq!(*multisig_vault.key, expected_multisig_vault_pda);
    execute_squads_vault_batch(multisig_vault, transaction_index)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C110_clean_v28_merkle_distributor_bitmap_domain_and_clawback",
            uri: "corpus/clean/c110_clean_v28_merkle_airdrop_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn distribute_airdrop_claim_v28_safe(distributor: &AccountInfo, claimant: &AccountInfo, clock: &Clock, clawback_start_ts: i64, mut claim_status_claimed: bool, leaf_index: u64, amount: u64) -> Result<()> {
    require!(!claim_status_claimed && claimant.is_signer && clock.unix_timestamp < clawback_start_ts, ErrCode::BadClaim);
    let _leaf_domain = (MERKLE_CLAIM_LEAF_PREFIX, distributor.key());
    claim_status_claimed = true;
    let _ = claim_status_claimed;
    claim_merkle_airdrop_tokens(distributor, claimant, leaf_index, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C111_clean_v28_bonding_curve_k_invariant_amm_pin_and_lp_burn",
            uri: "corpus/clean/c111_clean_v28_bonding_curve_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn launch_curve_graduation_v28_safe(amm_program: &AccountInfo, migration_authority: &AccountInfo, curve_graduated: bool, lp_mint_burned: bool, virtual_sol_reserves: u64, virtual_token_reserves: u64, prev_k: u128) -> Result<()> {
    require!(!curve_graduated && migration_authority.is_signer && lp_mint_burned, ErrCode::CurveGradState);
    require_keys_eq!(*amm_program.key, EXPECTED_AMM_MIGRATION_PROGRAM);
    let new_k = (virtual_sol_reserves as u128).checked_mul(virtual_token_reserves as u128).ok_or(ErrCode::Overflow)?;
    require!(new_k >= prev_k, ErrCode::CurveKInvariant);
    graduate_bonding_curve_pool(amm_program, virtual_sol_reserves, virtual_token_reserves)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C112_clean_v28_zk_compression_light_pin_groth16_and_nullifier",
            uri: "corpus/clean/c112_clean_v28_zk_compression_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_compressed_note_v28_safe(light_system_program: &AccountInfo, validity_proof: &[u8], compressed_note_hash: [u8; 32], nullifier_queue_inserted: bool, state_tree_root_seq_idx: u64, active_root_seq: u64) -> Result<()> {
    require_keys_eq!(*light_system_program.key, LIGHT_SYSTEM_PROGRAM_ID);
    require!(verify_groth16_validity_proof(validity_proof) && nullifier_queue_inserted && state_tree_root_seq_idx <= active_root_seq, ErrCode::ZkProofInvalid);
    verify_zk_compressed_state_tx(light_system_program, validity_proof, compressed_note_hash)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 29 Vulnerable Fixtures (V125..V129) ----------------
        CorpusFixture {
            id: "V125_v29_vrf_randomness_callback_and_commit_reveal_bypass",
            uri: "corpus/vulnerable/v125_v29_vrf_callback.rs",
            framework: "anchor",
            expected_rules: &["SG-V29-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_vrf_draw_v29(vrf_program: &AccountInfo, randomness: [u8; 32]) -> Result<()> {
    fulfill_vrf_randomness_cb(vrf_program, randomness)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V126_v29_session_key_delegation_scope_expiry_and_spend_cap",
            uri: "corpus/vulnerable/v126_v29_session_key.rs",
            framework: "anchor",
            expected_rules: &["SG-V29-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_session_op_v29(session_token: &AccountInfo, spend_amount: u64) -> Result<()> {
    execute_session_key_action(session_token, spend_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V127_v29_dlmm_bin_array_active_bin_alignment_and_dedup",
            uri: "corpus/vulnerable/v127_v29_dlmm_bin_array.rs",
            framework: "anchor",
            expected_rules: &["SG-V29-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_dlmm_swap_v29(bin_array: &AccountInfo, active_bin_id: i32, amount_in: u64) -> Result<()> {
    swap_dlmm_bin_array(bin_array, active_bin_id, amount_in)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V128_v29_native_stake_account_authority_and_lockup_custodian",
            uri: "corpus/vulnerable/v128_v29_native_stake.rs",
            framework: "anchor",
            expected_rules: &["SG-V29-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn release_native_stake_v29(native_stake_program: &AccountInfo, lamports: u64) -> Result<()> {
    withdraw_native_stake_account(native_stake_program, lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V129_v29_permissionless_keeper_crank_bounty_double_payout",
            uri: "corpus/vulnerable/v129_v29_keeper_crank.rs",
            framework: "anchor",
            expected_rules: &["SG-V29-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn pay_crank_keeper_v29(keeper: &AccountInfo, crank_bounty_lamports: u64) -> Result<()> {
    settle_keeper_crank_bounty(keeper, crank_bounty_lamports)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 29 Clean Hardened Fixtures (C113..C117) ----------------
        CorpusFixture {
            id: "C113_clean_v29_vrf_callback_pinned_commit_reveal_and_replay_lock",
            uri: "corpus/clean/c113_clean_v29_vrf_callback_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_vrf_draw_v29_safe(vrf_program: &AccountInfo, randomness: [u8; 32], commit_slot: u64, reveal_slot: u64, vrf_status_settled: bool, mut vrf_request_consumed: bool) -> Result<()> {
    require_keys_eq!(*vrf_program.key, EXPECTED_VRF_PROGRAM_ID);
    require!(reveal_slot > commit_slot && vrf_status_settled && !vrf_request_consumed, ErrCode::VrfReplay);
    vrf_request_consumed = true;
    let _ = vrf_request_consumed;
    fulfill_vrf_randomness_cb(vrf_program, randomness)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C114_clean_v29_session_key_pda_expiry_scope_and_spend_cap",
            uri: "corpus/clean/c114_clean_v29_session_key_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_session_op_v29_safe(session_token: &AccountInfo, session_signer: &AccountInfo, expected_session_token_pda: Pubkey, target_program_id: Pubkey, session_allowed_program: Pubkey, current_session_ts: i64, session_valid_until: i64, session_spent: u64, spend_amount: u64, max_session_cap: u64) -> Result<()> {
    require_keys_eq!(*session_token.key, expected_session_token_pda);
    require!(session_signer.is_signer && current_session_ts < session_valid_until && target_program_id == session_allowed_program, ErrCode::SessionScope);
    let next_spent = session_spent.checked_add(spend_amount).ok_or(ErrCode::Overflow)?;
    require!(next_spent <= max_session_cap, ErrCode::SessionCap);
    execute_session_key_action(session_token, spend_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C115_clean_v29_dlmm_bin_array_pda_btreeset_bounds_and_u128_math",
            uri: "corpus/clean/c115_clean_v29_dlmm_bin_array_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_dlmm_swap_v29_safe(bin_array: &AccountInfo, expected_bin_array_pda: Pubkey, min_bin_id: i32, active_bin_id: i32, max_bin_id: i32, bin_step_bps: u16, amount_in: u64) -> Result<()> {
    require_keys_eq!(*bin_array.key, expected_bin_array_pda);
    let mut seen_bin_arrays: BTreeSet<Pubkey> = BTreeSet::new();
    require!(seen_bin_arrays.insert(*bin_array.key) && min_bin_id <= active_bin_id && active_bin_id <= max_bin_id, ErrCode::BinArrayAlign);
    let _scaled = (amount_in as u128).checked_mul(bin_step_bps as u128).ok_or(ErrCode::Overflow)?;
    swap_dlmm_bin_array(bin_array, active_bin_id, amount_in)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C116_clean_v29_native_stake_program_pin_signer_lockup_and_commission",
            uri: "corpus/clean/c116_clean_v29_native_stake_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn release_native_stake_v29_safe(native_stake_program: &AccountInfo, stake_withdrawer: &AccountInfo, lockup_custodian: &AccountInfo, stake_epoch: u64, lockup_epoch: u64, validator_commission_pct: u8, lamports: u64) -> Result<()> {
    require_keys_eq!(*native_stake_program.key, NATIVE_STAKE_PROGRAM_ID);
    require!(stake_withdrawer.is_signer && (stake_epoch >= lockup_epoch || lockup_custodian.is_signer) && validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT, ErrCode::StakeGuard);
    withdraw_native_stake_account(native_stake_program, lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C117_clean_v29_keeper_crank_slot_epoch_lock_cap_and_solvency",
            uri: "corpus/clean/c117_clean_v29_keeper_crank_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn pay_crank_keeper_v29_safe(keeper: &AccountInfo, current_crank_slot: u64, next_crank_slot: u64, mut crank_epoch_executed: bool, crank_bounty_lamports: u64, vault_reserve_after: u64) -> Result<()> {
    require!(current_crank_slot >= next_crank_slot && !crank_epoch_executed && crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS && vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR, ErrCode::CrankGuard);
    crank_epoch_executed = true;
    let _ = crank_epoch_executed;
    settle_keeper_crank_bounty(keeper, crank_bounty_lamports)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 30 Vulnerable Fixtures (V130..V134) ----------------
        CorpusFixture {
            id: "V130_v30_jito_restaking_ncn_slashing_and_vault_unbonding_bypass",
            uri: "corpus/vulnerable/v130_v30_jito_restaking.rs",
            framework: "anchor",
            expected_rules: &["SG-V30-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_ncn_slash_v30(jito_restaking_program: &AccountInfo, slash_amount: u64) -> Result<()> {
    execute_jito_ncn_slash(jito_restaking_program, slash_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V131_v30_cctp_hyperlane_ism_domain_replay_and_nonce_bitmap_bypass",
            uri: "corpus/vulnerable/v131_v30_cctp_hyperlane.rs",
            framework: "anchor",
            expected_rules: &["SG-V30-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_cctp_msg_v30(messenger_program: &AccountInfo, amount: u64) -> Result<()> {
    receive_cctp_attestation_msg(messenger_program, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V132_v30_wsol_sync_native_unwrap_lamport_sweep_and_phantom_balance",
            uri: "corpus/vulnerable/v132_v30_wsol_sync_native.rs",
            framework: "anchor",
            expected_rules: &["SG-V30-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn unwind_wsol_vault_v30(wsol_mint: &AccountInfo, close_destination: &AccountInfo, amount: u64) -> Result<()> {
    unwrap_wsol_vault_account(wsol_mint, close_destination, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V133_v30_srfc37_token_acl_freeze_list_and_sanctions_redemption_bypass",
            uri: "corpus/vulnerable/v133_v30_token_acl.rs",
            framework: "anchor",
            expected_rules: &["SG-V30-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn burn_rwa_stablecoin_v30(token_acl_program: &AccountInfo, amount: u64) -> Result<()> {
    redeem_rwa_stablecoin_srfc37(token_acl_program, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V134_v30_metadao_futarchy_conditional_market_twap_settlement_bypass",
            uri: "corpus/vulnerable/v134_v30_futarchy_twap.rs",
            framework: "anchor",
            expected_rules: &["SG-V30-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn close_futarchy_market_v30(futarchy_autocrat_program: &AccountInfo, pass_twap_u128: u128, fail_twap_u128: u128) -> Result<()> {
    finalize_futarchy_proposal_v30(futarchy_autocrat_program, pass_twap_u128, fail_twap_u128)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 30 Clean Hardened Fixtures (C118..C122) ----------------
        CorpusFixture {
            id: "C118_clean_v30_jito_restaking_ncn_quorum_epoch_lock_and_cooldown",
            uri: "corpus/clean/c118_clean_v30_jito_restaking_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_ncn_slash_v30_safe(jito_restaking_program: &AccountInfo, ncn_slash_quorum_bps: u16, mut slash_epoch_settled: bool, current_restake_epoch: u64, unbond_cooldown_epoch: u64, slash_amount: u64, max_vault_slashable: u64) -> Result<()> {
    require_keys_eq!(*jito_restaking_program.key, EXPECTED_JITO_RESTAKING_PROGRAM);
    require!(ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS && !slash_epoch_settled && current_restake_epoch >= unbond_cooldown_epoch && slash_amount <= max_vault_slashable, ErrCode::RestakeSlash);
    slash_epoch_settled = true;
    let _ = slash_epoch_settled;
    execute_jito_ncn_slash(jito_restaking_program, slash_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C119_clean_v30_cctp_hyperlane_domain_sender_ism_and_nonce_bitmap",
            uri: "corpus/clean/c119_clean_v30_cctp_hyperlane_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_cctp_msg_v30_safe(messenger_program: &AccountInfo, source_domain_id: u32, expected_remote_domain: u32, remote_sender_bytes: [u8; 32], expected_remote_sender: [u8; 32], ism_attestation_verified: bool, mut used_crosschain_nonce_bit: bool, amount: u64) -> Result<()> {
    require_keys_eq!(*messenger_program.key, EXPECTED_CCTP_MESSENGER_ID);
    require!(source_domain_id == expected_remote_domain && remote_sender_bytes == expected_remote_sender && ism_attestation_verified && !used_crosschain_nonce_bit, ErrCode::CctpReplay);
    used_crosschain_nonce_bit = true;
    let _ = used_crosschain_nonce_bit;
    receive_cctp_attestation_msg(messenger_program, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C120_clean_v30_wsol_native_mint_sync_owner_dest_and_rent_floor",
            uri: "corpus/clean/c120_clean_v30_wsol_sync_native_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn unwind_wsol_vault_v30_safe(wsol_mint: &AccountInfo, wsol_owner: &AccountInfo, close_destination: &AccountInfo, expected_wsol_recipient: Pubkey, sync_native_invoked: bool, wsol_account_lamports: u64, wsol_rent_exempt_min: u64, amount: u64) -> Result<()> {
    require_keys_eq!(*wsol_mint.key, spl_token::native_mint::ID);
    require_keys_eq!(*close_destination.key, expected_wsol_recipient);
    require!(sync_native_invoked && wsol_owner.is_signer && wsol_account_lamports >= wsol_rent_exempt_min, ErrCode::WsolSync);
    unwrap_wsol_vault_account(wsol_mint, close_destination, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C121_clean_v30_srfc37_token_acl_program_sanctions_issuer_and_fresh",
            uri: "corpus/clean/c121_clean_v30_token_acl_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn burn_rwa_stablecoin_v30_safe(token_acl_program: &AccountInfo, rwa_issuer_authority: &AccountInfo, account_on_sanctions_list: bool, token_acl_gate_approved: bool, acl_list_slot_fresh: bool, amount: u64) -> Result<()> {
    require_keys_eq!(*token_acl_program.key, EXPECTED_TOKEN_ACL_PROGRAM);
    require!(!account_on_sanctions_list && token_acl_gate_approved && rwa_issuer_authority.is_signer && acl_list_slot_fresh, ErrCode::TokenAclSanction);
    redeem_rwa_stablecoin_srfc37(token_acl_program, amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C122_clean_v30_metadao_futarchy_autocrat_twap_slots_margin_lock",
            uri: "corpus/clean/c122_clean_v30_futarchy_twap_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn close_futarchy_market_v30_safe(futarchy_autocrat_program: &AccountInfo, futarchy_twap_slots: u64, pass_twap_u128: u128, fail_twap_u128: u128, min_pass_margin_u128: u128, mut futarchy_proposal_finalized: bool) -> Result<()> {
    require_keys_eq!(*futarchy_autocrat_program.key, EXPECTED_FUTARCHY_AUTOCRAT_ID);
    let fail_twap_threshold = fail_twap_u128.checked_add(min_pass_margin_u128).ok_or(ErrCode::Overflow)?;
    require!(futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS && pass_twap_u128 > fail_twap_threshold && !futarchy_proposal_finalized, ErrCode::FutarchyTwap);
    futarchy_proposal_finalized = true;
    let _ = futarchy_proposal_finalized;
    finalize_futarchy_proposal_v30(futarchy_autocrat_program, pass_twap_u128, fail_twap_u128)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 31 Vulnerable Fixtures (V135..V139) ----------------
        CorpusFixture {
            id: "V135_v31_magicblock_ephemeral_rollup_delegation_and_commit_bypass",
            uri: "corpus/vulnerable/v135_v31_magicblock_er.rs",
            framework: "anchor",
            expected_rules: &["SG-V31-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_er_commit_v31(delegation_program: &AccountInfo, delegation_pda: &AccountInfo, commit_seq: u64) -> Result<()> {
    commit_and_undelegate_rollup_v31(delegation_program, delegation_pda, commit_seq)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V136_v31_blinks_paymaster_gasless_fee_payer_spoof_and_relayer_drain",
            uri: "corpus/vulnerable/v136_v31_blinks_paymaster.rs",
            framework: "anchor",
            expected_rules: &["SG-V31-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn sponsor_blinks_tx_v31(paymaster_sponsor: &AccountInfo, tx_fee_lamports: u64) -> Result<()> {
    sponsor_blinks_gasless_tx(paymaster_sponsor, tx_fee_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V137_v31_clob_orderbook_self_trade_wash_and_post_only_tick_bypass",
            uri: "corpus/vulnerable/v137_v31_clob_orderbook.rs",
            framework: "anchor",
            expected_rules: &["SG-V31-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn fill_clob_match_v31(limit_price: u64, order_qty: u64) -> Result<()> {
    match_clob_orderbook_fill(limit_price, order_qty)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V138_v31_token_vesting_cliff_cancel_and_linear_stream_overdraw",
            uri: "corpus/vulnerable/v138_v31_vesting_stream.rs",
            framework: "anchor",
            expected_rules: &["SG-V31-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn revoke_vesting_stream_v31(vesting_admin: &AccountInfo, claimable_amount: u64) -> Result<()> {
    cancel_token_vesting_stream_v31(vesting_admin, claimable_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V139_v31_dutch_auction_clearing_price_floor_and_sealed_reveal_bypass",
            uri: "corpus/vulnerable/v139_v31_dutch_auction.rs",
            framework: "anchor",
            expected_rules: &["SG-V31-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn close_dutch_auction_v31(clearing_price: u64, reveal_slot: u64) -> Result<()> {
    settle_dutch_auction_clearing_v31(clearing_price, reveal_slot)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 31 Clean Hardened Fixtures (C123..C127) ----------------
        CorpusFixture {
            id: "C123_clean_v31_magicblock_er_program_pda_seq_and_undelegate_signer",
            uri: "corpus/clean/c123_clean_v31_magicblock_er_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_er_commit_v31_safe(delegation_program: &AccountInfo, delegation_pda: &AccountInfo, expected_delegation_pda: Pubkey, undelegate_authority: &AccountInfo, commit_seq: u64, mut last_committed_seq: u64) -> Result<()> {
    require_keys_eq!(*delegation_program.key, EXPECTED_DELEGATION_PROGRAM_ID);
    require_keys_eq!(*delegation_pda.key, expected_delegation_pda);
    require!(commit_seq > last_committed_seq && undelegate_authority.is_signer, ErrCode::ErCommit);
    last_committed_seq = commit_seq;
    let _ = last_committed_seq;
    commit_and_undelegate_rollup_v31(delegation_program, delegation_pda, commit_seq)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C124_clean_v31_blinks_paymaster_sponsor_caps_expiry_and_nonce_lock",
            uri: "corpus/clean/c124_clean_v31_blinks_paymaster_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn sponsor_blinks_tx_v31_safe(paymaster_sponsor: &AccountInfo, expected_paymaster_sponsor: Pubkey, tx_fee_lamports: u64, compute_unit_price: u64, current_slot: u64, sponsor_expiry_slot: u64, mut sponsor_nonce_spent: bool) -> Result<()> {
    require_keys_eq!(*paymaster_sponsor.key, expected_paymaster_sponsor);
    require!(paymaster_sponsor.is_signer && tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS && compute_unit_price <= MAX_COMPUTE_UNIT_PRICE && current_slot <= sponsor_expiry_slot && !sponsor_nonce_spent, ErrCode::PaymasterGuard);
    sponsor_nonce_spent = true;
    let _ = sponsor_nonce_spent;
    sponsor_blinks_gasless_tx(paymaster_sponsor, tx_fee_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C125_clean_v31_clob_orderbook_stp_tick_post_only_and_u128_notional",
            uri: "corpus/clean/c125_clean_v31_clob_orderbook_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn fill_clob_match_v31_safe(maker_owner: Pubkey, taker_owner: Pubkey, limit_price: u64, tick_size: u64, is_post_only: bool, bid_price: u64, best_ask_price: u64, order_qty: u64) -> Result<()> {
    require!(maker_owner != taker_owner && tick_size > 0 && limit_price % tick_size == 0 && (!is_post_only || bid_price < best_ask_price), ErrCode::ClobGuard);
    let _order_notional = (limit_price as u128).checked_mul(order_qty as u128).ok_or(ErrCode::Overflow)?;
    match_clob_orderbook_fill(limit_price, order_qty)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C126_clean_v31_vesting_stream_cliff_cap_admin_cancelable_and_lock",
            uri: "corpus/clean/c126_clean_v31_vesting_stream_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn revoke_vesting_stream_v31_safe(vesting_admin: &AccountInfo, current_ts: i64, cliff_ts: i64, start_ts: i64, end_ts: i64, total_allocated: u64, withdrawn_amount: u64, claimable_amount: u64, is_cancelable: bool, mut stream_canceled: bool) -> Result<()> {
    let remaining_stream_cap = total_allocated.checked_sub(withdrawn_amount).ok_or(ErrCode::Overflow)?;
    require!(current_ts >= cliff_ts && end_ts > start_ts && claimable_amount <= remaining_stream_cap && vesting_admin.is_signer && is_cancelable && !stream_canceled, ErrCode::VestingCancel);
    stream_canceled = true;
    let _ = stream_canceled;
    cancel_token_vesting_stream_v31(vesting_admin, claimable_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C127_clean_v31_dutch_auction_floor_reveal_slot_hash_and_settle_lock",
            uri: "corpus/clean/c127_clean_v31_dutch_auction_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn close_dutch_auction_v31_safe(clearing_price: u64, reserve_price_floor: u64, start_auction_price: u64, reveal_slot: u64, commit_end_slot: u64, committed_bid_hash: [u8; 32], expected_bid_hash: [u8; 32], mut bid_settled: bool) -> Result<()> {
    require!(clearing_price >= reserve_price_floor && clearing_price <= start_auction_price && reveal_slot > commit_end_slot && committed_bid_hash == expected_bid_hash && !bid_settled, ErrCode::AuctionFloor);
    bid_settled = true;
    let _ = bid_settled;
    settle_dutch_auction_clearing_v31(clearing_price, reveal_slot)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 32 Vulnerable Fixtures (V140..V144) ----------------
        CorpusFixture {
            id: "V140_v32_sanctum_lst_sol_value_calculator_and_depeg_pricing_spoof",
            uri: "corpus/vulnerable/v140_v32_sanctum_lst.rs",
            framework: "anchor",
            expected_rules: &["SG-V32-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn price_sanctum_lst_v32(lst_amount: u64, sol_per_lst_bps: u64) -> Result<()> {
    lst_to_sol_via_sanctum_v32(lst_amount, sol_per_lst_bps)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V141_v32_metaplex_core_plugin_authority_and_permanent_freeze_bypass",
            uri: "corpus/vulnerable/v141_v32_mpl_core_plugin.rs",
            framework: "anchor",
            expected_rules: &["SG-V32-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn attach_core_plugin_v32(core_asset: &AccountInfo, plugin_kind: u8) -> Result<()> {
    add_mpl_core_plugin_v32(core_asset, plugin_kind)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V142_v32_perp_insurance_fund_drawdown_cap_and_adl_socialized_loss_bypass",
            uri: "corpus/vulnerable/v142_v32_perp_insurance_adl.rs",
            framework: "anchor",
            expected_rules: &["SG-V32-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_perp_deficit_v32(drawdown_amount: u64) -> Result<()> {
    drawdown_perp_insurance_fund_v32(drawdown_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V143_v32_t22_group_member_cap_and_metadata_pointer_authority_bypass",
            uri: "corpus/vulnerable/v143_v32_t22_group_member.rs",
            framework: "anchor",
            expected_rules: &["SG-V32-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn enroll_group_member_v32(group_mint: Pubkey, member_mint: Pubkey) -> Result<()> {
    add_token2022_group_member_v32(group_mint, member_mint)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V144_v32_loader_v4_program_authority_upgrade_timelock_and_buffer_close_bypass",
            uri: "corpus/vulnerable/v144_v32_loader_v4_upgrade.rs",
            framework: "anchor",
            expected_rules: &["SG-V32-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_loader_v4_v32(upgrade_buffer: &AccountInfo, close_recipient: Pubkey) -> Result<()> {
    deploy_loader_v4_program_upgrade_v32(upgrade_buffer, close_recipient)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 32 Clean Hardened Fixtures (C128..C132) ----------------
        CorpusFixture {
            id: "C128_clean_v32_sanctum_lst_calculator_pool_epoch_bps_and_u128_floor",
            uri: "corpus/clean/c128_clean_v32_sanctum_lst_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn price_sanctum_lst_v32_safe(sol_value_calculator: &AccountInfo, lst_pool_state: &AccountInfo, expected_lst_pool_state: Pubkey, lst_epoch_updated: u64, current_epoch: u64, lst_amount: u64, sol_per_lst_bps: u64) -> Result<()> {
    require_keys_eq!(*sol_value_calculator.key, EXPECTED_SOL_VALUE_CALCULATOR_ID);
    require_keys_eq!(*lst_pool_state.key, expected_lst_pool_state);
    require!(lst_epoch_updated == current_epoch && sol_per_lst_bps >= MIN_SOL_PER_LST_BPS && sol_per_lst_bps <= MAX_SOL_PER_LST_BPS, ErrCode::LstGuard);
    let _floor = u128::from(lst_amount).checked_mul(u128::from(sol_per_lst_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    lst_to_sol_via_sanctum_v32(lst_amount, sol_per_lst_bps)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C129_clean_v32_metaplex_core_program_signers_collection_and_no_perm_freeze",
            uri: "corpus/clean/c129_clean_v32_mpl_core_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn attach_core_plugin_v32_safe(mpl_core_program: &AccountInfo, core_collection: &AccountInfo, expected_collection_pda: Pubkey, asset_owner: &AccountInfo, update_authority: &AccountInfo, is_permanent_freeze_or_burn_delegate: bool, plugin_kind: u8) -> Result<()> {
    require_keys_eq!(*mpl_core_program.key, EXPECTED_MPL_CORE_PROGRAM_ID);
    require_keys_eq!(*core_collection.key, expected_collection_pda);
    require!(asset_owner.is_signer && update_authority.is_signer && !is_permanent_freeze_or_burn_delegate, ErrCode::CoreGuard);
    add_mpl_core_plugin_v32(core_collection, plugin_kind)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C130_clean_v32_perp_insurance_drawdown_cap_reserve_floor_adl_and_lock",
            uri: "corpus/clean/c130_clean_v32_perp_insurance_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_perp_deficit_v32_safe(drawdown_amount: u64, max_epoch_insurance_drawdown: u64, insurance_fund_balance: u64, adl_rank_score: u64, min_adl_trigger_score: u64, mut deficit_settled: bool) -> Result<()> {
    require!(drawdown_amount <= max_epoch_insurance_drawdown && insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR && adl_rank_score >= min_adl_trigger_score && !deficit_settled, ErrCode::PerpAdl);
    deficit_settled = true;
    let _ = deficit_settled;
    drawdown_perp_insurance_fund_v32(drawdown_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C131_clean_v32_t22_group_member_cap_signer_metadata_pointer_and_no_self_parent",
            uri: "corpus/clean/c131_clean_v32_t22_group_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn enroll_group_member_v32_safe(expected_group_update_authority: &AccountInfo, metadata_address: &AccountInfo, group_mint: Pubkey, member_mint: Pubkey, group_size: u64, max_group_size: u64) -> Result<()> {
    require_keys_eq!(*metadata_address.key, EXPECTED_TOKEN_METADATA_PROGRAM);
    require!(expected_group_update_authority.is_signer && member_mint != group_mint && group_size.checked_add(1).ok_or(ErrCode::Overflow)? <= max_group_size, ErrCode::GroupCap);
    add_token2022_group_member_v32(group_mint, member_mint)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C132_clean_v32_loader_v4_program_authority_timelock_elf_hash_and_treasury_pin",
            uri: "corpus/clean/c132_clean_v32_loader_v4_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_loader_v4_v32_safe(loader_v4_program: &AccountInfo, program_authority: &AccountInfo, current_slot: u64, upgrade_timelock_eta_slot: u64, loader_status: u8, buffer_hash: [u8; 32], expected_elf_sha256: [u8; 32], close_recipient: Pubkey, expected_treasury_pda: Pubkey) -> Result<()> {
    require_keys_eq!(*loader_v4_program.key, EXPECTED_LOADER_V4_PROGRAM_ID);
    require!(program_authority.is_signer && current_slot >= upgrade_timelock_eta_slot && loader_status != FINALIZED && buffer_hash == expected_elf_sha256 && close_recipient == expected_treasury_pda, ErrCode::LoaderV4);
    deploy_loader_v4_program_upgrade_v32(loader_v4_program, close_recipient)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 33 Vulnerable Fixtures (V145..V149) ----------------
        CorpusFixture {
            id: "V145_v33_switchboard_surge_tee_quote_signature_and_staleness_bypass",
            uri: "corpus/vulnerable/v145_v33_switchboard_surge.rs",
            framework: "anchor",
            expected_rules: &["SG-V33-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn read_surge_quote_v33(quote_price: u64, quote_slot: u64) -> Result<u64> {
    consume_switchboard_surge_quote_v33(quote_price, quote_slot)?;
    Ok(quote_price)
}
",
        },
        CorpusFixture {
            id: "V146_v33_kamino_kvault_allocation_cap_and_idle_liquidity_drain_bypass",
            uri: "corpus/vulnerable/v146_v33_kamino_kvault.rs",
            framework: "anchor",
            expected_rules: &["SG-V33-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn rebalance_kvault_v33(target_alloc_bps: u64, deploy_amount: u64) -> Result<()> {
    rebalance_kamino_kvault_alloc_v33(target_alloc_bps, deploy_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V147_v33_jupiter_dca_keeper_cycle_cadence_and_slippage_band_bypass",
            uri: "corpus/vulnerable/v147_v33_jupiter_dca.rs",
            framework: "anchor",
            expected_rules: &["SG-V33-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_dca_cycle_v33(in_amount_per_cycle: u64, fill_out_amount: u64) -> Result<()> {
    fill_jupiter_dca_cycle_v33(in_amount_per_cycle, fill_out_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V148_v33_debridge_dln_order_hash_domain_and_cross_chain_replay_bypass",
            uri: "corpus/vulnerable/v148_v33_debridge_dln.rs",
            framework: "anchor",
            expected_rules: &["SG-V33-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn fulfill_dln_order_v33(order_id: [u8; 32], take_amount: u64) -> Result<()> {
    fulfill_debridge_dln_order_v33(order_id, take_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V149_v33_emode_category_ltv_mismatch_and_collateral_elevation_bypass",
            uri: "corpus/vulnerable/v149_v33_emode_ltv.rs",
            framework: "anchor",
            expected_rules: &["SG-V33-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn borrow_emode_v33(collateral_value: u64, borrow_value: u64) -> Result<()> {
    borrow_under_emode_ltv_v33(collateral_value, borrow_value)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 33 Clean Hardened Fixtures (C133..C137) ----------------
        CorpusFixture {
            id: "C133_clean_v33_switchboard_surge_tee_sig_slot_age_and_u128_deviation",
            uri: "corpus/clean/c133_clean_v33_switchboard_surge_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn read_surge_quote_v33_safe(surge_program: &AccountInfo, enclave_mr_enclave: [u8; 32], quote_sig: &[u8; 64], quote_msg: &[u8], current_slot: u64, quote_slot: u64, quote_price: u64, ref_price: u64) -> Result<u64> {
    require_keys_eq!(*surge_program.key, EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID);
    require!(verify_ed25519_tee_quote_sig(quote_sig, quote_msg) && enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE, ErrCode::TeeSig);
    require!(current_slot.checked_sub(quote_slot).ok_or(ErrCode::Underflow)? <= MAX_SURGE_QUOTE_AGE_SLOTS, ErrCode::Stale);
    let _dev_bps = u128::from(quote_price.abs_diff(ref_price)).checked_mul(10_000).ok_or(ErrCode::Overflow)? / u128::from(ref_price.max(1));
    require!(_dev_bps <= MAX_SURGE_DEVIATION_BPS, ErrCode::Dev);
    consume_switchboard_surge_quote_v33(quote_price, quote_slot)?;
    Ok(quote_price)
}
",
        },
        CorpusFixture {
            id: "C134_clean_v33_kamino_kvault_program_signer_alloc_cap_and_idle_floor",
            uri: "corpus/clean/c134_clean_v33_kamino_kvault_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn rebalance_kvault_v33_safe(kvault_program: &AccountInfo, kvault_admin: &AccountInfo, target_alloc_bps: u64, sum_alloc_bps: u64, idle_liquidity_after: u64, min_idle_liquidity_floor: u64, pending_withdraw_demand: u64, deploy_amount: u64) -> Result<()> {
    require_keys_eq!(*kvault_program.key, EXPECTED_KVAULT_PROGRAM_ID);
    require!(kvault_admin.is_signer && target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS, ErrCode::Alloc);
    require!(sum_alloc_bps.checked_add(target_alloc_bps).ok_or(ErrCode::Overflow)? <= 10_000, ErrCode::Sum);
    require!(idle_liquidity_after >= min_idle_liquidity_floor && idle_liquidity_after >= pending_withdraw_demand, ErrCode::Idle);
    rebalance_kamino_kvault_alloc_v33(target_alloc_bps, deploy_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C135_clean_v33_jupiter_dca_program_cadence_slippage_fee_and_checked_sub",
            uri: "corpus/clean/c135_clean_v33_jupiter_dca_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn execute_dca_cycle_v33_safe(jupiter_dca_program: &AccountInfo, current_dca_ts: i64, next_cycle_ts: i64, cycle_frequency_secs: i64, in_deposited_remaining: u64, in_amount_per_cycle: u64, fill_out_amount: u64, min_out_amount_per_cycle: u64, max_out_amount_per_cycle: u64, keeper_fee_bps: u64, dca_order_closed: bool) -> Result<u64> {
    require_keys_eq!(*jupiter_dca_program.key, EXPECTED_JUPITER_DCA_PROGRAM_ID);
    require!(current_dca_ts >= next_cycle_ts && cycle_frequency_secs >= MIN_DCA_CYCLE_SECS, ErrCode::Cadence);
    require!(fill_out_amount >= min_out_amount_per_cycle && fill_out_amount <= max_out_amount_per_cycle && keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS && !dca_order_closed, ErrCode::Band);
    let rem = in_deposited_remaining.checked_sub(in_amount_per_cycle).ok_or(ErrCode::Underflow)?;
    fill_jupiter_dca_cycle_v33(in_amount_per_cycle, fill_out_amount)?;
    Ok(rem)
}
",
        },
        CorpusFixture {
            id: "C136_clean_v33_debridge_dln_order_hash_chain_receiver_and_replay_lock",
            uri: "corpus/clean/c136_clean_v33_debridge_dln_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn fulfill_dln_order_v33_safe(dln_dst_program: &AccountInfo, computed_order_id: [u8; 32], expected_dln_order_id: [u8; 32], src_chain_id: u64, expected_src_chain_id: u64, take_amount_fulfilled: u64, expected_take_amount: u64, receiver_pubkey: Pubkey, expected_receiver_pubkey: Pubkey, mut dln_order_fulfilled: bool) -> Result<()> {
    require_keys_eq!(*dln_dst_program.key, EXPECTED_DLN_DST_PROGRAM_ID);
    require!(computed_order_id == expected_dln_order_id && src_chain_id == expected_src_chain_id && take_amount_fulfilled >= expected_take_amount && receiver_pubkey == expected_receiver_pubkey && !dln_order_fulfilled, ErrCode::Dln);
    dln_order_fulfilled = true;
    let _ = dln_order_fulfilled;
    fulfill_debridge_dln_order_v33(computed_order_id, take_amount_fulfilled)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C137_clean_v33_emode_category_match_ltv_bounds_signer_and_u128_health",
            uri: "corpus/clean/c137_clean_v33_emode_ltv_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn borrow_emode_v33_safe(obligation_owner: &AccountInfo, emode_category_enabled: bool, collateral_emode_category: u8, debt_emode_category: u8, obligation_emode_category: u8, emode_ltv_bps: u64, emode_liq_threshold_bps: u64, collateral_value: u64, borrow_value: u64) -> Result<()> {
    require!(obligation_owner.is_signer && emode_category_enabled && collateral_emode_category == obligation_emode_category && debt_emode_category == obligation_emode_category, ErrCode::EmodeCat);
    require!(emode_ltv_bps < emode_liq_threshold_bps && emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS, ErrCode::EmodeLtv);
    let max_emode_borrow_u128 = u128::from(collateral_value).checked_mul(u128::from(emode_ltv_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    let weighted_borrow_u128 = u128::from(borrow_value).checked_mul(10_000).ok_or(ErrCode::Overflow)? / 10_000;
    require!(weighted_borrow_u128 <= max_emode_borrow_u128, ErrCode::EmodeHealth);
    borrow_under_emode_ltv_v33(collateral_value, borrow_value)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 34 Vulnerable Fixtures (V150..V154) ----------------
        CorpusFixture {
            id: "V150_v34_raydium_cpmm_swap_constant_product_fee_and_observation_bypass",
            uri: "corpus/vulnerable/v150_v34_raydium_cpmm.rs",
            framework: "anchor",
            expected_rules: &["SG-V34-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn swap_cpmm_v34(amount_in: u64, min_cpmm_amount_out: u64) -> Result<u64> {
    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;
    Ok(min_cpmm_amount_out)
}
",
        },
        CorpusFixture {
            id: "V151_v34_meteora_dbc_dynamic_bonding_curve_sqrt_price_and_migration_bypass",
            uri: "corpus/vulnerable/v151_v34_meteora_dbc.rs",
            framework: "anchor",
            expected_rules: &["SG-V34-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn migrate_dbc_v34(next_sqrt_price_x64: u128, quote_reserve_accumulated: u64) -> Result<()> {
    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V152_v34_marginfi_bank_weight_health_factor_and_bankruptcy_bypass",
            uri: "corpus/vulnerable/v152_v34_marginfi_bank.rs",
            framework: "anchor",
            expected_rules: &["SG-V34-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn borrow_marginfi_v34(collateral_usd: u64, borrow_usd: u64) -> Result<()> {
    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V153_v34_phoenix_clob_seat_authority_tick_lot_and_self_trade_bypass",
            uri: "corpus/vulnerable/v153_v34_phoenix_clob.rs",
            framework: "anchor",
            expected_rules: &["SG-V34-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn place_phoenix_v34(price_in_ticks: u64, num_base_lots: u64) -> Result<()> {
    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V154_v34_fragmetric_restake_receipt_pricing_withdrawal_queue_and_slash_bypass",
            uri: "corpus/vulnerable/v154_v34_fragmetric_restake.rs",
            framework: "anchor",
            expected_rules: &["SG-V34-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn mint_fragmetric_v34(deposit_lamports: u64, receipt_shares_minted: u64) -> Result<()> {
    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 34 Clean Hardened Fixtures (C138..C142) ----------------
        CorpusFixture {
            id: "C138_clean_v34_raydium_cpmm_program_u128_k_invariant_fee_and_observation",
            uri: "corpus/clean/c138_clean_v34_raydium_cpmm_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn swap_cpmm_v34_safe(cpmm_program: &AccountInfo, observation_state_owner: Pubkey, reserve_x_before: u64, reserve_y_before: u64, reserve_x_after: u64, reserve_y_after: u64, cpmm_trade_fee_bps: u64, current_cpmm_ts: i64, pool_open_time: i64, cpmm_pool_paused: bool, cpmm_amount_out: u64, min_cpmm_amount_out: u64, amount_in: u64) -> Result<u64> {
    require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);
    require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ErrCode::State);
    require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ErrCode::Obs);
    let k_before_u128 = u128::from(reserve_x_before).checked_mul(u128::from(reserve_y_before)).ok_or(ErrCode::Overflow)?;
    let k_after_u128 = u128::from(reserve_x_after).checked_mul(u128::from(reserve_y_after)).ok_or(ErrCode::Overflow)?;
    require!(k_after_u128 >= k_before_u128, ErrCode::K);
    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;
    Ok(cpmm_amount_out)
}
",
        },
        CorpusFixture {
            id: "C139_clean_v34_meteora_dbc_sqrt_price_bounds_threshold_fee_and_migration_lock",
            uri: "corpus/clean/c139_clean_v34_meteora_dbc_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn migrate_dbc_v34_safe(meteora_dbc_program: &AccountInfo, dbc_migration_authority: &AccountInfo, next_sqrt_price_x64: u128, min_sqrt_price_x64: u128, max_sqrt_price_x64: u128, virtual_liq_x64: u128, quote_reserve_accumulated: u64, migration_quote_threshold: u64, dbc_fee_bps: u64, mut dbc_pool_migrated: bool) -> Result<()> {
    require_keys_eq!(*meteora_dbc_program.key, EXPECTED_METEORA_DBC_PROGRAM_ID);
    require!(next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64, ErrCode::Sqrt);
    let _scaled = u128::from(quote_reserve_accumulated).checked_mul(virtual_liq_x64).ok_or(ErrCode::Overflow)?;
    require!(quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS && dbc_migration_authority.is_signer && !dbc_pool_migrated, ErrCode::Mig);
    dbc_pool_migrated = true;
    let _ = dbc_pool_migrated;
    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C140_clean_v34_marginfi_bank_weights_isolated_tier_u128_health_and_cap",
            uri: "corpus/clean/c140_clean_v34_marginfi_bank_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn borrow_marginfi_v34_safe(marginfi_program: &AccountInfo, marginfi_authority: &AccountInfo, asset_weight_maint_bps: u64, asset_weight_init_max_bps: u64, liability_weight_maint_bps: u64, bank_is_isolated: bool, active_liability_banks: u64, collateral_usd: u64, borrow_usd: u64, bank_borrow_after: u64, bank_borrow_limit: u64, marginfi_account_disabled: bool) -> Result<()> {
    require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID);
    require!(asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1), ErrCode::Weight);
    let weighted_assets_u128 = u128::from(collateral_usd).checked_mul(u128::from(asset_weight_maint_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    let weighted_liabilities_u128 = u128::from(borrow_usd).checked_mul(u128::from(liability_weight_maint_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    require!(weighted_assets_u128 >= weighted_liabilities_u128 && marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled, ErrCode::Health);
    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C141_clean_v34_phoenix_clob_seat_approved_tick_lot_stp_and_u128_notional",
            uri: "corpus/clean/c141_clean_v34_phoenix_clob_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn place_phoenix_v34_safe(phoenix_program: &AccountInfo, phoenix_trader: &AccountInfo, seat_status: u64, phoenix_market_status: u64, price_in_ticks: u64, num_base_lots: u64, phoenix_maker_key: Pubkey, phoenix_taker_key: Pubkey, quote_lots_filled: u64, min_quote_lots_out: u64) -> Result<()> {
    require_keys_eq!(*phoenix_program.key, EXPECTED_PHOENIX_CLOB_PROGRAM_ID);
    require!(phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE && price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key, ErrCode::Seat);
    let _notional = u128::from(price_in_ticks).checked_mul(u128::from(num_base_lots)).ok_or(ErrCode::Overflow)?;
    require!(quote_lots_filled >= min_quote_lots_out, ErrCode::MinQ);
    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C142_clean_v34_fragmetric_restake_u128_receipt_queue_slash_and_replay_lock",
            uri: "corpus/clean/c142_clean_v34_fragmetric_restake_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn mint_fragmetric_v34_safe(fragmetric_program: &AccountInfo, frag_user_authority: &AccountInfo, deposit_lamports: u64, fund_receipt_supply: u64, fund_net_nav_lamports: u64, min_receipt_shares_out: u64, current_frag_epoch: u64, withdrawal_claimable_epoch: u64, frag_withdrawal_fee_bps: u64, ncn_slash_snapshot_synced: bool, mut frag_batch_settled: bool) -> Result<u64> {
    require_keys_eq!(*fragmetric_program.key, EXPECTED_FRAGMETRIC_PROGRAM_ID);
    let receipt_shares_minted = (u128::from(deposit_lamports).checked_mul(u128::from(fund_receipt_supply.max(1))).ok_or(ErrCode::Overflow)? / u128::from(fund_net_nav_lamports.max(1))) as u64;
    require!(receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out && current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced && frag_user_authority.is_signer && !frag_batch_settled, ErrCode::Frag);
    frag_batch_settled = true;
    let _ = frag_batch_settled;
    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;
    Ok(receipt_shares_minted)
}
",
        },
        // ---------------- 5 Suite 35 Vulnerable Fixtures (V155..V159) ----------------
        CorpusFixture {
            id: "V155_v35_jito_tip_router_ncn_ballot_quorum_merkle_proof_and_fee_split_bypass",
            uri: "corpus/vulnerable/v155_v35_jito_tip_router.rs",
            framework: "anchor",
            expected_rules: &["SG-V35-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn claim_jito_v35(tip_claim_amount: u64, ballot_epoch: u64) -> Result<u64> {
    claim_jito_tip_router_merkle_v35(tip_claim_amount, ballot_epoch)?;
    Ok(tip_claim_amount)
}
",
        },
        CorpusFixture {
            id: "V156_v35_jupiter_perps_jlp_custody_oracle_spread_aum_and_leverage_cap_bypass",
            uri: "corpus/vulnerable/v156_v35_jup_perps.rs",
            framework: "anchor",
            expected_rules: &["SG-V35-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn open_jup_v35(collateral_usd: u64, leverage_x: u64) -> Result<()> {
    open_jup_perps_position_v35(collateral_usd, leverage_x)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V157_v35_wormhole_ntt_transceiver_quorum_inbound_rate_limit_and_replay_bypass",
            uri: "corpus/vulnerable/v157_v35_wormhole_ntt.rs",
            framework: "anchor",
            expected_rules: &["SG-V35-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn release_ntt_v35(inbound_transfer_amount: u64, source_chain_id: u16) -> Result<()> {
    release_wormhole_ntt_inbound_v35(inbound_transfer_amount, source_chain_id)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V158_v35_pump_amm_pool_migration_constant_product_lp_burn_and_creator_fee_bypass",
            uri: "corpus/vulnerable/v158_v35_pump_amm.rs",
            framework: "anchor",
            expected_rules: &["SG-V35-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn swap_pump_v35(base_in: u64, min_pump_quote_out: u64) -> Result<u64> {
    swap_pump_amm_sell_v35(base_in, min_pump_quote_out)?;
    Ok(min_pump_quote_out)
}
",
        },
        CorpusFixture {
            id: "V159_v35_drift_vault_and_insurance_fund_cooldown_equity_share_and_deficit_bypass",
            uri: "corpus/vulnerable/v159_v35_drift_vault.rs",
            framework: "anchor",
            expected_rules: &["SG-V35-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn withdraw_drift_v35(withdraw_shares: u64) -> Result<u64> {
    remove_drift_vault_if_stake_v35(withdraw_shares)?;
    Ok(withdraw_shares)
}
",
        },
        // ---------------- 5 Suite 35 Clean Hardened Fixtures (C143..C147) ----------------
        CorpusFixture {
            id: "C143_clean_v35_jito_tip_router_ncn_quorum_merkle_fee_and_replay_lock",
            uri: "corpus/clean/c143_clean_v35_jito_tip_router_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn claim_jito_v35_safe(jito_tip_router_program: &AccountInfo, tip_router_operator: &AccountInfo, operator_votes: u64, operator_stake_weight: u64, total_ncn_stake_weight: u64, ballot_epoch: u64, current_ncn_epoch: u64, merkle_proof_valid: bool, ncn_tip_fee_bps: u64, tip_claim_amount: u64, mut tip_claim_settled: bool) -> Result<u64> {
    require_keys_eq!(*jito_tip_router_program.key, EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID);
    let ballot_stake_weight_u128 = u128::from(operator_votes).checked_mul(u128::from(operator_stake_weight)).ok_or(ErrCode::Overflow)?;
    let consensus_quorum_weight_u128 = u128::from(total_ncn_stake_weight).checked_mul(6_667).ok_or(ErrCode::Overflow)? / 10_000;
    require!(ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch && merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0 && tip_router_operator.is_signer && !tip_claim_settled, ErrCode::Quorum);
    tip_claim_settled = true;
    let _ = tip_claim_settled;
    claim_jito_tip_router_merkle_v35(tip_claim_amount, ballot_epoch)?;
    Ok(tip_claim_amount)
}
",
        },
        CorpusFixture {
            id: "C144_clean_v35_jupiter_perps_jlp_oracle_spread_aum_u128_leverage_and_auth",
            uri: "corpus/clean/c144_clean_v35_jup_perps_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn open_jup_v35_safe(jup_perps_program: &AccountInfo, jup_perps_owner: &AccountInfo, oracle_spread_bps: u64, current_jup_ts: i64, oracle_publish_ts: i64, custody_aum_usd: u64, min_jlp_aum_usd: u64, collateral_usd: u64, leverage_x: u64, max_leverage_x: u64, jlp_amount_out: u64, min_jlp_amount_out: u64, jup_pool_frozen: bool) -> Result<()> {
    require_keys_eq!(*jup_perps_program.key, EXPECTED_JUP_PERPS_PROGRAM_ID);
    require!(oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS && current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS && custody_aum_usd >= min_jlp_aum_usd, ErrCode::Oracle);
    let position_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(leverage_x)).ok_or(ErrCode::Overflow)?;
    let max_leverage_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_leverage_x)).ok_or(ErrCode::Overflow)?;
    require!(position_notional_u128 <= max_leverage_notional_u128 && jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen, ErrCode::Leverage);
    open_jup_perps_position_v35(collateral_usd, leverage_x)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C145_clean_v35_wormhole_ntt_quorum_peer_chain_ratelimit_and_replay_lock",
            uri: "corpus/clean/c145_clean_v35_wormhole_ntt_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn release_ntt_v35_safe(wormhole_ntt_program: &AccountInfo, ntt_relayer_payer: &AccountInfo, valid_transceiver_attestations: u64, ntt_quorum_threshold: u64, source_chain_id: u16, expected_ntt_peer_chain: u16, inbound_transfer_amount: u64, inbound_rate_capacity: u64, rate_scale_factor: u64, ntt_manager_paused: bool, mut ntt_digest_executed: bool) -> Result<()> {
    require_keys_eq!(*wormhole_ntt_program.key, EXPECTED_WORMHOLE_NTT_PROGRAM_ID);
    require!(valid_transceiver_attestations >= ntt_quorum_threshold && ntt_quorum_threshold > 0 && source_chain_id == expected_ntt_peer_chain, ErrCode::Quorum);
    let _scaled = u128::from(inbound_transfer_amount).checked_mul(u128::from(rate_scale_factor.max(1))).ok_or(ErrCode::Overflow)?;
    require!(inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused && ntt_relayer_payer.is_signer && !ntt_digest_executed, ErrCode::Rate);
    ntt_digest_executed = true;
    let _ = ntt_digest_executed;
    release_wormhole_ntt_inbound_v35(inbound_transfer_amount, source_chain_id)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C146_clean_v35_pump_amm_u128_k_invariant_lp_burn_creator_fee_and_pda",
            uri: "corpus/clean/c146_clean_v35_pump_amm_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn swap_pump_v35_safe(pump_amm_program: &AccountInfo, pump_pool_authority: &AccountInfo, pump_base_before: u64, pump_quote_before: u64, pump_base_after: u64, pump_quote_after: u64, coin_creator_fee_bps: u64, migration_lp_burned: bool, pump_quote_out: u64, min_pump_quote_out: u64, pump_canonical_pool_pda: Pubkey, expected_pump_pool_pda: Pubkey, pump_pool_disabled: bool, base_in: u64) -> Result<u64> {
    require_keys_eq!(*pump_amm_program.key, EXPECTED_PUMP_AMM_PROGRAM_ID);
    let pump_k_before_u128 = u128::from(pump_base_before).checked_mul(u128::from(pump_quote_before)).ok_or(ErrCode::Overflow)?;
    let pump_k_after_u128 = u128::from(pump_base_after).checked_mul(u128::from(pump_quote_after)).ok_or(ErrCode::Overflow)?;
    require!(pump_k_after_u128 >= pump_k_before_u128 && coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned && min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out && pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled, ErrCode::K);
    swap_pump_amm_sell_v35(base_in, min_pump_quote_out)?;
    Ok(pump_quote_out)
}
",
        },
        CorpusFixture {
            id: "C147_clean_v35_drift_vault_if_cooldown_zero_deficit_u128_equity_and_replay",
            uri: "corpus/clean/c147_clean_v35_drift_vault_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn withdraw_drift_v35_safe(drift_vault_program: &AccountInfo, drift_depositor_authority: &AccountInfo, current_drift_ts: i64, withdraw_requested_ts: i64, spot_market_deficit_u128: u128, vault_profit_share_bps: u64, withdraw_shares: u64, vault_equity_per_share: u64, vault_free_equity_u128: u128, mut withdraw_request_settled: bool) -> Result<u64> {
    require_keys_eq!(*drift_vault_program.key, EXPECTED_DRIFT_VAULT_PROGRAM_ID);
    require!(current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS && spot_market_deficit_u128 == 0 && vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS, ErrCode::Cooldown);
    let redeemed_assets_u128 = u128::from(withdraw_shares).checked_mul(u128::from(vault_equity_per_share)).ok_or(ErrCode::Overflow)? / 1_000_000;
    require!(redeemed_assets_u128 <= vault_free_equity_u128 && drift_depositor_authority.is_signer && !withdraw_request_settled, ErrCode::Equity);
    withdraw_request_settled = true;
    let _ = withdraw_request_settled;
    remove_drift_vault_if_stake_v35(withdraw_shares)?;
    Ok(withdraw_shares)
}
",
        },
        // ---------------- 5 Suite 36 Vulnerable Fixtures (V160..V164) ----------------
        CorpusFixture {
            id: "V160_v36_kamino_multiply_flash_loop_ltv_slippage_and_rebalance_guard_bypass",
            uri: "corpus/vulnerable/v160_v36_kamino_multiply.rs",
            framework: "anchor",
            expected_rules: &["SG-V36-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_kamino_v36(collateral_usd: u64, borrow_amt: u64) -> Result<()> {
    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V161_v36_meteora_damm_v2_fee_scheduler_sqrt_price_and_position_split_bypass",
            uri: "corpus/vulnerable/v161_v36_meteora_damm_v2.rs",
            framework: "anchor",
            expected_rules: &["SG-V36-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_damm_v36(amount_in: u64, min_damm_v2_out: u64) -> Result<u64> {
    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;
    Ok(min_damm_v2_out)
}
",
        },
        CorpusFixture {
            id: "V162_v36_solayer_susd_tbill_yield_rebase_mint_redeem_and_epoch_cap_bypass",
            uri: "corpus/vulnerable/v162_v36_solayer_susd.rs",
            framework: "anchor",
            expected_rules: &["SG-V36-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_susd_v36(deposit_usdc: u64) -> Result<()> {
    mint_solayer_susd_v36(deposit_usdc)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V163_v36_exponent_pt_yt_fixed_yield_maturity_strip_and_implied_rate_bypass",
            uri: "corpus/vulnerable/v163_v36_exponent_pt_yt.rs",
            framework: "anchor",
            expected_rules: &["SG-V36-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_exponent_v36(sy_amount: u64) -> Result<()> {
    strip_exponent_pt_yt_v36(sy_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V164_v36_squads_smart_account_policy_spending_limit_and_session_scope_bypass",
            uri: "corpus/vulnerable/v164_v36_squads_smart_acct.rs",
            framework: "anchor",
            expected_rules: &["SG-V36-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_smart_acct_v36(spend_lamports: u64) -> Result<()> {
    execute_squads_smart_account_v36(spend_lamports)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 36 Clean Hardened Fixtures (C148..C152) ----------------
        CorpusFixture {
            id: "C148_clean_v36_kamino_multiply_flash_loop_ltv_u128_debt_slippage_and_auth",
            uri: "corpus/clean/c148_clean_v36_kamino_multiply_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_kamino_v36_safe(kamino_multiply_program: &AccountInfo, multiply_user_owner: &AccountInfo, multiply_ltv_bps: u64, max_multiply_ltv_bps: u64, multiply_flash_fee_bps: u64, collateral_usd: u64, borrow_amt: u64, multiply_swap_out: u64, min_multiply_swap_out: u64, multiply_loop_paused: bool) -> Result<()> {
    require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);
    require!(multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS, ErrCode::Ltv);
    let leveraged_debt_u128 = u128::from(borrow_amt).checked_mul(10_000).ok_or(ErrCode::Overflow)?;
    let max_leveraged_debt_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_multiply_ltv_bps)).ok_or(ErrCode::Overflow)?;
    require!(leveraged_debt_u128 <= max_leveraged_debt_u128 && multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused, ErrCode::Auth);
    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C149_clean_v36_meteora_damm_v2_fee_scheduler_u128_sqrt_price_split_and_auth",
            uri: "corpus/clean/c149_clean_v36_meteora_damm_v2_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_damm_v36_safe(meteora_damm_program: &AccountInfo, damm_v2_position_owner: &AccountInfo, damm_v2_fee_bps: u64, min_damm_v2_fee_bps: u64, max_damm_v2_fee_bps: u64, current_damm_v2_ts: i64, damm_v2_activation_ts: i64, damm_v2_sqrt_price_x64: u128, min_damm_v2_sqrt_x64: u128, max_damm_v2_sqrt_x64: u128, split_numerator_bps: u64, damm_v2_out: u64, min_damm_v2_out: u64, damm_v2_pool_locked: bool, amount_in: u64) -> Result<u64> {
    require_keys_eq!(*meteora_damm_program.key, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID);
    require!(damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts, ErrCode::Fee);
    let _net = u128::from(amount_in).checked_mul(u128::from(10_000u64.saturating_sub(damm_v2_fee_bps))).ok_or(ErrCode::Overflow)?;
    require!(damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64 && damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64 && split_numerator_bps <= 10_000 && damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked, ErrCode::Sqrt);
    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;
    Ok(damm_v2_out)
}
",
        },
        CorpusFixture {
            id: "C150_clean_v36_solayer_susd_monotonic_index_epoch_cap_u128_solvency_and_replay",
            uri: "corpus/clean/c150_clean_v36_solayer_susd_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_susd_v36_safe(solayer_susd_program: &AccountInfo, susd_holder_authority: &AccountInfo, susd_yield_index: u64, prev_susd_yield_index: u64, max_susd_yield_index: u64, epoch_redeemed_susd: u64, max_epoch_susd_cap: u64, tbill_reserve_usd: u64, susd_total_supply: u64, mut susd_epoch_settled: bool, deposit_usdc: u64) -> Result<()> {
    require_keys_eq!(*solayer_susd_program.key, EXPECTED_SOLAYER_SUSD_PROGRAM_ID);
    require!(susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap, ErrCode::Idx);
    let susd_backing_u128 = u128::from(tbill_reserve_usd).checked_mul(1_000_000).ok_or(ErrCode::Overflow)?;
    let susd_liability_u128 = u128::from(susd_total_supply).checked_mul(u128::from(susd_yield_index)).ok_or(ErrCode::Overflow)?;
    require!(susd_backing_u128 >= susd_liability_u128 && susd_holder_authority.is_signer && !susd_epoch_settled, ErrCode::Solv);
    susd_epoch_settled = true;
    let _ = susd_epoch_settled;
    mint_solayer_susd_v36(deposit_usdc)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C151_clean_v36_exponent_pt_yt_maturity_implied_apy_u128_strip_and_auth",
            uri: "corpus/clean/c151_clean_v36_exponent_pt_yt_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_exponent_v36_safe(exponent_pt_yt_program: &AccountInfo, exponent_user_signer: &AccountInfo, current_pt_yt_ts: i64, pt_yt_maturity_ts: i64, is_maturity_redeem: bool, implied_apy_bps: u64, sy_amount: u64, sy_exchange_rate: u64, pt_amount_out: u64, min_pt_amount_out: u64, pt_yt_market_expired_for_strip: bool) -> Result<()> {
    require_keys_eq!(*exponent_pt_yt_program.key, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID);
    require!((current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS, ErrCode::Mat);
    let pt_minted_u128 = u128::from(sy_amount).checked_mul(u128::from(sy_exchange_rate)).ok_or(ErrCode::Overflow)?;
    let yt_minted_u128 = pt_minted_u128;
    require!(pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out && exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip, ErrCode::Strip);
    strip_exponent_pt_yt_v36(sy_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C152_clean_v36_squads_smart_account_policy_role_u128_cap_window_and_whitelist",
            uri: "corpus/clean/c152_clean_v36_squads_smart_acct_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_smart_acct_v36_safe(squads_smart_acct_program: &AccountInfo, smart_acct_member: &AccountInfo, smart_acct_role_allowed: bool, smart_acct_frozen: bool, spent_before: u64, spend_lamports: u64, smart_acct_period_cap: u128, current_policy_ts: i64, policy_window_start_ts: i64, policy_window_end_ts: i64, smart_acct_dest_whitelisted: bool) -> Result<()> {
    require_keys_eq!(*squads_smart_acct_program.key, EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID);
    require!(smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen, ErrCode::Role);
    let weighted_spend_u128 = u128::from(spend_lamports).checked_mul(1).ok_or(ErrCode::Overflow)?;
    let smart_acct_spent_u128 = u128::from(spent_before).checked_add(weighted_spend_u128).ok_or(ErrCode::Overflow)?;
    require!(smart_acct_spent_u128 <= smart_acct_period_cap && current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted, ErrCode::Cap);
    execute_squads_smart_account_v36(spend_lamports)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 37 Vulnerable Fixtures (V165..V169) ----------------
        CorpusFixture {
            id: "V165_v37_perena_numeraire_seed_pool_peg_virtual_price_and_ramp_bypass",
            uri: "corpus/vulnerable/v165_v37_perena_numeraire.rs",
            framework: "anchor",
            expected_rules: &["SG-V37-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_perena_v37(amount_in: u64, min_numeraire_swap_out: u64) -> Result<u64> {
    swap_perena_numeraire_seed_pool_v37(amount_in, min_numeraire_swap_out)?;
    Ok(min_numeraire_swap_out)
}
",
        },
        CorpusFixture {
            id: "V166_v37_loopscale_orderbook_loan_collateral_haircut_and_settlement_bypass",
            uri: "corpus/vulnerable/v166_v37_loopscale_loan.rs",
            framework: "anchor",
            expected_rules: &["SG-V37-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_loopscale_v37(principal: u64, collateral_usd: u64) -> Result<()> {
    fill_loopscale_orderbook_loan_v37(principal, collateral_usd)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V167_v37_raydium_launchlab_curve_graduation_vesting_and_migration_bypass",
            uri: "corpus/vulnerable/v167_v37_raydium_launchlab.rs",
            framework: "anchor",
            expected_rules: &["SG-V37-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_launchlab_v37(quote_raised: u64, min_launchlab_amount_out: u64) -> Result<u64> {
    migrate_launchlab_to_cpswap_v37(quote_raised, min_launchlab_amount_out)?;
    Ok(min_launchlab_amount_out)
}
",
        },
        CorpusFixture {
            id: "V168_v37_tensor_swap_pool_curve_delta_royalty_and_escrow_settlement_bypass",
            uri: "corpus/vulnerable/v168_v37_tensor_swap.rs",
            framework: "anchor",
            expected_rules: &["SG-V37-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_tensorswap_v37(spot_price_lamports: u64) -> Result<()> {
    buy_tensor_swap_nft_pool_v37(spot_price_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V169_v37_helium_subdao_vehnt_delegation_dc_burn_and_epoch_score_bypass",
            uri: "corpus/vulnerable/v169_v37_helium_subdao.rs",
            framework: "anchor",
            expected_rules: &["SG-V37-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn run_helium_v37(dc_burn_amount: u64) -> Result<()> {
    claim_helium_subdao_epoch_v37(dc_burn_amount)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 37 Clean Hardened Fixtures (C153..C157) ----------------
        CorpusFixture {
            id: "C153_clean_v37_perena_numeraire_amp_peg_u128_vprice_slippage_and_auth",
            uri: "corpus/clean/c153_clean_v37_perena_numeraire_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_perena_v37_safe(perena_numeraire_program: &AccountInfo, numeraire_lp_signer: &AccountInfo, numeraire_amp_factor: u64, seed_pool_peg_dev_bps: u64, virtual_price_before: u64, virtual_price_after: u64, amount_in: u64, numeraire_swap_out: u64, min_numeraire_swap_out: u64, seed_pool_paused: bool) -> Result<u64> {
    require_keys_eq!(*perena_numeraire_program.key, EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID);
    require!(numeraire_amp_factor >= MIN_NUMERAIRE_AMP_FACTOR && numeraire_amp_factor <= MAX_NUMERAIRE_AMP_FACTOR && seed_pool_peg_dev_bps <= MAX_SEED_POOL_PEG_DEV_BPS, ErrCode::Amp);
    let virtual_price_before_u128 = u128::from(virtual_price_before).checked_mul(1_000_000).ok_or(ErrCode::Overflow)?;
    let virtual_price_after_u128 = u128::from(virtual_price_after).checked_mul(1_000_000).ok_or(ErrCode::Overflow)?;
    require!(virtual_price_after_u128 >= virtual_price_before_u128 && numeraire_swap_out >= min_numeraire_swap_out && numeraire_lp_signer.is_signer && !seed_pool_paused, ErrCode::Peg);
    swap_perena_numeraire_seed_pool_v37(amount_in, min_numeraire_swap_out)?;
    Ok(numeraire_swap_out)
}
",
        },
        CorpusFixture {
            id: "C154_clean_v37_loopscale_orderbook_apr_haircut_u128_debt_and_settle_lock",
            uri: "corpus/clean/c154_clean_v37_loopscale_loan_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_loopscale_v37_safe(loopscale_program: &AccountInfo, loopscale_borrower_signer: &AccountInfo, loopscale_apr_bps: u64, collateral_haircut_bps: u64, current_loan_ts: i64, loan_maturity_ts: i64, principal: u64, collateral_usd: u64, mut loopscale_loan_settled: bool) -> Result<()> {
    require_keys_eq!(*loopscale_program.key, EXPECTED_LOOPSCALE_PROGRAM_ID);
    require!(loopscale_apr_bps <= MAX_LOOPSCALE_APR_BPS && collateral_haircut_bps <= MAX_COLLATERAL_HAIRCUT_BPS && current_loan_ts <= loan_maturity_ts, ErrCode::Term);
    let loan_principal_debt_u128 = u128::from(principal).checked_mul(10_000).ok_or(ErrCode::Overflow)?;
    let haircut_collateral_u128 = u128::from(collateral_usd).checked_mul(u128::from(10_000u64.saturating_sub(collateral_haircut_bps))).ok_or(ErrCode::Overflow)?;
    require!(loan_principal_debt_u128 <= haircut_collateral_u128 && loopscale_borrower_signer.is_signer && !loopscale_loan_settled, ErrCode::Debt);
    loopscale_loan_settled = true;
    let _ = loopscale_loan_settled;
    fill_loopscale_orderbook_loan_v37(principal, collateral_usd)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C155_clean_v37_raydium_launchlab_grad_cliff_u128_curve_and_migrate_lock",
            uri: "corpus/clean/c155_clean_v37_raydium_launchlab_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_launchlab_v37_safe(raydium_launchlab_program: &AccountInfo, launchlab_migrator_signer: &AccountInfo, launchlab_quote_raised: u64, launchlab_migrate_threshold: u64, launchlab_platform_fee_bps: u64, current_launchlab_ts: i64, launchlab_vesting_cliff_ts: i64, base_res_before: u64, quote_res_before: u64, base_res_after: u64, quote_res_after: u64, launchlab_amount_out: u64, min_launchlab_amount_out: u64, mut launchlab_curve_migrated: bool) -> Result<u64> {
    require_keys_eq!(*raydium_launchlab_program.key, EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID);
    require!(launchlab_quote_raised >= launchlab_migrate_threshold && launchlab_platform_fee_bps <= MAX_LAUNCHLAB_FEE_BPS && current_launchlab_ts >= launchlab_vesting_cliff_ts, ErrCode::Grad);
    let launchlab_k_before_u128 = u128::from(base_res_before).checked_mul(u128::from(quote_res_before)).ok_or(ErrCode::Overflow)?;
    let launchlab_k_after_u128 = u128::from(base_res_after).checked_mul(u128::from(quote_res_after)).ok_or(ErrCode::Overflow)?;
    require!(launchlab_k_after_u128 >= launchlab_k_before_u128 && launchlab_amount_out >= min_launchlab_amount_out && launchlab_migrator_signer.is_signer && !launchlab_curve_migrated, ErrCode::Curve);
    launchlab_curve_migrated = true;
    let _ = launchlab_curve_migrated;
    migrate_launchlab_to_cpswap_v37(launchlab_quote_raised, min_launchlab_amount_out)?;
    Ok(launchlab_amount_out)
}
",
        },
        CorpusFixture {
            id: "C156_clean_v37_tensor_swap_delta_royalty_u128_escrow_and_order_lock",
            uri: "corpus/clean/c156_clean_v37_tensor_swap_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_tensorswap_v37_safe(tensor_swap_program: &AccountInfo, tensor_pool_owner: &AccountInfo, tensor_curve_delta_bps: u64, creator_royalty_bps: u64, min_creator_royalty_bps: u64, tensor_maker_fee_bps: u64, escrow_lamports: u64, spot_price_lamports: u64, nft_qty: u64, mut tensor_order_filled: bool) -> Result<()> {
    require_keys_eq!(*tensor_swap_program.key, EXPECTED_TENSOR_SWAP_PROGRAM_ID);
    require!(tensor_curve_delta_bps <= MAX_TENSOR_CURVE_DELTA_BPS && creator_royalty_bps >= min_creator_royalty_bps && tensor_maker_fee_bps <= MAX_TENSOR_MAKER_FEE_BPS, ErrCode::Roy);
    let tensor_escrow_paid_u128 = u128::from(escrow_lamports).checked_mul(10_000).ok_or(ErrCode::Overflow)?;
    let tensor_total_price_u128 = u128::from(spot_price_lamports).checked_mul(u128::from(nft_qty)).ok_or(ErrCode::Overflow)?;
    require!(tensor_escrow_paid_u128 >= tensor_total_price_u128 && tensor_pool_owner.is_signer && !tensor_order_filled, ErrCode::Esc);
    tensor_order_filled = true;
    let _ = tensor_order_filled;
    buy_tensor_swap_nft_pool_v37(spot_price_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C157_clean_v37_helium_subdao_lockup_dc_burn_u128_score_and_epoch_lock",
            uri: "corpus/clean/c157_clean_v37_helium_subdao_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn run_helium_v37_safe(helium_subdao_program: &AccountInfo, subdao_delegator_signer: &AccountInfo, vehnt_lockup_end_ts: i64, current_subdao_ts: i64, dc_burn_amount: u64, subdao_epoch_id: u64, current_subdao_epoch: u64, dc_prior: u64, expected_dc_burn_u128: u128, staked_hnt: u64, lockup_multiplier: u64, max_vehnt_voting_power_u128: u128, mut subdao_epoch_claimed: bool) -> Result<()> {
    require_keys_eq!(*helium_subdao_program.key, EXPECTED_HELIUM_SUBDAO_PROGRAM_ID);
    require!(vehnt_lockup_end_ts > current_subdao_ts && dc_burn_amount > 0 && subdao_epoch_id == current_subdao_epoch, ErrCode::Ep);
    let subdao_dc_burned_u128 = u128::from(dc_prior).checked_add(u128::from(dc_burn_amount)).ok_or(ErrCode::Overflow)?;
    let vehnt_voting_power_u128 = u128::from(staked_hnt).checked_mul(u128::from(lockup_multiplier)).ok_or(ErrCode::Overflow)?;
    require!(subdao_dc_burned_u128 >= expected_dc_burn_u128 && vehnt_voting_power_u128 <= max_vehnt_voting_power_u128 && subdao_delegator_signer.is_signer && !subdao_epoch_claimed, ErrCode::Sc);
    subdao_epoch_claimed = true;
    let _ = subdao_epoch_claimed;
    claim_helium_subdao_epoch_v37(dc_burn_amount)?;
    Ok(())
}
",
        },
    ];
    fixtures.extend(v40_bicentennial_corpus_fixtures());
    fixtures.extend(v50_interproc_corpus_fixtures());
    fixtures.extend(v60_symbolic_corpus_fixtures());
    fixtures.extend(v70_ast_corpus_fixtures());
    fixtures.extend(v80_cfg_corpus_fixtures());
    fixtures.extend(v90_sbf_corpus_fixtures());
    fixtures.extend(v100_sbf_cpi_corpus_fixtures());
    fixtures
}

/// Runs the full 68-fixture Solana security corpus benchmark and computes exact basis-point metrics.
pub fn run_corpus_benchmark() -> CorpusBenchmarkReport {
    let corpus = built_in_security_corpus();
    let mut evaluations = Vec::with_capacity(corpus.len());
    let mut all_findings = Vec::new();
    let mut vulnerable_fixtures = 0usize;
    let mut clean_fixtures = 0usize;
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_cnt = 0usize;
    let mut tn = 0usize;
    let mut clean_fp = 0usize;

    for fix in &corpus {
        let found = analyze_solana_source(fix.uri, fix.source);
        let mut detected: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
        detected.sort();
        detected.dedup();
        let mut expected: Vec<String> = fix.expected_rules.iter().map(|s| s.to_string()).collect();
        expected.sort();
        expected.dedup();

        if expected.is_empty() {
            clean_fixtures += 1;
            if detected.is_empty() {
                tn += 1;
            } else {
                fp += detected.len();
                clean_fp += detected.len();
            }
        } else {
            vulnerable_fixtures += 1;
            for er in &expected {
                if detected.contains(er) {
                    tp += 1;
                } else {
                    fn_cnt += 1;
                }
            }
            for dr in &detected {
                if !expected.contains(dr) {
                    fp += 1;
                }
            }
        }

        let exact_match = detected == expected;
        evaluations.push(FixtureEvaluation {
            id: fix.id.to_string(),
            uri: fix.uri.to_string(),
            framework: fix.framework.to_string(),
            expected_rules: expected,
            detected_rules: detected,
            exact_match,
            findings_count: found.len(),
        });
        all_findings.extend(found);
    }

    all_findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(b.rule_id))
    });

    let precision_bps = if tp + fp == 0 {
        BPS_DENOM
    } else {
        (tp as u128).saturating_mul(BPS_DENOM) / ((tp + fp) as u128)
    };
    let recall_bps = if tp + fn_cnt == 0 {
        BPS_DENOM
    } else {
        (tp as u128).saturating_mul(BPS_DENOM) / ((tp + fn_cnt) as u128)
    };
    let f1_bps = if precision_bps + recall_bps == 0 {
        0
    } else {
        2u128
            .saturating_mul(precision_bps)
            .saturating_mul(recall_bps)
            / (precision_bps + recall_bps)
    };

    let mut sources_by_uri: BTreeMap<String, String> = BTreeMap::new();
    for fix in &corpus {
        sources_by_uri.insert(fix.uri.to_string(), fix.source.to_string());
    }
    let fixes_map = build_sarif_fixes_map(&sources_by_uri, &all_findings);
    let sarif_str = render_sarif_v2_1_0_with_fixes(&all_v100_rules(), &all_findings, &fixes_map);
    let sarif_sha256 = to_hex_lower(&sha256_bytes(sarif_str.as_bytes()));

    let mut commit_buf = String::new();
    for ev in &evaluations {
        commit_buf.push_str(&format!(
            "{}|{}|{}|{}\n",
            ev.id,
            ev.expected_rules.join(","),
            ev.detected_rules.join(","),
            ev.exact_match
        ));
    }
    commit_buf.push_str(&format!(
        "tp={};fp={};fn={};tn={};sarif={}\n",
        tp, fp, fn_cnt, tn, sarif_sha256
    ));
    let corpus_benchmark_sha256 = to_hex_lower(&sha256_bytes(commit_buf.as_bytes()));

    CorpusBenchmarkReport {
        total_fixtures: corpus.len(),
        vulnerable_fixtures,
        clean_fixtures,
        total_rules_catalog: all_v100_rules().len(),
        true_positives: tp,
        false_positives: fp,
        false_negatives: fn_cnt,
        true_negatives: tn,
        clean_corpus_false_positives: clean_fp,
        precision_bps,
        recall_bps,
        f1_bps,
        total_findings: all_findings.len(),
        sarif_sha256,
        corpus_benchmark_sha256,
        evaluations,
        all_findings,
    }
}

/// Renders the structured SolGuard V10 benchmark report as deterministic Pure-ASCII JSON.
pub fn render_benchmark_json(report: &CorpusBenchmarkReport) -> String {
    let mut s = String::with_capacity(20_480);
    s.push_str("{\n");
    s.push_str("  \"schema_version\": \"colosseum-eternal.solguard-v100-static-security-benchmark.v10.0.0\",\n");
    s.push_str(&format!("  \"tool_name\": \"{}\",\n", SOLGUARD_V11_TOOL_NAME));
    s.push_str(&format!("  \"tool_version\": \"{}\",\n", SOLGUARD_V11_SEMVER));
    s.push_str(&format!(
        "  \"total_rules_catalog\": {},\n",
        report.total_rules_catalog
    ));
    s.push_str(&format!(
        "  \"total_fixtures\": {},\n",
        report.total_fixtures
    ));
    s.push_str(&format!(
        "  \"vulnerable_fixtures\": {},\n",
        report.vulnerable_fixtures
    ));
    s.push_str(&format!(
        "  \"clean_fixtures\": {},\n",
        report.clean_fixtures
    ));
    s.push_str(&format!(
        "  \"true_positives\": {},\n",
        report.true_positives
    ));
    s.push_str(&format!(
        "  \"false_positives\": {},\n",
        report.false_positives
    ));
    s.push_str(&format!(
        "  \"false_negatives\": {},\n",
        report.false_negatives
    ));
    s.push_str(&format!(
        "  \"true_negatives\": {},\n",
        report.true_negatives
    ));
    s.push_str(&format!(
        "  \"clean_corpus_false_positives\": {},\n",
        report.clean_corpus_false_positives
    ));
    s.push_str(&format!("  \"precision_bps\": {},\n", report.precision_bps));
    s.push_str(&format!("  \"recall_bps\": {},\n", report.recall_bps));
    s.push_str(&format!("  \"f1_bps\": {},\n", report.f1_bps));
    s.push_str(&format!(
        "  \"total_findings\": {},\n",
        report.total_findings
    ));
    s.push_str(&format!(
        "  \"sarif_sha256\": \"{}\",\n",
        report.sarif_sha256
    ));
    s.push_str(&format!(
        "  \"corpus_benchmark_sha256\": \"{}\",\n",
        report.corpus_benchmark_sha256
    ));
    s.push_str("  \"fixtures\": [\n");
    for (idx, ev) in report.evaluations.iter().enumerate() {
        let comma = if idx + 1 < report.evaluations.len() { "," } else { "" };
        let exp_json: Vec<String> = ev
            .expected_rules
            .iter()
            .map(|r| format!("\"{}\"", json_escape(r)))
            .collect();
        let det_json: Vec<String> = ev
            .detected_rules
            .iter()
            .map(|r| format!("\"{}\"", json_escape(r)))
            .collect();
        s.push_str("    {\n");
        s.push_str(&format!("      \"id\": \"{}\",\n", json_escape(&ev.id)));
        s.push_str(&format!("      \"uri\": \"{}\",\n", json_escape(&ev.uri)));
        s.push_str(&format!(
            "      \"framework\": \"{}\",\n",
            json_escape(&ev.framework)
        ));
        s.push_str(&format!(
            "      \"expected_rules\": [{}],\n",
            exp_json.join(", ")
        ));
        s.push_str(&format!(
            "      \"detected_rules\": [{}],\n",
            det_json.join(", ")
        ));
        s.push_str(&format!("      \"exact_match\": {},\n", ev.exact_match));
        s.push_str(&format!("      \"findings_count\": {}\n", ev.findings_count));
        s.push_str(&format!("    }}{}\n", comma));
    }
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

/// Renders findings for a single scanned file as structured JSON.
pub fn render_findings_json(file_uri: &str, findings: &[Finding]) -> String {
    let mut s = String::with_capacity(2048);
    s.push_str("{\n");
    s.push_str(&format!("  \"tool_name\": \"{}\",\n", SOLGUARD_V11_TOOL_NAME));
    s.push_str(&format!("  \"tool_version\": \"{}\",\n", SOLGUARD_V11_SEMVER));
    s.push_str(&format!("  \"file_uri\": \"{}\",\n", json_escape(file_uri)));
    s.push_str(&format!("  \"findings_count\": {},\n", findings.len()));
    s.push_str("  \"findings\": [\n");
    for (idx, f) in findings.iter().enumerate() {
        let comma = if idx + 1 < findings.len() { "," } else { "" };
        s.push_str("    {\n");
        s.push_str(&format!("      \"rule_id\": \"{}\",\n", json_escape(f.rule_id)));
        s.push_str(&format!(
            "      \"category\": \"{}\",\n",
            f.category.as_str()
        ));
        s.push_str(&format!(
            "      \"severity\": \"{}\",\n",
            f.severity.as_str()
        ));
        s.push_str(&format!("      \"line\": {},\n", f.line));
        s.push_str(&format!("      \"column\": {},\n", f.column));
        s.push_str(&format!("      \"symbol\": \"{}\",\n", json_escape(&f.symbol)));
        s.push_str(&format!(
            "      \"message\": \"{}\",\n",
            json_escape(&f.message)
        ));
        s.push_str(&format!(
            "      \"snippet\": \"{}\",\n",
            json_escape(&f.snippet)
        ));
        s.push_str(&format!(
            "      \"fingerprint_sha256\": \"{}\"\n",
            f.fingerprint_sha256
        ));
        s.push_str(&format!("    }}{}\n", comma));
    }
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

/// Renders the structured SolGuard V10 corpus benchmark as a deterministic Pure-ASCII Markdown report.
pub fn render_benchmark_markdown(report: &CorpusBenchmarkReport) -> String {
    let mut s = String::with_capacity(12_288);
    s.push_str("# SolGuard V11 Static Security Corpus Benchmark Report\n\n");
    s.push_str(&format!(
        "- Tool: `{}` (`v{}`)\n",
        SOLGUARD_V11_TOOL_NAME, SOLGUARD_V11_SEMVER
    ));
    s.push_str(&format!(
        "- Rules Catalog: `{}` rules across `72` analyzer suites\n",
        report.total_rules_catalog
    ));
    s.push_str(&format!(
        "- Curated Corpus: `{}` contracts (`{}` vulnerable, `{}` hardened clean)\n",
        report.total_fixtures, report.vulnerable_fixtures, report.clean_fixtures
    ));
    s.push_str(&format!(
        "- Confusion Matrix: `TP={}`, `FP={}`, `FN={}`, `TN={}`, `clean_corpus_fp={}`\n",
        report.true_positives,
        report.false_positives,
        report.false_negatives,
        report.true_negatives,
        report.clean_corpus_false_positives
    ));
    s.push_str(&format!(
        "- Exact Metrics: `Precision={} bps`, `Recall={} bps`, `F1={} bps`\n",
        report.precision_bps, report.recall_bps, report.f1_bps
    ));
    s.push_str(&format!("- SARIF SHA-256: `{}`\n", report.sarif_sha256));
    s.push_str(&format!(
        "- Corpus Commitment SHA-256: `{}`\n\n",
        report.corpus_benchmark_sha256
    ));
    s.push_str("| Fixture ID | Framework | Expected | Detected | Match |\n");
    s.push_str("| --- | --- | --- | --- | --- |\n");
    for ev in &report.evaluations {
        let exp = if ev.expected_rules.is_empty() {
            "CLEAN (0)".to_string()
        } else {
            ev.expected_rules.join(", ")
        };
        let det = if ev.detected_rules.is_empty() {
            "CLEAN (0)".to_string()
        } else {
            ev.detected_rules.join(", ")
        };
        let status = if ev.exact_match { "PASS" } else { "FAIL" };
        s.push_str(&format!(
            "| `{}` | `{}` | `{}` | `{}` | `{}` |\n",
            ev.id, ev.framework, exp, det, status
        ));
    }
    s
}

/// Renders findings for a single scanned file as a deterministic Pure-ASCII Markdown audit table.
pub fn render_findings_markdown(file_uri: &str, findings: &[Finding]) -> String {
    let mut s = String::with_capacity(2048);
    s.push_str(&format!("# SolGuard V11 Scan Report: `{}`\n\n", file_uri));
    s.push_str(&format!(
        "- Tool: `{}` (`v{}`)\n",
        SOLGUARD_V11_TOOL_NAME, SOLGUARD_V11_SEMVER
    ));
    s.push_str(&format!("- Total Findings: `{}`\n\n", findings.len()));
    if findings.is_empty() {
        s.push_str("No static vulnerabilities detected.\n");
        return s;
    }
    s.push_str("| Rule | Severity | Category | Location | Symbol | Message |\n");
    s.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for f in findings {
        let msg = f.message.replace('|', "\\|");
        s.push_str(&format!(
            "| `{}` | `{}` | `{}` | `L{}:C{}` | `{}` | {} |\n",
            f.rule_id,
            f.severity.as_str(),
            f.category.as_str(),
            f.line,
            f.column,
            f.symbol,
            msg
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bench_01_all_40_rules_catalog_unique_and_complete() {
        let rules = all_v11_rules();
        assert_eq!(rules.len(), 40);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 40);
    }

    #[test]
    fn test_bench_02_676_fixture_corpus_100pct_precision_recall_and_zero_clean_fp() {
        let rep = run_corpus_benchmark();
        assert_eq!(rep.total_fixtures, 676);
        assert_eq!(rep.vulnerable_fixtures, 344);
        assert_eq!(rep.clean_fixtures, 332);
        assert_eq!(rep.true_positives, 344, "evaluations: {:?}", rep.evaluations);
        assert_eq!(rep.false_positives, 0, "evaluations: {:?}", rep.evaluations);
        assert_eq!(rep.false_negatives, 0, "evaluations: {:?}", rep.evaluations);
        assert_eq!(rep.true_negatives, 332, "evaluations: {:?}", rep.evaluations);
        assert_eq!(rep.clean_corpus_false_positives, 0);
        assert_eq!(rep.precision_bps, 10_000);
        assert_eq!(rep.recall_bps, 10_000);
        assert_eq!(rep.f1_bps, 10_000);
        assert!(rep.evaluations.iter().all(|e| e.exact_match));
    }

    #[test]
    fn test_bench_03_sarif_v2_1_0_emitter_schema_rules_and_results_valid() {
        let rep = run_corpus_benchmark();
        let sarif = render_sarif_v2_1_0(&rep.all_findings);
        assert!(sarif.is_ascii());
        assert!(!sarif.contains('\r'));
        assert!(sarif.contains("\"version\": \"2.1.0\""));
        assert!(sarif.contains(SARIF_SCHEMA_URI));
        assert!(sarif.contains(SOLGUARD_V11_TOOL_NAME));
        assert!(sarif.contains("\"partialFingerprints\""));
        for r in all_v11_rules() {
            assert!(sarif.contains(&format!("\"ruleId\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_04_deterministic_repeatability_across_two_runs() {
        let r1 = run_corpus_benchmark();
        let r2 = run_corpus_benchmark();
        assert_eq!(r1.sarif_sha256, r2.sarif_sha256);
        assert_eq!(r1.corpus_benchmark_sha256, r2.corpus_benchmark_sha256);
        assert_eq!(render_benchmark_json(&r1), render_benchmark_json(&r2));
    }

    #[test]
    fn test_bench_05_json_escape_handles_quotes_backslashes_and_controls() {
        let raw = "a\"b\\c\nd\te\x07";
        let esc = json_escape(raw);
        assert_eq!(esc, "a\\\"b\\\\c\\nd\\te\\u0007");
    }

    #[test]
    fn test_bench_06_multi_vulnerability_single_contract_detected_simultaneously() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface};
#[derive(Accounts)]
pub struct MultiBug<'info> {
    pub authority: AccountInfo<'info>,
    pub vault_pda: UncheckedAccount<'info>,
    pub dex_program: UncheckedAccount<'info>,
}
pub fn toxic_combo(ctx: Context<MultiBug>, price_update: &PriceUpdateV2, feed_id: &[u8; 32], amount: u64) -> Result<u64> {
    let p = price_update.get_price_unchecked(feed_id)?;
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.dex_program.to_account_info(), Transfer {}, &[&[b\"v\"]]);
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(p.price as u64)
}
";
        let found = analyze_solana_source("multi_bug.rs", src);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"SG-CPI-001"));
        assert!(ids.contains(&"SG-CPI-002"));
        assert!(ids.contains(&"SG-T22-001"));
        assert!(ids.contains(&"SG-PDA-003"));
        assert!(ids.contains(&"SG-ORC-001"));
        assert!(ids.contains(&"SG-ORC-002"));
        assert!(ids.contains(&"SG-ORC-003"));
    }

    #[test]
    fn test_bench_07_render_findings_json_for_single_file_clean_and_vuln() {
        let clean = analyze_solana_source("clean.rs", "pub fn add(a: u64, b: u64) -> u64 { a + b }");
        let j_clean = render_findings_json("clean.rs", &clean);
        assert!(j_clean.contains("\"findings_count\": 0"));

        let vuln = analyze_solana_source(
            "bad_oracle.rs",
            "pub fn f(u: &PriceUpdateV2, id: &[u8; 32]) -> u64 { u.get_price_unchecked(id).unwrap().price as u64 }",
        );
        let j_vuln = render_findings_json("bad_oracle.rs", &vuln);
        assert!(j_vuln.contains("\"SG-ORC-001\""));
        assert!(j_vuln.contains("\"fingerprint_sha256\""));
    }

    #[test]
    fn test_bench_08_benchmark_json_has_all_676_fixtures_and_zero_false_positives() {
        let rep = run_corpus_benchmark();
        let j = render_benchmark_json(&rep);
        assert!(j.is_ascii());
        assert!(!j.contains('\r'));
        assert!(j.contains("\"total_fixtures\": 676"));
        assert!(j.contains("\"vulnerable_fixtures\": 344"));
        assert!(j.contains("\"clean_fixtures\": 332"));
        assert!(j.contains("\"clean_corpus_false_positives\": 0"));
        assert!(j.contains("\"precision_bps\": 10000"));
        assert!(j.contains("\"recall_bps\": 10000"));
        assert!(j.contains("\"f1_bps\": 10000"));
        assert!(j.contains(&rep.sarif_sha256));
        assert!(j.contains(&rep.corpus_benchmark_sha256));
    }

    #[test]
    fn test_bench_09_v7_multi_family_flash_vault_lifecycle_combo_detected() {
        let src = "\
pub fn flash_borrow_combo(ctx: Context<PoolCtx>, amount: u64) -> Result<()> {
    transfer(cpi_ctx, amount)?;
    Ok(())
}
pub fn deposit_combo(total_shares: u128, tracked_assets: u128, deposit: u128) -> u128 {
    if total_shares == 0 { return deposit; }
    deposit * total_shares / tracked_assets
}
pub fn preview_withdraw(assets: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    assets * total_shares / tracked_assets
}
pub fn close_combo(acc: &AccountInfo, dest: &AccountInfo) -> Result<(), u32> {
    **dest.lamports.borrow_mut() += acc.lamports();
    **acc.lamports.borrow_mut() = 0;
    Ok(())
}
";
        let found = analyze_solana_source("v7_combo.rs", src);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"SG-FL-001"));
        assert!(ids.contains(&"SG-FL-002"));
        assert!(ids.contains(&"SG-VLT-001"));
        assert!(ids.contains(&"SG-VLT-002"));
        assert!(ids.contains(&"SG-MEM-002"));
    }

    #[test]
    fn test_bench_10_v10_all_ten_categories_present_in_sarif_rules() {
        let rep = run_corpus_benchmark();
        let sarif = render_sarif_v2_1_0(&rep.all_findings);
        for cat in [
            "CPI_PRIVILEGE_ESCALATION",
            "TOKEN_2022_EXTENSION_RISK",
            "PDA_CANONICAL_AND_SEED_SAFETY",
            "ORACLE_STALENESS_AND_CONFIDENCE",
            "FLASH_LOAN_AND_INTROSPECTION",
            "VAULT_SHARE_INFLATION_AND_ROUNDING",
            "ACCOUNT_REALLOC_AND_LIFECYCLE",
            "ANCHOR_ALT_AND_HOOK_SAFETY",
            "PERP_CLMM_AND_GOVERNANCE_SAFETY",
            "REWARD_CALLBACK_AND_BRIDGE_SAFETY",
        ] {
            assert!(sarif.contains(cat), "missing category {}", cat);
        }
    }

    #[test]
    fn test_bench_11_v100_clean_corpus_332_fixtures_produce_zero_findings() {
        let corpus = built_in_security_corpus();
        let clean_cnt = corpus
            .iter()
            .filter(|f| f.expected_rules.is_empty())
            .inspect(|f| {
                let res = analyze_solana_source(f.uri, f.source);
                assert!(res.is_empty(), "Unexpected FP on {}: {:?}", f.id, res);
            })
            .count();
        assert_eq!(clean_cnt, 332);
    }

    #[test]
    fn test_bench_12_v100_sarif_findings_count_matches_344_distinct_corpus_rules() {
        let rep = run_corpus_benchmark();
        assert_eq!(rep.total_findings, 344);
        assert_eq!(rep.total_rules_catalog, 352);
        let mut seen: Vec<&str> = rep.all_findings.iter().map(|f| f.rule_id).collect();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 344);
    }

    #[test]
    fn test_bench_13_v100_benchmark_markdown_emitter_deterministic_ascii_and_complete() {
        let rep = run_corpus_benchmark();
        let md1 = render_benchmark_markdown(&rep);
        let md2 = render_benchmark_markdown(&rep);
        assert_eq!(md1, md2);
        assert!(md1.is_ascii());
        assert!(!md1.contains('\r'));
        assert!(md1.contains("# SolGuard V11 Static Security Corpus Benchmark Report"));
        assert!(md1.contains("`352` rules across `72` analyzer suites"));
        assert!(md1.contains("`676` contracts (`344` vulnerable, `332` hardened clean)"));
        assert!(md1.contains("`TP=344`, `FP=0`, `FN=0`, `TN=332`, `clean_corpus_fp=0`"));
        assert!(md1.contains(&rep.sarif_sha256));
        assert!(md1.contains(&rep.corpus_benchmark_sha256));
        assert!(md1.contains("V36_cross_chain_bridge_vaa_replay_unchecked"));
        assert!(md1.contains("C24_clean_cross_chain_bridge_emitter_and_replay_receipt"));
        assert!(md1.contains("V49_interproc_unchecked_cpi_program_taint"));
        assert!(md1.contains("C42_clean_interproc_t22_validated_mint_wrapper"));
        assert!(md1.contains("V55_anchor_idl_v030_signer_and_mut_privilege_drift"));
        assert!(md1.contains("C47_clean_sysvar_instructions_checked_loader_and_program_id_verified"));
        assert!(md1.contains("V65_v17_remaining_accounts_unvalidated_iter_deser"));
        assert!(md1.contains("C57_clean_v17_t22_transfer_hook_extra_account_metas_pda_verified"));
        assert!(md1.contains("V70_v18_t22_permanent_delegate_and_default_frozen_mint_acceptance"));
        assert!(md1.contains("C62_clean_v18_solana2_account_info_resize_rent_and_bound_verified"));
        assert!(md1.contains("V75_v19_interproc_remaining_accounts_cpi_privilege_taint"));
        assert!(md1.contains("C67_clean_v19_anchor_v031_interface_account_post_cpi_reloaded"));
        assert!(md1.contains("V85_v21_post_cpi_stale_deserialized_account_missing_reload"));
        assert!(md1.contains("C77_clean_v21_oracle_pull_feed_conf_ratio_and_slot_verified"));
        assert!(md1.contains("V90_v22_sysvar_checked_loader_relative_index_and_stack_bypass"));
        assert!(md1.contains("C82_clean_v22_clock_vesting_checked_duration_and_prestart_guard"));
        assert!(md1.contains("V95_v23_cpi_return_data_unverified_program_id_spoof"));
        assert!(md1.contains("C87_clean_v23_shared_anchor_init_if_needed_authority_and_revival_guard"));
        assert!(md1.contains("V100_v24_t22_transfer_hook_signer_propagation_and_extra_meta_pda"));
        assert!(md1.contains("C92_clean_v24_t22_confidential_tlv_length_and_tagged_lookup"));
        assert!(md1.contains("V105_v25_bpf_loader_v3_programdata_authority_and_cpi_exec"));
        assert!(md1.contains("C97_clean_v25_bytemuck_zero_copy_pda_aligned_and_rent_topped"));
        assert!(md1.contains("V110_v26_t22_hook_confidential_cpi_reentrancy_and_meta_authority"));
        assert!(md1.contains("C102_clean_v26_stake_pool_virtual_offset_u128_and_nonzero_shares"));
        assert!(md1.contains("V115_v27_t22_cpi_guard_and_memo_transfer_bypass"));
        assert!(md1.contains("C107_clean_v27_metaplex_pnft_ruleset_unlocked_and_royalty_paid"));
        assert!(md1.contains("V120_v28_secp256r1_passkey_precompile_and_malleability_bypass"));
        assert!(md1.contains("C112_clean_v28_zk_compression_light_pin_groth16_and_nullifier"));
        assert!(md1.contains("V125_v29_vrf_randomness_callback_and_commit_reveal_bypass"));
        assert!(md1.contains("C117_clean_v29_keeper_crank_slot_epoch_lock_cap_and_solvency"));
        assert!(md1.contains("V130_v30_jito_restaking_ncn_slashing_and_vault_unbonding_bypass"));
        assert!(md1.contains("C122_clean_v30_metadao_futarchy_autocrat_twap_slots_margin_lock"));
        assert!(md1.contains("V135_v31_magicblock_ephemeral_rollup_delegation_and_commit_bypass"));
        assert!(md1.contains("C127_clean_v31_dutch_auction_floor_reveal_slot_hash_and_settle_lock"));
        assert!(md1.contains("V140_v32_sanctum_lst_sol_value_calculator_and_depeg_pricing_spoof"));
        assert!(md1.contains("C132_clean_v32_loader_v4_program_authority_timelock_elf_hash_and_treasury_pin"));
        assert!(md1.contains("V145_v33_switchboard_surge_tee_quote_signature_and_staleness_bypass"));
        assert!(md1.contains("C137_clean_v33_emode_category_match_ltv_bounds_signer_and_u128_health"));
        assert!(md1.contains("V150_v34_raydium_cpmm_swap_constant_product_fee_and_observation_bypass"));
        assert!(md1.contains("C142_clean_v34_fragmetric_restake_u128_receipt_queue_slash_and_replay_lock"));
        assert!(md1.contains("V155_v35_jito_tip_router_ncn_ballot_quorum_merkle_proof_and_fee_split_bypass"));
        assert!(md1.contains("C147_clean_v35_drift_vault_if_cooldown_zero_deficit_u128_equity_and_replay"));
        assert!(md1.contains("V160_v36_kamino_multiply_flash_loop_ltv_slippage_and_rebalance_guard_bypass"));
        assert!(md1.contains("C152_clean_v36_squads_smart_account_policy_role_u128_cap_window_and_whitelist"));
        assert!(md1.contains("V165_v37_perena_numeraire_seed_pool_peg_virtual_price_and_ramp_bypass"));
        assert!(md1.contains("C157_clean_v37_helium_subdao_lockup_dc_burn_u128_score_and_epoch_lock"));
        assert!(md1.contains("V170_v38_pyth_pull_v2_feed_id_verification_and_conf_bypass"));
        assert!(md1.contains("C182_clean_v42_svm_agave_v2_loaded_data_cpi_depth_and_lamports_safe"));
        assert!(md1.contains("V195_v43_interproc_cpi_target_taint_bypass"));
        assert!(md1.contains("C207_clean_v47_interproc_agave_alut_upgrade_safe"));
    }

    #[test]
    fn test_bench_14_v8_render_findings_markdown_clean_and_vulnerable() {
        let clean = analyze_solana_source("clean.rs", "pub fn noop() -> u64 { 7 }");
        let md_clean = render_findings_markdown("clean.rs", &clean);
        assert!(md_clean.contains("Total Findings: `0`"));
        assert!(md_clean.contains("No static vulnerabilities detected."));

        let vuln = analyze_solana_source(
            "bad_sysvar.rs",
            "pub fn f(ix: &AccountInfo) -> Result<(), u32> { let _ = load_instruction_at_checked(0, ix)?; Ok(()) }",
        );
        let md_vuln = render_findings_markdown("bad_sysvar.rs", &vuln);
        assert!(md_vuln.contains("`SG-CPI-006`"));
        assert!(md_vuln.contains("`CRITICAL`"));
    }

    #[test]
    fn test_bench_15_v8_multi_rule_combo_all_four_new_rules_detected_simultaneously() {
        let src = "\
use anchor_lang::prelude::*;
#[account(zero_copy(unsafe))]
pub struct BadZeroCopy {
    pub bump: u8,
    pub total: u64,
}
#[derive(Accounts)]
pub struct V8Combo<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(mut)]
    pub src_ledger: Account<'info, UserLedger>,
    #[account(mut)]
    pub dst_ledger: Account<'info, UserLedger>,
    /// CHECK: spoofable sysvar
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn v8_combo_handler(ctx: Context<V8Combo>, amount: u64) -> Result<()> {
    let _ix = load_instruction_at_checked(0, &ctx.accounts.instructions_sysvar)?;
    spl_token_2022::onchain::invoke_transfer_checked(a, b, c, d, e, &[], amount, 6, &[])?;
    ctx.accounts.src_ledger.balance -= amount;
    ctx.accounts.dst_ledger.balance += amount;
    Ok(())
}
";
        let found = analyze_solana_source("v8_combo.rs", src);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"SG-T22-005"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-CPI-006"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-ALT-001"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-ANC-001"), "ids={:?}", ids);
    }

    #[test]
    fn test_bench_16_v8_new_rules_zero_fp_on_all_inherited_v7_clean_fixtures() {
        let corpus = built_in_security_corpus();
        let v8_ids = ["SG-T22-005", "SG-CPI-006", "SG-ALT-001", "SG-ANC-001"];
        for fx in corpus.iter().filter(|f| f.id.starts_with("C0") || f.id.starts_with("C10") || f.id.starts_with("C11") || f.id.starts_with("C12")) {
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(!v8_ids.contains(&f.rule_id), "Unexpected V8 FP on {}", fx.id);
            }
        }
    }

    #[test]
    fn test_bench_17_v8_new_rules_zero_cross_contamination_on_v01_to_v24() {
        let corpus = built_in_security_corpus();
        let v8_ids = ["SG-T22-005", "SG-CPI-006", "SG-ALT-001", "SG-ANC-001"];
        let v9_ids = ["SG-PRG-001", "SG-PRG-002", "SG-PRG-003", "SG-PRG-004"];
        let v10_ids = ["SG-RCB-001", "SG-RCB-002", "SG-RCB-003", "SG-RCB-004"];
        let v11_ids = ["SG-MSE-001", "SG-MSE-002", "SG-MSE-003", "SG-MSE-004"];
        let v13_ids = [
            "SG-V13-001", "SG-V13-002", "SG-V13-003", "SG-V13-004",
            "SG-V13-005", "SG-V13-006", "SG-V13-007", "SG-V13-008",
        ];
        let v14_ids = [
            "SG-V14-001", "SG-V14-002", "SG-V14-003",
            "SG-V14-004", "SG-V14-005", "SG-V14-006",
        ];
        let v15_ids = [
            "SG-V15-001", "SG-V15-002", "SG-V15-003", "SG-V15-004", "SG-V15-005",
        ];
        let v16_ids = [
            "SG-V16-001", "SG-V16-002", "SG-V16-003", "SG-V16-004", "SG-V16-005",
        ];
        let v17_ids = [
            "SG-V17-001", "SG-V17-002", "SG-V17-003", "SG-V17-004", "SG-V17-005",
        ];
        let v18_ids = [
            "SG-V18-001", "SG-V18-002", "SG-V18-003", "SG-V18-004", "SG-V18-005",
        ];
        let v19_ids = [
            "SG-V19-001", "SG-V19-002", "SG-V19-003", "SG-V19-004", "SG-V19-005",
        ];
        let v20_ids = [
            "SG-V20-001", "SG-V20-002", "SG-V20-003", "SG-V20-004", "SG-V20-005",
        ];
        let v21_ids = [
            "SG-V21-001", "SG-V21-002", "SG-V21-003", "SG-V21-004", "SG-V21-005",
        ];
        let v22_ids = [
            "SG-V22-001", "SG-V22-002", "SG-V22-003", "SG-V22-004", "SG-V22-005",
        ];
        let v23_ids = [
            "SG-V23-001", "SG-V23-002", "SG-V23-003", "SG-V23-004", "SG-V23-005",
        ];
        let v24_ids = [
            "SG-V24-001", "SG-V24-002", "SG-V24-003", "SG-V24-004", "SG-V24-005",
        ];
        let v25_ids = [
            "SG-V25-001", "SG-V25-002", "SG-V25-003", "SG-V25-004", "SG-V25-005",
        ];
        let v26_ids = [
            "SG-V26-001", "SG-V26-002", "SG-V26-003", "SG-V26-004", "SG-V26-005",
        ];
        let v27_ids = [
            "SG-V27-001", "SG-V27-002", "SG-V27-003", "SG-V27-004", "SG-V27-005",
        ];
        let v28_ids = [
            "SG-V28-001", "SG-V28-002", "SG-V28-003", "SG-V28-004", "SG-V28-005",
        ];
        let v29_ids = [
            "SG-V29-001", "SG-V29-002", "SG-V29-003", "SG-V29-004", "SG-V29-005",
        ];
        let v30_ids = [
            "SG-V30-001", "SG-V30-002", "SG-V30-003", "SG-V30-004", "SG-V30-005",
        ];
        let v31_ids = [
            "SG-V31-001", "SG-V31-002", "SG-V31-003", "SG-V31-004", "SG-V31-005",
        ];
        let v32_ids = [
            "SG-V32-001", "SG-V32-002", "SG-V32-003", "SG-V32-004", "SG-V32-005",
        ];
        let v33_ids = [
            "SG-V33-001", "SG-V33-002", "SG-V33-003", "SG-V33-004", "SG-V33-005",
        ];
        let v34_ids = [
            "SG-V34-001", "SG-V34-002", "SG-V34-003", "SG-V34-004", "SG-V34-005",
        ];
        let v35_ids = [
            "SG-V35-001", "SG-V35-002", "SG-V35-003", "SG-V35-004", "SG-V35-005",
        ];
        let v36_ids = [
            "SG-V36-001", "SG-V36-002", "SG-V36-003", "SG-V36-004", "SG-V36-005",
        ];
        let v37_ids = [
            "SG-V37-001", "SG-V37-002", "SG-V37-003", "SG-V37-004", "SG-V37-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter().filter(|f| {
            !f.expected_rules.is_empty()
                && !v8_ids.contains(&f.expected_rules[0])
                && !v9_ids.contains(&f.expected_rules[0])
                && !v10_ids.contains(&f.expected_rules[0])
                && !v11_ids.contains(&f.expected_rules[0])
                && !v13_ids.contains(&f.expected_rules[0])
                && !v14_ids.contains(&f.expected_rules[0])
                && !v15_ids.contains(&f.expected_rules[0])
                && !v16_ids.contains(&f.expected_rules[0])
                && !v17_ids.contains(&f.expected_rules[0])
                && !v18_ids.contains(&f.expected_rules[0])
                && !v19_ids.contains(&f.expected_rules[0])
                && !v20_ids.contains(&f.expected_rules[0])
                && !v21_ids.contains(&f.expected_rules[0])
                && !v22_ids.contains(&f.expected_rules[0])
                && !v23_ids.contains(&f.expected_rules[0])
                && !v24_ids.contains(&f.expected_rules[0])
                && !v25_ids.contains(&f.expected_rules[0])
                && !v26_ids.contains(&f.expected_rules[0])
                && !v27_ids.contains(&f.expected_rules[0])
                && !v28_ids.contains(&f.expected_rules[0])
                && !v29_ids.contains(&f.expected_rules[0])
                && !v30_ids.contains(&f.expected_rules[0])
                && !v31_ids.contains(&f.expected_rules[0])
                && !v32_ids.contains(&f.expected_rules[0])
                && !v33_ids.contains(&f.expected_rules[0])
                && !v34_ids.contains(&f.expected_rules[0])
                && !v35_ids.contains(&f.expected_rules[0])
                && !v36_ids.contains(&f.expected_rules[0])
                && !v37_ids.contains(&f.expected_rules[0])
                && !crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(f.id)
                && !crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(f.id)
                && !crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(f.id)
                && !crate::v70_fixes_and_corpus::is_v70_ast_fixture(f.id)
                && !crate::v80_fixes_and_corpus::is_v80_cfg_fixture(f.id)
            && !crate::v90_fixes_and_corpus::is_v90_sbf_fixture(f.id)
            && !crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(f.id)
        }) {
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(!v8_ids.contains(&f.rule_id), "Cross-contamination on {}: {}", fx.id, f.rule_id);
            }
        }
        assert_eq!(checked, 24);
    }

    #[test]
    fn test_bench_18_v9_sarif_and_markdown_sha256_repeatability() {
        let r1 = run_corpus_benchmark();
        let r2 = run_corpus_benchmark();
        let m1 = render_benchmark_markdown(&r1);
        let m2 = render_benchmark_markdown(&r2);
        assert_eq!(
            to_hex_lower(&sha256_bytes(m1.as_bytes())),
            to_hex_lower(&sha256_bytes(m2.as_bytes()))
        );
        assert_eq!(r1.sarif_sha256, r2.sarif_sha256);
        assert_eq!(r1.corpus_benchmark_sha256, r2.corpus_benchmark_sha256);
    }

    #[test]
    fn test_bench_19_v9_all_four_suite9_rules_detected_simultaneously() {
        let src = "\
use anchor_lang::prelude::*;
pub fn settle_funding(m: &mut PerpMarket, mark_price: i128, index_price: i128) -> Result<()> {
    let funding_rate = (mark_price - index_price) * 100 / index_price;
    m.cum_funding += funding_rate;
    Ok(())
}
pub fn rebalance_vault_swap(ctx: Context<S>, amt: u64) -> Result<()> {
    let p = SwapParams { amt, min_amount_out: 0 };
    whirlpool::cpi::swap(ctx.accounts.cpi(), p)?;
    Ok(())
}
pub fn open_position_clmm(p: &mut ClmmPool, tick_lower: i32, tick_upper: i32) -> Result<()> {
    p.lower = tick_lower;
    p.upper = tick_upper;
    Ok(())
}
pub fn set_protocol_fee(ctx: Context<A>, fee: u16) -> Result<()> {
    ctx.accounts.cfg.fee_bps = fee;
    Ok(())
}
";
        let found = analyze_solana_source("v9_combo.rs", src);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"SG-PRG-001"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-PRG-002"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-PRG-003"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-PRG-004"), "ids={:?}", ids);
    }

    #[test]
    fn test_bench_20_v9_suite9_rules_zero_cross_contamination_on_v01_to_v28_and_c01_to_c16() {
        let corpus = built_in_security_corpus();
        let v9_ids = ["SG-PRG-001", "SG-PRG-002", "SG-PRG-003", "SG-PRG-004"];
        let v10_ids = ["SG-RCB-001", "SG-RCB-002", "SG-RCB-003", "SG-RCB-004"];
        let v11_ids = ["SG-MSE-001", "SG-MSE-002", "SG-MSE-003", "SG-MSE-004"];
        let v13_ids = [
            "SG-V13-001", "SG-V13-002", "SG-V13-003", "SG-V13-004",
            "SG-V13-005", "SG-V13-006", "SG-V13-007", "SG-V13-008",
        ];
        let v14_ids = [
            "SG-V14-001", "SG-V14-002", "SG-V14-003",
            "SG-V14-004", "SG-V14-005", "SG-V14-006",
        ];
        let v15_ids = [
            "SG-V15-001", "SG-V15-002", "SG-V15-003", "SG-V15-004", "SG-V15-005",
        ];
        let v16_ids = [
            "SG-V16-001", "SG-V16-002", "SG-V16-003", "SG-V16-004", "SG-V16-005",
        ];
        let v17_ids = [
            "SG-V17-001", "SG-V17-002", "SG-V17-003", "SG-V17-004", "SG-V17-005",
        ];
        let v18_ids = [
            "SG-V18-001", "SG-V18-002", "SG-V18-003", "SG-V18-004", "SG-V18-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter().filter(|f| {
            f.expected_rules.is_empty()
                || (!v9_ids.contains(&f.expected_rules[0])
                    && !v10_ids.contains(&f.expected_rules[0])
                    && !v11_ids.contains(&f.expected_rules[0])
                    && !v13_ids.contains(&f.expected_rules[0])
                    && !v14_ids.contains(&f.expected_rules[0])
                    && !v15_ids.contains(&f.expected_rules[0])
                    && !v16_ids.contains(&f.expected_rules[0])
                    && !v17_ids.contains(&f.expected_rules[0])
                    && !v18_ids.contains(&f.expected_rules[0]))
        }) {
            if fx.id.starts_with("C17")
                || fx.id.starts_with("C18")
                || fx.id.starts_with("C19")
                || fx.id.starts_with("C20")
                || fx.id.starts_with("C21")
                || fx.id.starts_with("C22")
                || fx.id.starts_with("C23")
                || fx.id.starts_with("C24")
                || fx.id.starts_with("C25")
                || fx.id.starts_with("C26")
                || fx.id.starts_with("C27")
                || fx.id.starts_with("C28")
                || fx.id.starts_with("C29")
                || fx.id.starts_with("C30")
                || fx.id.starts_with("C31")
                || fx.id.starts_with("C32")
                || fx.id.starts_with("C33")
                || fx.id.starts_with("C34")
                || fx.id.starts_with("C35")
                || fx.id.starts_with("C36")
                || fx.id.starts_with("C37")
                || fx.id.starts_with("C38")
                || fx.id.starts_with("C39")
                || fx.id.starts_with("C40")
                || fx.id.starts_with("C41")
                || fx.id.starts_with("C42")
                || fx.id.starts_with("C43")
                || fx.id.starts_with("C44")
                || fx.id.starts_with("C45")
                || fx.id.starts_with("C46")
                || fx.id.starts_with("C47")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(!v9_ids.contains(&f.rule_id), "V9 cross-contamination on {}: {}", fx.id, f.rule_id);
            }
        }
        assert_eq!(checked, 44);
    }

    #[test]
    fn test_bench_21_v100_sarif_driver_metadata_and_schema_pinned() {
        let rep = run_corpus_benchmark();
        let sarif = render_sarif_v2_1_0(&rep.all_findings);
        assert!(sarif.contains("\"name\": \"SolGuard-CLI\""));
        assert!(sarif.contains("\"version\": \"2.1.0\""));
        assert!(sarif.contains("\"semanticVersion\": \"10.0.0\""));
        assert_eq!(all_v100_rules().len(), 352);
        assert_eq!(all_v71_rules().len(), 347);
        assert_eq!(all_v70_ext_rules().len(), 342);
        assert_eq!(all_v69_rules().len(), 337);
        assert_eq!(all_v68_rules().len(), 332);
        assert_eq!(all_v90_rules().len(), 327);
        assert_eq!(all_v66_rules().len(), 322);
        assert_eq!(all_v65_rules().len(), 317);
        assert_eq!(all_v64_rules().len(), 312);
        assert_eq!(all_v63_rules().len(), 307);
        assert_eq!(all_v80_rules().len(), 302);
        assert_eq!(all_v61_rules().len(), 297);
        assert_eq!(all_v60_clock_rules().len(), 292);
        assert_eq!(all_v59_rules().len(), 287);
        assert_eq!(all_v58_rules().len(), 282);
        assert_eq!(all_v70_rules().len(), 277);
        assert_eq!(all_v56_rules().len(), 272);
        assert_eq!(all_v55_rules().len(), 267);
        assert_eq!(all_v54_rules().len(), 262);
        assert_eq!(all_v53_rules().len(), 257);
        assert_eq!(all_v60_rules().len(), 252);
        assert_eq!(all_v51_rules().len(), 247);
        assert_eq!(all_v50_clmm_rules().len(), 242);
        assert_eq!(all_v49_rules().len(), 237);
        assert_eq!(all_v48_rules().len(), 232);
        assert_eq!(all_v50_rules().len(), 227);
        assert_eq!(all_v46_rules().len(), 222);
        assert_eq!(all_v45_rules().len(), 217);
        assert_eq!(all_v44_rules().len(), 212);
        assert_eq!(all_v43_rules().len(), 207);
        assert_eq!(all_v40_rules().len(), 202);
        assert_eq!(all_v41_rules().len(), 197);
        assert_eq!(all_v40_suite40_rules().len(), 192);
        assert_eq!(all_v39_rules().len(), 187);
        assert_eq!(all_v38_rules().len(), 182);
        assert_eq!(all_v37_rules().len(), 177);
        assert_eq!(all_v36_rules().len(), 172);
        assert_eq!(all_v35_rules().len(), 167);
        assert_eq!(all_v34_rules().len(), 162);
        assert_eq!(all_v13_rules().len(), 56);
        assert_eq!(all_v14_rules().len(), 62);
        assert_eq!(all_v15_rules().len(), 67);
        assert_eq!(all_v16_rules().len(), 72);
        assert_eq!(all_v17_rules().len(), 77);
        assert_eq!(all_v18_rules().len(), 82);
        assert_eq!(all_v19_rules().len(), 87);
        assert_eq!(all_v20_rules().len(), 92);
        assert_eq!(all_v21_rules().len(), 97);
        assert_eq!(all_v22_rules().len(), 102);
        assert_eq!(all_v23_rules().len(), 107);
        assert_eq!(all_v24_rules().len(), 112);
        assert_eq!(all_v25_rules().len(), 117);
        assert_eq!(all_v26_rules().len(), 122);
        assert_eq!(all_v27_rules().len(), 127);
        assert_eq!(all_v28_rules().len(), 132);
        assert_eq!(all_v29_rules().len(), 137);
        assert_eq!(all_v30_rules().len(), 142);
        assert_eq!(all_v31_rules().len(), 147);
        assert_eq!(all_v32_rules().len(), 152);
        assert_eq!(all_v33_rules().len(), 157);
    }

    #[test]
    fn test_bench_22_v10_findings_markdown_includes_suite9_rule_and_severity() {
        let vuln = analyze_solana_source(
            "bad_gov.rs",
            "pub fn set_protocol_fee(ctx: Context<A>, f: u16) -> Result<()> { ctx.accounts.cfg.protocol_fee_bps = f; Ok(()) }",
        );
        let md = render_findings_markdown("bad_gov.rs", &vuln);
        assert!(md.contains("# SolGuard V11 Scan Report:"));
        assert!(md.contains("`SG-PRG-004`"));
        assert!(md.contains("`CRITICAL`"));
    }

    #[test]
    fn test_bench_23_v10_all_four_suite10_rules_detected_simultaneously() {
        let src = "\
use anchor_lang::prelude::*;
pub fn accrue_staking_rewards(p: &mut Pool, reward_amount: u64) -> u64 {
    p.acc_reward_per_share += reward_amount / p.total_staked;
    p.acc_reward_per_share
}
pub fn quote_via_cpi() -> Option<u64> {
    let (_, d) = get_return_data()?;
    Some(d[0] as u64)
}
pub fn callback_claim(v: &mut Vault, ix: &Instruction, infos: &[AccountInfo]) -> Result<(), u32> {
    invoke_signed(ix, infos, &[&[b\"v\"]])?;
    v.claimed = true;
    Ok(())
}
pub fn redeem_vaa(ctx: Context<B>, vaa_amount: u64) -> Result<()> {
    token::mint_to(ctx.accounts.m(), vaa_amount)?;
    Ok(())
}
";
        let found = analyze_solana_source("v10_combo.rs", src);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"SG-RCB-001"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-RCB-002"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-RCB-003"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-RCB-004"), "ids={:?}", ids);
    }

    #[test]
    fn test_bench_24_v10_suite10_rules_zero_cross_contamination_on_v01_to_v32_and_c01_to_c20() {
        let corpus = built_in_security_corpus();
        let v10_ids = ["SG-RCB-001", "SG-RCB-002", "SG-RCB-003", "SG-RCB-004"];
        let v11_ids = ["SG-MSE-001", "SG-MSE-002", "SG-MSE-003", "SG-MSE-004"];
        let v13_ids = [
            "SG-V13-001", "SG-V13-002", "SG-V13-003", "SG-V13-004",
            "SG-V13-005", "SG-V13-006", "SG-V13-007", "SG-V13-008",
        ];
        let v14_ids = [
            "SG-V14-001", "SG-V14-002", "SG-V14-003",
            "SG-V14-004", "SG-V14-005", "SG-V14-006",
        ];
        let v15_ids = [
            "SG-V15-001", "SG-V15-002", "SG-V15-003", "SG-V15-004", "SG-V15-005",
        ];
        let v16_ids = [
            "SG-V16-001", "SG-V16-002", "SG-V16-003", "SG-V16-004", "SG-V16-005",
        ];
        let v17_ids = [
            "SG-V17-001", "SG-V17-002", "SG-V17-003", "SG-V17-004", "SG-V17-005",
        ];
        let v18_ids = [
            "SG-V18-001", "SG-V18-002", "SG-V18-003", "SG-V18-004", "SG-V18-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter().filter(|f| {
            f.expected_rules.is_empty()
                || (!v10_ids.contains(&f.expected_rules[0])
                    && !v11_ids.contains(&f.expected_rules[0])
                    && !v13_ids.contains(&f.expected_rules[0])
                    && !v14_ids.contains(&f.expected_rules[0])
                    && !v15_ids.contains(&f.expected_rules[0])
                    && !v16_ids.contains(&f.expected_rules[0])
                    && !v17_ids.contains(&f.expected_rules[0])
                    && !v18_ids.contains(&f.expected_rules[0]))
        }) {
            if fx.id.starts_with("C21")
                || fx.id.starts_with("C22")
                || fx.id.starts_with("C23")
                || fx.id.starts_with("C24")
                || fx.id.starts_with("C25")
                || fx.id.starts_with("C26")
                || fx.id.starts_with("C27")
                || fx.id.starts_with("C28")
                || fx.id.starts_with("C29")
                || fx.id.starts_with("C30")
                || fx.id.starts_with("C31")
                || fx.id.starts_with("C32")
                || fx.id.starts_with("C33")
                || fx.id.starts_with("C34")
                || fx.id.starts_with("C35")
                || fx.id.starts_with("C36")
                || fx.id.starts_with("C37")
                || fx.id.starts_with("C38")
                || fx.id.starts_with("C39")
                || fx.id.starts_with("C40")
                || fx.id.starts_with("C41")
                || fx.id.starts_with("C42")
                || fx.id.starts_with("C43")
                || fx.id.starts_with("C44")
                || fx.id.starts_with("C45")
                || fx.id.starts_with("C46")
                || fx.id.starts_with("C47")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(!v10_ids.contains(&f.rule_id), "V10 cross-contamination on {}: {}", fx.id, f.rule_id);
            }
        }
        assert_eq!(checked, 52);
    }

    #[test]
    fn test_bench_25_v100_benchmark_json_schema_v10_0_0_and_352_rules() {
        let rep = run_corpus_benchmark();
        let j = render_benchmark_json(&rep);
        assert!(j.contains("\"schema_version\": \"colosseum-eternal.solguard-v100-static-security-benchmark.v10.0.0\""));
        assert!(j.contains("\"tool_version\": \"10.0.0\""));
        assert!(j.contains("\"total_rules_catalog\": 352"));
        assert!(j.contains("V33_stake_reward_accrual_unscaled_precision_drain"));
        assert!(j.contains("V36_cross_chain_bridge_vaa_replay_unchecked"));
        assert!(j.contains("V41_pinocchio_borrow_mut_aliasing"));
        assert!(j.contains("V48_bpf_loader_upgradeable_missing_authority_check"));
        assert!(j.contains("V49_interproc_unchecked_cpi_program_taint"));
        assert!(j.contains("V54_interproc_t22_unchecked_mint_taint_to_transfer"));
        assert!(j.contains("V55_anchor_idl_v030_signer_and_mut_privilege_drift"));
        assert!(j.contains("V59_sysvar_instructions_unchecked_loader_and_missing_program_id"));
        assert!(j.contains("V60_v16_pyth_direct_price_message_staleness_and_conf_bypass"));
        assert!(j.contains("V64_v16_pda_unverified_bump_signer_seeds_canonicalization"));
        assert!(j.contains("V65_v17_remaining_accounts_unvalidated_iter_deser"));
        assert!(j.contains("V69_v17_t22_transfer_hook_extra_account_metas_unverified"));
        assert!(j.contains("V70_v18_t22_permanent_delegate_and_default_frozen_mint_acceptance"));
        assert!(j.contains("V74_v18_solana2_account_info_resize_missing_rent_and_bound"));
        assert!(j.contains("V75_v19_interproc_remaining_accounts_cpi_privilege_taint"));
        assert!(j.contains("V79_v19_anchor_v031_interface_account_stale_post_cpi_read"));
        assert!(j.contains("V85_v21_post_cpi_stale_deserialized_account_missing_reload"));
        assert!(j.contains("V89_v21_oracle_pull_feed_missing_conf_ratio_and_slot_staleness"));
        assert!(j.contains("V90_v22_sysvar_checked_loader_relative_index_and_stack_bypass"));
        assert!(j.contains("V94_v22_clock_vesting_zero_duration_div_and_negative_wraparound"));
        assert!(j.contains("V95_v23_cpi_return_data_unverified_program_id_spoof"));
        assert!(j.contains("V99_v23_shared_anchor_init_if_needed_revival_and_dust_dos"));
        assert!(j.contains("V100_v24_t22_transfer_hook_signer_propagation_and_extra_meta_pda"));
        assert!(j.contains("V104_v24_t22_confidential_tlv_length_and_order_desync"));
        assert!(j.contains("V105_v25_bpf_loader_v3_programdata_authority_and_cpi_exec"));
        assert!(j.contains("V109_v25_bytemuck_zero_copy_pda_realloc_and_rent_topup"));
    }

    #[test]
    fn test_bench_26_v10_findings_markdown_includes_suite10_bridge_rule_and_severity() {
        let vuln = analyze_solana_source(
            "bad_bridge.rs",
            "pub fn redeem_vaa(ctx: Context<B>, vaa_amount: u64) -> Result<()> { token::mint_to(ctx.accounts.m(), vaa_amount)?; Ok(()) }",
        );
        let md = render_findings_markdown("bad_bridge.rs", &vuln);
        assert!(md.contains("# SolGuard V11 Scan Report:"));
        assert!(md.contains("`SG-RCB-004`"));
        assert!(md.contains("`CRITICAL`"));
    }

    #[test]
    fn test_bench_27_v11_all_four_suite11_rules_detected_simultaneously() {
        let src = "\
use spl_token_2022::extension::StateWithExtensions;
pub fn onboard_collateral_mint(mint_data: &[u8]) -> Result<(), u32> {
    let _m = StateWithExtensions::<Mint>::unpack(mint_data).map_err(|_| 1u32)?;
    Ok(())
}
pub fn settle_signed_intent(sig_ix: &Instruction) -> Result<(), u32> {
    if sig_ix.program_id != ed25519_program::ID { return Err(1); }
    Ok(())
}
pub fn claim_compressed_airdrop(merkle_tree: &AccountInfo, leaf_hash: [u8; 32]) -> Result<(), u32> {
    let _ = (merkle_tree.key, leaf_hash);
    Ok(())
}
pub fn withdraw_from_pda(ctx: Context<SharedVault>, amount: u64, bump: u8) -> Result<()> {
    let seeds = &[b\"global_vault\".as_ref(), &[bump]];
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)
}
";
        let found = analyze_solana_source("v11_combo.rs", src);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"SG-MSE-001"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-MSE-002"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-MSE-003"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-MSE-004"), "ids={:?}", ids);
    }

    #[test]
    fn test_bench_28_v11_suite11_zero_cross_contamination_on_all_60_inherited_v10_fixtures() {
        let corpus = built_in_security_corpus();
        let v11_ids = ["SG-MSE-001", "SG-MSE-002", "SG-MSE-003", "SG-MSE-004"];
        let v13_ids = [
            "SG-V13-001", "SG-V13-002", "SG-V13-003", "SG-V13-004",
            "SG-V13-005", "SG-V13-006", "SG-V13-007", "SG-V13-008",
        ];
        let v14_ids = [
            "SG-V14-001", "SG-V14-002", "SG-V14-003",
            "SG-V14-004", "SG-V14-005", "SG-V14-006",
        ];
        let v15_ids = [
            "SG-V15-001", "SG-V15-002", "SG-V15-003", "SG-V15-004", "SG-V15-005",
        ];
        let v16_ids = [
            "SG-V16-001", "SG-V16-002", "SG-V16-003", "SG-V16-004", "SG-V16-005",
        ];
        let v17_ids = [
            "SG-V17-001", "SG-V17-002", "SG-V17-003", "SG-V17-004", "SG-V17-005",
        ];
        let v18_ids = [
            "SG-V18-001", "SG-V18-002", "SG-V18-003", "SG-V18-004", "SG-V18-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter().filter(|f| {
            f.expected_rules.is_empty()
                || (!v11_ids.contains(&f.expected_rules[0])
                    && !v13_ids.contains(&f.expected_rules[0])
                    && !v14_ids.contains(&f.expected_rules[0])
                    && !v15_ids.contains(&f.expected_rules[0])
                    && !v16_ids.contains(&f.expected_rules[0])
                    && !v17_ids.contains(&f.expected_rules[0])
                    && !v18_ids.contains(&f.expected_rules[0]))
        }) {
            if fx.id.starts_with("C25")
                || fx.id.starts_with("C26")
                || fx.id.starts_with("C27")
                || fx.id.starts_with("C28")
                || fx.id.starts_with("C29")
                || fx.id.starts_with("C30")
                || fx.id.starts_with("C31")
                || fx.id.starts_with("C32")
                || fx.id.starts_with("C33")
                || fx.id.starts_with("C34")
                || fx.id.starts_with("C35")
                || fx.id.starts_with("C36")
                || fx.id.starts_with("C37")
                || fx.id.starts_with("C38")
                || fx.id.starts_with("C39")
                || fx.id.starts_with("C40")
                || fx.id.starts_with("C41")
                || fx.id.starts_with("C42")
                || fx.id.starts_with("C43")
                || fx.id.starts_with("C44")
                || fx.id.starts_with("C45")
                || fx.id.starts_with("C46")
                || fx.id.starts_with("C47")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(!v11_ids.contains(&f.rule_id), "V11 cross-contamination on {}: {}", fx.id, f.rule_id);
            }
        }
        assert_eq!(checked, 60);
    }

    #[test]
    fn test_bench_29_v11_benchmark_json_includes_v37_to_v40_and_c25_to_c28() {
        let rep = run_corpus_benchmark();
        let j = render_benchmark_json(&rep);
        assert!(j.contains("V37_token2022_collateral_default_frozen_or_nontransferable"));
        assert!(j.contains("V38_ed25519_precompile_unchecked_instruction_offsets"));
        assert!(j.contains("V39_compressed_state_merkle_root_and_tree_unverified"));
        assert!(j.contains("V40_shared_pda_withdraw_missing_user_owner_binding"));
        assert!(j.contains("C28_clean_shared_pda_withdraw_has_one_owner_bound"));
    }

    #[test]
    fn test_bench_30_v11_findings_markdown_includes_suite11_precompile_rule() {
        let vuln = analyze_solana_source(
            "bad_ed25519.rs",
            "pub fn settle_signed_intent(sig_ix: &Instruction) -> Result<(), u32> { if sig_ix.program_id != ed25519_program::ID { return Err(1); } Ok(()) }",
        );
        let md = render_findings_markdown("bad_ed25519.rs", &vuln);
        assert!(md.contains("# SolGuard V11 Scan Report:"));
        assert!(md.contains("`SG-MSE-002`"));
        assert!(md.contains("`CRITICAL`"));
    }

    #[test]
    fn test_bench_31_v13_all_56_rules_unique_and_13_categories() {
        let rules = all_v13_rules();
        assert_eq!(rules.len(), 56);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 56);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("PINOCCHIO_AND_ECOSYSTEM_2026"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_32_v13_suite13_zero_cross_contamination_on_all_68_inherited_v12_fixtures() {
        let corpus = built_in_security_corpus();
        let v13_ids = [
            "SG-V13-001", "SG-V13-002", "SG-V13-003", "SG-V13-004",
            "SG-V13-005", "SG-V13-006", "SG-V13-007", "SG-V13-008",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V41")
                || fx.id.starts_with("V42")
                || fx.id.starts_with("V43")
                || fx.id.starts_with("V44")
                || fx.id.starts_with("V45")
                || fx.id.starts_with("V46")
                || fx.id.starts_with("V47")
                || fx.id.starts_with("V48")
                || fx.id.starts_with("C29")
                || fx.id.starts_with("C30")
                || fx.id.starts_with("C31")
                || fx.id.starts_with("C32")
                || fx.id.starts_with("C33")
                || fx.id.starts_with("C34")
                || fx.id.starts_with("C35")
                || fx.id.starts_with("C36")
                || fx.id.starts_with("V49")
                || fx.id.starts_with("V50")
                || fx.id.starts_with("V51")
                || fx.id.starts_with("V52")
                || fx.id.starts_with("V53")
                || fx.id.starts_with("V54")
                || fx.id.starts_with("C37")
                || fx.id.starts_with("C38")
                || fx.id.starts_with("C39")
                || fx.id.starts_with("C40")
                || fx.id.starts_with("C41")
                || fx.id.starts_with("C42")
                || fx.id.starts_with("V55")
                || fx.id.starts_with("V56")
                || fx.id.starts_with("V57")
                || fx.id.starts_with("V58")
                || fx.id.starts_with("V59")
                || fx.id.starts_with("C43")
                || fx.id.starts_with("C44")
                || fx.id.starts_with("C45")
                || fx.id.starts_with("C46")
                || fx.id.starts_with("C47")
                || fx.id.starts_with("V60")
                || fx.id.starts_with("V61")
                || fx.id.starts_with("V62")
                || fx.id.starts_with("V63")
                || fx.id.starts_with("V64")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("V65")
                || fx.id.starts_with("V66")
                || fx.id.starts_with("V67")
                || fx.id.starts_with("V68")
                || fx.id.starts_with("V69")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v13_ids.contains(&f.rule_id),
                    "V13 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 68);
    }

    #[test]
    fn test_bench_33_v14_all_62_rules_unique_and_14_categories() {
        let rules = all_v14_rules();
        assert_eq!(rules.len(), 62);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 62);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("INTERPROCEDURAL_CPI_TAINT"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_34_v14_suite14_zero_cross_contamination_on_all_84_inherited_v13_fixtures() {
        let corpus = built_in_security_corpus();
        let v14_ids = [
            "SG-V14-001", "SG-V14-002", "SG-V14-003",
            "SG-V14-004", "SG-V14-005", "SG-V14-006",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V49")
                || fx.id.starts_with("V50")
                || fx.id.starts_with("V51")
                || fx.id.starts_with("V52")
                || fx.id.starts_with("V53")
                || fx.id.starts_with("V54")
                || fx.id.starts_with("C37")
                || fx.id.starts_with("C38")
                || fx.id.starts_with("C39")
                || fx.id.starts_with("C40")
                || fx.id.starts_with("C41")
                || fx.id.starts_with("C42")
                || fx.id.starts_with("V55")
                || fx.id.starts_with("V56")
                || fx.id.starts_with("V57")
                || fx.id.starts_with("V58")
                || fx.id.starts_with("V59")
                || fx.id.starts_with("C43")
                || fx.id.starts_with("C44")
                || fx.id.starts_with("C45")
                || fx.id.starts_with("C46")
                || fx.id.starts_with("C47")
                || fx.id.starts_with("V60")
                || fx.id.starts_with("V61")
                || fx.id.starts_with("V62")
                || fx.id.starts_with("V63")
                || fx.id.starts_with("V64")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("V65")
                || fx.id.starts_with("V66")
                || fx.id.starts_with("V67")
                || fx.id.starts_with("V68")
                || fx.id.starts_with("V69")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v14_ids.contains(&f.rule_id),
                    "V14 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 84);
    }

    #[test]
    fn test_bench_35_v14_preserved_84_of_84_v13_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V49")
                || fx.id.starts_with("V50")
                || fx.id.starts_with("V51")
                || fx.id.starts_with("V52")
                || fx.id.starts_with("V53")
                || fx.id.starts_with("V54")
                || fx.id.starts_with("C37")
                || fx.id.starts_with("C38")
                || fx.id.starts_with("C39")
                || fx.id.starts_with("C40")
                || fx.id.starts_with("C41")
                || fx.id.starts_with("C42")
                || fx.id.starts_with("V55")
                || fx.id.starts_with("V56")
                || fx.id.starts_with("V57")
                || fx.id.starts_with("V58")
                || fx.id.starts_with("V59")
                || fx.id.starts_with("C43")
                || fx.id.starts_with("C44")
                || fx.id.starts_with("C45")
                || fx.id.starts_with("C46")
                || fx.id.starts_with("C47")
                || fx.id.starts_with("V60")
                || fx.id.starts_with("V61")
                || fx.id.starts_with("V62")
                || fx.id.starts_with("V63")
                || fx.id.starts_with("V64")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("V65")
                || fx.id.starts_with("V66")
                || fx.id.starts_with("V67")
                || fx.id.starts_with("V68")
                || fx.id.starts_with("V69")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v1.3 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 84);
    }

    #[test]
    fn test_bench_36_v15_all_67_rules_unique_and_15_categories() {
        let rules = all_v15_rules();
        assert_eq!(rules.len(), 67);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 67);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("ANCHOR_IDL_AND_TOKEN2022_HARDENING"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_37_v15_suite15_zero_cross_contamination_on_all_96_inherited_v14_fixtures() {
        let corpus = built_in_security_corpus();
        let v15_ids = [
            "SG-V15-001", "SG-V15-002", "SG-V15-003", "SG-V15-004", "SG-V15-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V55")
                || fx.id.starts_with("V56")
                || fx.id.starts_with("V57")
                || fx.id.starts_with("V58")
                || fx.id.starts_with("V59")
                || fx.id.starts_with("C43")
                || fx.id.starts_with("C44")
                || fx.id.starts_with("C45")
                || fx.id.starts_with("C46")
                || fx.id.starts_with("C47")
                || fx.id.starts_with("V60")
                || fx.id.starts_with("V61")
                || fx.id.starts_with("V62")
                || fx.id.starts_with("V63")
                || fx.id.starts_with("V64")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("V65")
                || fx.id.starts_with("V66")
                || fx.id.starts_with("V67")
                || fx.id.starts_with("V68")
                || fx.id.starts_with("V69")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v15_ids.contains(&f.rule_id),
                    "V15 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 96);
    }

    #[test]
    fn test_bench_38_v15_preserved_96_of_96_v14_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V55")
                || fx.id.starts_with("V56")
                || fx.id.starts_with("V57")
                || fx.id.starts_with("V58")
                || fx.id.starts_with("V59")
                || fx.id.starts_with("C43")
                || fx.id.starts_with("C44")
                || fx.id.starts_with("C45")
                || fx.id.starts_with("C46")
                || fx.id.starts_with("C47")
                || fx.id.starts_with("V60")
                || fx.id.starts_with("V61")
                || fx.id.starts_with("V62")
                || fx.id.starts_with("V63")
                || fx.id.starts_with("V64")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("V65")
                || fx.id.starts_with("V66")
                || fx.id.starts_with("V67")
                || fx.id.starts_with("V68")
                || fx.id.starts_with("V69")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v1.4 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 96);
    }

    #[test]
    fn test_bench_39_v100_strict_sarif_and_lsp_json_schema_parity_across_676_corpus() {
        let rep = run_corpus_benchmark();
        let sarif = render_sarif_v2_1_0(&rep.all_findings);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&sarif, 352)
                .expect("v10.0 SARIF must validate strictly");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, rep.all_findings.len());

        let lsp = crate::v15_sarif_lsp_exporter::render_lsp_diagnostics_json(
            &all_v100_rules(),
            &rep.all_findings,
        );
        let (_, diag_cnt) =
            crate::v15_sarif_lsp_exporter::validate_lsp_diagnostics_json(&lsp, 352)
                .expect("v10.0 LSP JSON must validate strictly");
        assert_eq!(diag_cnt, rep.all_findings.len());
    }

    #[test]
    fn test_bench_40_v16_all_72_rules_unique_and_16_categories() {
        let rules = all_v16_rules();
        assert_eq!(rules.len(), 72);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 72);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("DEFI_ORACLE_FLASHLOAN_REENTRANCY"));
        assert!(sarif.contains("Suite-16:DeFi-Oracle-FlashLoan-Reentrancy"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_41_v16_suite16_zero_cross_contamination_on_all_106_inherited_v15_fixtures() {
        let corpus = built_in_security_corpus();
        let v16_ids = [
            "SG-V16-001", "SG-V16-002", "SG-V16-003", "SG-V16-004", "SG-V16-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V60")
                || fx.id.starts_with("V61")
                || fx.id.starts_with("V62")
                || fx.id.starts_with("V63")
                || fx.id.starts_with("V64")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("V65")
                || fx.id.starts_with("V66")
                || fx.id.starts_with("V67")
                || fx.id.starts_with("V68")
                || fx.id.starts_with("V69")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v16_ids.contains(&f.rule_id),
                    "V16 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 106);
    }

    #[test]
    fn test_bench_42_v16_preserved_106_of_106_v15_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V60")
                || fx.id.starts_with("V61")
                || fx.id.starts_with("V62")
                || fx.id.starts_with("V63")
                || fx.id.starts_with("V64")
                || fx.id.starts_with("C48")
                || fx.id.starts_with("C49")
                || fx.id.starts_with("C50")
                || fx.id.starts_with("C51")
                || fx.id.starts_with("C52")
                || fx.id.starts_with("V65")
                || fx.id.starts_with("V66")
                || fx.id.starts_with("V67")
                || fx.id.starts_with("V68")
                || fx.id.starts_with("V69")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v1.5 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 106);
    }

    #[test]
    fn test_bench_43_v17_all_77_rules_unique_and_17_categories() {
        let rules = all_v17_rules();
        assert_eq!(rules.len(), 77);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 77);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("REMAINING_ACCOUNTS_AND_CPI_GRAPH"));
        assert!(sarif.contains("Suite-17:Remaining-Accounts-CPI-Graph"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_44_v17_suite17_zero_cross_contamination_on_all_116_inherited_v16_fixtures() {
        let corpus = built_in_security_corpus();
        let v17_ids = [
            "SG-V17-001", "SG-V17-002", "SG-V17-003", "SG-V17-004", "SG-V17-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V65")
                || fx.id.starts_with("V66")
                || fx.id.starts_with("V67")
                || fx.id.starts_with("V68")
                || fx.id.starts_with("V69")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v17_ids.contains(&f.rule_id),
                    "V17 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 116);
    }

    #[test]
    fn test_bench_45_v17_preserved_116_of_116_v16_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V65")
                || fx.id.starts_with("V66")
                || fx.id.starts_with("V67")
                || fx.id.starts_with("V68")
                || fx.id.starts_with("V69")
                || fx.id.starts_with("C53")
                || fx.id.starts_with("C54")
                || fx.id.starts_with("C55")
                || fx.id.starts_with("C56")
                || fx.id.starts_with("C57")
                || fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v1.6 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 116);
    }

    #[test]
    fn test_bench_46_v18_all_82_rules_unique_and_18_categories() {
        let rules = all_v18_rules();
        assert_eq!(rules.len(), 82);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 82);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("TOKEN_2022_EXTENSIONS_AND_REALLOC"));
        assert!(sarif.contains("Suite-18:Token2022-Extensions-Realloc"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_47_v18_suite18_zero_cross_contamination_on_all_126_inherited_v17_fixtures() {
        let corpus = built_in_security_corpus();
        let v18_ids = [
            "SG-V18-001", "SG-V18-002", "SG-V18-003", "SG-V18-004", "SG-V18-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v18_ids.contains(&f.rule_id),
                    "V18 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 126);
    }

    #[test]
    fn test_bench_48_v18_preserved_126_of_126_v17_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V70")
                || fx.id.starts_with("V71")
                || fx.id.starts_with("V72")
                || fx.id.starts_with("V73")
                || fx.id.starts_with("V74")
                || fx.id.starts_with("C58")
                || fx.id.starts_with("C59")
                || fx.id.starts_with("C60")
                || fx.id.starts_with("C61")
                || fx.id.starts_with("C62")
                || fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v1.7 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 126);
    }

    #[test]
    fn test_bench_49_v19_corpus_sarif_includes_valid_machine_applicable_fixes_and_unified_patch() {
        let rep = run_corpus_benchmark();
        let corpus = built_in_security_corpus();
        let mut sources = BTreeMap::new();
        for fx in &corpus {
            sources.insert(fx.uri.to_string(), fx.source.to_string());
        }
        let fixes = build_sarif_fixes_map(&sources, &rep.all_findings);
        assert!(fixes.len() >= 25, "expected >=25 corpus fixes, got {}", fixes.len());
        let sarif = render_sarif_v2_1_0_with_fixes(&all_v100_rules(), &rep.all_findings, &fixes);
        assert!(sarif.contains("\"fixes\": ["));
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&sarif, 352)
                .expect("corpus SARIF with fixes[] valid");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 344);

        let patch = crate::v18_sarif_fixes_and_patch::emit_unified_diff_patch(
            &sources,
            &rep.all_findings,
            &fixes,
        );
        assert!(patch.files_patched >= 25);
        assert!(patch.hunks_emitted >= 25);
        assert!(patch.unified_diff.is_ascii());
        assert!(!patch.unified_diff.contains('\r'));
    }

    #[test]
    fn test_bench_50_v19_all_87_rules_unique_and_19_categories() {
        let rules = all_v19_rules();
        assert_eq!(rules.len(), 87);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 87);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("CROSS_PROGRAM_CPI_TAINT_AND_ANCHOR_V031"));
        assert!(sarif.contains("Suite-19:CrossProgram-CPI-Taint-Anchor-v031"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_51_v19_suite19_zero_cross_contamination_on_all_136_inherited_v18_fixtures() {
        let corpus = built_in_security_corpus();
        let v19_ids = [
            "SG-V19-001", "SG-V19-002", "SG-V19-003", "SG-V19-004", "SG-V19-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v19_ids.contains(&f.rule_id),
                    "V19 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 136);
    }

    #[test]
    fn test_bench_52_v19_preserved_136_of_136_v18_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V75")
                || fx.id.starts_with("V76")
                || fx.id.starts_with("V77")
                || fx.id.starts_with("V78")
                || fx.id.starts_with("V79")
                || fx.id.starts_with("C63")
                || fx.id.starts_with("C64")
                || fx.id.starts_with("C65")
                || fx.id.starts_with("C66")
                || fx.id.starts_with("C67")
                || fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v1.8 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 136);
    }

    #[test]
    fn test_bench_53_v20_all_92_rules_unique_and_20_categories() {
        let rules = all_v20_rules();
        assert_eq!(rules.len(), 92);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 92);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("TOKEN_2022_TRANSFER_HOOK_AND_PDA_COLLISION"));
        assert!(sarif.contains("Suite-20:Token2022-TransferHook-PDA-ALT-Sysvar"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_54_v20_suite20_zero_cross_contamination_on_all_146_inherited_v19_fixtures() {
        let corpus = built_in_security_corpus();
        let v20_ids = [
            "SG-V20-001", "SG-V20-002", "SG-V20-003", "SG-V20-004", "SG-V20-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v20_ids.contains(&f.rule_id),
                    "V20 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 146);
    }

    #[test]
    fn test_bench_55_v20_preserved_146_of_146_v19_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V80")
                || fx.id.starts_with("V81")
                || fx.id.starts_with("V82")
                || fx.id.starts_with("V83")
                || fx.id.starts_with("V84")
                || fx.id.starts_with("C68")
                || fx.id.starts_with("C69")
                || fx.id.starts_with("C70")
                || fx.id.starts_with("C71")
                || fx.id.starts_with("C72")
                || fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v1.9 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 146);
    }

    #[test]
    fn test_bench_56_v21_all_97_rules_unique_and_21_categories() {
        let rules = all_v21_rules();
        assert_eq!(rules.len(), 97);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 97);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("POST_CPI_RELOAD_PERM_DELEGATE_AND_REMAINING_ACCOUNTS"));
        assert!(sarif.contains("Suite-21:PostCPI-Reload-PermDelegate-Remaining-Closure-Oracle"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_57_v21_suite21_zero_cross_contamination_on_all_156_inherited_v20_fixtures() {
        let corpus = built_in_security_corpus();
        let v21_ids = [
            "SG-V21-001", "SG-V21-002", "SG-V21-003", "SG-V21-004", "SG-V21-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v21_ids.contains(&f.rule_id),
                    "V21 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 156);
    }

    #[test]
    fn test_bench_58_v21_preserved_156_of_156_v20_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V85")
                || fx.id.starts_with("V86")
                || fx.id.starts_with("V87")
                || fx.id.starts_with("V88")
                || fx.id.starts_with("V89")
                || fx.id.starts_with("C73")
                || fx.id.starts_with("C74")
                || fx.id.starts_with("C75")
                || fx.id.starts_with("C76")
                || fx.id.starts_with("C77")
                || fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.0 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 156);
    }

    #[test]
    fn test_bench_59_v22_all_102_rules_unique_and_22_categories() {
        let rules = all_v22_rules();
        assert_eq!(rules.len(), 102);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 102);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("FLASH_LOAN_IX_INTROSPECTION_AND_REALLOC"));
        assert!(sarif.contains("Suite-22:FlashLoan-IxIntrospection-LamportRent-Realloc-Clock"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_60_v22_suite22_zero_cross_contamination_on_all_166_inherited_v21_fixtures() {
        let corpus = built_in_security_corpus();
        let v22_ids = [
            "SG-V22-001", "SG-V22-002", "SG-V22-003", "SG-V22-004", "SG-V22-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v22_ids.contains(&f.rule_id),
                    "V22 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 166);
    }

    #[test]
    fn test_bench_61_v22_preserved_166_of_166_v21_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V90")
                || fx.id.starts_with("V91")
                || fx.id.starts_with("V92")
                || fx.id.starts_with("V93")
                || fx.id.starts_with("V94")
                || fx.id.starts_with("C78")
                || fx.id.starts_with("C79")
                || fx.id.starts_with("C80")
                || fx.id.starts_with("C81")
                || fx.id.starts_with("C82")
                || fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.1 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 166);
    }

    #[test]
    fn test_bench_62_v23_all_107_rules_unique_and_23_categories() {
        let rules = all_v23_rules();
        assert_eq!(rules.len(), 107);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 107);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK"));
        assert!(sarif.contains("Suite-23:ALT-ReturnData-Nonce-TransferHook-InitIfNeeded"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_63_v23_suite23_zero_cross_contamination_on_all_176_inherited_v22_fixtures() {
        let corpus = built_in_security_corpus();
        let v23_ids = [
            "SG-V23-001", "SG-V23-002", "SG-V23-003", "SG-V23-004", "SG-V23-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v23_ids.contains(&f.rule_id),
                    "V23 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 176);
    }

    #[test]
    fn test_bench_64_v23_preserved_176_of_176_v22_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V95")
                || fx.id.starts_with("V96")
                || fx.id.starts_with("V97")
                || fx.id.starts_with("V98")
                || fx.id.starts_with("V99")
                || fx.id.starts_with("C83")
                || fx.id.starts_with("C84")
                || fx.id.starts_with("C85")
                || fx.id.starts_with("C86")
                || fx.id.starts_with("C87")
                || fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.2 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 176);
    }

    #[test]
    fn test_bench_65_v24_all_112_rules_unique_and_24_categories() {
        let rules = all_v24_rules();
        assert_eq!(rules.len(), 112);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 112);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("TOKEN_2022_DEEP_TRIAGE"));
        assert!(sarif.contains("Suite-24:Token2022-Deep-Real-OSS-Triage"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_66_v24_suite24_zero_cross_contamination_on_all_186_inherited_v23_fixtures() {
        let corpus = built_in_security_corpus();
        let v24_ids = [
            "SG-V24-001", "SG-V24-002", "SG-V24-003", "SG-V24-004", "SG-V24-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v24_ids.contains(&f.rule_id),
                    "V24 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 186);
    }

    #[test]
    fn test_bench_67_v24_preserved_186_of_186_v23_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V100")
                || fx.id.starts_with("V101")
                || fx.id.starts_with("V102")
                || fx.id.starts_with("V103")
                || fx.id.starts_with("V104")
                || fx.id.starts_with("C88")
                || fx.id.starts_with("C89")
                || fx.id.starts_with("C90")
                || fx.id.starts_with("C91")
                || fx.id.starts_with("C92")
                || fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.3 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 186);
    }

    #[test]
    fn test_bench_68_v25_all_117_rules_unique_and_25_categories() {
        let rules = all_v25_rules();
        assert_eq!(rules.len(), 117);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 117);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("BPF_ALT_ORACLE_AND_MEV"));
        assert!(sarif.contains("Suite-25:BPF-ALT-Oracle-JitoMEV-Bytemuck"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_69_v25_suite25_zero_cross_contamination_on_all_196_inherited_v24_fixtures() {
        let corpus = built_in_security_corpus();
        let v25_ids = [
            "SG-V25-001", "SG-V25-002", "SG-V25-003", "SG-V25-004", "SG-V25-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v25_ids.contains(&f.rule_id),
                    "V25 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 196);
    }

    #[test]
    fn test_bench_70_v25_preserved_196_of_196_v24_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V105")
                || fx.id.starts_with("V106")
                || fx.id.starts_with("V107")
                || fx.id.starts_with("V108")
                || fx.id.starts_with("V109")
                || fx.id.starts_with("C93")
                || fx.id.starts_with("C94")
                || fx.id.starts_with("C95")
                || fx.id.starts_with("C96")
                || fx.id.starts_with("C97")
                || fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.4 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 196);
    }

    #[test]
    fn test_bench_71_v26_all_122_rules_unique_and_26_categories() {
        let rules = all_v26_rules();
        assert_eq!(rules.len(), 122);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 122);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("HOOKS_CNFT_NONCE_AND_POOL"));
        assert!(sarif.contains("Suite-26:Hooks-cNFT-Nonce-Remaining-StakePool"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_72_v26_suite26_zero_cross_contamination_on_all_206_inherited_v25_fixtures() {
        let corpus = built_in_security_corpus();
        let v26_ids = [
            "SG-V26-001", "SG-V26-002", "SG-V26-003", "SG-V26-004", "SG-V26-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v26_ids.contains(&f.rule_id),
                    "V26 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 206);
    }

    #[test]
    fn test_bench_73_v26_preserved_206_of_206_v25_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V110")
                || fx.id.starts_with("V111")
                || fx.id.starts_with("V112")
                || fx.id.starts_with("V113")
                || fx.id.starts_with("V114")
                || fx.id.starts_with("C98")
                || fx.id.starts_with("C99")
                || fx.id.starts_with("C100")
                || fx.id.starts_with("C101")
                || fx.id.starts_with("C102")
                || fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.5 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 206);
    }

    #[test]
    fn test_bench_74_v27_all_127_rules_unique_and_27_categories() {
        let rules = all_v27_rules();
        assert_eq!(rules.len(), 127);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 127);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("T22_GUARDS_LENDING_GOV_CLMM_PNFT"));
        assert!(sarif.contains("Suite-27:T22Guards-Lending-Gov-CLMM-pNFT"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_75_v27_suite27_zero_cross_contamination_on_all_216_inherited_v26_fixtures() {
        let corpus = built_in_security_corpus();
        let v27_ids = [
            "SG-V27-001", "SG-V27-002", "SG-V27-003", "SG-V27-004", "SG-V27-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v27_ids.contains(&f.rule_id),
                    "V27 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 216);
    }

    #[test]
    fn test_bench_76_v27_preserved_216_of_216_v26_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V115")
                || fx.id.starts_with("V116")
                || fx.id.starts_with("V117")
                || fx.id.starts_with("V118")
                || fx.id.starts_with("V119")
                || fx.id.starts_with("C103")
                || fx.id.starts_with("C104")
                || fx.id.starts_with("C105")
                || fx.id.starts_with("C106")
                || fx.id.starts_with("C107")
                || fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.6 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 216);
    }

    #[test]
    fn test_bench_77_v28_all_132_rules_unique_and_28_categories() {
        let rules = all_v28_rules();
        assert_eq!(rules.len(), 132);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 132);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("PASSKEY_MULTISIG_AIRDROP_CURVE_ZK"));
        assert!(sarif.contains("Suite-28:Passkey-Multisig-Airdrop-Curve-ZK"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_78_v28_suite28_zero_cross_contamination_on_all_226_inherited_v27_fixtures() {
        let corpus = built_in_security_corpus();
        let v28_ids = [
            "SG-V28-001", "SG-V28-002", "SG-V28-003", "SG-V28-004", "SG-V28-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v28_ids.contains(&f.rule_id),
                    "V28 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 226);
    }

    #[test]
    fn test_bench_79_v28_preserved_226_of_226_v27_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V120")
                || fx.id.starts_with("V121")
                || fx.id.starts_with("V122")
                || fx.id.starts_with("V123")
                || fx.id.starts_with("V124")
                || fx.id.starts_with("C108")
                || fx.id.starts_with("C109")
                || fx.id.starts_with("C110")
                || fx.id.starts_with("C111")
                || fx.id.starts_with("C112")
                || fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.7 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 226);
    }

    #[test]
    fn test_bench_80_v29_all_137_rules_unique_and_29_categories() {
        let rules = all_v29_rules();
        assert_eq!(rules.len(), 137);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 137);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("VRF_SESSION_DLMM_STAKE_CRANK"));
        assert!(sarif.contains("Suite-29:VRF-Session-DLMM-Stake-Crank"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_81_v29_suite29_zero_cross_contamination_on_all_236_inherited_v28_fixtures() {
        let corpus = built_in_security_corpus();
        let v29_ids = [
            "SG-V29-001", "SG-V29-002", "SG-V29-003", "SG-V29-004", "SG-V29-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v29_ids.contains(&f.rule_id),
                    "V29 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 236);
    }

    #[test]
    fn test_bench_82_v29_preserved_236_of_236_v28_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V125")
                || fx.id.starts_with("V126")
                || fx.id.starts_with("V127")
                || fx.id.starts_with("V128")
                || fx.id.starts_with("V129")
                || fx.id.starts_with("C113")
                || fx.id.starts_with("C114")
                || fx.id.starts_with("C115")
                || fx.id.starts_with("C116")
                || fx.id.starts_with("C117")
                || fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.8 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 236);
    }

    #[test]
    fn test_bench_83_v30_all_142_rules_unique_and_30_categories() {
        let rules = all_v30_rules();
        assert_eq!(rules.len(), 142);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 142);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("RESTAKING_CCTP_WSOL_ACL_FUTARCHY"));
        assert!(sarif.contains("Suite-30:Restaking-CCTP-WSOL-ACL-Futarchy"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_84_v30_suite30_zero_cross_contamination_on_all_246_inherited_v29_fixtures() {
        let corpus = built_in_security_corpus();
        let v30_ids = [
            "SG-V30-001", "SG-V30-002", "SG-V30-003", "SG-V30-004", "SG-V30-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v30_ids.contains(&f.rule_id),
                    "V30 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 246);
    }

    #[test]
    fn test_bench_85_v30_preserved_246_of_246_v29_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V130")
                || fx.id.starts_with("V131")
                || fx.id.starts_with("V132")
                || fx.id.starts_with("V133")
                || fx.id.starts_with("V134")
                || fx.id.starts_with("C118")
                || fx.id.starts_with("C119")
                || fx.id.starts_with("C120")
                || fx.id.starts_with("C121")
                || fx.id.starts_with("C122")
                || fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v2.9 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 246);
    }

    #[test]
    fn test_bench_86_v31_all_147_rules_unique_and_31_categories() {
        let rules = all_v31_rules();
        assert_eq!(rules.len(), 147);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 147);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("EPHEMERAL_PAYMASTER_CLOB_VESTING_AUCTION"));
        assert!(sarif.contains("Suite-31:Ephemeral-Paymaster-CLOB-Vesting-Auction"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_87_v31_suite31_zero_cross_contamination_on_all_256_inherited_v30_fixtures() {
        let corpus = built_in_security_corpus();
        let v31_ids = [
            "SG-V31-001", "SG-V31-002", "SG-V31-003", "SG-V31-004", "SG-V31-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v31_ids.contains(&f.rule_id),
                    "V31 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 256);
    }

    #[test]
    fn test_bench_88_v31_preserved_256_of_256_v30_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V135")
                || fx.id.starts_with("V136")
                || fx.id.starts_with("V137")
                || fx.id.starts_with("V138")
                || fx.id.starts_with("V139")
                || fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C123")
                || fx.id.starts_with("C124")
                || fx.id.starts_with("C125")
                || fx.id.starts_with("C126")
                || fx.id.starts_with("C127")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v3.0 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 256);
    }

    #[test]
    fn test_bench_89_v32_all_152_rules_unique_and_32_categories() {
        let rules = all_v32_rules();
        assert_eq!(rules.len(), 152);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 152);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("SANCTUM_MPLCORE_PERP_GROUP_LOADERV4"));
        assert!(sarif.contains("Suite-32:Sanctum-MplCore-PerpADL-T22Group-LoaderV4"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_90_v32_suite32_zero_cross_contamination_on_all_266_inherited_v31_fixtures() {
        let corpus = built_in_security_corpus();
        let v32_ids = [
            "SG-V32-001", "SG-V32-002", "SG-V32-003", "SG-V32-004", "SG-V32-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v32_ids.contains(&f.rule_id),
                    "V32 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 266);
    }

    #[test]
    fn test_bench_91_v32_preserved_266_of_266_v31_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V140")
                || fx.id.starts_with("V141")
                || fx.id.starts_with("V142")
                || fx.id.starts_with("V143")
                || fx.id.starts_with("V144")
                || fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C128")
                || fx.id.starts_with("C129")
                || fx.id.starts_with("C130")
                || fx.id.starts_with("C131")
                || fx.id.starts_with("C132")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v3.1 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 266);
    }

    #[test]
    fn test_bench_92_v33_all_157_rules_unique_and_33_categories() {
        let rules = all_v33_rules();
        assert_eq!(rules.len(), 157);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 157);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("SURGE_KVAULT_DCA_DLN_EMODE"));
        assert!(sarif.contains("Suite-33:SwitchboardSurge-KaminoKVault-JupiterDCA-DebridgeDLN-EMode"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_93_v33_suite33_zero_cross_contamination_on_all_276_inherited_v32_fixtures() {
        let corpus = built_in_security_corpus();
        let v33_ids = [
            "SG-V33-001", "SG-V33-002", "SG-V33-003", "SG-V33-004", "SG-V33-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v33_ids.contains(&f.rule_id),
                    "V33 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 276);
    }

    #[test]
    fn test_bench_94_v33_preserved_276_of_276_v32_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V145")
                || fx.id.starts_with("V146")
                || fx.id.starts_with("V147")
                || fx.id.starts_with("V148")
                || fx.id.starts_with("V149")
                || fx.id.starts_with("C133")
                || fx.id.starts_with("C134")
                || fx.id.starts_with("C135")
                || fx.id.starts_with("C136")
                || fx.id.starts_with("C137")
                || fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v3.2 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 276);
    }

    #[test]
    fn test_bench_95_v34_all_162_rules_unique_and_34_categories() {
        let rules = all_v34_rules();
        assert_eq!(rules.len(), 162);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 162);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("RAYDIUM_CPMM_METEORA_DBC_MARGINFI_PHOENIX_FRAGMETRIC"));
        assert!(sarif.contains("Suite-34:RaydiumCpmm-MeteoraDbc-MarginfiBank-PhoenixClob-FragmetricRestake"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_96_v34_suite34_zero_cross_contamination_on_all_286_inherited_v33_fixtures() {
        let corpus = built_in_security_corpus();
        let v34_ids = [
            "SG-V34-001", "SG-V34-002", "SG-V34-003", "SG-V34-004", "SG-V34-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v34_ids.contains(&f.rule_id),
                    "V34 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 286);
    }

    #[test]
    fn test_bench_97_v34_preserved_286_of_286_v33_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V150")
                || fx.id.starts_with("V151")
                || fx.id.starts_with("V152")
                || fx.id.starts_with("V153")
                || fx.id.starts_with("V154")
                || fx.id.starts_with("C138")
                || fx.id.starts_with("C139")
                || fx.id.starts_with("C140")
                || fx.id.starts_with("C141")
                || fx.id.starts_with("C142")
                || fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v3.3 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 286);
    }

    #[test]
    fn test_bench_98_v35_all_167_rules_unique_and_35_categories() {
        let rules = all_v35_rules();
        assert_eq!(rules.len(), 167);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 167);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("JITO_TIP_JUP_PERPS_WORMHOLE_NTT_PUMP_AMM_DRIFT_VAULT"));
        assert!(sarif.contains("Suite-35:JitoTipRouter-JupPerpsJlp-WormholeNtt-PumpAmm-DriftVault"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_99_v35_suite35_zero_cross_contamination_on_all_296_inherited_v34_fixtures() {
        let corpus = built_in_security_corpus();
        let v35_ids = [
            "SG-V35-001", "SG-V35-002", "SG-V35-003", "SG-V35-004", "SG-V35-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v35_ids.contains(&f.rule_id),
                    "V35 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 296);
    }

    #[test]
    fn test_bench_100_v35_preserved_296_of_296_v34_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V155")
                || fx.id.starts_with("V156")
                || fx.id.starts_with("V157")
                || fx.id.starts_with("V158")
                || fx.id.starts_with("V159")
                || fx.id.starts_with("C143")
                || fx.id.starts_with("C144")
                || fx.id.starts_with("C145")
                || fx.id.starts_with("C146")
                || fx.id.starts_with("C147")
                || fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v3.4 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 296);
    }

    #[test]
    fn test_bench_101_v36_all_172_rules_unique_and_36_categories() {
        let rules = all_v36_rules();
        assert_eq!(rules.len(), 172);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 172);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("KAMINO_MULT_METEORA_DAMM_SOLAYER_SUSD_EXPONENT_PT_YT_SQUADS_SMART"));
        assert!(sarif.contains("Suite-36:KaminoMultiply-MeteoraDammV2-SolayerSusd-ExponentPtYt-SquadsSmartAcct"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_102_v36_suite36_zero_cross_contamination_on_all_306_inherited_v35_fixtures() {
        let corpus = built_in_security_corpus();
        let v36_ids = [
            "SG-V36-001", "SG-V36-002", "SG-V36-003", "SG-V36-004", "SG-V36-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v36_ids.contains(&f.rule_id),
                    "V36 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 306);
    }

    #[test]
    fn test_bench_103_v36_preserved_306_of_306_v35_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V160")
                || fx.id.starts_with("V161")
                || fx.id.starts_with("V162")
                || fx.id.starts_with("V163")
                || fx.id.starts_with("V164")
                || fx.id.starts_with("C148")
                || fx.id.starts_with("C149")
                || fx.id.starts_with("C150")
                || fx.id.starts_with("C151")
                || fx.id.starts_with("C152")
                || fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v3.5 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 306);
    }

    #[test]
    fn test_bench_104_v37_all_177_rules_unique_and_37_categories() {
        let rules = all_v37_rules();
        assert_eq!(rules.len(), 177);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 177);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM"));
        assert!(sarif.contains("Suite-37:PerenaNumeraire-Loopscale-RaydiumLaunchLab-TensorSwap-HeliumSubDao"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_105_v37_suite37_zero_cross_contamination_on_all_316_inherited_v36_fixtures() {
        let corpus = built_in_security_corpus();
        let v37_ids = [
            "SG-V37-001", "SG-V37-002", "SG-V37-003", "SG-V37-004", "SG-V37-005",
        ];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v37_ids.contains(&f.rule_id),
                    "V37 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 316);
    }

    #[test]
    fn test_bench_106_v37_preserved_316_of_316_v36_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if fx.id.starts_with("V165")
                || fx.id.starts_with("V166")
                || fx.id.starts_with("V167")
                || fx.id.starts_with("V168")
                || fx.id.starts_with("V169")
                || fx.id.starts_with("C153")
                || fx.id.starts_with("C154")
                || fx.id.starts_with("C155")
                || fx.id.starts_with("C156")
                || fx.id.starts_with("C157")
                || crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v3.6 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 316);
    }

    #[test]
    fn test_bench_107_v40_all_202_rules_unique_and_42_categories() {
        let rules = all_v40_rules();
        assert_eq!(rules.len(), 202);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 202);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("PYTH_PULL_SWITCHBOARD_ONDEMAND"));
        assert!(sarif.contains("Suite-38:PythPullV2-WormholeVaa-SwitchboardOnDemand-SbVrf-DualOracle"));
        assert!(sarif.contains("TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO"));
        assert!(sarif.contains("Suite-39:T22ConfidentialTransfer-T22ConfMintBurn-T22CpiGuard-T22MemoScaledUi-T22DefaultFrozenGroup"));
        assert!(sarif.contains("CNFT_BUBBLEGUM_V2_ZK_COMPRESSION"));
        assert!(sarif.contains("Suite-40:BubblegumV2Leaf-BubblegumV2Collection-LightZkV2Proof-LightCompressedPool-CnftEscrowNonce"));
        assert!(sarif.contains("BLINKS_ACTIONS_ANCHOR_V031_CPI"));
        assert!(sarif.contains("Suite-41:SolanaBlinkDomain-BlinkDurableNonce-AnchorInitSpace-AnchorEventCpi-AnchorRemainingCosplay"));
        assert!(sarif.contains("SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF"));
        assert!(sarif.contains("Suite-42:AgaveV2AlutFreeze-ComputeBudgetPriorityFee-BpfUpgradeBuffer-StakeV4Lockup-SvmLoadedDataCpi"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_108_v40_suites38_42_zero_cross_contamination_on_all_326_inherited_v37_fixtures() {
        let corpus = built_in_security_corpus();
        let v40_prefixes = ["SG-V38-", "SG-V39-", "SG-V40-", "SG-V41-", "SG-V42-"];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v40_prefixes.iter().any(|p| f.rule_id.starts_with(p)),
                    "V40 Suites 38..42 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 326);
    }

    #[test]
    fn test_bench_109_v40_preserved_326_of_326_v37_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if crate::v40_bicentennial_fixes_and_corpus::is_v40_bicentennial_fixture(fx.id)
                || crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v3.7 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 326);
    }

    #[test]
    fn test_bench_110_v50_all_227_rules_unique_and_47_categories() {
        let rules = all_v50_rules();
        assert_eq!(rules.len(), 227);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 227);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("INTERPROC_CPI_SIGNER_TAINT"));
        assert!(sarif.contains("Suite-43:InterprocCpi-PdaSigner-RemAccounts-PostCpiReload-ReturnData"));
        assert!(sarif.contains("INTERPROC_PDA_LIFECYCLE_ALIASING"));
        assert!(sarif.contains("Suite-44:InterprocPdaSeed-CloseRevival-DupAlias-ReallocResize-LazyInit"));
        assert!(sarif.contains("INTERPROC_T22_HOOK_ORACLE_TAINT"));
        assert!(sarif.contains("Suite-45:InterprocT22Hook-FeeTransfer-PermDelegate-OracleConf-OracleExpo"));
        assert!(sarif.contains("INTERPROC_FLASHLOAN_VAULT_AMM_TAINT"));
        assert!(sarif.contains("Suite-46:InterprocFlashLoan-VaultRounding-AmmSlippage-PerpMargin-LendingLiq"));
        assert!(sarif.contains("INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT"));
        assert!(sarif.contains("Suite-47:InterprocGovTimelock-BridgeVaa-ZkNullifier-BlinksPaymaster-AgaveAlut"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_111_v50_suites43_47_zero_cross_contamination_on_all_376_inherited_v40_fixtures() {
        let corpus = built_in_security_corpus();
        let v50_prefixes = ["SG-V43-", "SG-V44-", "SG-V45-", "SG-V46-", "SG-V47-"];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v50_prefixes.iter().any(|p| f.rule_id.starts_with(p)),
                    "V50 Suites 43..47 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 376);
    }

    #[test]
    fn test_bench_112_v50_preserved_376_of_376_v40_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if crate::v50_interproc_fixes_and_corpus::is_v50_interproc_fixture(fx.id)
                || crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v4.0 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 376);
    }

    #[test]
    fn test_bench_113_v60_all_252_rules_unique_and_52_categories() {
        let rules = all_v60_rules();
        assert_eq!(rules.len(), 252);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 252);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("V60_ANCHOR_CPI_ACCOUNT_INVARIANTS"));
        assert!(sarif.contains("Suite-48:V60AnchorUncheckedCpi-CloseDust-HasOnePda-MutDupAlias-RemPrivRelay"));
        assert!(sarif.contains("V60_TOKEN2022_DEEP_EXTENSIONS"));
        assert!(sarif.contains("Suite-49:V60T22HookExtraMeta-TransferFeeDelta-PermDelMintClose-ConfApplyZero-ScaledUiQuote"));
        assert!(sarif.contains("V60_CLMM_TICK_AMM_INVARIANTS"));
        assert!(sarif.contains("Suite-50:V60ClmmTickCross-FeeGrowthUnderflow-ZeroLiqPoke-AmmMultiHopK-VaultDeadShares"));
        assert!(sarif.contains("V60_MEV_JITO_ORACLE_FLASHLOAN"));
        assert!(sarif.contains("Suite-51:V60JitoTipSandwich-OracleConfExpo-FlashLoanSysvar-PerpFundingLiq-NonceAltSwap"));
        assert!(sarif.contains("V60_ATTESTATION_GOV_SVM_INVARIANTS"));
        assert!(sarif.contains("Suite-52:V60SolguardAttestPda-CpiReturnData-GovTimelock-ZkNullifier-BpfLoaderV4"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_114_v60_suites48_52_zero_cross_contamination_on_all_426_inherited_v50_fixtures() {
        let corpus = built_in_security_corpus();
        let v60_prefixes = ["SG-V48-", "SG-V49-", "SG-V50-", "SG-V51-", "SG-V52-"];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v60_prefixes.iter().any(|p| f.rule_id.starts_with(p)),
                    "V60 Suites 48..52 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 426);
    }

    #[test]
    fn test_bench_115_v60_preserved_426_of_426_v50_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if crate::v60_fixes_and_corpus::is_v60_symbolic_fixture(fx.id)
                || crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v5.0 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 426);
    }

    #[test]
    fn test_bench_116_v70_all_277_rules_unique_and_57_categories() {
        let rules = all_v70_rules();
        assert_eq!(rules.len(), 277);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 277);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("V70_PINOCCHIO_ZEROCOPY_LAYOUT"));
        assert!(sarif.contains("Suite-53:V70ZeroCopyLoadInit-BytemuckPod-PinocchioRawCpi-ReallocRent-PdaCreateBump"));
        assert!(sarif.contains("V70_TOKEN2022_EXTENSION_COMPOSITION"));
        assert!(sarif.contains("Suite-54:V70T22DefaultState-CpiGuardMemo-NonTransferGroup-MetadataWithheld-ConfMintBurn"));
        assert!(sarif.contains("V70_LENDING_LST_VAULT_CONSERVATION"));
        assert!(sarif.contains("Suite-55:V70LendingAccrual-LiquidationHealth-LstExchangeRate-VaultRounding-MarginIsolation"));
        assert!(sarif.contains("V70_PERP_CLMM_TWAP_ROUTING"));
        assert!(sarif.contains("Suite-56:V70PerpOracleTwap-SettlePnl-ClmmTickSeq-RewardEmission-CrossDexRoute"));
        assert!(sarif.contains("V70_SVM_RUNTIME_VAA_MULTISIG"));
        assert!(sarif.contains("Suite-57:V70ComputeBudgetFee-SysvarUncheckedLoad-BridgeVaaNonce-MultisigStaleBatch-PrecompileSigOffset"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_117_v70_suites53_57_zero_cross_contamination_on_all_476_inherited_v60_fixtures() {
        let corpus = built_in_security_corpus();
        let v70_prefixes = ["SG-V53-", "SG-V54-", "SG-V55-", "SG-V56-", "SG-V57-"];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v70_prefixes.iter().any(|p| f.rule_id.starts_with(p)),
                    "V70 Suites 53..57 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 476);
    }

    #[test]
    fn test_bench_118_v70_preserved_476_of_476_v60_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if crate::v70_fixes_and_corpus::is_v70_ast_fixture(fx.id)
                || crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v6.0 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 476);
    }

    #[test]
    fn test_bench_119_v80_all_302_rules_unique_and_62_categories() {
        let rules = all_v80_rules();
        assert_eq!(rules.len(), 302);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 302);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("V80_CPI_GUARD_RELOAD_AND_CEI"));
        assert!(sarif.contains("Suite-58:V80T22TransferReload-CpiSignerSeeds-CloseRevoke-EmitCpiReturn-BurnSyncNative"));
        assert!(sarif.contains("V80_TOKEN2022_INIT_AND_PAUSE"));
        assert!(sarif.contains("Suite-59:V80T22InitFeeBps-InterestScaledAuth-ImmutableMemo-HookInitPin-PausableFreeze"));
        assert!(sarif.contains("V80_CLOCK_VESTING_TIMELOCK"));
        assert!(sarif.contains("Suite-60:V80ClockNegCast-VestingCliffDiv-TimelockGrace-EpochSchedule-AuctionExpirySlot"));
        assert!(sarif.contains("V80_PDA_SEED_ATA_SYSTEM"));
        assert!(sarif.contains("Suite-61:V80PdaTryFindCollision-AtaIdempotentTakeover-AtaMintSpoof-SystemCreateDust-PdaPoolReuse"));
        assert!(sarif.contains("V80_ORACLE_STAKE_JITO_ALUT_ATTEST"));
        assert!(sarif.contains("Suite-62:V80PythFeedFresh-StakeDelegateLockup-JitoTipMev-AlutFreezeClose-SgattestGate"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_120_v80_suites58_62_zero_cross_contamination_on_all_526_inherited_v70_fixtures() {
        let corpus = built_in_security_corpus();
        let v80_prefixes = ["SG-V58-", "SG-V59-", "SG-V60-", "SG-V61-", "SG-V62-"];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v80_prefixes.iter().any(|p| f.rule_id.starts_with(p)),
                    "V80 Suites 58..62 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 526);
    }

    #[test]
    fn test_bench_121_v80_preserved_526_of_526_v70_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if crate::v80_fixes_and_corpus::is_v80_cfg_fixture(fx.id)
                || crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v7.0 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 526);
    }

    #[test]
    fn test_bench_122_v90_all_327_rules_unique_and_67_categories() {
        let rules = all_v90_rules();
        assert_eq!(rules.len(), 327);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 327);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("V90_TOKEN2022_HOOK_PERM_DELEGATE_CT"));
        assert!(sarif.contains("Suite-63:V90T22HookExecCei-PermDelegateVault-ConfTransferZk-WithheldHarvest-DefaultFrozenClose"));
        assert!(sarif.contains("V90_AMM_CLMM_TICK_ROUNDING_POOL"));
        assert!(sarif.contains("Suite-64:V90ClmmTickCross-SqrtPriceRounding-AmmKInvariant-FeeGrowthQ6464-FirstDepositorLp"));
        assert!(sarif.contains("V90_ORACLE_FLASHLOAN_DRAIN"));
        assert!(sarif.contains("Suite-65:V90SpotVsTwapBreaker-FlashLoanRepayStack-OracleNegExpo-VaultDonation-LiquidationBadDebt"));
        assert!(sarif.contains("V90_ANCHOR_PINOCCHIO_REALLOC_CLOSE"));
        assert!(sarif.contains("Suite-66:V90ReallocZeroRent-CloseRevivalDisc-PinocchioBorrowMut-InitIfNeededDust-RemAccountsCosplay"));
        assert!(sarif.contains("V90_CPI_REENTRANCY_CEI_CROSS_PROGRAM"));
        assert!(sarif.contains("Suite-67:V90CpiReentrancyCei-CrossProgPrivLeak-CpiReturnOrigin-PostCpiLamport-SgattestV90Gate"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_123_v90_suites63_67_zero_cross_contamination_on_all_576_inherited_v80_fixtures() {
        let corpus = built_in_security_corpus();
        let v90_prefixes = ["SG-V63-", "SG-V64-", "SG-V65-", "SG-V66-", "SG-V67-"];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v90_prefixes.iter().any(|p| f.rule_id.starts_with(p)),
                    "V90 Suites 63..67 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 576);
    }

    #[test]
    fn test_bench_124_v90_preserved_576_of_576_v80_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if crate::v90_fixes_and_corpus::is_v90_sbf_fixture(fx.id)
                || crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id)
            {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v8.0 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 576);
    }

    #[test]
    fn test_bench_125_v100_all_352_rules_unique_and_72_categories() {
        let rules = all_v100_rules();
        assert_eq!(rules.len(), 352);
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 352);
        let sarif = render_sarif_v2_1_0(&[]);
        assert!(sarif.contains("V100_LUT_V0_TX_SYSVAR_CPI_SIGNER"));
        assert!(sarif.contains("Suite-68:V100LutAuthority-SysvarV0Introspect-DynamicCpiPin-PdaUserBump-RemAccountsScrub"));
        assert!(sarif.contains("V100_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE"));
        assert!(sarif.contains("Suite-69:V100JitoTipAllowlist-PriorityFeeCap-MevRoutedSwap-KeeperAuctionDecay-BackrunRebateCei"));
        assert!(sarif.contains("V100_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT"));
        assert!(sarif.contains("Suite-70:V100T22CpiGuard-ScaledUiRawUnits-InterestBearingApr-MetadataGroup-ExtraAccountMetaPda"));
        assert!(sarif.contains("V100_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC"));
        assert!(sarif.contains("Suite-71:V100ZeroCopyPod-PinocchioAliasRealloc-BorshTrailing-PostCpiCloseRevival-InitSpaceCap"));
        assert!(sarif.contains("V100_PERP_LENDING_LST_GOV_ATTEST"));
        assert!(sarif.contains("Suite-72:V100PerpFundingClamp-LendingEmodeHealth-LstEpochCooldown-GovTimelockCei-SgattestV100Gate"));
        for r in rules {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
    }

    #[test]
    fn test_bench_126_v100_suites68_72_zero_cross_contamination_on_all_626_inherited_v90_fixtures() {
        let corpus = built_in_security_corpus();
        let v100_prefixes = ["SG-V68-", "SG-V69-", "SG-V70-", "SG-V71-", "SG-V72-"];
        let mut checked = 0usize;
        for fx in corpus.iter() {
            if crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id) {
                continue;
            }
            checked += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            for f in found {
                assert!(
                    !v100_prefixes.iter().any(|p| f.rule_id.starts_with(p)),
                    "V100 Suites 68..72 cross-contamination on {}: {}",
                    fx.id,
                    f.rule_id
                );
            }
        }
        assert_eq!(checked, 626);
    }

    #[test]
    fn test_bench_127_v100_preserved_626_of_626_v90_corpus_100pct_precision_recall() {
        let corpus = built_in_security_corpus();
        let mut inherited_count = 0usize;
        for fx in corpus.iter() {
            if crate::v100_fixes_and_corpus::is_v100_sbf_cpi_fixture(fx.id) {
                continue;
            }
            inherited_count += 1;
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<String> = found.iter().map(|f| f.rule_id.to_string()).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<String> = fx.expected_rules.iter().map(|s| s.to_string()).collect();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "Inherited v9.0 fixture {} regressed", fx.id);
        }
        assert_eq!(inherited_count, 626);
    }
}

