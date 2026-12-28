// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Production Workspace Scanner (`--scan-dir`, `--exclude-tests`, `.solguardignore`,
//! Unified Workspace OASIS SARIF v2.1.0 Merger & 140-Byte SBF Attestation Generator).
//!
//! Zero external crates, zero `unsafe`, deterministic sorted POSIX path traversal.

use crate::interprocedural_cpi_taint_analyzer::analyze_interprocedural_workspace;
use crate::sarif_benchmark::{
    all_v100_rules, analyze_parsed_single_file, json_escape,
};
use crate::solana_ir::{Finding, ParsedSource, Severity};
use crate::v15_idl_token2022_analyzer::analyze_anchor_idl_workspace;
use crate::v15_sarif_lsp_exporter::{render_lsp_diagnostics_json, render_sarif_v2_1_0_with_fixes};
use crate::v17_remaining_accounts_cpi_graph_analyzer::analyze_v17_remaining_accounts_cpi_graph_workspace;
use crate::v18_sarif_fixes_and_patch::{build_sarif_fixes_map, emit_unified_diff_patch};
use crate::v19_cpi_taint_and_anchor_v031_analyzer::analyze_v19_cpi_taint_and_anchor_v031_workspace;
use crate::v20_token2022_transfer_hook_and_pda_collision_analyzer::analyze_v20_token2022_transfer_hook_and_pda_collision_workspace;
use crate::v21_post_cpi_reload_perm_delegate_and_remaining_accounts_analyzer::analyze_v21_post_cpi_perm_delegate_remaining_workspace;
use crate::v22_flashloan_ix_introspection_and_realloc_analyzer::analyze_v22_flashloan_ix_introspection_and_realloc_workspace;
use crate::v23_alt_return_data_nonce_and_transfer_hook_analyzer::analyze_v23_alt_return_data_nonce_and_transfer_hook_workspace;
use crate::v24_token2022_deep_triage_analyzer::analyze_v24_token2022_deep_triage_workspace;
use crate::v25_bpf_alt_oracle_and_mev_analyzer::analyze_v25_bpf_alt_oracle_and_mev_workspace;
use crate::v26_hooks_cnft_nonce_and_pool_analyzer::analyze_v26_hooks_cnft_nonce_and_pool_workspace;
use crate::v27_t22_guards_lending_gov_clmm_pnft_analyzer::analyze_v27_t22_guards_lending_gov_clmm_pnft_workspace;
use crate::v28_passkey_multisig_airdrop_curve_zk_analyzer::analyze_v28_passkey_multisig_airdrop_curve_zk_workspace;
use crate::v29_vrf_session_dlmm_stake_crank_analyzer::analyze_v29_vrf_session_dlmm_stake_crank_workspace;
use crate::v30_restaking_cctp_wsol_acl_futarchy_analyzer::analyze_v30_restaking_cctp_wsol_acl_futarchy_workspace;
use crate::v31_ephemeral_paymaster_clob_vesting_auction_analyzer::analyze_v31_ephemeral_paymaster_clob_vesting_auction_workspace;
use crate::v32_sanctum_mplcore_perp_group_loaderv4_analyzer::analyze_v32_sanctum_mplcore_perp_group_loaderv4_workspace;
use crate::v33_surge_kvault_dca_dln_emode_analyzer::analyze_v33_surge_kvault_dca_dln_emode_workspace;
use crate::v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_analyzer::analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_workspace;
use crate::v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_analyzer::analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_workspace;
use crate::v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_analyzer::analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_workspace;
use crate::v37_perena_loopscale_launchlab_tensorswap_helium_analyzer::analyze_v37_perena_loopscale_launchlab_tensorswap_helium_workspace;
use crate::v38_pyth_pull_switchboard_ondemand_analyzer::analyze_v38_pyth_pull_switchboard_ondemand_workspace;
use crate::v39_token2022_confidential_cpi_guard_memo_analyzer::analyze_v39_token2022_confidential_cpi_guard_memo_workspace;
use crate::v40_cnft_bubblegum_v2_zk_compression_analyzer::analyze_v40_cnft_bubblegum_v2_zk_compression_workspace;
use crate::v41_blinks_actions_anchor_v031_cpi_analyzer::analyze_v41_blinks_actions_anchor_v031_cpi_workspace;
use crate::v42_svm_agave_v2_alut_priority_fee_bpf_analyzer::analyze_v42_svm_agave_v2_alut_priority_fee_bpf_workspace;
use crate::v43_interproc_cpi_signer_taint_analyzer::analyze_v43_with_graph;
use crate::v44_interproc_pda_lifecycle_aliasing_analyzer::analyze_v44_with_graph;
use crate::v45_interproc_t22_hook_oracle_taint_analyzer::analyze_v45_with_graph;
use crate::v46_interproc_flashloan_vault_amm_taint_analyzer::analyze_v46_with_graph;
use crate::v47_interproc_gov_bridge_zk_svm_taint_analyzer::analyze_v47_with_graph;
use crate::v48_anchor_cpi_account_invariants_v60_analyzer::analyze_v48_with_graph;
use crate::v49_token2022_deep_extensions_v60_analyzer::analyze_v49_with_graph;
use crate::v50_clmm_tick_amm_invariants_v60_analyzer::analyze_v50_with_graph;
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v51_mev_jito_oracle_flashloan_v60_analyzer::analyze_v51_with_graph;
use crate::v52_attestation_gov_svm_v60_analyzer::analyze_v52_with_graph;
use crate::v53_pinocchio_zerocopy_layout_v70_analyzer::analyze_v53_with_graph;
use crate::v54_token2022_extension_composition_v70_analyzer::analyze_v54_with_graph;
use crate::v55_lending_lst_vault_conservation_v70_analyzer::analyze_v55_with_graph;
use crate::v56_perp_clmm_twap_routing_v70_analyzer::analyze_v56_with_graph;
use crate::v57_svm_runtime_vaa_multisig_v70_analyzer::analyze_v57_with_graph;
use crate::v58_cpi_guard_reload_and_cei_v80_analyzer::analyze_v58_with_graph;
use crate::v59_token2022_transfer_fee_interest_scaled_v80_analyzer::analyze_v59_with_graph;
use crate::v60_clock_slot_epoch_vesting_timelock_v80_analyzer::analyze_v60_with_graph;
use crate::v61_pda_seed_collision_bump_and_init_v80_analyzer::analyze_v61_with_graph;
use crate::v62_oracle_pyth_v2_jito_alut_and_attest_v80_analyzer::analyze_v62_with_graph;
use crate::v63_token2022_hook_perm_delegate_ct_v90_analyzer::analyze_v63_with_graph;
use crate::v64_amm_clmm_tick_rounding_and_pool_v90_analyzer::analyze_v64_with_graph;
use crate::v65_oracle_manipulation_and_flashloan_drain_v90_analyzer::analyze_v65_with_graph;
use crate::v66_anchor_pinocchio_realloc_and_close_revival_v90_analyzer::analyze_v66_with_graph;
use crate::v67_cpi_reentrancy_cei_and_cross_program_v90_analyzer::analyze_v67_with_graph;
use crate::v68_lut_v0_tx_sysvar_and_cpi_signer_v100_analyzer::analyze_v68_lut_v0_tx_sysvar_cpi_signer_v100;
use crate::v69_jito_mev_bundle_tip_and_priority_fee_v100_analyzer::analyze_v69_jito_mev_bundle_tip_priority_fee_v100;
use crate::v70_token2022_cpi_guard_transfer_hook_ext_v100_analyzer::analyze_v70_token2022_cpi_guard_transfer_hook_ext_v100;
use crate::v71_anchor_pinocchio_zero_copy_close_realloc_v100_analyzer::analyze_v71_anchor_pinocchio_zerocopy_close_realloc_v100;
use crate::v72_perp_lending_lst_governance_and_attest_v100_analyzer::analyze_v72_perp_lending_lst_gov_attest_v100;
use crate::{sha256_bytes, to_hex_lower};
use solguard_attest::{AttestError, SolguardAttestation};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Default directory & file patterns excluded when `--exclude-tests` is enabled.
pub const DEFAULT_TEST_EXCLUDES: &[&str] = &[
    "target/",
    "tests/",
    "test/",
    "test_utils/",
    "benches/",
    "examples/",
    "fuzz/",
    "rust-sdk/",
    "legacy-sdk/",
    "ts-sdk/",
    "*_test.rs",
    "*_tests.rs",
    "*_fixture.rs",
    "test_*.rs",
    "tests.rs",
    "test_utils.rs",
];

#[derive(Clone, Debug, Default)]
pub struct WorkspaceScanConfig {
    pub exclude_tests: bool,
    pub ignore_patterns: Vec<String>,
}

impl WorkspaceScanConfig {
    /// Loads `.solguardignore` from `root` (if present) and optional `extra_ignore_file`.
    pub fn load_for_root(
        root: &Path,
        exclude_tests: bool,
        extra_ignore_file: Option<&Path>,
    ) -> io::Result<Self> {
        let mut patterns = Vec::new();
        if exclude_tests {
            patterns.extend(DEFAULT_TEST_EXCLUDES.iter().map(|s| s.to_string()));
        }
        let default_ignore = root.join(".solguardignore");
        if default_ignore.is_file() {
            let content = fs::read_to_string(&default_ignore)?;
            patterns.extend(parse_ignore_lines(&content));
        }
        if let Some(extra) = extra_ignore_file {
            let content = fs::read_to_string(extra)?;
            patterns.extend(parse_ignore_lines(&content));
        }
        Ok(Self {
            exclude_tests,
            ignore_patterns: patterns,
        })
    }

    pub fn should_ignore(&self, rel_posix: &str) -> bool {
        // Always ignore Cargo build output & hidden VCS metadata directories
        if has_path_segment(rel_posix, ".git") || has_path_segment(rel_posix, "target") {
            return true;
        }
        for pat in &self.ignore_patterns {
            if pattern_matches(pat, rel_posix) {
                return true;
            }
        }
        false
    }
}

pub fn parse_ignore_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        out.push(trimmed.replace('\\', "/"));
    }
    out
}

fn has_path_segment(rel_posix: &str, seg: &str) -> bool {
    rel_posix.split('/').any(|s| s == seg)
}

/// Deterministic zero-dependency `.solguardignore` matcher supporting:
/// - Directory rules ending in `/` (matches any segment or relative prefix)
/// - Wildcard prefix/suffix globs (`*_test.rs`, `test_*.rs`, `foo*bar`)
/// - Exact filename or relative path match
pub fn pattern_matches(pattern: &str, rel_posix: &str) -> bool {
    let p = pattern.trim_start_matches("./");
    if p.is_empty() {
        return false;
    }
    if let Some(dir_name) = p.strip_suffix('/') {
        if dir_name.contains('/') {
            return rel_posix.starts_with(p) || rel_posix == dir_name;
        }
        return has_path_segment(rel_posix, dir_name);
    }
    let file_name = rel_posix.rsplit('/').next().unwrap_or(rel_posix);
    if p.contains('*') {
        if p.contains('/') {
            glob_match(p, rel_posix)
        } else {
            glob_match(p, file_name) || glob_match(p, rel_posix)
        }
    } else if p.contains('/') {
        rel_posix == p || rel_posix.starts_with(&format!("{}/", p))
    } else {
        file_name == p || has_path_segment(rel_posix, p)
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().collect();
    let t: Vec<u8> = text.bytes().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == b'?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Clone, Debug)]
pub struct WorkspaceScanReport {
    pub root_dir: String,
    pub exclude_tests: bool,
    pub files_discovered: usize,
    pub files_excluded: usize,
    pub files_scanned: usize,
    pub files_with_findings: usize,
    pub total_loc: usize,
    pub total_bytes: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub findings: Vec<Finding>,
    pub by_rule: BTreeMap<String, usize>,
    pub sarif_json: String,
    pub sarif_sha256_bytes: [u8; 32],
    pub sarif_sha256_hex: String,
    pub lsp_json: String,
    pub lsp_sha256_hex: String,
    pub interprocedural_functions_indexed: usize,
    pub interprocedural_call_edges: usize,
    pub interprocedural_cross_file_edges: usize,
    pub interprocedural_findings_count: usize,
    pub idl_files_parsed: usize,
    pub idl_instructions_checked: usize,
    pub idl_accounts_checked: usize,
    pub idl_findings_count: usize,
    pub v17_cpi_graph_edges: usize,
    pub v17_cross_file_cpi_edges: usize,
    pub v17_max_transitive_depth: usize,
    pub v17_remaining_accounts_handlers: usize,
    pub v17_findings_count: usize,
    pub v18_findings_count: usize,
    pub v19_tainted_cpi_paths: usize,
    pub v19_cross_file_tainted_paths: usize,
    pub v19_anchor_v031_loaders_checked: usize,
    pub v19_interface_accounts_checked: usize,
    pub v19_findings_count: usize,
    pub v20_transfer_hook_sites_checked: usize,
    pub v20_confidential_sites_checked: usize,
    pub v20_pda_seed_sites_checked: usize,
    pub v20_cross_ix_pda_collisions: usize,
    pub v20_alt_sites_checked: usize,
    pub v20_sysvar_ix_sites_checked: usize,
    pub v20_findings_count: usize,
    pub v21_post_cpi_sites_checked: usize,
    pub v21_t22_mint_accept_sites_checked: usize,
    pub v21_remaining_priv_sites_checked: usize,
    pub v21_closure_revival_sites_checked: usize,
    pub v21_oracle_ratio_sites_checked: usize,
    pub v21_findings_count: usize,
    pub v22_checked_ix_loader_sites: usize,
    pub v22_flash_settlement_sites: usize,
    pub v22_partial_lamport_sub_sites: usize,
    pub v22_dynamic_realloc_vec_sites: usize,
    pub v22_clock_schedule_sites: usize,
    pub v22_findings_count: usize,
    pub v23_return_data_sites: usize,
    pub v23_alt_lookup_sites: usize,
    pub v23_durable_nonce_sites: usize,
    pub v23_transfer_hook_iface_sites: usize,
    pub v23_shared_init_if_needed_sites: usize,
    pub v23_findings_count: usize,
    pub v24_hook_meta_signer_sites: usize,
    pub v24_perm_delegate_gov_sites: usize,
    pub v24_scaled_fee_dust_sites: usize,
    pub v24_mint_authority_revoke_sites: usize,
    pub v24_tlv_desync_sites: usize,
    pub v24_findings_count: usize,
    pub v25_bpf_v3_sites: usize,
    pub v25_alt_index_sites: usize,
    pub v25_oracle_expo_sites: usize,
    pub v25_dex_jito_sites: usize,
    pub v25_bytemuck_realloc_sites: usize,
    pub v25_findings_count: usize,
    pub v26_hook_conf_sites: usize,
    pub v26_cnft_merkle_sites: usize,
    pub v26_nonce_order_sites: usize,
    pub v26_remaining_slice_sites: usize,
    pub v26_stake_pool_dust_sites: usize,
    pub v26_findings_count: usize,
    pub v27_t22_cpi_memo_sites: usize,
    pub v27_lending_liq_bad_debt_sites: usize,
    pub v27_spl_gov_flash_vote_sites: usize,
    pub v27_clmm_tick_array_sites: usize,
    pub v27_pnft_ruleset_sites: usize,
    pub v27_findings_count: usize,
    pub v28_passkey_secp256r1_sites: usize,
    pub v28_squads_multisig_sites: usize,
    pub v28_merkle_airdrop_sites: usize,
    pub v28_bonding_curve_sites: usize,
    pub v28_zk_compression_sites: usize,
    pub v28_findings_count: usize,
    pub v29_vrf_callback_sites: usize,
    pub v29_session_key_sites: usize,
    pub v29_dlmm_bin_array_sites: usize,
    pub v29_native_stake_sites: usize,
    pub v29_keeper_crank_sites: usize,
    pub v29_findings_count: usize,
    pub v30_restaking_ncn_sites: usize,
    pub v30_cctp_hyperlane_sites: usize,
    pub v30_wsol_sync_native_sites: usize,
    pub v30_srfc37_token_acl_sites: usize,
    pub v30_futarchy_market_sites: usize,
    pub v30_findings_count: usize,
    pub v31_ephemeral_rollup_sites: usize,
    pub v31_blinks_paymaster_sites: usize,
    pub v31_clob_orderbook_sites: usize,
    pub v31_vesting_stream_sites: usize,
    pub v31_dutch_auction_sites: usize,
    pub v31_findings_count: usize,
    pub v32_sanctum_lst_sites: usize,
    pub v32_mpl_core_plugin_sites: usize,
    pub v32_perp_insurance_adl_sites: usize,
    pub v32_t22_group_metadata_sites: usize,
    pub v32_loader_v4_upgrade_sites: usize,
    pub v32_findings_count: usize,
    pub v33_switchboard_surge_sites: usize,
    pub v33_kamino_kvault_sites: usize,
    pub v33_jupiter_dca_sites: usize,
    pub v33_debridge_dln_sites: usize,
    pub v33_emode_ltv_sites: usize,
    pub v33_findings_count: usize,
    pub v34_raydium_cpmm_sites: usize,
    pub v34_meteora_dbc_sites: usize,
    pub v34_marginfi_bank_sites: usize,
    pub v34_phoenix_clob_sites: usize,
    pub v34_fragmetric_restake_sites: usize,
    pub v34_findings_count: usize,
    pub v35_jito_tip_router_sites: usize,
    pub v35_jup_perps_sites: usize,
    pub v35_wormhole_ntt_sites: usize,
    pub v35_pump_amm_sites: usize,
    pub v35_drift_vault_sites: usize,
    pub v35_findings_count: usize,
    pub v36_kamino_multiply_sites: usize,
    pub v36_meteora_damm_sites: usize,
    pub v36_solayer_susd_sites: usize,
    pub v36_exponent_pt_yt_sites: usize,
    pub v36_squads_smart_acct_sites: usize,
    pub v36_findings_count: usize,
    pub v37_perena_numeraire_sites: usize,
    pub v37_loopscale_loan_sites: usize,
    pub v37_raydium_launchlab_sites: usize,
    pub v37_tensor_swap_sites: usize,
    pub v37_helium_subdao_sites: usize,
    pub v37_findings_count: usize,
    pub v38_pyth_pull_v2_sites: usize,
    pub v38_pyth_wormhole_vaa_sites: usize,
    pub v38_sb_ondemand_feed_sites: usize,
    pub v38_sb_ondemand_vrf_sites: usize,
    pub v38_dual_oracle_breaker_sites: usize,
    pub v38_findings_count: usize,
    pub v39_t22_conf_transfer_sites: usize,
    pub v39_t22_conf_mint_burn_sites: usize,
    pub v39_t22_cpi_guard_lock_sites: usize,
    pub v39_t22_memo_scaled_ui_sites: usize,
    pub v39_t22_default_frozen_group_sites: usize,
    pub v39_findings_count: usize,
    pub v40_bgum_v2_leaf_sites: usize,
    pub v40_bgum_v2_collection_sites: usize,
    pub v40_light_zk_v2_proof_sites: usize,
    pub v40_light_compressed_pool_sites: usize,
    pub v40_cnft_escrow_nonce_sites: usize,
    pub v40_findings_count: usize,
    pub v41_blink_domain_expiry_sites: usize,
    pub v41_blink_durable_nonce_sites: usize,
    pub v41_anchor_init_space_sites: usize,
    pub v41_anchor_event_cpi_sites: usize,
    pub v41_anchor_rem_cosplay_sites: usize,
    pub v41_findings_count: usize,
    pub v42_agave_alut_freeze_sites: usize,
    pub v42_compute_budget_fee_sites: usize,
    pub v42_bpf_upgrade_buffer_sites: usize,
    pub v42_stake_v4_lockup_sites: usize,
    pub v42_svm_loaded_data_cpi_sites: usize,
    pub v42_findings_count: usize,
    pub v50_graph_functions_indexed: usize,
    pub v50_graph_accounts_structs_indexed: usize,
    pub v50_graph_call_edges_resolved: usize,
    pub v50_graph_cross_file_edges_resolved: usize,
    pub v50_graph_max_call_depth: usize,
    pub v50_graph_cycles_broken: usize,
    pub v50_graph_multi_hop_taint_paths: usize,
    pub v50_graph_cross_file_taint_paths: usize,
    pub v43_cpi_target_taint_sites: usize,
    pub v43_pda_signer_leak_sites: usize,
    pub v43_rem_accounts_relay_sites: usize,
    pub v43_post_cpi_reload_sites: usize,
    pub v43_cpi_return_data_sites: usize,
    pub v43_findings_count: usize,
    pub v44_pda_seed_domain_sites: usize,
    pub v44_close_revival_sites: usize,
    pub v44_duplicate_alias_sites: usize,
    pub v44_realloc_resize_sites: usize,
    pub v44_lazy_init_takeover_sites: usize,
    pub v44_findings_count: usize,
    pub v45_t22_hook_reentrancy_sites: usize,
    pub v45_t22_fee_credit_sites: usize,
    pub v45_t22_perm_del_sites: usize,
    pub v45_oracle_conf_taint_sites: usize,
    pub v45_oracle_expo_scale_sites: usize,
    pub v45_findings_count: usize,
    pub v46_flash_introspect_sites: usize,
    pub v46_vault_rounding_sites: usize,
    pub v46_amm_k_slippage_sites: usize,
    pub v46_perp_margin_sites: usize,
    pub v46_lending_liq_sites: usize,
    pub v46_findings_count: usize,
    pub v47_gov_timelock_sites: usize,
    pub v47_bridge_vaa_sites: usize,
    pub v47_zk_nullifier_sites: usize,
    pub v47_blinks_paymaster_sites: usize,
    pub v47_agave_alut_upgrade_sites: usize,
    pub v47_findings_count: usize,
    pub v60_symbolic_multi_hop_paths: usize,
    pub v60_symbolic_cross_file_paths: usize,
    pub v60_symbolic_provenance_verified_paths: usize,
    pub v60_symbolic_checked_u128_verified_paths: usize,
    pub v48_unchecked_cpi_owner_sites: usize,
    pub v48_close_dust_revival_sites: usize,
    pub v48_has_one_pda_desync_sites: usize,
    pub v48_mut_dup_self_transfer_sites: usize,
    pub v48_rem_priv_relay_sites: usize,
    pub v48_findings_count: usize,
    pub v49_hook_extrameta_sites: usize,
    pub v49_transfer_fee_net_delta_sites: usize,
    pub v49_perm_delegate_onboard_sites: usize,
    pub v49_confidential_apply_sites: usize,
    pub v49_scaled_ui_multiplier_sites: usize,
    pub v49_findings_count: usize,
    pub v50_clmm_tick_cross_sites: usize,
    pub v50_clmm_fee_growth_sites: usize,
    pub v50_clmm_zero_liq_poke_sites: usize,
    pub v50_amm_multihop_k_sites: usize,
    pub v50_vault_dead_shares_sites: usize,
    pub v50_clmm_findings_count: usize,
    pub v51_jito_tip_sandwich_sites: usize,
    pub v51_oracle_conf_expo_sites: usize,
    pub v51_flashloan_sysvar_sites: usize,
    pub v51_perp_funding_liq_sites: usize,
    pub v51_nonce_alt_frontrun_sites: usize,
    pub v51_findings_count: usize,
    pub v52_attest_pda_consume_sites: usize,
    pub v52_cpi_retdata_parse_sites: usize,
    pub v52_gov_timelock_exec_sites: usize,
    pub v52_zk_nullifier_spend_sites: usize,
    pub v52_bpf_v4_upgrade_sites: usize,
    pub v52_findings_count: usize,
    pub v70_ast_multi_hop_paths: usize,
    pub v70_ast_cross_file_paths: usize,
    pub v70_ast_provenance_5bit_verified_paths: usize,
    pub v70_ast_checked_u128_verified_paths: usize,
    pub v70_ast_hazard_blocked_paths: usize,
    pub v53_account_loader_init_sites: usize,
    pub v53_bytemuck_pod_cast_sites: usize,
    pub v53_pinocchio_raw_cpi_sites: usize,
    pub v53_account_realloc_rent_sites: usize,
    pub v53_pda_create_bump_sites: usize,
    pub v53_findings_count: usize,
    pub v54_default_state_frozen_sites: usize,
    pub v54_cpi_guard_memo_sites: usize,
    pub v54_nontransferable_group_sites: usize,
    pub v54_metadata_withheld_fee_sites: usize,
    pub v54_confidential_mint_burn_sites: usize,
    pub v54_findings_count: usize,
    pub v55_lending_stale_accrual_sites: usize,
    pub v55_lending_liquidation_health_sites: usize,
    pub v55_lst_exchange_rate_sites: usize,
    pub v55_vault_withdraw_rounding_sites: usize,
    pub v55_margin_isolation_tier_sites: usize,
    pub v55_findings_count: usize,
    pub v56_perp_oracle_twap_sites: usize,
    pub v56_perp_settle_pnl_sites: usize,
    pub v56_clmm_tick_sequence_sites: usize,
    pub v56_clmm_reward_emission_sites: usize,
    pub v56_cross_dex_route_sites: usize,
    pub v56_findings_count: usize,
    pub v57_compute_budget_fee_sites: usize,
    pub v57_sysvar_unchecked_load_sites: usize,
    pub v57_bridge_vaa_nonce_sites: usize,
    pub v57_multisig_stale_batch_sites: usize,
    pub v57_precompile_sig_offset_sites: usize,
    pub v57_findings_count: usize,
    pub v80_cfg_multi_hop_paths: usize,
    pub v80_cfg_cross_file_paths: usize,
    pub v80_cfg_provenance_6bit_verified_paths: usize,
    pub v80_cfg_checked_u128_verified_paths: usize,
    pub v80_cfg_ast_hazard_blocked_paths: usize,
    pub v80_cfg_order_violation_paths: usize,
    pub v58_transfer_checked_reload_sites: usize,
    pub v58_cpi_signer_seeds_sites: usize,
    pub v58_close_account_revoke_sites: usize,
    pub v58_emit_cpi_return_data_sites: usize,
    pub v58_burn_sync_native_sites: usize,
    pub v58_findings_count: usize,
    pub v59_init_transfer_fee_sites: usize,
    pub v59_init_interest_scaled_sites: usize,
    pub v59_immutable_owner_memo_sites: usize,
    pub v59_transfer_hook_init_sites: usize,
    pub v59_pausable_freeze_sites: usize,
    pub v59_findings_count: usize,
    pub v60_clock_unix_cast_sites: usize,
    pub v60_vesting_cliff_div_sites: usize,
    pub v60_timelock_grace_sites: usize,
    pub v60_epoch_schedule_sites: usize,
    pub v60_auction_expiry_slot_sites: usize,
    pub v60_findings_count: usize,
    pub v61_pda_try_find_sites: usize,
    pub v61_ata_idempotent_create_sites: usize,
    pub v61_ata_address_verify_sites: usize,
    pub v61_system_create_account_sites: usize,
    pub v61_pda_pool_signer_reuse_sites: usize,
    pub v61_findings_count: usize,
    pub v62_oracle_feed_freshness_sites: usize,
    pub v62_native_stake_lockup_sites: usize,
    pub v62_jito_bundle_tip_sites: usize,
    pub v62_alut_freeze_close_sites: usize,
    pub v62_sgattest_pda_gate_sites: usize,
    pub v62_findings_count: usize,
    pub v90_sbf_multi_hop_paths: usize,
    pub v90_sbf_cross_file_paths: usize,
    pub v90_sbf_provenance_7bit_verified_paths: usize,
    pub v90_sbf_checked_u128_verified_paths: usize,
    pub v90_sbf_ast_hazard_blocked_paths: usize,
    pub v90_sbf_cfg_order_violation_paths: usize,
    pub v90_sbf_cei_lifecycle_violation_paths: usize,
    pub v63_transfer_hook_execute_sites: usize,
    pub v63_permanent_delegate_guard_sites: usize,
    pub v63_confidential_transfer_zk_sites: usize,
    pub v63_transfer_fee_withheld_sites: usize,
    pub v63_default_state_close_auth_sites: usize,
    pub v63_findings_count: usize,
    pub v64_clmm_tick_crossing_sites: usize,
    pub v64_clmm_sqrt_price_rounding_sites: usize,
    pub v64_amm_k_invariant_swap_sites: usize,
    pub v64_clmm_fee_growth_collect_sites: usize,
    pub v64_amm_first_depositor_lp_sites: usize,
    pub v64_findings_count: usize,
    pub v65_spot_vs_twap_oracle_sites: usize,
    pub v65_flashloan_repay_stack_sites: usize,
    pub v65_oracle_neg_expo_zero_sites: usize,
    pub v65_vault_donation_shock_sites: usize,
    pub v65_liquidation_bad_debt_sites: usize,
    pub v65_findings_count: usize,
    pub v66_realloc_zero_init_rent_sites: usize,
    pub v66_close_revival_disc_sites: usize,
    pub v66_pinocchio_borrow_mut_sites: usize,
    pub v66_init_if_needed_dust_sites: usize,
    pub v66_remaining_accounts_cosplay_sites: usize,
    pub v66_findings_count: usize,
    pub v67_cpi_reentrancy_cei_sites: usize,
    pub v67_cross_program_priv_leak_sites: usize,
    pub v67_cpi_return_data_origin_sites: usize,
    pub v67_post_cpi_lamport_conserve_sites: usize,
    pub v67_sgattest_v90_pda_gate_sites: usize,
    pub v67_findings_count: usize,
    pub v100_sbf_cpi_multi_hop_paths: usize,
    pub v100_sbf_cpi_cross_file_paths: usize,
    pub v100_sbf_cpi_provenance_8bit_verified_paths: usize,
    pub v100_sbf_cpi_checked_u128_verified_paths: usize,
    pub v100_sbf_cpi_ast_hazard_blocked_paths: usize,
    pub v100_sbf_cpi_cfg_order_violation_paths: usize,
    pub v100_sbf_cpi_cei_lifecycle_violation_paths: usize,
    pub v100_sbf_cpi_authority_pda_violation_paths: usize,
    pub v68_lut_authority_sites: usize,
    pub v68_sysvar_introspection_sites: usize,
    pub v68_dynamic_cpi_dispatch_sites: usize,
    pub v68_pda_user_bump_sites: usize,
    pub v68_remaining_accounts_cpi_sites: usize,
    pub v68_findings_count: usize,
    pub v69_jito_tip_sites: usize,
    pub v69_priority_fee_rebate_sites: usize,
    pub v69_mev_routed_swap_sites: usize,
    pub v69_keeper_auction_decay_sites: usize,
    pub v69_backrun_rebate_sites: usize,
    pub v69_findings_count: usize,
    pub v70_cpi_guard_sites: usize,
    pub v70_scaled_ui_amount_sites: usize,
    pub v70_interest_bearing_sites: usize,
    pub v70_metadata_group_sites: usize,
    pub v70_extra_account_meta_sites: usize,
    pub v70_findings_count: usize,
    pub v71_zero_copy_alignment_sites: usize,
    pub v71_pinocchio_alias_realloc_sites: usize,
    pub v71_borsh_trailing_bytes_sites: usize,
    pub v71_post_cpi_close_revival_sites: usize,
    pub v71_init_space_overflow_sites: usize,
    pub v71_findings_count: usize,
    pub v72_perp_funding_sites: usize,
    pub v72_lending_emode_sites: usize,
    pub v72_lst_stake_pool_sites: usize,
    pub v72_gov_timelock_sites: usize,
    pub v72_sgattest_v100_sites: usize,
    pub v72_findings_count: usize,
    pub sarif_fixes_count: usize,
    pub patch_files_count: usize,
    pub patch_hunks_count: usize,
    pub patch_unified_diff: String,
    pub patch_sha256_hex: String,
}

impl WorkspaceScanReport {
    pub fn build_attestation(
        &self,
        authority: [u8; 32],
        target_program: [u8; 32],
        commit_sha: [u8; 20],
        bump: u8,
        slot: u64,
    ) -> Result<SolguardAttestation, AttestError> {
        let rule_count = all_v100_rules().len().min(u16::MAX as usize) as u16;
        let crit = self.critical_count.min(u16::MAX as usize) as u16;
        let high = self.high_count.min(u16::MAX as usize) as u16;
        SolguardAttestation::new(
            authority,
            target_program,
            commit_sha,
            self.sarif_sha256_bytes,
            rule_count,
            crit,
            high,
            bump,
            slot,
        )
    }
}

fn is_anchor_idl_json_rel(rel_posix: &str) -> bool {
    let lower = rel_posix.to_ascii_lowercase();
    if !lower.ends_with(".json") {
        return false;
    }
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    if fname == "idl.json" || fname.ends_with(".idl.json") {
        return true;
    }
    has_path_segment(&lower, "idl")
}

fn collect_workspace_files(
    root: &Path,
    dir: &Path,
    rs_out: &mut Vec<(String, PathBuf)>,
    idl_out: &mut Vec<(String, PathBuf)>,
) -> io::Result<()> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        // Never follow symlinks outside workspace
        if entry.file_type()?.is_symlink() {
            continue;
        }
        entries.push(entry.path());
    }
    entries.sort();
    for path in entries {
        if path.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == ".git" || name == "node_modules" {
                continue;
            }
            if name == "target" {
                // Only inspect target/idl/*.json if present; skip Cargo build artifacts
                let idl_dir = path.join("idl");
                if idl_dir.is_dir() && !idl_dir.is_symlink() {
                    collect_workspace_files(root, &idl_dir, rs_out, idl_out)?;
                }
                continue;
            }
            collect_workspace_files(root, &path, rs_out, idl_out)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                rs_out.push((rel, path));
            } else if is_anchor_idl_json_rel(&rel) {
                idl_out.push((rel, path));
            }
        }
    }
    Ok(())
}

/// Recursively scans a Solana/Anchor workspace (including Anchor IDL JSON cross-verification)
/// and merges all results into unified OASIS SARIF v2.1.0 + LSP 3.17 JSON reports.
pub fn scan_workspace_dir(
    root: &Path,
    cfg: &WorkspaceScanConfig,
) -> io::Result<WorkspaceScanReport> {
    let mut discovered = Vec::new();
    let mut discovered_idls = Vec::new();
    collect_workspace_files(root, root, &mut discovered, &mut discovered_idls)?;
    discovered.sort_by(|a, b| a.0.cmp(&b.0));
    discovered_idls.sort_by(|a, b| a.0.cmp(&b.0));

    let files_discovered = discovered.len();
    let mut files_excluded = 0usize;
    let mut files_scanned = 0usize;
    let mut total_loc = 0usize;
    let mut total_bytes = 0usize;
    let mut parsed_files: Vec<ParsedSource> = Vec::new();
    let mut sources_by_uri: BTreeMap<String, String> = BTreeMap::new();
    let mut all_findings: Vec<Finding> = Vec::new();

    for (rel_posix, abs_path) in discovered {
        if cfg.should_ignore(&rel_posix) {
            files_excluded += 1;
            continue;
        }
        let src = match fs::read_to_string(&abs_path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        files_scanned += 1;
        total_bytes += src.len();
        total_loc += src.lines().count();
        let parsed = ParsedSource::parse(&rel_posix, &src);
        let file_findings = analyze_parsed_single_file(&parsed);
        all_findings.extend(file_findings);
        sources_by_uri.insert(rel_posix, src);
        parsed_files.push(parsed);
    }

    // Suite 14: Whole-workspace interprocedural call-graph & cross-function CPI/signer/account taint pass
    let interproc = analyze_interprocedural_workspace(&parsed_files);
    let interprocedural_functions_indexed = interproc.functions_indexed;
    let interprocedural_call_edges = interproc.call_edges_resolved;
    let interprocedural_cross_file_edges = interproc.cross_file_edges_resolved;
    let interprocedural_findings_count = interproc.findings.len();
    all_findings.extend(interproc.findings);

    // Suite 15 (SG-V15-001): Whole-workspace Anchor IDL JSON cross-verification
    let mut idl_docs: Vec<(String, String)> = Vec::new();
    for (rel_idl, abs_idl) in discovered_idls {
        // Allow target/idl/*.json even though target/ is otherwise ignored for .rs files
        if !rel_idl.starts_with("target/idl/") && cfg.should_ignore(&rel_idl) {
            continue;
        }
        if let Ok(meta) = fs::metadata(&abs_idl) {
            if meta.len() > 4 * 1024 * 1024 {
                continue;
            }
        }
        if let Ok(raw_idl) = fs::read_to_string(&abs_idl) {
            idl_docs.push((rel_idl, raw_idl));
        }
    }
    let idl_rep = analyze_anchor_idl_workspace(&parsed_files, &idl_docs);
    let idl_files_parsed = idl_rep.idl_files_parsed;
    let idl_instructions_checked = idl_rep.instructions_checked;
    let idl_accounts_checked = idl_rep.accounts_checked;
    let idl_findings_count = idl_rep.findings.len();
    all_findings.extend(idl_rep.findings);

    // Suite 17 (SG-V17-001..005): Whole-workspace remaining_accounts safety, multi-hop CPI privilege graph & T22 Transfer-Hook extra_account_metas
    let v17_rep = analyze_v17_remaining_accounts_cpi_graph_workspace(&parsed_files);
    let v17_cpi_graph_edges = v17_rep.cpi_call_edges;
    let v17_cross_file_cpi_edges = v17_rep.cross_file_cpi_edges;
    let v17_max_transitive_depth = v17_rep.max_transitive_depth;
    let v17_remaining_accounts_handlers = v17_rep.remaining_accounts_handlers;
    let v17_findings_count = v17_rep.findings.len();
    all_findings.extend(v17_rep.findings);

    // Suite 19 (SG-V19-001..005): Whole-workspace interprocedural CPI remaining_accounts taint & Anchor 0.30/0.31 zero-copy/InterfaceAccount safety
    let v19_rep = analyze_v19_cpi_taint_and_anchor_v031_workspace(&parsed_files);
    let v19_tainted_cpi_paths = v19_rep.tainted_cpi_paths;
    let v19_cross_file_tainted_paths = v19_rep.cross_file_tainted_paths;
    let v19_anchor_v031_loaders_checked = v19_rep.anchor_v031_loaders_checked;
    let v19_interface_accounts_checked = v19_rep.interface_accounts_checked;
    let v19_findings_count = v19_rep.findings.len();
    all_findings.extend(v19_rep.findings);

    // Suite 20 (SG-V20-001..005): Whole-workspace Token-2022 Transfer-Hook/Confidential-Transfer, PDA Seed-Prefix Collision, ALT Spoof & Sysvar Instructions Introspection
    let v20_rep = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&parsed_files);
    let v20_transfer_hook_sites_checked = v20_rep.transfer_hook_sites_checked;
    let v20_confidential_sites_checked = v20_rep.confidential_sites_checked;
    let v20_pda_seed_sites_checked = v20_rep.pda_seed_sites_checked;
    let v20_cross_ix_pda_collisions = v20_rep.cross_ix_pda_collisions;
    let v20_alt_sites_checked = v20_rep.alt_sites_checked;
    let v20_sysvar_ix_sites_checked = v20_rep.sysvar_ix_sites_checked;
    let v20_findings_count = v20_rep.findings.len();
    all_findings.extend(v20_rep.findings);

    // Suite 21 (SG-V21-001..005): Whole-workspace Post-CPI Reload, T22 PermDelegate/TransferFee Mint, remaining_accounts Escalation, Closure Revival & Oracle Conf-Ratio/Slot
    let v21_rep = analyze_v21_post_cpi_perm_delegate_remaining_workspace(&parsed_files);
    let v21_post_cpi_sites_checked = v21_rep.post_cpi_sites_checked;
    let v21_t22_mint_accept_sites_checked = v21_rep.t22_mint_accept_sites_checked;
    let v21_remaining_priv_sites_checked = v21_rep.remaining_priv_sites_checked;
    let v21_closure_revival_sites_checked = v21_rep.closure_revival_sites_checked;
    let v21_oracle_ratio_sites_checked = v21_rep.oracle_ratio_sites_checked;
    let v21_findings_count = v21_rep.findings.len();
    all_findings.extend(v21_rep.findings);

    // Suite 22 (SG-V22-001..005): Whole-workspace Checked Sysvar Introspection, Flash-Loan Vault Invariant, Partial Lamport Rent, Unbounded Realloc/Vec DoS & Clock Vesting Math
    let v22_rep = analyze_v22_flashloan_ix_introspection_and_realloc_workspace(&parsed_files);
    let v22_checked_ix_loader_sites = v22_rep.checked_ix_loader_sites;
    let v22_flash_settlement_sites = v22_rep.flash_settlement_sites;
    let v22_partial_lamport_sub_sites = v22_rep.partial_lamport_sub_sites;
    let v22_dynamic_realloc_vec_sites = v22_rep.dynamic_realloc_vec_sites;
    let v22_clock_schedule_sites = v22_rep.clock_schedule_sites;
    let v22_findings_count = v22_rep.findings.len();
    all_findings.extend(v22_rep.findings);

    // Suite 23 (SG-V23-001..005): Whole-workspace CPI Return-Data Program-ID Spoof, Versioned-Tx ALT Mutable-Authority/Deactivation, Durable Nonce Ordering/Authority, T22 spl_transfer_hook_interface Reentrancy/Meta PDA & Shared-PDA init_if_needed Revival/Dust DoS
    let v23_rep = analyze_v23_alt_return_data_nonce_and_transfer_hook_workspace(&parsed_files);
    let v23_return_data_sites = v23_rep.return_data_sites;
    let v23_alt_lookup_sites = v23_rep.alt_lookup_sites;
    let v23_durable_nonce_sites = v23_rep.durable_nonce_sites;
    let v23_transfer_hook_iface_sites = v23_rep.transfer_hook_iface_sites;
    let v23_shared_init_if_needed_sites = v23_rep.shared_init_if_needed_sites;
    let v23_findings_count = v23_rep.findings.len();
    all_findings.extend(v23_rep.findings);

    // Suite 24 (SG-V24-001..005): Whole-workspace Token-2022 Deep Real-OSS Triage (Transfer Hook Signer-Propagation & ExtraAccountMetaList PDA, PermanentDelegate/DefaultAccountState Governance, TransferFee/InterestBearing/ScaledUiAmount Dust Math, Retained Close/Freeze Authority & Confidential Transfer TLV Length/Order Desync)
    let v24_rep = analyze_v24_token2022_deep_triage_workspace(&parsed_files);
    let v24_hook_meta_signer_sites = v24_rep.hook_meta_signer_sites;
    let v24_perm_delegate_gov_sites = v24_rep.perm_delegate_gov_sites;
    let v24_scaled_fee_dust_sites = v24_rep.scaled_fee_dust_sites;
    let v24_mint_authority_revoke_sites = v24_rep.mint_authority_revoke_sites;
    let v24_tlv_desync_sites = v24_rep.tlv_desync_sites;
    let v24_findings_count = v24_rep.findings.len();
    all_findings.extend(v24_rep.findings);

    // Suite 25 (SG-V25-001..005): Whole-workspace BPF Loader v3 ProgramData/CPI Executable, ALT Stale-Index Swap Bypass, Pyth/Switchboard Negative-Exponent/Confidence/Staleness, DEX Zero-Min-Out/Deadline/Jito MEV Tip & Bytemuck Zero-Copy PDA Realloc/Rent Top-Up
    let v25_rep = analyze_v25_bpf_alt_oracle_and_mev_workspace(&parsed_files);
    let v25_bpf_v3_sites = v25_rep.bpf_v3_sites;
    let v25_alt_index_sites = v25_rep.alt_index_sites;
    let v25_oracle_expo_sites = v25_rep.oracle_expo_sites;
    let v25_dex_jito_sites = v25_rep.dex_jito_sites;
    let v25_bytemuck_realloc_sites = v25_rep.bytemuck_realloc_sites;
    let v25_findings_count = v25_rep.findings.len();
    all_findings.extend(v25_rep.findings);

    // Suite 26 (SG-V26-001..005): Whole-workspace Token-2022 Transfer-Hook Confidential CPI Reentrancy/Meta Authority, Bubblegum/cNFT Merkle Root/Depth/Delegate, Durable Nonce Authority Retention/First-Ix Ordering, remaining_accounts Slice Substitution Dedup & Stake-Pool Share-Inflation Dust
    let v26_rep = analyze_v26_hooks_cnft_nonce_and_pool_workspace(&parsed_files);
    let v26_hook_conf_sites = v26_rep.hook_conf_sites;
    let v26_cnft_merkle_sites = v26_rep.cnft_merkle_sites;
    let v26_nonce_order_sites = v26_rep.nonce_order_sites;
    let v26_remaining_slice_sites = v26_rep.remaining_slice_sites;
    let v26_stake_pool_dust_sites = v26_rep.stake_pool_dust_sites;
    let v26_findings_count = v26_rep.findings.len();
    all_findings.extend(v26_rep.findings);

    // Suite 27 (SG-V27-001..005): Whole-workspace Token-2022 CpiGuard/MemoTransfer, Lending Liquidation-Bonus/Bad-Debt Rounding, SPL-Governance Flash-Vote Snapshot/Quorum, CLMM Tick-Array Crossing/Fee-Growth Underflow & Metaplex pNFT/Core RuleSet Royalty Bypass
    let v27_rep = analyze_v27_t22_guards_lending_gov_clmm_pnft_workspace(&parsed_files);
    let v27_t22_cpi_memo_sites = v27_rep.t22_cpi_memo_sites;
    let v27_lending_liq_bad_debt_sites = v27_rep.lending_liq_bad_debt_sites;
    let v27_spl_gov_flash_vote_sites = v27_rep.spl_gov_flash_vote_sites;
    let v27_clmm_tick_array_sites = v27_rep.clmm_tick_array_sites;
    let v27_pnft_ruleset_sites = v27_rep.pnft_ruleset_sites;
    let v27_findings_count = v27_rep.findings.len();
    all_findings.extend(v27_rep.findings);

    // Suite 28 (SG-V28-001..005): Whole-workspace SIMD-0075 Secp256r1 Passkey, Squads v4 Multisig Threshold/Dedup/Stale-Batch, SPL Merkle Distributor Claim Bitmap/Domain, Bonding-Curve Graduation/LP Migration & Light-Protocol ZK-Compression Nullifier/Validity Proof
    let v28_rep = analyze_v28_passkey_multisig_airdrop_curve_zk_workspace(&parsed_files);
    let v28_passkey_secp256r1_sites = v28_rep.passkey_secp256r1_sites;
    let v28_squads_multisig_sites = v28_rep.squads_multisig_sites;
    let v28_merkle_airdrop_sites = v28_rep.merkle_airdrop_sites;
    let v28_bonding_curve_sites = v28_rep.bonding_curve_sites;
    let v28_zk_compression_sites = v28_rep.zk_compression_sites;
    let v28_findings_count = v28_rep.findings.len();
    all_findings.extend(v28_rep.findings);

    // Suite 29 (SG-V29-001..005): Whole-workspace On-Chain VRF Randomness Callback, Ephemeral Session-Key Delegation, Meteora DLMM BinArray Alignment/Dedup, Native StakeAccount Authority/Lockup/Commission & Permissionless Keeper/Crank Bounty
    let v29_rep = analyze_v29_vrf_session_dlmm_stake_crank_workspace(&parsed_files);
    let v29_vrf_callback_sites = v29_rep.vrf_callback_sites;
    let v29_session_key_sites = v29_rep.session_key_sites;
    let v29_dlmm_bin_array_sites = v29_rep.dlmm_bin_array_sites;
    let v29_native_stake_sites = v29_rep.native_stake_sites;
    let v29_keeper_crank_sites = v29_rep.keeper_crank_sites;
    let v29_findings_count = v29_rep.findings.len();
    all_findings.extend(v29_rep.findings);

    // Suite 30 (SG-V30-001..005): Whole-workspace Jito Restaking / NCN Slashing, CCTP / Hyperlane ISM Domain-Replay & Nonce-Bitmap, WSOL SyncNative / Unwrap Lamport-Sweep, RWA sRFC-37 Token-ACL Sanctions & MetaDAO Futarchy TWAP Settlement
    let v30_rep = analyze_v30_restaking_cctp_wsol_acl_futarchy_workspace(&parsed_files);
    let v30_restaking_ncn_sites = v30_rep.restaking_ncn_sites;
    let v30_cctp_hyperlane_sites = v30_rep.cctp_hyperlane_sites;
    let v30_wsol_sync_native_sites = v30_rep.wsol_sync_native_sites;
    let v30_srfc37_token_acl_sites = v30_rep.srfc37_token_acl_sites;
    let v30_futarchy_market_sites = v30_rep.futarchy_market_sites;
    let v30_findings_count = v30_rep.findings.len();
    all_findings.extend(v30_rep.findings);

    // Suite 31 (SG-V31-001..005): Whole-workspace MagicBlock Ephemeral Rollup Delegation, Blinks Gasless Paymaster, CLOB Orderbook STP/Post-Only, Token Vesting Cliff-Cancel/Overdraw & Dutch Auction Floor/Sealed-Bid Reveal
    let v31_rep = analyze_v31_ephemeral_paymaster_clob_vesting_auction_workspace(&parsed_files);
    let v31_ephemeral_rollup_sites = v31_rep.ephemeral_rollup_sites;
    let v31_blinks_paymaster_sites = v31_rep.blinks_paymaster_sites;
    let v31_clob_orderbook_sites = v31_rep.clob_orderbook_sites;
    let v31_vesting_stream_sites = v31_rep.vesting_stream_sites;
    let v31_dutch_auction_sites = v31_rep.dutch_auction_sites;
    let v31_findings_count = v31_rep.findings.len();
    all_findings.extend(v31_rep.findings);

    // Suite 32 (SG-V32-001..005): Whole-workspace Sanctum LST SOL-Value-Calculator, Metaplex Core Plugin/Freeze Delegate, Perp Insurance Drawdown/ADL, Token-2022 Group Member Cap/Metadata Pointer & Loader-v4 Upgrade Timelock/Buffer Close
    let v32_rep = analyze_v32_sanctum_mplcore_perp_group_loaderv4_workspace(&parsed_files);
    let v32_sanctum_lst_sites = v32_rep.sanctum_lst_sites;
    let v32_mpl_core_plugin_sites = v32_rep.mpl_core_plugin_sites;
    let v32_perp_insurance_adl_sites = v32_rep.perp_insurance_adl_sites;
    let v32_t22_group_metadata_sites = v32_rep.t22_group_metadata_sites;
    let v32_loader_v4_upgrade_sites = v32_rep.loader_v4_upgrade_sites;
    let v32_findings_count = v32_rep.findings.len();
    all_findings.extend(v32_rep.findings);

    // Suite 33 (SG-V33-001..005): Whole-workspace SwitchboardSurge TEE Quote/Staleness, Kamino kVault Alloc/Idle Liquidity, Jupiter DCA Keeper Cycle/Slippage, deBridge DLN Order Hash/Replay & Lending E-Mode Category LTV
    let v33_rep = analyze_v33_surge_kvault_dca_dln_emode_workspace(&parsed_files);
    let v33_switchboard_surge_sites = v33_rep.switchboard_surge_sites;
    let v33_kamino_kvault_sites = v33_rep.kamino_kvault_sites;
    let v33_jupiter_dca_sites = v33_rep.jupiter_dca_sites;
    let v33_debridge_dln_sites = v33_rep.debridge_dln_sites;
    let v33_emode_ltv_sites = v33_rep.emode_ltv_sites;
    let v33_findings_count = v33_rep.findings.len();
    all_findings.extend(v33_rep.findings);

    // Suite 34 (SG-V34-001..005): Whole-workspace Raydium CPMM Constant-Product/Observation, Meteora DBC Q64.64 Sqrt-Price/Migration, Marginfi v2 Bank Weights/Health, Phoenix CLOB Seat/Tick-Lot/STP & Fragmetric Restake Receipt/Queue/Slash
    let v34_rep = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_workspace(&parsed_files);
    let v34_raydium_cpmm_sites = v34_rep.raydium_cpmm_sites;
    let v34_meteora_dbc_sites = v34_rep.meteora_dbc_sites;
    let v34_marginfi_bank_sites = v34_rep.marginfi_bank_sites;
    let v34_phoenix_clob_sites = v34_rep.phoenix_clob_sites;
    let v34_fragmetric_restake_sites = v34_rep.fragmetric_restake_sites;
    let v34_findings_count = v34_rep.findings.len();
    all_findings.extend(v34_rep.findings);

    // Suite 35 (SG-V35-001..005): Whole-workspace Jito TipRouter NCN Quorum/Merkle, Jupiter Perps JLP Oracle/AUM/Leverage, Wormhole NTT Transceiver Quorum/Rate-Limit/Replay, PumpAmm Pool Migration Constant-Product/LP-Burn/Fee & Drift Vault/IF Cooldown/Equity/Deficit
    let v35_rep = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_workspace(&parsed_files);
    let v35_jito_tip_router_sites = v35_rep.jito_tip_router_sites;
    let v35_jup_perps_sites = v35_rep.jup_perps_sites;
    let v35_wormhole_ntt_sites = v35_rep.wormhole_ntt_sites;
    let v35_pump_amm_sites = v35_rep.pump_amm_sites;
    let v35_drift_vault_sites = v35_rep.drift_vault_sites;
    let v35_findings_count = v35_rep.findings.len();
    all_findings.extend(v35_rep.findings);

    // Suite 36 (SG-V36-001..005): Whole-workspace Kamino Multiply Flash-Loop LTV/Slippage/Rebalance, Meteora DAMM v2 Dynamic-Fee-Scheduler/Sqrt-Price/Position-Split, Solayer sUSD T-Bill Yield-Rebase/Mint-Redeem/Epoch-Cap, Exponent PT/YT Fixed-Yield Maturity/Strip/Implied-Rate & Squads Smart Account Policy/Spending-Limit/Session-Scope
    let v36_rep = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_workspace(&parsed_files);
    let v36_kamino_multiply_sites = v36_rep.kamino_multiply_sites;
    let v36_meteora_damm_sites = v36_rep.meteora_damm_sites;
    let v36_solayer_susd_sites = v36_rep.solayer_susd_sites;
    let v36_exponent_pt_yt_sites = v36_rep.exponent_pt_yt_sites;
    let v36_squads_smart_acct_sites = v36_rep.squads_smart_acct_sites;
    let v36_findings_count = v36_rep.findings.len();
    all_findings.extend(v36_rep.findings);

    // Suite 37 (SG-V37-001..005): Whole-workspace Perena Numeraire StableSwap Seed-Pool Peg/Virtual-Price/Ramp, Loopscale Fixed-Rate Credit Orderbook Loan/Haircut/Settlement, Raydium LaunchLab Curve Graduation/Vesting/Migration, Tensor Swap NFT AMM Curve-Delta/Royalty/Escrow & Helium SubDAO veHNT/DC-Burn/Epoch Score
    let v37_rep = analyze_v37_perena_loopscale_launchlab_tensorswap_helium_workspace(&parsed_files);
    let v37_perena_numeraire_sites = v37_rep.perena_numeraire_sites;
    let v37_loopscale_loan_sites = v37_rep.loopscale_loan_sites;
    let v37_raydium_launchlab_sites = v37_rep.raydium_launchlab_sites;
    let v37_tensor_swap_sites = v37_rep.tensor_swap_sites;
    let v37_helium_subdao_sites = v37_rep.helium_subdao_sites;
    let v37_findings_count = v37_rep.findings.len();
    all_findings.extend(v37_rep.findings);

    // Suite 38 (SG-V38-001..005): Pyth Pull v2 Receiver, Wormhole Accumulator VAA, Switchboard On-Demand TEE & VRF, Dual-Oracle Circuit Breaker
    let v38_rep = analyze_v38_pyth_pull_switchboard_ondemand_workspace(&parsed_files);
    let v38_pyth_pull_v2_sites = v38_rep.pyth_pull_v2_sites;
    let v38_pyth_wormhole_vaa_sites = v38_rep.pyth_wormhole_vaa_sites;
    let v38_sb_ondemand_feed_sites = v38_rep.sb_ondemand_feed_sites;
    let v38_sb_ondemand_vrf_sites = v38_rep.sb_ondemand_vrf_sites;
    let v38_dual_oracle_breaker_sites = v38_rep.dual_oracle_breaker_sites;
    let v38_findings_count = v38_rep.findings.len();
    all_findings.extend(v38_rep.findings);

    // Suite 39 (SG-V39-001..005): Token-2022 Confidential Transfers v2, Confidential Mint/Burn, CPI Guard Lock, Required Memo + Scaled-UI, Default-Frozen Group
    let v39_rep = analyze_v39_token2022_confidential_cpi_guard_memo_workspace(&parsed_files);
    let v39_t22_conf_transfer_sites = v39_rep.t22_conf_transfer_sites;
    let v39_t22_conf_mint_burn_sites = v39_rep.t22_conf_mint_burn_sites;
    let v39_t22_cpi_guard_lock_sites = v39_rep.t22_cpi_guard_lock_sites;
    let v39_t22_memo_scaled_ui_sites = v39_rep.t22_memo_scaled_ui_sites;
    let v39_t22_default_frozen_group_sites = v39_rep.t22_default_frozen_group_sites;
    let v39_findings_count = v39_rep.findings.len();
    all_findings.extend(v39_rep.findings);

    // Suite 40 (SG-V40-001..005): Compressed NFT Bubblegum v2, Light ZK Compression v2, Compressed-Token Pool & cNFT Escrow Nonce
    let v40_rep = analyze_v40_cnft_bubblegum_v2_zk_compression_workspace(&parsed_files);
    let v40_bgum_v2_leaf_sites = v40_rep.bgum_v2_leaf_sites;
    let v40_bgum_v2_collection_sites = v40_rep.bgum_v2_collection_sites;
    let v40_light_zk_v2_proof_sites = v40_rep.light_zk_v2_proof_sites;
    let v40_light_compressed_pool_sites = v40_rep.light_compressed_pool_sites;
    let v40_cnft_escrow_nonce_sites = v40_rep.cnft_escrow_nonce_sites;
    let v40_findings_count = v40_rep.findings.len();
    all_findings.extend(v40_rep.findings);

    // Suite 41 (SG-V41-001..005): Solana Actions/Blinks Domain & Durable Nonce, Anchor v0.31 InitSpace/Realloc, emit_cpi! Event Authority & remaining_accounts Cosplay
    let v41_rep = analyze_v41_blinks_actions_anchor_v031_cpi_workspace(&parsed_files);
    let v41_blink_domain_expiry_sites = v41_rep.blink_domain_expiry_sites;
    let v41_blink_durable_nonce_sites = v41_rep.blink_durable_nonce_sites;
    let v41_anchor_init_space_sites = v41_rep.anchor_init_space_sites;
    let v41_anchor_event_cpi_sites = v41_rep.anchor_event_cpi_sites;
    let v41_anchor_rem_cosplay_sites = v41_rep.anchor_rem_cosplay_sites;
    let v41_findings_count = v41_rep.findings.len();
    all_findings.extend(v41_rep.findings);

    // Suite 42 (SG-V42-001..005): SVM Agave v2 ALUT Freeze, ComputeBudget Priority-Fee, BPF Upgradeable Buffer, StakeProgram v4 Lockup & Loaded-Account Data Size/CPI Depth
    let v42_rep = analyze_v42_svm_agave_v2_alut_priority_fee_bpf_workspace(&parsed_files);
    let v42_agave_alut_freeze_sites = v42_rep.agave_alut_freeze_sites;
    let v42_compute_budget_fee_sites = v42_rep.compute_budget_fee_sites;
    let v42_bpf_upgrade_buffer_sites = v42_rep.bpf_upgrade_buffer_sites;
    let v42_stake_v4_lockup_sites = v42_rep.stake_v4_lockup_sites;
    let v42_svm_loaded_data_cpi_sites = v42_rep.svm_loaded_data_cpi_sites;
    let v42_findings_count = v42_rep.findings.len();
    all_findings.extend(v42_rep.findings);

    // v5.0.0 Whole-Workspace Interprocedural Call-Graph & Transitive Guard Propagation Engine (Suites 43..47)
    let v50_graph = InterprocCallGraph::build(&parsed_files);
    let v50_graph_functions_indexed = v50_graph.metrics.functions_indexed;
    let v50_graph_accounts_structs_indexed = v50_graph.metrics.accounts_structs_indexed;
    let v50_graph_call_edges_resolved = v50_graph.metrics.call_edges_resolved;
    let v50_graph_cross_file_edges_resolved = v50_graph.metrics.cross_file_edges_resolved;
    let v50_graph_max_call_depth = v50_graph.metrics.max_call_depth;
    let v50_graph_cycles_broken = v50_graph.metrics.cycles_broken;

    let v43_rep = analyze_v43_with_graph(&parsed_files, &v50_graph);
    let v43_cpi_target_taint_sites = v43_rep.cpi_target_taint_sites;
    let v43_pda_signer_leak_sites = v43_rep.pda_signer_leak_sites;
    let v43_rem_accounts_relay_sites = v43_rep.rem_accounts_relay_sites;
    let v43_post_cpi_reload_sites = v43_rep.post_cpi_reload_sites;
    let v43_cpi_return_data_sites = v43_rep.cpi_return_data_sites;
    let v43_findings_count = v43_rep.findings.len();
    let v43_multi_hop = v43_rep.multi_hop_paths;
    let v43_cross_file = v43_rep.cross_file_paths;
    all_findings.extend(v43_rep.findings);

    let v44_rep = analyze_v44_with_graph(&parsed_files, &v50_graph);
    let v44_pda_seed_domain_sites = v44_rep.pda_seed_domain_sites;
    let v44_close_revival_sites = v44_rep.close_revival_sites;
    let v44_duplicate_alias_sites = v44_rep.duplicate_alias_sites;
    let v44_realloc_resize_sites = v44_rep.realloc_resize_sites;
    let v44_lazy_init_takeover_sites = v44_rep.lazy_init_takeover_sites;
    let v44_findings_count = v44_rep.findings.len();
    let v44_multi_hop = v44_rep.multi_hop_paths;
    let v44_cross_file = v44_rep.cross_file_paths;
    all_findings.extend(v44_rep.findings);

    let v45_rep = analyze_v45_with_graph(&parsed_files, &v50_graph);
    let v45_t22_hook_reentrancy_sites = v45_rep.t22_hook_reentrancy_sites;
    let v45_t22_fee_credit_sites = v45_rep.t22_fee_credit_sites;
    let v45_t22_perm_del_sites = v45_rep.t22_perm_del_sites;
    let v45_oracle_conf_taint_sites = v45_rep.oracle_conf_taint_sites;
    let v45_oracle_expo_scale_sites = v45_rep.oracle_expo_scale_sites;
    let v45_findings_count = v45_rep.findings.len();
    let v45_multi_hop = v45_rep.multi_hop_paths;
    let v45_cross_file = v45_rep.cross_file_paths;
    all_findings.extend(v45_rep.findings);

    let v46_rep = analyze_v46_with_graph(&parsed_files, &v50_graph);
    let v46_flash_introspect_sites = v46_rep.flash_introspect_sites;
    let v46_vault_rounding_sites = v46_rep.vault_rounding_sites;
    let v46_amm_k_slippage_sites = v46_rep.amm_k_slippage_sites;
    let v46_perp_margin_sites = v46_rep.perp_margin_sites;
    let v46_lending_liq_sites = v46_rep.lending_liq_sites;
    let v46_findings_count = v46_rep.findings.len();
    let v46_multi_hop = v46_rep.multi_hop_paths;
    let v46_cross_file = v46_rep.cross_file_paths;
    all_findings.extend(v46_rep.findings);

    let v47_rep = analyze_v47_with_graph(&parsed_files, &v50_graph);
    let v47_gov_timelock_sites = v47_rep.gov_timelock_sites;
    let v47_bridge_vaa_sites = v47_rep.bridge_vaa_sites;
    let v47_zk_nullifier_sites = v47_rep.zk_nullifier_sites;
    let v47_blinks_paymaster_sites = v47_rep.blinks_paymaster_sites;
    let v47_agave_alut_upgrade_sites = v47_rep.agave_alut_upgrade_sites;
    let v47_findings_count = v47_rep.findings.len();
    let v47_multi_hop = v47_rep.multi_hop_paths;
    let v47_cross_file = v47_rep.cross_file_paths;
    all_findings.extend(v47_rep.findings);

    let v50_graph_multi_hop_taint_paths =
        v43_multi_hop + v44_multi_hop + v45_multi_hop + v46_multi_hop + v47_multi_hop;
    let v50_graph_cross_file_taint_paths =
        v43_cross_file + v44_cross_file + v45_cross_file + v46_cross_file + v47_cross_file;

    // v6.0.0 Whole-Workspace Symbolic-Invariant & Guard-Provenance Engine (Suites 48..52)
    let v48_rep = analyze_v48_with_graph(&parsed_files, &v50_graph);
    let v48_unchecked_cpi_owner_sites = v48_rep.unchecked_cpi_owner_sites;
    let v48_close_dust_revival_sites = v48_rep.close_dust_revival_sites;
    let v48_has_one_pda_desync_sites = v48_rep.has_one_pda_desync_sites;
    let v48_mut_dup_self_transfer_sites = v48_rep.mut_dup_self_transfer_sites;
    let v48_rem_priv_relay_sites = v48_rep.rem_priv_relay_sites;
    let v48_findings_count = v48_rep.findings.len();
    let v48_mh = v48_rep.multi_hop_paths;
    let v48_cf = v48_rep.cross_file_paths;
    let v48_pv = v48_rep.provenance_verified_paths;
    let v48_u128 = v48_rep.checked_u128_verified_paths;
    all_findings.extend(v48_rep.findings);

    let v49_rep = analyze_v49_with_graph(&parsed_files, &v50_graph);
    let v49_hook_extrameta_sites = v49_rep.hook_extrameta_sites;
    let v49_transfer_fee_net_delta_sites = v49_rep.transfer_fee_net_delta_sites;
    let v49_perm_delegate_onboard_sites = v49_rep.perm_delegate_onboard_sites;
    let v49_confidential_apply_sites = v49_rep.confidential_apply_sites;
    let v49_scaled_ui_multiplier_sites = v49_rep.scaled_ui_multiplier_sites;
    let v49_findings_count = v49_rep.findings.len();
    let v49_mh = v49_rep.multi_hop_paths;
    let v49_cf = v49_rep.cross_file_paths;
    let v49_pv = v49_rep.provenance_verified_paths;
    let v49_u128 = v49_rep.checked_u128_verified_paths;
    all_findings.extend(v49_rep.findings);

    let v50_clmm_rep = analyze_v50_with_graph(&parsed_files, &v50_graph);
    let v50_clmm_tick_cross_sites = v50_clmm_rep.clmm_tick_cross_sites;
    let v50_clmm_fee_growth_sites = v50_clmm_rep.clmm_fee_growth_sites;
    let v50_clmm_zero_liq_poke_sites = v50_clmm_rep.clmm_zero_liq_poke_sites;
    let v50_amm_multihop_k_sites = v50_clmm_rep.amm_multihop_k_sites;
    let v50_vault_dead_shares_sites = v50_clmm_rep.vault_dead_shares_sites;
    let v50_clmm_findings_count = v50_clmm_rep.findings.len();
    let v50_mh = v50_clmm_rep.multi_hop_paths;
    let v50_cf = v50_clmm_rep.cross_file_paths;
    let v50_pv = v50_clmm_rep.provenance_verified_paths;
    let v50_u128 = v50_clmm_rep.checked_u128_verified_paths;
    all_findings.extend(v50_clmm_rep.findings);

    let v51_rep = analyze_v51_with_graph(&parsed_files, &v50_graph);
    let v51_jito_tip_sandwich_sites = v51_rep.jito_tip_sandwich_sites;
    let v51_oracle_conf_expo_sites = v51_rep.oracle_conf_expo_sites;
    let v51_flashloan_sysvar_sites = v51_rep.flashloan_sysvar_sites;
    let v51_perp_funding_liq_sites = v51_rep.perp_funding_liq_sites;
    let v51_nonce_alt_frontrun_sites = v51_rep.nonce_alt_frontrun_sites;
    let v51_findings_count = v51_rep.findings.len();
    let v51_mh = v51_rep.multi_hop_paths;
    let v51_cf = v51_rep.cross_file_paths;
    let v51_pv = v51_rep.provenance_verified_paths;
    let v51_u128 = v51_rep.checked_u128_verified_paths;
    all_findings.extend(v51_rep.findings);

    let v52_rep = analyze_v52_with_graph(&parsed_files, &v50_graph);
    let v52_attest_pda_consume_sites = v52_rep.attest_pda_consume_sites;
    let v52_cpi_retdata_parse_sites = v52_rep.cpi_retdata_parse_sites;
    let v52_gov_timelock_exec_sites = v52_rep.gov_timelock_exec_sites;
    let v52_zk_nullifier_spend_sites = v52_rep.zk_nullifier_spend_sites;
    let v52_bpf_v4_upgrade_sites = v52_rep.bpf_v4_upgrade_sites;
    let v52_findings_count = v52_rep.findings.len();
    let v52_mh = v52_rep.multi_hop_paths;
    let v52_cf = v52_rep.cross_file_paths;
    let v52_pv = v52_rep.provenance_verified_paths;
    let v52_u128 = v52_rep.checked_u128_verified_paths;
    all_findings.extend(v52_rep.findings);

    let v60_symbolic_multi_hop_paths = v48_mh + v49_mh + v50_mh + v51_mh + v52_mh;
    let v60_symbolic_cross_file_paths = v48_cf + v49_cf + v50_cf + v51_cf + v52_cf;
    let v60_symbolic_provenance_verified_paths = v48_pv + v49_pv + v50_pv + v51_pv + v52_pv;
    let v60_symbolic_checked_u128_verified_paths =
        v48_u128 + v49_u128 + v50_u128 + v51_u128 + v52_u128;

    // v7.0.0 Whole-Workspace Structural AST-Hazard & 5-Bit Provenance Engine (Suites 53..57)
    let v53_rep = analyze_v53_with_graph(&parsed_files, &v50_graph);
    let v53_account_loader_init_sites = v53_rep.account_loader_init_sites;
    let v53_bytemuck_pod_cast_sites = v53_rep.bytemuck_pod_cast_sites;
    let v53_pinocchio_raw_cpi_sites = v53_rep.pinocchio_raw_cpi_sites;
    let v53_account_realloc_rent_sites = v53_rep.account_realloc_rent_sites;
    let v53_pda_create_bump_sites = v53_rep.pda_create_bump_sites;
    let v53_findings_count = v53_rep.findings.len();
    let v53_mh = v53_rep.multi_hop_paths;
    let v53_cf = v53_rep.cross_file_paths;
    let v53_pv = v53_rep.provenance_5bit_verified_paths;
    let v53_u128 = v53_rep.checked_u128_verified_paths;
    let v53_hz = v53_rep.ast_hazard_blocked_paths;
    all_findings.extend(v53_rep.findings);

    let v54_rep = analyze_v54_with_graph(&parsed_files, &v50_graph);
    let v54_default_state_frozen_sites = v54_rep.default_state_frozen_sites;
    let v54_cpi_guard_memo_sites = v54_rep.cpi_guard_memo_sites;
    let v54_nontransferable_group_sites = v54_rep.nontransferable_group_sites;
    let v54_metadata_withheld_fee_sites = v54_rep.metadata_withheld_fee_sites;
    let v54_confidential_mint_burn_sites = v54_rep.confidential_mint_burn_sites;
    let v54_findings_count = v54_rep.findings.len();
    let v54_mh = v54_rep.multi_hop_paths;
    let v54_cf = v54_rep.cross_file_paths;
    let v54_pv = v54_rep.provenance_5bit_verified_paths;
    let v54_u128 = v54_rep.checked_u128_verified_paths;
    let v54_hz = v54_rep.ast_hazard_blocked_paths;
    all_findings.extend(v54_rep.findings);

    let v55_rep = analyze_v55_with_graph(&parsed_files, &v50_graph);
    let v55_lending_stale_accrual_sites = v55_rep.lending_stale_accrual_sites;
    let v55_lending_liquidation_health_sites = v55_rep.lending_liquidation_health_sites;
    let v55_lst_exchange_rate_sites = v55_rep.lst_exchange_rate_sites;
    let v55_vault_withdraw_rounding_sites = v55_rep.vault_withdraw_rounding_sites;
    let v55_margin_isolation_tier_sites = v55_rep.margin_isolation_tier_sites;
    let v55_findings_count = v55_rep.findings.len();
    let v55_mh = v55_rep.multi_hop_paths;
    let v55_cf = v55_rep.cross_file_paths;
    let v55_pv = v55_rep.provenance_5bit_verified_paths;
    let v55_u128 = v55_rep.checked_u128_verified_paths;
    let v55_hz = v55_rep.ast_hazard_blocked_paths;
    all_findings.extend(v55_rep.findings);

    let v56_rep = analyze_v56_with_graph(&parsed_files, &v50_graph);
    let v56_perp_oracle_twap_sites = v56_rep.perp_oracle_twap_sites;
    let v56_perp_settle_pnl_sites = v56_rep.perp_settle_pnl_sites;
    let v56_clmm_tick_sequence_sites = v56_rep.clmm_tick_sequence_sites;
    let v56_clmm_reward_emission_sites = v56_rep.clmm_reward_emission_sites;
    let v56_cross_dex_route_sites = v56_rep.cross_dex_route_sites;
    let v56_findings_count = v56_rep.findings.len();
    let v56_mh = v56_rep.multi_hop_paths;
    let v56_cf = v56_rep.cross_file_paths;
    let v56_pv = v56_rep.provenance_5bit_verified_paths;
    let v56_u128 = v56_rep.checked_u128_verified_paths;
    let v56_hz = v56_rep.ast_hazard_blocked_paths;
    all_findings.extend(v56_rep.findings);

    let v57_rep = analyze_v57_with_graph(&parsed_files, &v50_graph);
    let v57_compute_budget_fee_sites = v57_rep.compute_budget_fee_sites;
    let v57_sysvar_unchecked_load_sites = v57_rep.sysvar_unchecked_load_sites;
    let v57_bridge_vaa_nonce_sites = v57_rep.bridge_vaa_nonce_sites;
    let v57_multisig_stale_batch_sites = v57_rep.multisig_stale_batch_sites;
    let v57_precompile_sig_offset_sites = v57_rep.precompile_sig_offset_sites;
    let v57_findings_count = v57_rep.findings.len();
    let v57_mh = v57_rep.multi_hop_paths;
    let v57_cf = v57_rep.cross_file_paths;
    let v57_pv = v57_rep.provenance_5bit_verified_paths;
    let v57_u128 = v57_rep.checked_u128_verified_paths;
    let v57_hz = v57_rep.ast_hazard_blocked_paths;
    all_findings.extend(v57_rep.findings);

    let v70_ast_multi_hop_paths = v53_mh + v54_mh + v55_mh + v56_mh + v57_mh;
    let v70_ast_cross_file_paths = v53_cf + v54_cf + v55_cf + v56_cf + v57_cf;
    let v70_ast_provenance_5bit_verified_paths = v53_pv + v54_pv + v55_pv + v56_pv + v57_pv;
    let v70_ast_checked_u128_verified_paths =
        v53_u128 + v54_u128 + v55_u128 + v56_u128 + v57_u128;
    let v70_ast_hazard_blocked_paths = v53_hz + v54_hz + v55_hz + v56_hz + v57_hz;

    let v58_rep = analyze_v58_with_graph(&parsed_files, &v50_graph);
    let v58_transfer_checked_reload_sites = v58_rep.transfer_checked_reload_sites;
    let v58_cpi_signer_seeds_sites = v58_rep.cpi_signer_seeds_sites;
    let v58_close_account_revoke_sites = v58_rep.close_account_revoke_sites;
    let v58_emit_cpi_return_data_sites = v58_rep.emit_cpi_return_data_sites;
    let v58_burn_sync_native_sites = v58_rep.burn_sync_native_sites;
    let v58_findings_count = v58_rep.findings.len();
    let (v58_mh, v58_cf, v58_pv, v58_u128, v58_hz, v58_ord) = (
        v58_rep.multi_hop_paths,
        v58_rep.cross_file_paths,
        v58_rep.provenance_6bit_verified_paths,
        v58_rep.checked_u128_verified_paths,
        v58_rep.ast_hazard_blocked_paths,
        v58_rep.cfg_order_violation_paths,
    );
    all_findings.extend(v58_rep.findings);

    let v59_rep = analyze_v59_with_graph(&parsed_files, &v50_graph);
    let v59_init_transfer_fee_sites = v59_rep.init_transfer_fee_sites;
    let v59_init_interest_scaled_sites = v59_rep.init_interest_scaled_sites;
    let v59_immutable_owner_memo_sites = v59_rep.immutable_owner_memo_sites;
    let v59_transfer_hook_init_sites = v59_rep.transfer_hook_init_sites;
    let v59_pausable_freeze_sites = v59_rep.pausable_freeze_sites;
    let v59_findings_count = v59_rep.findings.len();
    let (v59_mh, v59_cf, v59_pv, v59_u128, v59_hz, v59_ord) = (
        v59_rep.multi_hop_paths,
        v59_rep.cross_file_paths,
        v59_rep.provenance_6bit_verified_paths,
        v59_rep.checked_u128_verified_paths,
        v59_rep.ast_hazard_blocked_paths,
        v59_rep.cfg_order_violation_paths,
    );
    all_findings.extend(v59_rep.findings);

    let v60_rep = analyze_v60_with_graph(&parsed_files, &v50_graph);
    let v60_clock_unix_cast_sites = v60_rep.clock_unix_cast_sites;
    let v60_vesting_cliff_div_sites = v60_rep.vesting_cliff_div_sites;
    let v60_timelock_grace_sites = v60_rep.timelock_grace_sites;
    let v60_epoch_schedule_sites = v60_rep.epoch_schedule_sites;
    let v60_auction_expiry_slot_sites = v60_rep.auction_expiry_slot_sites;
    let v60_findings_count = v60_rep.findings.len();
    let (v60_mh, v60_cf, v60_pv, v60_u128, v60_hz, v60_ord) = (
        v60_rep.multi_hop_paths,
        v60_rep.cross_file_paths,
        v60_rep.provenance_6bit_verified_paths,
        v60_rep.checked_u128_verified_paths,
        v60_rep.ast_hazard_blocked_paths,
        v60_rep.cfg_order_violation_paths,
    );
    all_findings.extend(v60_rep.findings);

    let v61_rep = analyze_v61_with_graph(&parsed_files, &v50_graph);
    let v61_pda_try_find_sites = v61_rep.pda_try_find_sites;
    let v61_ata_idempotent_create_sites = v61_rep.ata_idempotent_create_sites;
    let v61_ata_address_verify_sites = v61_rep.ata_address_verify_sites;
    let v61_system_create_account_sites = v61_rep.system_create_account_sites;
    let v61_pda_pool_signer_reuse_sites = v61_rep.pda_pool_signer_reuse_sites;
    let v61_findings_count = v61_rep.findings.len();
    let (v61_mh, v61_cf, v61_pv, v61_u128, v61_hz, v61_ord) = (
        v61_rep.multi_hop_paths,
        v61_rep.cross_file_paths,
        v61_rep.provenance_6bit_verified_paths,
        v61_rep.checked_u128_verified_paths,
        v61_rep.ast_hazard_blocked_paths,
        v61_rep.cfg_order_violation_paths,
    );
    all_findings.extend(v61_rep.findings);

    let v62_rep = analyze_v62_with_graph(&parsed_files, &v50_graph);
    let v62_oracle_feed_freshness_sites = v62_rep.oracle_feed_freshness_sites;
    let v62_native_stake_lockup_sites = v62_rep.native_stake_lockup_sites;
    let v62_jito_bundle_tip_sites = v62_rep.jito_bundle_tip_sites;
    let v62_alut_freeze_close_sites = v62_rep.alut_freeze_close_sites;
    let v62_sgattest_pda_gate_sites = v62_rep.sgattest_pda_gate_sites;
    let v62_findings_count = v62_rep.findings.len();
    let (v62_mh, v62_cf, v62_pv, v62_u128, v62_hz, v62_ord) = (
        v62_rep.multi_hop_paths,
        v62_rep.cross_file_paths,
        v62_rep.provenance_6bit_verified_paths,
        v62_rep.checked_u128_verified_paths,
        v62_rep.ast_hazard_blocked_paths,
        v62_rep.cfg_order_violation_paths,
    );
    all_findings.extend(v62_rep.findings);

    let v80_cfg_multi_hop_paths = v58_mh + v59_mh + v60_mh + v61_mh + v62_mh;
    let v80_cfg_cross_file_paths = v58_cf + v59_cf + v60_cf + v61_cf + v62_cf;
    let v80_cfg_provenance_6bit_verified_paths = v58_pv + v59_pv + v60_pv + v61_pv + v62_pv;
    let v80_cfg_checked_u128_verified_paths =
        v58_u128 + v59_u128 + v60_u128 + v61_u128 + v62_u128;
    let v80_cfg_ast_hazard_blocked_paths = v58_hz + v59_hz + v60_hz + v61_hz + v62_hz;
    let v80_cfg_order_violation_paths = v58_ord + v59_ord + v60_ord + v61_ord + v62_ord;

    let v63_rep = analyze_v63_with_graph(&parsed_files, &v50_graph);
    let v63_transfer_hook_execute_sites = v63_rep.transfer_hook_execute_sites;
    let v63_permanent_delegate_guard_sites = v63_rep.permanent_delegate_guard_sites;
    let v63_confidential_transfer_zk_sites = v63_rep.confidential_transfer_zk_sites;
    let v63_transfer_fee_withheld_sites = v63_rep.transfer_fee_withheld_sites;
    let v63_default_state_close_auth_sites = v63_rep.default_state_close_auth_sites;
    let v63_findings_count = v63_rep.findings.len();
    let (v63_mh, v63_cf, v63_pv, v63_u128, v63_hz, v63_ord, v63_cei) = (
        v63_rep.multi_hop_paths,
        v63_rep.cross_file_paths,
        v63_rep.provenance_7bit_verified_paths,
        v63_rep.checked_u128_verified_paths,
        v63_rep.ast_hazard_blocked_paths,
        v63_rep.cfg_order_violation_paths,
        v63_rep.cei_lifecycle_violation_paths,
    );
    all_findings.extend(v63_rep.findings);

    let v64_rep = analyze_v64_with_graph(&parsed_files, &v50_graph);
    let v64_clmm_tick_crossing_sites = v64_rep.clmm_tick_crossing_sites;
    let v64_clmm_sqrt_price_rounding_sites = v64_rep.clmm_sqrt_price_rounding_sites;
    let v64_amm_k_invariant_swap_sites = v64_rep.amm_k_invariant_swap_sites;
    let v64_clmm_fee_growth_collect_sites = v64_rep.clmm_fee_growth_collect_sites;
    let v64_amm_first_depositor_lp_sites = v64_rep.amm_first_depositor_lp_sites;
    let v64_findings_count = v64_rep.findings.len();
    let (v64_mh, v64_cf, v64_pv, v64_u128, v64_hz, v64_ord, v64_cei) = (
        v64_rep.multi_hop_paths,
        v64_rep.cross_file_paths,
        v64_rep.provenance_7bit_verified_paths,
        v64_rep.checked_u128_verified_paths,
        v64_rep.ast_hazard_blocked_paths,
        v64_rep.cfg_order_violation_paths,
        v64_rep.cei_lifecycle_violation_paths,
    );
    all_findings.extend(v64_rep.findings);

    let v65_rep = analyze_v65_with_graph(&parsed_files, &v50_graph);
    let v65_spot_vs_twap_oracle_sites = v65_rep.spot_vs_twap_oracle_sites;
    let v65_flashloan_repay_stack_sites = v65_rep.flashloan_repay_stack_sites;
    let v65_oracle_neg_expo_zero_sites = v65_rep.oracle_neg_expo_zero_sites;
    let v65_vault_donation_shock_sites = v65_rep.vault_donation_shock_sites;
    let v65_liquidation_bad_debt_sites = v65_rep.liquidation_bad_debt_sites;
    let v65_findings_count = v65_rep.findings.len();
    let (v65_mh, v65_cf, v65_pv, v65_u128, v65_hz, v65_ord, v65_cei) = (
        v65_rep.multi_hop_paths,
        v65_rep.cross_file_paths,
        v65_rep.provenance_7bit_verified_paths,
        v65_rep.checked_u128_verified_paths,
        v65_rep.ast_hazard_blocked_paths,
        v65_rep.cfg_order_violation_paths,
        v65_rep.cei_lifecycle_violation_paths,
    );
    all_findings.extend(v65_rep.findings);

    let v66_rep = analyze_v66_with_graph(&parsed_files, &v50_graph);
    let v66_realloc_zero_init_rent_sites = v66_rep.realloc_zero_init_rent_sites;
    let v66_close_revival_disc_sites = v66_rep.close_revival_disc_sites;
    let v66_pinocchio_borrow_mut_sites = v66_rep.pinocchio_borrow_mut_sites;
    let v66_init_if_needed_dust_sites = v66_rep.init_if_needed_dust_sites;
    let v66_remaining_accounts_cosplay_sites = v66_rep.remaining_accounts_cosplay_sites;
    let v66_findings_count = v66_rep.findings.len();
    let (v66_mh, v66_cf, v66_pv, v66_u128, v66_hz, v66_ord, v66_cei) = (
        v66_rep.multi_hop_paths,
        v66_rep.cross_file_paths,
        v66_rep.provenance_7bit_verified_paths,
        v66_rep.checked_u128_verified_paths,
        v66_rep.ast_hazard_blocked_paths,
        v66_rep.cfg_order_violation_paths,
        v66_rep.cei_lifecycle_violation_paths,
    );
    all_findings.extend(v66_rep.findings);

    let v67_rep = analyze_v67_with_graph(&parsed_files, &v50_graph);
    let v67_cpi_reentrancy_cei_sites = v67_rep.cpi_reentrancy_cei_sites;
    let v67_cross_program_priv_leak_sites = v67_rep.cross_program_priv_leak_sites;
    let v67_cpi_return_data_origin_sites = v67_rep.cpi_return_data_origin_sites;
    let v67_post_cpi_lamport_conserve_sites = v67_rep.post_cpi_lamport_conserve_sites;
    let v67_sgattest_v90_pda_gate_sites = v67_rep.sgattest_v90_pda_gate_sites;
    let v67_findings_count = v67_rep.findings.len();
    let (v67_mh, v67_cf, v67_pv, v67_u128, v67_hz, v67_ord, v67_cei) = (
        v67_rep.multi_hop_paths,
        v67_rep.cross_file_paths,
        v67_rep.provenance_7bit_verified_paths,
        v67_rep.checked_u128_verified_paths,
        v67_rep.ast_hazard_blocked_paths,
        v67_rep.cfg_order_violation_paths,
        v67_rep.cei_lifecycle_violation_paths,
    );
    all_findings.extend(v67_rep.findings);

    let v90_sbf_multi_hop_paths = v63_mh + v64_mh + v65_mh + v66_mh + v67_mh;
    let v90_sbf_cross_file_paths = v63_cf + v64_cf + v65_cf + v66_cf + v67_cf;
    let v90_sbf_provenance_7bit_verified_paths = v63_pv + v64_pv + v65_pv + v66_pv + v67_pv;
    let v90_sbf_checked_u128_verified_paths =
        v63_u128 + v64_u128 + v65_u128 + v66_u128 + v67_u128;
    let v90_sbf_ast_hazard_blocked_paths = v63_hz + v64_hz + v65_hz + v66_hz + v67_hz;
    let v90_sbf_cfg_order_violation_paths = v63_ord + v64_ord + v65_ord + v66_ord + v67_ord;
    let v90_sbf_cei_lifecycle_violation_paths =
        v63_cei + v64_cei + v65_cei + v66_cei + v67_cei;

    let v68_rep = analyze_v68_lut_v0_tx_sysvar_cpi_signer_v100(&parsed_files, &v50_graph);
    let v68_lut_authority_sites = v68_rep.lut_authority_sites;
    let v68_sysvar_introspection_sites = v68_rep.sysvar_introspection_sites;
    let v68_dynamic_cpi_dispatch_sites = v68_rep.dynamic_cpi_dispatch_sites;
    let v68_pda_user_bump_sites = v68_rep.pda_user_bump_sites;
    let v68_remaining_accounts_cpi_sites = v68_rep.remaining_accounts_cpi_sites;
    let v68_findings_count = v68_rep.findings.len();
    let (v68_mh, v68_cf, v68_pv, v68_u128, v68_hz, v68_ord, v68_cei, v68_cpi) = (
        v68_rep.multi_hop_paths,
        v68_rep.cross_file_paths,
        v68_rep.provenance_8bit_verified_paths,
        v68_rep.checked_u128_verified_paths,
        v68_rep.ast_hazard_blocked_paths,
        v68_rep.cfg_order_violation_paths,
        v68_rep.cei_lifecycle_violation_paths,
        v68_rep.cpi_authority_pda_violation_paths,
    );
    all_findings.extend(v68_rep.findings);

    let v69_rep = analyze_v69_jito_mev_bundle_tip_priority_fee_v100(&parsed_files, &v50_graph);
    let v69_jito_tip_sites = v69_rep.jito_tip_sites;
    let v69_priority_fee_rebate_sites = v69_rep.priority_fee_rebate_sites;
    let v69_mev_routed_swap_sites = v69_rep.mev_routed_swap_sites;
    let v69_keeper_auction_decay_sites = v69_rep.keeper_auction_decay_sites;
    let v69_backrun_rebate_sites = v69_rep.backrun_rebate_sites;
    let v69_findings_count = v69_rep.findings.len();
    let (v69_mh, v69_cf, v69_pv, v69_u128, v69_hz, v69_ord, v69_cei, v69_cpi) = (
        v69_rep.multi_hop_paths,
        v69_rep.cross_file_paths,
        v69_rep.provenance_8bit_verified_paths,
        v69_rep.checked_u128_verified_paths,
        v69_rep.ast_hazard_blocked_paths,
        v69_rep.cfg_order_violation_paths,
        v69_rep.cei_lifecycle_violation_paths,
        v69_rep.cpi_authority_pda_violation_paths,
    );
    all_findings.extend(v69_rep.findings);

    let v70_rep = analyze_v70_token2022_cpi_guard_transfer_hook_ext_v100(&parsed_files, &v50_graph);
    let v70_cpi_guard_sites = v70_rep.cpi_guard_sites;
    let v70_scaled_ui_amount_sites = v70_rep.scaled_ui_amount_sites;
    let v70_interest_bearing_sites = v70_rep.interest_bearing_sites;
    let v70_metadata_group_sites = v70_rep.metadata_group_sites;
    let v70_extra_account_meta_sites = v70_rep.extra_account_meta_sites;
    let v70_findings_count = v70_rep.findings.len();
    let (v70_mh, v70_cf, v70_pv, v70_u128, v70_hz, v70_ord, v70_cei, v70_cpi) = (
        v70_rep.multi_hop_paths,
        v70_rep.cross_file_paths,
        v70_rep.provenance_8bit_verified_paths,
        v70_rep.checked_u128_verified_paths,
        v70_rep.ast_hazard_blocked_paths,
        v70_rep.cfg_order_violation_paths,
        v70_rep.cei_lifecycle_violation_paths,
        v70_rep.cpi_authority_pda_violation_paths,
    );
    all_findings.extend(v70_rep.findings);

    let v71_rep =
        analyze_v71_anchor_pinocchio_zerocopy_close_realloc_v100(&parsed_files, &v50_graph);
    let v71_zero_copy_alignment_sites = v71_rep.zero_copy_alignment_sites;
    let v71_pinocchio_alias_realloc_sites = v71_rep.pinocchio_alias_realloc_sites;
    let v71_borsh_trailing_bytes_sites = v71_rep.borsh_trailing_bytes_sites;
    let v71_post_cpi_close_revival_sites = v71_rep.post_cpi_close_revival_sites;
    let v71_init_space_overflow_sites = v71_rep.init_space_overflow_sites;
    let v71_findings_count = v71_rep.findings.len();
    let (v71_mh, v71_cf, v71_pv, v71_u128, v71_hz, v71_ord, v71_cei, v71_cpi) = (
        v71_rep.multi_hop_paths,
        v71_rep.cross_file_paths,
        v71_rep.provenance_8bit_verified_paths,
        v71_rep.checked_u128_verified_paths,
        v71_rep.ast_hazard_blocked_paths,
        v71_rep.cfg_order_violation_paths,
        v71_rep.cei_lifecycle_violation_paths,
        v71_rep.cpi_authority_pda_violation_paths,
    );
    all_findings.extend(v71_rep.findings);

    let v72_rep = analyze_v72_perp_lending_lst_gov_attest_v100(&parsed_files, &v50_graph);
    let v72_perp_funding_sites = v72_rep.perp_funding_sites;
    let v72_lending_emode_sites = v72_rep.lending_emode_sites;
    let v72_lst_stake_pool_sites = v72_rep.lst_stake_pool_sites;
    let v72_gov_timelock_sites = v72_rep.gov_timelock_sites;
    let v72_sgattest_v100_sites = v72_rep.sgattest_v100_sites;
    let v72_findings_count = v72_rep.findings.len();
    let (v72_mh, v72_cf, v72_pv, v72_u128, v72_hz, v72_ord, v72_cei, v72_cpi) = (
        v72_rep.multi_hop_paths,
        v72_rep.cross_file_paths,
        v72_rep.provenance_8bit_verified_paths,
        v72_rep.checked_u128_verified_paths,
        v72_rep.ast_hazard_blocked_paths,
        v72_rep.cfg_order_violation_paths,
        v72_rep.cei_lifecycle_violation_paths,
        v72_rep.cpi_authority_pda_violation_paths,
    );
    all_findings.extend(v72_rep.findings);

    let v100_sbf_cpi_multi_hop_paths = v68_mh + v69_mh + v70_mh + v71_mh + v72_mh;
    let v100_sbf_cpi_cross_file_paths = v68_cf + v69_cf + v70_cf + v71_cf + v72_cf;
    let v100_sbf_cpi_provenance_8bit_verified_paths = v68_pv + v69_pv + v70_pv + v71_pv + v72_pv;
    let v100_sbf_cpi_checked_u128_verified_paths =
        v68_u128 + v69_u128 + v70_u128 + v71_u128 + v72_u128;
    let v100_sbf_cpi_ast_hazard_blocked_paths = v68_hz + v69_hz + v70_hz + v71_hz + v72_hz;
    let v100_sbf_cpi_cfg_order_violation_paths = v68_ord + v69_ord + v70_ord + v71_ord + v72_ord;
    let v100_sbf_cpi_cei_lifecycle_violation_paths =
        v68_cei + v69_cei + v70_cei + v71_cei + v72_cei;
    let v100_sbf_cpi_authority_pda_violation_paths =
        v68_cpi + v69_cpi + v70_cpi + v71_cpi + v72_cpi;

    all_findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(b.rule_id))
            .then(a.symbol.cmp(&b.symbol))
    });
    all_findings.dedup_by(|a, b| {
        a.file_uri == b.file_uri
            && a.line == b.line
            && a.rule_id == b.rule_id
            && a.symbol == b.symbol
    });

    let mut files_with_findings_set: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
    for f in &all_findings {
        files_with_findings_set.insert(f.file_uri.clone());
        match f.severity {
            Severity::Critical => critical_count += 1,
            Severity::High => high_count += 1,
            Severity::Medium => medium_count += 1,
            Severity::Low => low_count += 1,
        }
        *by_rule.entry(f.rule_id.to_string()).or_insert(0) += 1;
    }
    let files_with_findings = files_with_findings_set.len();

    let v18_findings_count = all_findings
        .iter()
        .filter(|f| f.rule_id.starts_with("SG-V18-"))
        .count();
    let fixes_map = build_sarif_fixes_map(&sources_by_uri, &all_findings);
    let sarif_fixes_count: usize = fixes_map.values().map(Vec::len).sum();
    let patch_rep = emit_unified_diff_patch(&sources_by_uri, &all_findings, &fixes_map);

    let rules = all_v100_rules();
    let sarif_json = render_sarif_v2_1_0_with_fixes(&rules, &all_findings, &fixes_map);
    let sarif_sha256_bytes = sha256_bytes(sarif_json.as_bytes());
    let sarif_sha256_hex = to_hex_lower(&sarif_sha256_bytes);
    let lsp_json = render_lsp_diagnostics_json(&rules, &all_findings);
    let lsp_sha256_hex = to_hex_lower(&sha256_bytes(lsp_json.as_bytes()));

    Ok(WorkspaceScanReport {
        root_dir: root.to_string_lossy().replace('\\', "/"),
        exclude_tests: cfg.exclude_tests,
        files_discovered,
        files_excluded,
        files_scanned,
        files_with_findings,
        total_loc,
        total_bytes,
        critical_count,
        high_count,
        medium_count,
        low_count,
        findings: all_findings,
        by_rule,
        sarif_json,
        sarif_sha256_bytes,
        sarif_sha256_hex,
        lsp_json,
        lsp_sha256_hex,
        interprocedural_functions_indexed,
        interprocedural_call_edges,
        interprocedural_cross_file_edges,
        interprocedural_findings_count,
        idl_files_parsed,
        idl_instructions_checked,
        idl_accounts_checked,
        idl_findings_count,
        v17_cpi_graph_edges,
        v17_cross_file_cpi_edges,
        v17_max_transitive_depth,
        v17_remaining_accounts_handlers,
        v17_findings_count,
        v18_findings_count,
        v19_tainted_cpi_paths,
        v19_cross_file_tainted_paths,
        v19_anchor_v031_loaders_checked,
        v19_interface_accounts_checked,
        v19_findings_count,
        v20_transfer_hook_sites_checked,
        v20_confidential_sites_checked,
        v20_pda_seed_sites_checked,
        v20_cross_ix_pda_collisions,
        v20_alt_sites_checked,
        v20_sysvar_ix_sites_checked,
        v20_findings_count,
        v21_post_cpi_sites_checked,
        v21_t22_mint_accept_sites_checked,
        v21_remaining_priv_sites_checked,
        v21_closure_revival_sites_checked,
        v21_oracle_ratio_sites_checked,
        v21_findings_count,
        v22_checked_ix_loader_sites,
        v22_flash_settlement_sites,
        v22_partial_lamport_sub_sites,
        v22_dynamic_realloc_vec_sites,
        v22_clock_schedule_sites,
        v22_findings_count,
        v23_return_data_sites,
        v23_alt_lookup_sites,
        v23_durable_nonce_sites,
        v23_transfer_hook_iface_sites,
        v23_shared_init_if_needed_sites,
        v23_findings_count,
        v24_hook_meta_signer_sites,
        v24_perm_delegate_gov_sites,
        v24_scaled_fee_dust_sites,
        v24_mint_authority_revoke_sites,
        v24_tlv_desync_sites,
        v24_findings_count,
        v25_bpf_v3_sites,
        v25_alt_index_sites,
        v25_oracle_expo_sites,
        v25_dex_jito_sites,
        v25_bytemuck_realloc_sites,
        v25_findings_count,
        v26_hook_conf_sites,
        v26_cnft_merkle_sites,
        v26_nonce_order_sites,
        v26_remaining_slice_sites,
        v26_stake_pool_dust_sites,
        v26_findings_count,
        v27_t22_cpi_memo_sites,
        v27_lending_liq_bad_debt_sites,
        v27_spl_gov_flash_vote_sites,
        v27_clmm_tick_array_sites,
        v27_pnft_ruleset_sites,
        v27_findings_count,
        v28_passkey_secp256r1_sites,
        v28_squads_multisig_sites,
        v28_merkle_airdrop_sites,
        v28_bonding_curve_sites,
        v28_zk_compression_sites,
        v28_findings_count,
        v29_vrf_callback_sites,
        v29_session_key_sites,
        v29_dlmm_bin_array_sites,
        v29_native_stake_sites,
        v29_keeper_crank_sites,
        v29_findings_count,
        v30_restaking_ncn_sites,
        v30_cctp_hyperlane_sites,
        v30_wsol_sync_native_sites,
        v30_srfc37_token_acl_sites,
        v30_futarchy_market_sites,
        v30_findings_count,
        v31_ephemeral_rollup_sites,
        v31_blinks_paymaster_sites,
        v31_clob_orderbook_sites,
        v31_vesting_stream_sites,
        v31_dutch_auction_sites,
        v31_findings_count,
        v32_sanctum_lst_sites,
        v32_mpl_core_plugin_sites,
        v32_perp_insurance_adl_sites,
        v32_t22_group_metadata_sites,
        v32_loader_v4_upgrade_sites,
        v32_findings_count,
        v33_switchboard_surge_sites,
        v33_kamino_kvault_sites,
        v33_jupiter_dca_sites,
        v33_debridge_dln_sites,
        v33_emode_ltv_sites,
        v33_findings_count,
        v34_raydium_cpmm_sites,
        v34_meteora_dbc_sites,
        v34_marginfi_bank_sites,
        v34_phoenix_clob_sites,
        v34_fragmetric_restake_sites,
        v34_findings_count,
        v35_jito_tip_router_sites,
        v35_jup_perps_sites,
        v35_wormhole_ntt_sites,
        v35_pump_amm_sites,
        v35_drift_vault_sites,
        v35_findings_count,
        v36_kamino_multiply_sites,
        v36_meteora_damm_sites,
        v36_solayer_susd_sites,
        v36_exponent_pt_yt_sites,
        v36_squads_smart_acct_sites,
        v36_findings_count,
        v37_perena_numeraire_sites,
        v37_loopscale_loan_sites,
        v37_raydium_launchlab_sites,
        v37_tensor_swap_sites,
        v37_helium_subdao_sites,
        v37_findings_count,
        v38_pyth_pull_v2_sites,
        v38_pyth_wormhole_vaa_sites,
        v38_sb_ondemand_feed_sites,
        v38_sb_ondemand_vrf_sites,
        v38_dual_oracle_breaker_sites,
        v38_findings_count,
        v39_t22_conf_transfer_sites,
        v39_t22_conf_mint_burn_sites,
        v39_t22_cpi_guard_lock_sites,
        v39_t22_memo_scaled_ui_sites,
        v39_t22_default_frozen_group_sites,
        v39_findings_count,
        v40_bgum_v2_leaf_sites,
        v40_bgum_v2_collection_sites,
        v40_light_zk_v2_proof_sites,
        v40_light_compressed_pool_sites,
        v40_cnft_escrow_nonce_sites,
        v40_findings_count,
        v41_blink_domain_expiry_sites,
        v41_blink_durable_nonce_sites,
        v41_anchor_init_space_sites,
        v41_anchor_event_cpi_sites,
        v41_anchor_rem_cosplay_sites,
        v41_findings_count,
        v42_agave_alut_freeze_sites,
        v42_compute_budget_fee_sites,
        v42_bpf_upgrade_buffer_sites,
        v42_stake_v4_lockup_sites,
        v42_svm_loaded_data_cpi_sites,
        v42_findings_count,
        v50_graph_functions_indexed,
        v50_graph_accounts_structs_indexed,
        v50_graph_call_edges_resolved,
        v50_graph_cross_file_edges_resolved,
        v50_graph_max_call_depth,
        v50_graph_cycles_broken,
        v50_graph_multi_hop_taint_paths,
        v50_graph_cross_file_taint_paths,
        v43_cpi_target_taint_sites,
        v43_pda_signer_leak_sites,
        v43_rem_accounts_relay_sites,
        v43_post_cpi_reload_sites,
        v43_cpi_return_data_sites,
        v43_findings_count,
        v44_pda_seed_domain_sites,
        v44_close_revival_sites,
        v44_duplicate_alias_sites,
        v44_realloc_resize_sites,
        v44_lazy_init_takeover_sites,
        v44_findings_count,
        v45_t22_hook_reentrancy_sites,
        v45_t22_fee_credit_sites,
        v45_t22_perm_del_sites,
        v45_oracle_conf_taint_sites,
        v45_oracle_expo_scale_sites,
        v45_findings_count,
        v46_flash_introspect_sites,
        v46_vault_rounding_sites,
        v46_amm_k_slippage_sites,
        v46_perp_margin_sites,
        v46_lending_liq_sites,
        v46_findings_count,
        v47_gov_timelock_sites,
        v47_bridge_vaa_sites,
        v47_zk_nullifier_sites,
        v47_blinks_paymaster_sites,
        v47_agave_alut_upgrade_sites,
        v47_findings_count,
        v60_symbolic_multi_hop_paths,
        v60_symbolic_cross_file_paths,
        v60_symbolic_provenance_verified_paths,
        v60_symbolic_checked_u128_verified_paths,
        v48_unchecked_cpi_owner_sites,
        v48_close_dust_revival_sites,
        v48_has_one_pda_desync_sites,
        v48_mut_dup_self_transfer_sites,
        v48_rem_priv_relay_sites,
        v48_findings_count,
        v49_hook_extrameta_sites,
        v49_transfer_fee_net_delta_sites,
        v49_perm_delegate_onboard_sites,
        v49_confidential_apply_sites,
        v49_scaled_ui_multiplier_sites,
        v49_findings_count,
        v50_clmm_tick_cross_sites,
        v50_clmm_fee_growth_sites,
        v50_clmm_zero_liq_poke_sites,
        v50_amm_multihop_k_sites,
        v50_vault_dead_shares_sites,
        v50_clmm_findings_count,
        v51_jito_tip_sandwich_sites,
        v51_oracle_conf_expo_sites,
        v51_flashloan_sysvar_sites,
        v51_perp_funding_liq_sites,
        v51_nonce_alt_frontrun_sites,
        v51_findings_count,
        v52_attest_pda_consume_sites,
        v52_cpi_retdata_parse_sites,
        v52_gov_timelock_exec_sites,
        v52_zk_nullifier_spend_sites,
        v52_bpf_v4_upgrade_sites,
        v52_findings_count,
        v70_ast_multi_hop_paths,
        v70_ast_cross_file_paths,
        v70_ast_provenance_5bit_verified_paths,
        v70_ast_checked_u128_verified_paths,
        v70_ast_hazard_blocked_paths,
        v53_account_loader_init_sites,
        v53_bytemuck_pod_cast_sites,
        v53_pinocchio_raw_cpi_sites,
        v53_account_realloc_rent_sites,
        v53_pda_create_bump_sites,
        v53_findings_count,
        v54_default_state_frozen_sites,
        v54_cpi_guard_memo_sites,
        v54_nontransferable_group_sites,
        v54_metadata_withheld_fee_sites,
        v54_confidential_mint_burn_sites,
        v54_findings_count,
        v55_lending_stale_accrual_sites,
        v55_lending_liquidation_health_sites,
        v55_lst_exchange_rate_sites,
        v55_vault_withdraw_rounding_sites,
        v55_margin_isolation_tier_sites,
        v55_findings_count,
        v56_perp_oracle_twap_sites,
        v56_perp_settle_pnl_sites,
        v56_clmm_tick_sequence_sites,
        v56_clmm_reward_emission_sites,
        v56_cross_dex_route_sites,
        v56_findings_count,
        v57_compute_budget_fee_sites,
        v57_sysvar_unchecked_load_sites,
        v57_bridge_vaa_nonce_sites,
        v57_multisig_stale_batch_sites,
        v57_precompile_sig_offset_sites,
        v57_findings_count,
        v80_cfg_multi_hop_paths,
        v80_cfg_cross_file_paths,
        v80_cfg_provenance_6bit_verified_paths,
        v80_cfg_checked_u128_verified_paths,
        v80_cfg_ast_hazard_blocked_paths,
        v80_cfg_order_violation_paths,
        v58_transfer_checked_reload_sites,
        v58_cpi_signer_seeds_sites,
        v58_close_account_revoke_sites,
        v58_emit_cpi_return_data_sites,
        v58_burn_sync_native_sites,
        v58_findings_count,
        v59_init_transfer_fee_sites,
        v59_init_interest_scaled_sites,
        v59_immutable_owner_memo_sites,
        v59_transfer_hook_init_sites,
        v59_pausable_freeze_sites,
        v59_findings_count,
        v60_clock_unix_cast_sites,
        v60_vesting_cliff_div_sites,
        v60_timelock_grace_sites,
        v60_epoch_schedule_sites,
        v60_auction_expiry_slot_sites,
        v60_findings_count,
        v61_pda_try_find_sites,
        v61_ata_idempotent_create_sites,
        v61_ata_address_verify_sites,
        v61_system_create_account_sites,
        v61_pda_pool_signer_reuse_sites,
        v61_findings_count,
        v62_oracle_feed_freshness_sites,
        v62_native_stake_lockup_sites,
        v62_jito_bundle_tip_sites,
        v62_alut_freeze_close_sites,
        v62_sgattest_pda_gate_sites,
        v62_findings_count,
        v90_sbf_multi_hop_paths,
        v90_sbf_cross_file_paths,
        v90_sbf_provenance_7bit_verified_paths,
        v90_sbf_checked_u128_verified_paths,
        v90_sbf_ast_hazard_blocked_paths,
        v90_sbf_cfg_order_violation_paths,
        v90_sbf_cei_lifecycle_violation_paths,
        v63_transfer_hook_execute_sites,
        v63_permanent_delegate_guard_sites,
        v63_confidential_transfer_zk_sites,
        v63_transfer_fee_withheld_sites,
        v63_default_state_close_auth_sites,
        v63_findings_count,
        v64_clmm_tick_crossing_sites,
        v64_clmm_sqrt_price_rounding_sites,
        v64_amm_k_invariant_swap_sites,
        v64_clmm_fee_growth_collect_sites,
        v64_amm_first_depositor_lp_sites,
        v64_findings_count,
        v65_spot_vs_twap_oracle_sites,
        v65_flashloan_repay_stack_sites,
        v65_oracle_neg_expo_zero_sites,
        v65_vault_donation_shock_sites,
        v65_liquidation_bad_debt_sites,
        v65_findings_count,
        v66_realloc_zero_init_rent_sites,
        v66_close_revival_disc_sites,
        v66_pinocchio_borrow_mut_sites,
        v66_init_if_needed_dust_sites,
        v66_remaining_accounts_cosplay_sites,
        v66_findings_count,
        v67_cpi_reentrancy_cei_sites,
        v67_cross_program_priv_leak_sites,
        v67_cpi_return_data_origin_sites,
        v67_post_cpi_lamport_conserve_sites,
        v67_sgattest_v90_pda_gate_sites,
        v67_findings_count,
        v100_sbf_cpi_multi_hop_paths,
        v100_sbf_cpi_cross_file_paths,
        v100_sbf_cpi_provenance_8bit_verified_paths,
        v100_sbf_cpi_checked_u128_verified_paths,
        v100_sbf_cpi_ast_hazard_blocked_paths,
        v100_sbf_cpi_cfg_order_violation_paths,
        v100_sbf_cpi_cei_lifecycle_violation_paths,
        v100_sbf_cpi_authority_pda_violation_paths,
        v68_lut_authority_sites,
        v68_sysvar_introspection_sites,
        v68_dynamic_cpi_dispatch_sites,
        v68_pda_user_bump_sites,
        v68_remaining_accounts_cpi_sites,
        v68_findings_count,
        v69_jito_tip_sites,
        v69_priority_fee_rebate_sites,
        v69_mev_routed_swap_sites,
        v69_keeper_auction_decay_sites,
        v69_backrun_rebate_sites,
        v69_findings_count,
        v70_cpi_guard_sites,
        v70_scaled_ui_amount_sites,
        v70_interest_bearing_sites,
        v70_metadata_group_sites,
        v70_extra_account_meta_sites,
        v70_findings_count,
        v71_zero_copy_alignment_sites,
        v71_pinocchio_alias_realloc_sites,
        v71_borsh_trailing_bytes_sites,
        v71_post_cpi_close_revival_sites,
        v71_init_space_overflow_sites,
        v71_findings_count,
        v72_perp_funding_sites,
        v72_lending_emode_sites,
        v72_lst_stake_pool_sites,
        v72_gov_timelock_sites,
        v72_sgattest_v100_sites,
        v72_findings_count,
        sarif_fixes_count,
        patch_files_count: patch_rep.files_patched,
        patch_hunks_count: patch_rep.hunks_emitted,
        patch_unified_diff: patch_rep.unified_diff,
        patch_sha256_hex: patch_rep.diff_sha256,
    })
}

pub fn render_workspace_json(rep: &WorkspaceScanReport) -> String {
    let mut s = String::with_capacity(8192);
    s.push_str("{\n");
    s.push_str("  \"tool\": \"SolGuard-CLI\",\n");
    s.push_str("  \"version\": \"10.0.0\",\n");
    s.push_str(&format!("  \"rule_count\": {},\n", all_v100_rules().len()));
    s.push_str(&format!("  \"exclude_tests\": {},\n", rep.exclude_tests));
    s.push_str(&format!("  \"files_discovered\": {},\n", rep.files_discovered));
    s.push_str(&format!("  \"files_excluded\": {},\n", rep.files_excluded));
    s.push_str(&format!("  \"files_scanned\": {},\n", rep.files_scanned));
    s.push_str(&format!(
        "  \"files_with_findings\": {},\n",
        rep.files_with_findings
    ));
    s.push_str(&format!("  \"total_loc\": {},\n", rep.total_loc));
    s.push_str(&format!("  \"total_bytes\": {},\n", rep.total_bytes));
    s.push_str(&format!(
        "  \"interprocedural\": {{ \"functions_indexed\": {}, \"call_edges\": {}, \"cross_file_edges\": {}, \"findings\": {} }},\n",
        rep.interprocedural_functions_indexed,
        rep.interprocedural_call_edges,
        rep.interprocedural_cross_file_edges,
        rep.interprocedural_findings_count
    ));
    s.push_str(&format!(
        "  \"anchor_idl_cross_check\": {{ \"idl_files_parsed\": {}, \"instructions_checked\": {}, \"accounts_checked\": {}, \"findings\": {} }},\n",
        rep.idl_files_parsed,
        rep.idl_instructions_checked,
        rep.idl_accounts_checked,
        rep.idl_findings_count
    ));
    s.push_str(&format!(
        "  \"v17_cpi_graph\": {{ \"cpi_call_edges\": {}, \"cross_file_cpi_edges\": {}, \"max_transitive_depth\": {}, \"remaining_accounts_handlers\": {}, \"findings\": {} }},\n",
        rep.v17_cpi_graph_edges,
        rep.v17_cross_file_cpi_edges,
        rep.v17_max_transitive_depth,
        rep.v17_remaining_accounts_handlers,
        rep.v17_findings_count
    ));
    s.push_str(&format!(
        "  \"v18_remediation\": {{ \"suite18_findings\": {}, \"sarif_fixes\": {}, \"patch_files\": {}, \"patch_hunks\": {}, \"patch_sha256\": \"{}\" }},\n",
        rep.v18_findings_count,
        rep.sarif_fixes_count,
        rep.patch_files_count,
        rep.patch_hunks_count,
        rep.patch_sha256_hex
    ));
    s.push_str(&format!(
        "  \"v19_cpi_taint\": {{ \"tainted_cpi_paths\": {}, \"cross_file_tainted_paths\": {}, \"anchor_v031_loaders_checked\": {}, \"interface_accounts_checked\": {}, \"findings\": {} }},\n",
        rep.v19_tainted_cpi_paths,
        rep.v19_cross_file_tainted_paths,
        rep.v19_anchor_v031_loaders_checked,
        rep.v19_interface_accounts_checked,
        rep.v19_findings_count
    ));
    s.push_str(&format!(
        "  \"v20_token2022_pda\": {{ \"transfer_hook_sites\": {}, \"confidential_sites\": {}, \"pda_seed_sites\": {}, \"cross_ix_pda_collisions\": {}, \"alt_sites\": {}, \"sysvar_ix_sites\": {}, \"findings\": {} }},\n",
        rep.v20_transfer_hook_sites_checked,
        rep.v20_confidential_sites_checked,
        rep.v20_pda_seed_sites_checked,
        rep.v20_cross_ix_pda_collisions,
        rep.v20_alt_sites_checked,
        rep.v20_sysvar_ix_sites_checked,
        rep.v20_findings_count
    ));
    s.push_str(&format!(
        "  \"v21_post_cpi_remaining\": {{ \"post_cpi_sites\": {}, \"t22_mint_accept_sites\": {}, \"remaining_priv_sites\": {}, \"closure_revival_sites\": {}, \"oracle_ratio_sites\": {}, \"findings\": {} }},\n",
        rep.v21_post_cpi_sites_checked,
        rep.v21_t22_mint_accept_sites_checked,
        rep.v21_remaining_priv_sites_checked,
        rep.v21_closure_revival_sites_checked,
        rep.v21_oracle_ratio_sites_checked,
        rep.v21_findings_count
    ));
    s.push_str(&format!(
        "  \"v22_flashloan_ix_realloc\": {{ \"checked_ix_loader_sites\": {}, \"flash_settlement_sites\": {}, \"partial_lamport_sub_sites\": {}, \"dynamic_realloc_vec_sites\": {}, \"clock_schedule_sites\": {}, \"findings\": {} }},\n",
        rep.v22_checked_ix_loader_sites,
        rep.v22_flash_settlement_sites,
        rep.v22_partial_lamport_sub_sites,
        rep.v22_dynamic_realloc_vec_sites,
        rep.v22_clock_schedule_sites,
        rep.v22_findings_count
    ));
    s.push_str(&format!(
        "  \"v23_alt_return_data_nonce_hook\": {{ \"return_data_sites\": {}, \"alt_lookup_sites\": {}, \"durable_nonce_sites\": {}, \"transfer_hook_iface_sites\": {}, \"shared_init_if_needed_sites\": {}, \"findings\": {} }},\n",
        rep.v23_return_data_sites,
        rep.v23_alt_lookup_sites,
        rep.v23_durable_nonce_sites,
        rep.v23_transfer_hook_iface_sites,
        rep.v23_shared_init_if_needed_sites,
        rep.v23_findings_count
    ));
    s.push_str(&format!(
        "  \"v24_token2022_deep_triage\": {{ \"hook_meta_signer_sites\": {}, \"perm_delegate_gov_sites\": {}, \"scaled_fee_dust_sites\": {}, \"mint_authority_revoke_sites\": {}, \"tlv_desync_sites\": {}, \"findings\": {} }},\n",
        rep.v24_hook_meta_signer_sites,
        rep.v24_perm_delegate_gov_sites,
        rep.v24_scaled_fee_dust_sites,
        rep.v24_mint_authority_revoke_sites,
        rep.v24_tlv_desync_sites,
        rep.v24_findings_count
    ));
    s.push_str(&format!(
        "  \"v25_bpf_alt_oracle_mev\": {{ \"bpf_v3_sites\": {}, \"alt_index_sites\": {}, \"oracle_expo_sites\": {}, \"dex_jito_sites\": {}, \"bytemuck_realloc_sites\": {}, \"findings\": {} }},\n",
        rep.v25_bpf_v3_sites,
        rep.v25_alt_index_sites,
        rep.v25_oracle_expo_sites,
        rep.v25_dex_jito_sites,
        rep.v25_bytemuck_realloc_sites,
        rep.v25_findings_count
    ));
    s.push_str(&format!(
        "  \"v26_hooks_cnft_nonce_pool\": {{ \"hook_conf_sites\": {}, \"cnft_merkle_sites\": {}, \"nonce_order_sites\": {}, \"remaining_slice_sites\": {}, \"stake_pool_dust_sites\": {}, \"findings\": {} }},\n",
        rep.v26_hook_conf_sites,
        rep.v26_cnft_merkle_sites,
        rep.v26_nonce_order_sites,
        rep.v26_remaining_slice_sites,
        rep.v26_stake_pool_dust_sites,
        rep.v26_findings_count
    ));
    s.push_str(&format!(
        "  \"v27_t22_guards_lending_gov_clmm_pnft\": {{ \"t22_cpi_memo_sites\": {}, \"lending_liq_bad_debt_sites\": {}, \"spl_gov_flash_vote_sites\": {}, \"clmm_tick_array_sites\": {}, \"pnft_ruleset_sites\": {}, \"findings\": {} }},\n",
        rep.v27_t22_cpi_memo_sites,
        rep.v27_lending_liq_bad_debt_sites,
        rep.v27_spl_gov_flash_vote_sites,
        rep.v27_clmm_tick_array_sites,
        rep.v27_pnft_ruleset_sites,
        rep.v27_findings_count
    ));
    s.push_str(&format!(
        "  \"v28_passkey_multisig_airdrop_curve_zk\": {{ \"passkey_secp256r1_sites\": {}, \"squads_multisig_sites\": {}, \"merkle_airdrop_sites\": {}, \"bonding_curve_sites\": {}, \"zk_compression_sites\": {}, \"findings\": {} }},\n",
        rep.v28_passkey_secp256r1_sites,
        rep.v28_squads_multisig_sites,
        rep.v28_merkle_airdrop_sites,
        rep.v28_bonding_curve_sites,
        rep.v28_zk_compression_sites,
        rep.v28_findings_count
    ));
    s.push_str(&format!(
        "  \"v29_vrf_session_dlmm_stake_crank\": {{ \"vrf_callback_sites\": {}, \"session_key_sites\": {}, \"dlmm_bin_array_sites\": {}, \"native_stake_sites\": {}, \"keeper_crank_sites\": {}, \"findings\": {} }},\n",
        rep.v29_vrf_callback_sites,
        rep.v29_session_key_sites,
        rep.v29_dlmm_bin_array_sites,
        rep.v29_native_stake_sites,
        rep.v29_keeper_crank_sites,
        rep.v29_findings_count
    ));
    s.push_str(&format!(
        "  \"v30_restaking_cctp_wsol_acl_futarchy\": {{ \"restaking_ncn_sites\": {}, \"cctp_hyperlane_sites\": {}, \"wsol_sync_native_sites\": {}, \"srfc37_token_acl_sites\": {}, \"futarchy_market_sites\": {}, \"findings\": {} }},\n",
        rep.v30_restaking_ncn_sites,
        rep.v30_cctp_hyperlane_sites,
        rep.v30_wsol_sync_native_sites,
        rep.v30_srfc37_token_acl_sites,
        rep.v30_futarchy_market_sites,
        rep.v30_findings_count
    ));
    s.push_str(&format!(
        "  \"v31_ephemeral_paymaster_clob_vesting_auction\": {{ \"ephemeral_rollup_sites\": {}, \"blinks_paymaster_sites\": {}, \"clob_orderbook_sites\": {}, \"vesting_stream_sites\": {}, \"dutch_auction_sites\": {}, \"findings\": {} }},\n",
        rep.v31_ephemeral_rollup_sites,
        rep.v31_blinks_paymaster_sites,
        rep.v31_clob_orderbook_sites,
        rep.v31_vesting_stream_sites,
        rep.v31_dutch_auction_sites,
        rep.v31_findings_count
    ));
    s.push_str(&format!(
        "  \"v32_sanctum_mplcore_perp_group_loaderv4\": {{ \"sanctum_lst_sites\": {}, \"mpl_core_plugin_sites\": {}, \"perp_insurance_adl_sites\": {}, \"t22_group_metadata_sites\": {}, \"loader_v4_upgrade_sites\": {}, \"findings\": {} }},\n",
        rep.v32_sanctum_lst_sites,
        rep.v32_mpl_core_plugin_sites,
        rep.v32_perp_insurance_adl_sites,
        rep.v32_t22_group_metadata_sites,
        rep.v32_loader_v4_upgrade_sites,
        rep.v32_findings_count
    ));
    s.push_str(&format!(
        "  \"v33_surge_kvault_dca_dln_emode\": {{ \"switchboard_surge_sites\": {}, \"kamino_kvault_sites\": {}, \"jupiter_dca_sites\": {}, \"debridge_dln_sites\": {}, \"emode_ltv_sites\": {}, \"findings\": {} }},\n",
        rep.v33_switchboard_surge_sites,
        rep.v33_kamino_kvault_sites,
        rep.v33_jupiter_dca_sites,
        rep.v33_debridge_dln_sites,
        rep.v33_emode_ltv_sites,
        rep.v33_findings_count
    ));
    s.push_str(&format!(
        "  \"v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric\": {{ \"raydium_cpmm_sites\": {}, \"meteora_dbc_sites\": {}, \"marginfi_bank_sites\": {}, \"phoenix_clob_sites\": {}, \"fragmetric_restake_sites\": {}, \"findings\": {} }},\n",
        rep.v34_raydium_cpmm_sites,
        rep.v34_meteora_dbc_sites,
        rep.v34_marginfi_bank_sites,
        rep.v34_phoenix_clob_sites,
        rep.v34_fragmetric_restake_sites,
        rep.v34_findings_count
    ));
    s.push_str(&format!(
        "  \"v35_jitotip_jupperps_wormholentt_pumpamm_driftvault\": {{ \"jito_tip_router_sites\": {}, \"jup_perps_sites\": {}, \"wormhole_ntt_sites\": {}, \"pump_amm_sites\": {}, \"drift_vault_sites\": {}, \"findings\": {} }},\n",
        rep.v35_jito_tip_router_sites,
        rep.v35_jup_perps_sites,
        rep.v35_wormhole_ntt_sites,
        rep.v35_pump_amm_sites,
        rep.v35_drift_vault_sites,
        rep.v35_findings_count
    ));
    s.push_str(&format!(
        "  \"v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart\": {{ \"kamino_multiply_sites\": {}, \"meteora_damm_sites\": {}, \"solayer_susd_sites\": {}, \"exponent_pt_yt_sites\": {}, \"squads_smart_acct_sites\": {}, \"findings\": {} }},\n",
        rep.v36_kamino_multiply_sites,
        rep.v36_meteora_damm_sites,
        rep.v36_solayer_susd_sites,
        rep.v36_exponent_pt_yt_sites,
        rep.v36_squads_smart_acct_sites,
        rep.v36_findings_count
    ));
    s.push_str(&format!(
        "  \"v37_perena_loopscale_launchlab_tensorswap_helium\": {{ \"perena_numeraire_sites\": {}, \"loopscale_loan_sites\": {}, \"raydium_launchlab_sites\": {}, \"tensor_swap_sites\": {}, \"helium_subdao_sites\": {}, \"findings\": {} }},\n",
        rep.v37_perena_numeraire_sites,
        rep.v37_loopscale_loan_sites,
        rep.v37_raydium_launchlab_sites,
        rep.v37_tensor_swap_sites,
        rep.v37_helium_subdao_sites,
        rep.v37_findings_count
    ));
    s.push_str(&format!(
        "  \"v38_pyth_pull_switchboard_ondemand\": {{ \"pyth_pull_v2_sites\": {}, \"pyth_wormhole_vaa_sites\": {}, \"sb_ondemand_feed_sites\": {}, \"sb_ondemand_vrf_sites\": {}, \"dual_oracle_breaker_sites\": {}, \"findings\": {} }},\n",
        rep.v38_pyth_pull_v2_sites,
        rep.v38_pyth_wormhole_vaa_sites,
        rep.v38_sb_ondemand_feed_sites,
        rep.v38_sb_ondemand_vrf_sites,
        rep.v38_dual_oracle_breaker_sites,
        rep.v38_findings_count
    ));
    s.push_str(&format!(
        "  \"v39_token2022_confidential_cpi_guard_memo\": {{ \"t22_conf_transfer_sites\": {}, \"t22_conf_mint_burn_sites\": {}, \"t22_cpi_guard_lock_sites\": {}, \"t22_memo_scaled_ui_sites\": {}, \"t22_default_frozen_group_sites\": {}, \"findings\": {} }},\n",
        rep.v39_t22_conf_transfer_sites,
        rep.v39_t22_conf_mint_burn_sites,
        rep.v39_t22_cpi_guard_lock_sites,
        rep.v39_t22_memo_scaled_ui_sites,
        rep.v39_t22_default_frozen_group_sites,
        rep.v39_findings_count
    ));
    s.push_str(&format!(
        "  \"v40_cnft_bubblegum_v2_zk_compression\": {{ \"bgum_v2_leaf_sites\": {}, \"bgum_v2_collection_sites\": {}, \"light_zk_v2_proof_sites\": {}, \"light_compressed_pool_sites\": {}, \"cnft_escrow_nonce_sites\": {}, \"findings\": {} }},\n",
        rep.v40_bgum_v2_leaf_sites,
        rep.v40_bgum_v2_collection_sites,
        rep.v40_light_zk_v2_proof_sites,
        rep.v40_light_compressed_pool_sites,
        rep.v40_cnft_escrow_nonce_sites,
        rep.v40_findings_count
    ));
    s.push_str(&format!(
        "  \"v41_blinks_actions_anchor_v031_cpi\": {{ \"blink_domain_expiry_sites\": {}, \"blink_durable_nonce_sites\": {}, \"anchor_init_space_sites\": {}, \"anchor_event_cpi_sites\": {}, \"anchor_rem_cosplay_sites\": {}, \"findings\": {} }},\n",
        rep.v41_blink_domain_expiry_sites,
        rep.v41_blink_durable_nonce_sites,
        rep.v41_anchor_init_space_sites,
        rep.v41_anchor_event_cpi_sites,
        rep.v41_anchor_rem_cosplay_sites,
        rep.v41_findings_count
    ));
    s.push_str(&format!(
        "  \"v42_svm_agave_v2_alut_priority_fee_bpf\": {{ \"agave_alut_freeze_sites\": {}, \"compute_budget_fee_sites\": {}, \"bpf_upgrade_buffer_sites\": {}, \"stake_v4_lockup_sites\": {}, \"svm_loaded_data_cpi_sites\": {}, \"findings\": {} }},\n",
        rep.v42_agave_alut_freeze_sites,
        rep.v42_compute_budget_fee_sites,
        rep.v42_bpf_upgrade_buffer_sites,
        rep.v42_stake_v4_lockup_sites,
        rep.v42_svm_loaded_data_cpi_sites,
        rep.v42_findings_count
    ));
    s.push_str(&format!(
        "  \"v50_interproc_graph\": {{ \"functions_indexed\": {}, \"accounts_structs_indexed\": {}, \"call_edges_resolved\": {}, \"cross_file_edges_resolved\": {}, \"max_call_depth\": {}, \"cycles_broken\": {}, \"multi_hop_taint_paths\": {}, \"cross_file_taint_paths\": {} }},\n",
        rep.v50_graph_functions_indexed,
        rep.v50_graph_accounts_structs_indexed,
        rep.v50_graph_call_edges_resolved,
        rep.v50_graph_cross_file_edges_resolved,
        rep.v50_graph_max_call_depth,
        rep.v50_graph_cycles_broken,
        rep.v50_graph_multi_hop_taint_paths,
        rep.v50_graph_cross_file_taint_paths
    ));
    s.push_str(&format!(
        "  \"v43_interproc_cpi_signer_taint\": {{ \"cpi_target_taint_sites\": {}, \"pda_signer_leak_sites\": {}, \"rem_accounts_relay_sites\": {}, \"post_cpi_reload_sites\": {}, \"cpi_return_data_sites\": {}, \"findings\": {} }},\n",
        rep.v43_cpi_target_taint_sites,
        rep.v43_pda_signer_leak_sites,
        rep.v43_rem_accounts_relay_sites,
        rep.v43_post_cpi_reload_sites,
        rep.v43_cpi_return_data_sites,
        rep.v43_findings_count
    ));
    s.push_str(&format!(
        "  \"v44_interproc_pda_lifecycle_aliasing\": {{ \"pda_seed_domain_sites\": {}, \"close_revival_sites\": {}, \"duplicate_alias_sites\": {}, \"realloc_resize_sites\": {}, \"lazy_init_takeover_sites\": {}, \"findings\": {} }},\n",
        rep.v44_pda_seed_domain_sites,
        rep.v44_close_revival_sites,
        rep.v44_duplicate_alias_sites,
        rep.v44_realloc_resize_sites,
        rep.v44_lazy_init_takeover_sites,
        rep.v44_findings_count
    ));
    s.push_str(&format!(
        "  \"v45_interproc_t22_hook_oracle_taint\": {{ \"t22_hook_reentrancy_sites\": {}, \"t22_fee_credit_sites\": {}, \"t22_perm_del_sites\": {}, \"oracle_conf_taint_sites\": {}, \"oracle_expo_scale_sites\": {}, \"findings\": {} }},\n",
        rep.v45_t22_hook_reentrancy_sites,
        rep.v45_t22_fee_credit_sites,
        rep.v45_t22_perm_del_sites,
        rep.v45_oracle_conf_taint_sites,
        rep.v45_oracle_expo_scale_sites,
        rep.v45_findings_count
    ));
    s.push_str(&format!(
        "  \"v46_interproc_flashloan_vault_amm_taint\": {{ \"flash_introspect_sites\": {}, \"vault_rounding_sites\": {}, \"amm_k_slippage_sites\": {}, \"perp_margin_sites\": {}, \"lending_liq_sites\": {}, \"findings\": {} }},\n",
        rep.v46_flash_introspect_sites,
        rep.v46_vault_rounding_sites,
        rep.v46_amm_k_slippage_sites,
        rep.v46_perp_margin_sites,
        rep.v46_lending_liq_sites,
        rep.v46_findings_count
    ));
    s.push_str(&format!(
        "  \"v47_interproc_gov_bridge_zk_svm_taint\": {{ \"gov_timelock_sites\": {}, \"bridge_vaa_sites\": {}, \"zk_nullifier_sites\": {}, \"blinks_paymaster_sites\": {}, \"agave_alut_upgrade_sites\": {}, \"findings\": {} }},\n",
        rep.v47_gov_timelock_sites,
        rep.v47_bridge_vaa_sites,
        rep.v47_zk_nullifier_sites,
        rep.v47_blinks_paymaster_sites,
        rep.v47_agave_alut_upgrade_sites,
        rep.v47_findings_count
    ));
    s.push_str(&format!(
        "  \"v60_symbolic_engine\": {{ \"multi_hop_paths\": {}, \"cross_file_paths\": {}, \"provenance_verified_paths\": {}, \"checked_u128_verified_paths\": {} }},\n",
        rep.v60_symbolic_multi_hop_paths,
        rep.v60_symbolic_cross_file_paths,
        rep.v60_symbolic_provenance_verified_paths,
        rep.v60_symbolic_checked_u128_verified_paths
    ));
    s.push_str(&format!(
        "  \"v48_anchor_cpi_account_invariants\": {{ \"unchecked_cpi_owner_sites\": {}, \"close_dust_revival_sites\": {}, \"has_one_pda_desync_sites\": {}, \"mut_dup_self_transfer_sites\": {}, \"rem_priv_relay_sites\": {}, \"findings\": {} }},\n",
        rep.v48_unchecked_cpi_owner_sites,
        rep.v48_close_dust_revival_sites,
        rep.v48_has_one_pda_desync_sites,
        rep.v48_mut_dup_self_transfer_sites,
        rep.v48_rem_priv_relay_sites,
        rep.v48_findings_count
    ));
    s.push_str(&format!(
        "  \"v49_token2022_deep_extensions\": {{ \"hook_extrameta_sites\": {}, \"transfer_fee_net_delta_sites\": {}, \"perm_delegate_onboard_sites\": {}, \"confidential_apply_sites\": {}, \"scaled_ui_multiplier_sites\": {}, \"findings\": {} }},\n",
        rep.v49_hook_extrameta_sites,
        rep.v49_transfer_fee_net_delta_sites,
        rep.v49_perm_delegate_onboard_sites,
        rep.v49_confidential_apply_sites,
        rep.v49_scaled_ui_multiplier_sites,
        rep.v49_findings_count
    ));
    s.push_str(&format!(
        "  \"v50_clmm_tick_amm_invariants\": {{ \"clmm_tick_cross_sites\": {}, \"clmm_fee_growth_sites\": {}, \"clmm_zero_liq_poke_sites\": {}, \"amm_multihop_k_sites\": {}, \"vault_dead_shares_sites\": {}, \"findings\": {} }},\n",
        rep.v50_clmm_tick_cross_sites,
        rep.v50_clmm_fee_growth_sites,
        rep.v50_clmm_zero_liq_poke_sites,
        rep.v50_amm_multihop_k_sites,
        rep.v50_vault_dead_shares_sites,
        rep.v50_clmm_findings_count
    ));
    s.push_str(&format!(
        "  \"v51_mev_jito_oracle_flashloan\": {{ \"jito_tip_sandwich_sites\": {}, \"oracle_conf_expo_sites\": {}, \"flashloan_sysvar_sites\": {}, \"perp_funding_liq_sites\": {}, \"nonce_alt_frontrun_sites\": {}, \"findings\": {} }},\n",
        rep.v51_jito_tip_sandwich_sites,
        rep.v51_oracle_conf_expo_sites,
        rep.v51_flashloan_sysvar_sites,
        rep.v51_perp_funding_liq_sites,
        rep.v51_nonce_alt_frontrun_sites,
        rep.v51_findings_count
    ));
    s.push_str(&format!(
        "  \"v52_attestation_gov_svm\": {{ \"attest_pda_consume_sites\": {}, \"cpi_retdata_parse_sites\": {}, \"gov_timelock_exec_sites\": {}, \"zk_nullifier_spend_sites\": {}, \"bpf_v4_upgrade_sites\": {}, \"findings\": {} }},\n",
        rep.v52_attest_pda_consume_sites,
        rep.v52_cpi_retdata_parse_sites,
        rep.v52_gov_timelock_exec_sites,
        rep.v52_zk_nullifier_spend_sites,
        rep.v52_bpf_v4_upgrade_sites,
        rep.v52_findings_count
    ));
    s.push_str(&format!(
        "  \"v70_ast_engine\": {{ \"multi_hop_paths\": {}, \"cross_file_paths\": {}, \"provenance_5bit_verified_paths\": {}, \"checked_u128_verified_paths\": {}, \"ast_hazard_blocked_paths\": {} }},\n",
        rep.v70_ast_multi_hop_paths,
        rep.v70_ast_cross_file_paths,
        rep.v70_ast_provenance_5bit_verified_paths,
        rep.v70_ast_checked_u128_verified_paths,
        rep.v70_ast_hazard_blocked_paths
    ));
    s.push_str(&format!(
        "  \"v53_pinocchio_zerocopy_layout\": {{ \"account_loader_init_sites\": {}, \"bytemuck_pod_cast_sites\": {}, \"pinocchio_raw_cpi_sites\": {}, \"account_realloc_rent_sites\": {}, \"pda_create_bump_sites\": {}, \"findings\": {} }},\n",
        rep.v53_account_loader_init_sites,
        rep.v53_bytemuck_pod_cast_sites,
        rep.v53_pinocchio_raw_cpi_sites,
        rep.v53_account_realloc_rent_sites,
        rep.v53_pda_create_bump_sites,
        rep.v53_findings_count
    ));
    s.push_str(&format!(
        "  \"v54_token2022_ext_composition\": {{ \"default_state_frozen_sites\": {}, \"cpi_guard_memo_sites\": {}, \"nontransferable_group_sites\": {}, \"metadata_withheld_fee_sites\": {}, \"confidential_mint_burn_sites\": {}, \"findings\": {} }},\n",
        rep.v54_default_state_frozen_sites,
        rep.v54_cpi_guard_memo_sites,
        rep.v54_nontransferable_group_sites,
        rep.v54_metadata_withheld_fee_sites,
        rep.v54_confidential_mint_burn_sites,
        rep.v54_findings_count
    ));
    s.push_str(&format!(
        "  \"v55_lending_lst_vault_conservation\": {{ \"lending_stale_accrual_sites\": {}, \"lending_liquidation_health_sites\": {}, \"lst_exchange_rate_sites\": {}, \"vault_withdraw_rounding_sites\": {}, \"margin_isolation_tier_sites\": {}, \"findings\": {} }},\n",
        rep.v55_lending_stale_accrual_sites,
        rep.v55_lending_liquidation_health_sites,
        rep.v55_lst_exchange_rate_sites,
        rep.v55_vault_withdraw_rounding_sites,
        rep.v55_margin_isolation_tier_sites,
        rep.v55_findings_count
    ));
    s.push_str(&format!(
        "  \"v56_perp_clmm_twap_routing\": {{ \"perp_oracle_twap_sites\": {}, \"perp_settle_pnl_sites\": {}, \"clmm_tick_sequence_sites\": {}, \"clmm_reward_emission_sites\": {}, \"cross_dex_route_sites\": {}, \"findings\": {} }},\n",
        rep.v56_perp_oracle_twap_sites,
        rep.v56_perp_settle_pnl_sites,
        rep.v56_clmm_tick_sequence_sites,
        rep.v56_clmm_reward_emission_sites,
        rep.v56_cross_dex_route_sites,
        rep.v56_findings_count
    ));
    s.push_str(&format!(
        "  \"v57_svm_runtime_vaa_multisig\": {{ \"compute_budget_fee_sites\": {}, \"sysvar_unchecked_load_sites\": {}, \"bridge_vaa_nonce_sites\": {}, \"multisig_stale_batch_sites\": {}, \"precompile_sig_offset_sites\": {}, \"findings\": {} }},\n",
        rep.v57_compute_budget_fee_sites,
        rep.v57_sysvar_unchecked_load_sites,
        rep.v57_bridge_vaa_nonce_sites,
        rep.v57_multisig_stale_batch_sites,
        rep.v57_precompile_sig_offset_sites,
        rep.v57_findings_count
    ));
    s.push_str(&format!(
        "  \"v80_cfg_engine\": {{ \"multi_hop_paths\": {}, \"cross_file_paths\": {}, \"provenance_6bit_verified_paths\": {}, \"checked_u128_verified_paths\": {}, \"ast_hazard_blocked_paths\": {}, \"cfg_order_violation_paths\": {} }},\n",
        rep.v80_cfg_multi_hop_paths,
        rep.v80_cfg_cross_file_paths,
        rep.v80_cfg_provenance_6bit_verified_paths,
        rep.v80_cfg_checked_u128_verified_paths,
        rep.v80_cfg_ast_hazard_blocked_paths,
        rep.v80_cfg_order_violation_paths
    ));
    s.push_str(&format!(
        "  \"v58_cpi_guard_reload_and_cei\": {{ \"transfer_checked_reload_sites\": {}, \"cpi_signer_seeds_sites\": {}, \"close_account_revoke_sites\": {}, \"emit_cpi_return_data_sites\": {}, \"burn_sync_native_sites\": {}, \"findings\": {} }},\n",
        rep.v58_transfer_checked_reload_sites,
        rep.v58_cpi_signer_seeds_sites,
        rep.v58_close_account_revoke_sites,
        rep.v58_emit_cpi_return_data_sites,
        rep.v58_burn_sync_native_sites,
        rep.v58_findings_count
    ));
    s.push_str(&format!(
        "  \"v59_token2022_init_and_pause\": {{ \"init_transfer_fee_sites\": {}, \"init_interest_scaled_sites\": {}, \"immutable_owner_memo_sites\": {}, \"transfer_hook_init_sites\": {}, \"pausable_freeze_sites\": {}, \"findings\": {} }},\n",
        rep.v59_init_transfer_fee_sites,
        rep.v59_init_interest_scaled_sites,
        rep.v59_immutable_owner_memo_sites,
        rep.v59_transfer_hook_init_sites,
        rep.v59_pausable_freeze_sites,
        rep.v59_findings_count
    ));
    s.push_str(&format!(
        "  \"v60_clock_vesting_timelock\": {{ \"clock_unix_cast_sites\": {}, \"vesting_cliff_div_sites\": {}, \"timelock_grace_sites\": {}, \"epoch_schedule_sites\": {}, \"auction_expiry_slot_sites\": {}, \"findings\": {} }},\n",
        rep.v60_clock_unix_cast_sites,
        rep.v60_vesting_cliff_div_sites,
        rep.v60_timelock_grace_sites,
        rep.v60_epoch_schedule_sites,
        rep.v60_auction_expiry_slot_sites,
        rep.v60_findings_count
    ));
    s.push_str(&format!(
        "  \"v61_pda_seed_ata_system\": {{ \"pda_try_find_sites\": {}, \"ata_idempotent_create_sites\": {}, \"ata_address_verify_sites\": {}, \"system_create_account_sites\": {}, \"pda_pool_signer_reuse_sites\": {}, \"findings\": {} }},\n",
        rep.v61_pda_try_find_sites,
        rep.v61_ata_idempotent_create_sites,
        rep.v61_ata_address_verify_sites,
        rep.v61_system_create_account_sites,
        rep.v61_pda_pool_signer_reuse_sites,
        rep.v61_findings_count
    ));
    s.push_str(&format!(
        "  \"v62_oracle_stake_jito_alut_attest\": {{ \"oracle_feed_freshness_sites\": {}, \"native_stake_lockup_sites\": {}, \"jito_bundle_tip_sites\": {}, \"alut_freeze_close_sites\": {}, \"sgattest_pda_gate_sites\": {}, \"findings\": {} }},\n",
        rep.v62_oracle_feed_freshness_sites,
        rep.v62_native_stake_lockup_sites,
        rep.v62_jito_bundle_tip_sites,
        rep.v62_alut_freeze_close_sites,
        rep.v62_sgattest_pda_gate_sites,
        rep.v62_findings_count
    ));
    s.push_str(&format!(
        "  \"v90_sbf_engine\": {{ \"multi_hop_paths\": {}, \"cross_file_paths\": {}, \"provenance_7bit_verified_paths\": {}, \"checked_u128_verified_paths\": {}, \"ast_hazard_blocked_paths\": {}, \"cfg_order_violation_paths\": {}, \"cei_lifecycle_violation_paths\": {} }},\n",
        rep.v90_sbf_multi_hop_paths,
        rep.v90_sbf_cross_file_paths,
        rep.v90_sbf_provenance_7bit_verified_paths,
        rep.v90_sbf_checked_u128_verified_paths,
        rep.v90_sbf_ast_hazard_blocked_paths,
        rep.v90_sbf_cfg_order_violation_paths,
        rep.v90_sbf_cei_lifecycle_violation_paths
    ));
    s.push_str(&format!(
        "  \"v63_token2022_hook_perm_delegate_ct\": {{ \"transfer_hook_execute_sites\": {}, \"permanent_delegate_guard_sites\": {}, \"confidential_transfer_zk_sites\": {}, \"transfer_fee_withheld_sites\": {}, \"default_state_close_auth_sites\": {}, \"findings\": {} }},\n",
        rep.v63_transfer_hook_execute_sites,
        rep.v63_permanent_delegate_guard_sites,
        rep.v63_confidential_transfer_zk_sites,
        rep.v63_transfer_fee_withheld_sites,
        rep.v63_default_state_close_auth_sites,
        rep.v63_findings_count
    ));
    s.push_str(&format!(
        "  \"v64_amm_clmm_tick_rounding_pool\": {{ \"clmm_tick_crossing_sites\": {}, \"clmm_sqrt_price_rounding_sites\": {}, \"amm_k_invariant_swap_sites\": {}, \"clmm_fee_growth_collect_sites\": {}, \"amm_first_depositor_lp_sites\": {}, \"findings\": {} }},\n",
        rep.v64_clmm_tick_crossing_sites,
        rep.v64_clmm_sqrt_price_rounding_sites,
        rep.v64_amm_k_invariant_swap_sites,
        rep.v64_clmm_fee_growth_collect_sites,
        rep.v64_amm_first_depositor_lp_sites,
        rep.v64_findings_count
    ));
    s.push_str(&format!(
        "  \"v65_oracle_flashloan_drain\": {{ \"spot_vs_twap_oracle_sites\": {}, \"flashloan_repay_stack_sites\": {}, \"oracle_neg_expo_zero_sites\": {}, \"vault_donation_shock_sites\": {}, \"liquidation_bad_debt_sites\": {}, \"findings\": {} }},\n",
        rep.v65_spot_vs_twap_oracle_sites,
        rep.v65_flashloan_repay_stack_sites,
        rep.v65_oracle_neg_expo_zero_sites,
        rep.v65_vault_donation_shock_sites,
        rep.v65_liquidation_bad_debt_sites,
        rep.v65_findings_count
    ));
    s.push_str(&format!(
        "  \"v66_anchor_pinocchio_realloc_close\": {{ \"realloc_zero_init_rent_sites\": {}, \"close_revival_disc_sites\": {}, \"pinocchio_borrow_mut_sites\": {}, \"init_if_needed_dust_sites\": {}, \"remaining_accounts_cosplay_sites\": {}, \"findings\": {} }},\n",
        rep.v66_realloc_zero_init_rent_sites,
        rep.v66_close_revival_disc_sites,
        rep.v66_pinocchio_borrow_mut_sites,
        rep.v66_init_if_needed_dust_sites,
        rep.v66_remaining_accounts_cosplay_sites,
        rep.v66_findings_count
    ));
    s.push_str(&format!(
        "  \"v67_cpi_reentrancy_cei_cross_program\": {{ \"cpi_reentrancy_cei_sites\": {}, \"cross_program_priv_leak_sites\": {}, \"cpi_return_data_origin_sites\": {}, \"post_cpi_lamport_conserve_sites\": {}, \"sgattest_v90_pda_gate_sites\": {}, \"findings\": {} }},\n",
        rep.v67_cpi_reentrancy_cei_sites,
        rep.v67_cross_program_priv_leak_sites,
        rep.v67_cpi_return_data_origin_sites,
        rep.v67_post_cpi_lamport_conserve_sites,
        rep.v67_sgattest_v90_pda_gate_sites,
        rep.v67_findings_count
    ));
    s.push_str(&format!(
        "  \"v100_sbf_cpi_engine\": {{ \"multi_hop_paths\": {}, \"cross_file_paths\": {}, \"provenance_8bit_verified_paths\": {}, \"checked_u128_verified_paths\": {}, \"ast_hazard_blocked_paths\": {}, \"cfg_order_violation_paths\": {}, \"cei_lifecycle_violation_paths\": {}, \"cpi_authority_pda_violation_paths\": {} }},\n",
        rep.v100_sbf_cpi_multi_hop_paths,
        rep.v100_sbf_cpi_cross_file_paths,
        rep.v100_sbf_cpi_provenance_8bit_verified_paths,
        rep.v100_sbf_cpi_checked_u128_verified_paths,
        rep.v100_sbf_cpi_ast_hazard_blocked_paths,
        rep.v100_sbf_cpi_cfg_order_violation_paths,
        rep.v100_sbf_cpi_cei_lifecycle_violation_paths,
        rep.v100_sbf_cpi_authority_pda_violation_paths
    ));
    s.push_str(&format!(
        "  \"v68_lut_v0_tx_sysvar_cpi_signer\": {{ \"lut_authority_sites\": {}, \"sysvar_introspection_sites\": {}, \"dynamic_cpi_dispatch_sites\": {}, \"pda_user_bump_sites\": {}, \"remaining_accounts_cpi_sites\": {}, \"findings\": {} }},\n",
        rep.v68_lut_authority_sites,
        rep.v68_sysvar_introspection_sites,
        rep.v68_dynamic_cpi_dispatch_sites,
        rep.v68_pda_user_bump_sites,
        rep.v68_remaining_accounts_cpi_sites,
        rep.v68_findings_count
    ));
    s.push_str(&format!(
        "  \"v69_jito_mev_bundle_tip_priority_fee\": {{ \"jito_tip_sites\": {}, \"priority_fee_rebate_sites\": {}, \"mev_routed_swap_sites\": {}, \"keeper_auction_decay_sites\": {}, \"backrun_rebate_sites\": {}, \"findings\": {} }},\n",
        rep.v69_jito_tip_sites,
        rep.v69_priority_fee_rebate_sites,
        rep.v69_mev_routed_swap_sites,
        rep.v69_keeper_auction_decay_sites,
        rep.v69_backrun_rebate_sites,
        rep.v69_findings_count
    ));
    s.push_str(&format!(
        "  \"v70_token2022_cpi_guard_transfer_hook_ext\": {{ \"cpi_guard_sites\": {}, \"scaled_ui_amount_sites\": {}, \"interest_bearing_sites\": {}, \"metadata_group_sites\": {}, \"extra_account_meta_sites\": {}, \"findings\": {} }},\n",
        rep.v70_cpi_guard_sites,
        rep.v70_scaled_ui_amount_sites,
        rep.v70_interest_bearing_sites,
        rep.v70_metadata_group_sites,
        rep.v70_extra_account_meta_sites,
        rep.v70_findings_count
    ));
    s.push_str(&format!(
        "  \"v71_anchor_pinocchio_zerocopy_close_realloc\": {{ \"zero_copy_alignment_sites\": {}, \"pinocchio_alias_realloc_sites\": {}, \"borsh_trailing_bytes_sites\": {}, \"post_cpi_close_revival_sites\": {}, \"init_space_overflow_sites\": {}, \"findings\": {} }},\n",
        rep.v71_zero_copy_alignment_sites,
        rep.v71_pinocchio_alias_realloc_sites,
        rep.v71_borsh_trailing_bytes_sites,
        rep.v71_post_cpi_close_revival_sites,
        rep.v71_init_space_overflow_sites,
        rep.v71_findings_count
    ));
    s.push_str(&format!(
        "  \"v72_perp_lending_lst_gov_attest\": {{ \"perp_funding_sites\": {}, \"lending_emode_sites\": {}, \"lst_stake_pool_sites\": {}, \"gov_timelock_sites\": {}, \"sgattest_v100_sites\": {}, \"findings\": {} }},\n",
        rep.v72_perp_funding_sites,
        rep.v72_lending_emode_sites,
        rep.v72_lst_stake_pool_sites,
        rep.v72_gov_timelock_sites,
        rep.v72_sgattest_v100_sites,
        rep.v72_findings_count
    ));
    s.push_str(&format!("  \"total_findings\": {},\n", rep.findings.len()));
    s.push_str(&format!(
        "  \"by_severity\": {{ \"CRITICAL\": {}, \"HIGH\": {}, \"MEDIUM\": {}, \"LOW\": {} }},\n",
        rep.critical_count, rep.high_count, rep.medium_count, rep.low_count
    ));
    s.push_str("  \"by_rule\": {");
    for (idx, (k, v)) in rep.by_rule.iter().enumerate() {
        if idx > 0 {
            s.push_str(", ");
        }
        s.push_str(&format!("\"{}\": {}", json_escape(k), v));
    }
    s.push_str("},\n");
    s.push_str(&format!(
        "  \"sarif_sha256\": \"{}\",\n",
        rep.sarif_sha256_hex
    ));
    s.push_str(&format!(
        "  \"lsp_sha256\": \"{}\",\n",
        rep.lsp_sha256_hex
    ));
    s.push_str("  \"findings\": [\n");
    for (idx, f) in rep.findings.iter().enumerate() {
        let comma = if idx + 1 < rep.findings.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"file\":\"{}\",\"line\":{},\"column\":{},\"rule_id\":\"{}\",\"severity\":\"{}\",\"symbol\":\"{}\",\"message\":\"{}\",\"fingerprint\":\"{}\"}}{}\n",
            json_escape(&f.file_uri),
            f.line,
            f.column,
            json_escape(f.rule_id),
            f.severity.as_str(),
            json_escape(&f.symbol),
            json_escape(&f.message),
            f.fingerprint_sha256,
            comma
        ));
    }
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

pub fn render_workspace_markdown(rep: &WorkspaceScanReport) -> String {
    let mut s = String::with_capacity(4096);
    s.push_str("# SolGuard CLI v10.0.0 -- Workspace Security Report\n\n");
    s.push_str(&format!(
        "- **v10.0.0 Full-Byte 8-Bit SBF CPI-Authority, PDA-Seed, LUT/Sysvar & 22-Detector Provenance Engine (Suites 68..72)**: `{}` multi-hop paths (`{}` cross-file), `{}` full 8-bit provenance verified, `{}` checked-u128 verified, `{}` 22-detector hazard blocked, `{}` CFG-order violations, `{}` CEI/lifecycle violations, `{}` CPI-authority/PDA/LUT violations, `{}` Suite 68..72 findings\n",
        rep.v100_sbf_cpi_multi_hop_paths,
        rep.v100_sbf_cpi_cross_file_paths,
        rep.v100_sbf_cpi_provenance_8bit_verified_paths,
        rep.v100_sbf_cpi_checked_u128_verified_paths,
        rep.v100_sbf_cpi_ast_hazard_blocked_paths,
        rep.v100_sbf_cpi_cfg_order_violation_paths,
        rep.v100_sbf_cpi_cei_lifecycle_violation_paths,
        rep.v100_sbf_cpi_authority_pda_violation_paths,
        rep.v68_findings_count
            + rep.v69_findings_count
            + rep.v70_findings_count
            + rep.v71_findings_count
            + rep.v72_findings_count
    ));
    s.push_str(&format!(
        "- **v9.0.0 SBF Reentrancy, CEI Ordering & 7-Bit Account-Lifecycle Provenance Engine (Suites 63..67)**: `{}` multi-hop paths (`{}` cross-file), `{}` full 7-bit provenance verified, `{}` checked-u128 verified, `{}` 18-detector hazard blocked, `{}` CFG-order violations, `{}` CEI/lifecycle violations, `{}` Suite 63..67 findings\n",
        rep.v90_sbf_multi_hop_paths,
        rep.v90_sbf_cross_file_paths,
        rep.v90_sbf_provenance_7bit_verified_paths,
        rep.v90_sbf_checked_u128_verified_paths,
        rep.v90_sbf_ast_hazard_blocked_paths,
        rep.v90_sbf_cfg_order_violation_paths,
        rep.v90_sbf_cei_lifecycle_violation_paths,
        rep.v63_findings_count
            + rep.v64_findings_count
            + rep.v65_findings_count
            + rep.v66_findings_count
            + rep.v67_findings_count
    ));
    s.push_str(&format!(
        "- **v8.0.0 CFG-Order & 6-Bit Structural AST/CFG Hazard Engine (Suites 58..62)**: `{}` multi-hop paths (`{}` cross-file), `{}` full 6-bit provenance verified, `{}` checked-u128 verified, `{}` AST/CFG-hazard blocked, `{}` CFG-order violations, `{}` Suite 58..62 findings\n",
        rep.v80_cfg_multi_hop_paths,
        rep.v80_cfg_cross_file_paths,
        rep.v80_cfg_provenance_6bit_verified_paths,
        rep.v80_cfg_checked_u128_verified_paths,
        rep.v80_cfg_ast_hazard_blocked_paths,
        rep.v80_cfg_order_violation_paths,
        rep.v58_findings_count
            + rep.v59_findings_count
            + rep.v60_findings_count
            + rep.v61_findings_count
            + rep.v62_findings_count
    ));
    s.push_str(&format!(
        "- **v7.0.0 Structural AST-Hazard & 5-Bit Provenance Engine (Suites 53..57)**: `{}` multi-hop paths (`{}` cross-file), `{}` full 5-bit provenance verified, `{}` checked-u128 verified, `{}` AST-hazard blocked, `{}` Suite 53..57 findings\n",
        rep.v70_ast_multi_hop_paths,
        rep.v70_ast_cross_file_paths,
        rep.v70_ast_provenance_5bit_verified_paths,
        rep.v70_ast_checked_u128_verified_paths,
        rep.v70_ast_hazard_blocked_paths,
        rep.v53_findings_count
            + rep.v54_findings_count
            + rep.v55_findings_count
            + rep.v56_findings_count
            + rep.v57_findings_count
    ));
    s.push_str(&format!(
        "- **v6.0.0 Symbolic-Invariant & Guard-Provenance Engine (Suites 48..52)**: `{}` multi-hop paths (`{}` cross-file), `{}` full 4-bit provenance verified, `{}` checked-u128 verified, `{}` Suite 48..52 findings\n",
        rep.v60_symbolic_multi_hop_paths,
        rep.v60_symbolic_cross_file_paths,
        rep.v60_symbolic_provenance_verified_paths,
        rep.v60_symbolic_checked_u128_verified_paths,
        rep.v48_findings_count
            + rep.v49_findings_count
            + rep.v50_clmm_findings_count
            + rep.v51_findings_count
            + rep.v52_findings_count
    ));
    s.push_str(&format!(
        "- **v5.0.0 Interprocedural Call-Graph Engine**: `{}` functions indexed, `{}` Anchor `#[derive(Accounts)]` structs indexed, `{}` call edges (`{}` cross-file), max call depth `{}`, `{}` cycles broken, `{}` multi-hop taint paths (`{}` cross-file)\n",
        rep.v50_graph_functions_indexed,
        rep.v50_graph_accounts_structs_indexed,
        rep.v50_graph_call_edges_resolved,
        rep.v50_graph_cross_file_edges_resolved,
        rep.v50_graph_max_call_depth,
        rep.v50_graph_cycles_broken,
        rep.v50_graph_multi_hop_taint_paths,
        rep.v50_graph_cross_file_taint_paths
    ));
    s.push_str(&format!(
        "- **Suite 47 Interprocedural Gov Timelock, Bridge VAA, ZK Nullifier, Blinks Paymaster & Agave v2 ALUT**: `{}` gov-timelock sites, `{}` bridge-vaa sites, `{}` zk-nullifier sites, `{}` blinks-paymaster sites, `{}` agave-alut sites, `{}` Suite 47 findings\n",
        rep.v47_gov_timelock_sites,
        rep.v47_bridge_vaa_sites,
        rep.v47_zk_nullifier_sites,
        rep.v47_blinks_paymaster_sites,
        rep.v47_agave_alut_upgrade_sites,
        rep.v47_findings_count
    ));
    s.push_str(&format!(
        "  \"v60_symbolic_engine\": {{ \"multi_hop_paths\": {}, \"cross_file_paths\": {}, \"provenance_verified_paths\": {}, \"checked_u128_verified_paths\": {} }},\n",
        rep.v60_symbolic_multi_hop_paths,
        rep.v60_symbolic_cross_file_paths,
        rep.v60_symbolic_provenance_verified_paths,
        rep.v60_symbolic_checked_u128_verified_paths
    ));
    s.push_str(&format!(
        "  \"v48_anchor_cpi_account_invariants\": {{ \"unchecked_cpi_owner_sites\": {}, \"close_dust_revival_sites\": {}, \"has_one_pda_desync_sites\": {}, \"mut_dup_self_transfer_sites\": {}, \"rem_priv_relay_sites\": {}, \"findings\": {} }},\n",
        rep.v48_unchecked_cpi_owner_sites,
        rep.v48_close_dust_revival_sites,
        rep.v48_has_one_pda_desync_sites,
        rep.v48_mut_dup_self_transfer_sites,
        rep.v48_rem_priv_relay_sites,
        rep.v48_findings_count
    ));
    s.push_str(&format!(
        "  \"v49_token2022_deep_extensions\": {{ \"hook_extrameta_sites\": {}, \"transfer_fee_net_delta_sites\": {}, \"perm_delegate_onboard_sites\": {}, \"confidential_apply_sites\": {}, \"scaled_ui_multiplier_sites\": {}, \"findings\": {} }},\n",
        rep.v49_hook_extrameta_sites,
        rep.v49_transfer_fee_net_delta_sites,
        rep.v49_perm_delegate_onboard_sites,
        rep.v49_confidential_apply_sites,
        rep.v49_scaled_ui_multiplier_sites,
        rep.v49_findings_count
    ));
    s.push_str(&format!(
        "  \"v50_clmm_tick_amm_invariants\": {{ \"clmm_tick_cross_sites\": {}, \"clmm_fee_growth_sites\": {}, \"clmm_zero_liq_poke_sites\": {}, \"amm_multihop_k_sites\": {}, \"vault_dead_shares_sites\": {}, \"findings\": {} }},\n",
        rep.v50_clmm_tick_cross_sites,
        rep.v50_clmm_fee_growth_sites,
        rep.v50_clmm_zero_liq_poke_sites,
        rep.v50_amm_multihop_k_sites,
        rep.v50_vault_dead_shares_sites,
        rep.v50_clmm_findings_count
    ));
    s.push_str(&format!(
        "  \"v51_mev_jito_oracle_flashloan\": {{ \"jito_tip_sandwich_sites\": {}, \"oracle_conf_expo_sites\": {}, \"flashloan_sysvar_sites\": {}, \"perp_funding_liq_sites\": {}, \"nonce_alt_frontrun_sites\": {}, \"findings\": {} }},\n",
        rep.v51_jito_tip_sandwich_sites,
        rep.v51_oracle_conf_expo_sites,
        rep.v51_flashloan_sysvar_sites,
        rep.v51_perp_funding_liq_sites,
        rep.v51_nonce_alt_frontrun_sites,
        rep.v51_findings_count
    ));
    s.push_str(&format!(
        "  \"v52_attestation_gov_svm\": {{ \"attest_pda_consume_sites\": {}, \"cpi_retdata_parse_sites\": {}, \"gov_timelock_exec_sites\": {}, \"zk_nullifier_spend_sites\": {}, \"bpf_v4_upgrade_sites\": {}, \"findings\": {} }},\n",
        rep.v52_attest_pda_consume_sites,
        rep.v52_cpi_retdata_parse_sites,
        rep.v52_gov_timelock_exec_sites,
        rep.v52_zk_nullifier_spend_sites,
        rep.v52_bpf_v4_upgrade_sites,
        rep.v52_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 46 Interprocedural Flash-Loan, Vault Rounding, AMM Slippage, Perp Margin & Lending Liquidation**: `{}` flash-introspect sites, `{}` vault-rounding sites, `{}` amm-k-slippage sites, `{}` perp-margin sites, `{}` lending-liq sites, `{}` Suite 46 findings\n",
        rep.v46_flash_introspect_sites,
        rep.v46_vault_rounding_sites,
        rep.v46_amm_k_slippage_sites,
        rep.v46_perp_margin_sites,
        rep.v46_lending_liq_sites,
        rep.v46_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 45 Interprocedural Token-2022 Hook Reentrancy, Fee-Transfer, PermanentDelegate, Oracle Conf & Exponent**: `{}` t22-hook sites, `{}` t22-fee-credit sites, `{}` t22-perm-del sites, `{}` oracle-conf sites, `{}` oracle-expo sites, `{}` Suite 45 findings\n",
        rep.v45_t22_hook_reentrancy_sites,
        rep.v45_t22_fee_credit_sites,
        rep.v45_t22_perm_del_sites,
        rep.v45_oracle_conf_taint_sites,
        rep.v45_oracle_expo_scale_sites,
        rep.v45_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 44 Interprocedural PDA Seed Domain, Close Revival, Duplicate Alias, Realloc Resize & Lazy-Init**: `{}` pda-seed sites, `{}` close-revival sites, `{}` dup-alias sites, `{}` realloc-resize sites, `{}` lazy-init sites, `{}` Suite 44 findings\n",
        rep.v44_pda_seed_domain_sites,
        rep.v44_close_revival_sites,
        rep.v44_duplicate_alias_sites,
        rep.v44_realloc_resize_sites,
        rep.v44_lazy_init_takeover_sites,
        rep.v44_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 43 Interprocedural Multi-Hop CPI Target, PDA Signer Leak, Extra-Accounts Relay, Post-CPI Reload & Return-Data**: `{}` cpi-target sites, `{}` pda-signer sites, `{}` rem-relay sites, `{}` post-cpi-reload sites, `{}` return-data sites, `{}` Suite 43 findings\n",
        rep.v43_cpi_target_taint_sites,
        rep.v43_pda_signer_leak_sites,
        rep.v43_rem_accounts_relay_sites,
        rep.v43_post_cpi_reload_sites,
        rep.v43_cpi_return_data_sites,
        rep.v43_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 42 SVM Agave v2 ALUT Freeze/Deactivation, ComputeBudget Priority-Fee, BPF Upgradeable Buffer, StakeProgram v4 Lockup & Loaded-Account Data Size/CPI Depth**: `{}` alut-freeze sites, `{}` compute-budget sites, `{}` bpf-buffer sites, `{}` stake-v4 sites, `{}` loaded-data-cpi sites, `{}` Suite 42 findings\n",
        rep.v42_agave_alut_freeze_sites,
        rep.v42_compute_budget_fee_sites,
        rep.v42_bpf_upgrade_buffer_sites,
        rep.v42_stake_v4_lockup_sites,
        rep.v42_svm_loaded_data_cpi_sites,
        rep.v42_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 41 Solana Actions/Blinks Domain & Durable Nonce, Anchor v0.31 InitSpace/Realloc, `emit_cpi!` Event Authority & `remaining_accounts` `InterfaceAccount` Cosplay**: `{}` blink-domain sites, `{}` blink-nonce sites, `{}` init-space sites, `{}` emit-cpi sites, `{}` rem-cosplay sites, `{}` Suite 41 findings\n",
        rep.v41_blink_domain_expiry_sites,
        rep.v41_blink_durable_nonce_sites,
        rep.v41_anchor_init_space_sites,
        rep.v41_anchor_event_cpi_sites,
        rep.v41_anchor_rem_cosplay_sites,
        rep.v41_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 40 Compressed NFT Bubblegum v2 Leaf & Collection, Light ZK Compression v2 Groth16 & Compressed-Token Pool & cNFT Escrow Nonce**: `{}` bgum-leaf sites, `{}` bgum-collection sites, `{}` light-zk-v2 sites, `{}` compressed-pool sites, `{}` cnft-escrow sites, `{}` Suite 40 findings\n",
        rep.v40_bgum_v2_leaf_sites,
        rep.v40_bgum_v2_collection_sites,
        rep.v40_light_zk_v2_proof_sites,
        rep.v40_light_compressed_pool_sites,
        rep.v40_cnft_escrow_nonce_sites,
        rep.v40_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 39 Token-2022 Confidential Transfers v2, Confidential Mint/Burn Supply, CPI Guard Lock, Required Memo + Scaled-UI & Default-Frozen Group**: `{}` conf-transfer sites, `{}` conf-mint-burn sites, `{}` cpi-guard sites, `{}` memo-scaled-ui sites, `{}` default-frozen-group sites, `{}` Suite 39 findings\n",
        rep.v39_t22_conf_transfer_sites,
        rep.v39_t22_conf_mint_burn_sites,
        rep.v39_t22_cpi_guard_lock_sites,
        rep.v39_t22_memo_scaled_ui_sites,
        rep.v39_t22_default_frozen_group_sites,
        rep.v39_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 38 Pyth Pull v2 Receiver, Wormhole Accumulator VAA, Switchboard On-Demand SGX/VRF & Dual-Oracle Circuit Breaker**: `{}` pyth-pull-v2 sites, `{}` wormhole-vaa sites, `{}` sb-ondemand-feed sites, `{}` sb-ondemand-vrf sites, `{}` dual-oracle-breaker sites, `{}` Suite 38 findings\n",
        rep.v38_pyth_pull_v2_sites,
        rep.v38_pyth_wormhole_vaa_sites,
        rep.v38_sb_ondemand_feed_sites,
        rep.v38_sb_ondemand_vrf_sites,
        rep.v38_dual_oracle_breaker_sites,
        rep.v38_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 37 Perena Numeraire StableSwap Seed-Pool Peg/Virtual-Price/Ramp, Loopscale Orderbook Loan/Collateral-Haircut/Settlement, Raydium LaunchLab Curve Graduation/Vesting/Migration, Tensor Swap NFT AMM Curve-Delta/Royalty/Escrow & Helium SubDAO veHNT/DC-Burn/Epoch Score**: `{}` perena-numeraire sites, `{}` loopscale-loan sites, `{}` raydium-launchlab sites, `{}` tensor-swap sites, `{}` helium-subdao sites, `{}` Suite 37 findings\n",
        rep.v37_perena_numeraire_sites,
        rep.v37_loopscale_loan_sites,
        rep.v37_raydium_launchlab_sites,
        rep.v37_tensor_swap_sites,
        rep.v37_helium_subdao_sites,
        rep.v37_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 36 Kamino Multiply Flash-Loop LTV/Slippage/Rebalance, Meteora DAMM v2 Dynamic-Fee-Scheduler/Sqrt-Price/Position-Split, Solayer sUSD T-Bill Yield-Rebase/Mint-Redeem/Epoch-Cap, Exponent PT/YT Fixed-Yield Maturity/Strip/Implied-Rate & Squads Smart Account Policy/Spending-Limit/Session-Scope**: `{}` kamino-multiply sites, `{}` meteora-damm sites, `{}` solayer-susd sites, `{}` exponent-pt-yt sites, `{}` squads-smart-acct sites, `{}` Suite 36 findings\n",
        rep.v36_kamino_multiply_sites,
        rep.v36_meteora_damm_sites,
        rep.v36_solayer_susd_sites,
        rep.v36_exponent_pt_yt_sites,
        rep.v36_squads_smart_acct_sites,
        rep.v36_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 35 Jito TipRouter NCN Quorum/Merkle, Jupiter Perps JLP Oracle/AUM/Leverage, Wormhole NTT Transceiver Quorum/Rate-Limit/Replay, PumpAmm Constant-Product/LP-Burn/Fee & Drift Vault/IF Cooldown/Equity/Deficit**: `{}` jito-tip-router sites, `{}` jup-perps sites, `{}` wormhole-ntt sites, `{}` pump-amm sites, `{}` drift-vault sites, `{}` Suite 35 findings\n",
        rep.v35_jito_tip_router_sites,
        rep.v35_jup_perps_sites,
        rep.v35_wormhole_ntt_sites,
        rep.v35_pump_amm_sites,
        rep.v35_drift_vault_sites,
        rep.v35_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 34 Raydium CPMM Constant-Product/Observation, Meteora DBC Q64.64 Sqrt-Price/Migration, Marginfi v2 Bank Weights/Health, Phoenix CLOB Seat/Tick-Lot/STP & Fragmetric Restake Receipt/Queue/Slash**: `{}` raydium-cpmm sites, `{}` meteora-dbc sites, `{}` marginfi-bank sites, `{}` phoenix-clob sites, `{}` fragmetric-restake sites, `{}` Suite 34 findings\n",
        rep.v34_raydium_cpmm_sites,
        rep.v34_meteora_dbc_sites,
        rep.v34_marginfi_bank_sites,
        rep.v34_phoenix_clob_sites,
        rep.v34_fragmetric_restake_sites,
        rep.v34_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 33 SwitchboardSurge TEE Quote/Staleness, Kamino kVault Alloc/Idle Liquidity, Jupiter DCA Keeper Cycle/Slippage, deBridge DLN Order Hash/Replay & Lending E-Mode Category LTV**: `{}` switchboard-surge sites, `{}` kamino-kvault sites, `{}` jupiter-dca sites, `{}` debridge-dln sites, `{}` emode-ltv sites, `{}` Suite 33 findings\n",
        rep.v33_switchboard_surge_sites,
        rep.v33_kamino_kvault_sites,
        rep.v33_jupiter_dca_sites,
        rep.v33_debridge_dln_sites,
        rep.v33_emode_ltv_sites,
        rep.v33_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 32 Sanctum LST SOL-Value-Calculator, Metaplex Core Plugin/Freeze Delegate, Perp Insurance Drawdown/ADL, Token-2022 Group Member Cap/Metadata Pointer & Loader-v4 Upgrade Timelock/Buffer Close**: `{}` sanctum-lst sites, `{}` mpl-core-plugin sites, `{}` perp-insurance-adl sites, `{}` t22-group-metadata sites, `{}` loader-v4-upgrade sites, `{}` Suite 32 findings\n",
        rep.v32_sanctum_lst_sites,
        rep.v32_mpl_core_plugin_sites,
        rep.v32_perp_insurance_adl_sites,
        rep.v32_t22_group_metadata_sites,
        rep.v32_loader_v4_upgrade_sites,
        rep.v32_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 31 MagicBlock Ephemeral Rollup Delegation, Solana Actions/Blinks Gasless Paymaster, CLOB Orderbook STP/Post-Only, Token Vesting Cliff-Cancel/Overdraw & Dutch Auction Floor/Sealed-Bid Reveal**: `{}` ephemeral-rollup sites, `{}` blinks-paymaster sites, `{}` clob-orderbook sites, `{}` vesting-stream sites, `{}` dutch-auction sites, `{}` Suite 31 findings\n",
        rep.v31_ephemeral_rollup_sites,
        rep.v31_blinks_paymaster_sites,
        rep.v31_clob_orderbook_sites,
        rep.v31_vesting_stream_sites,
        rep.v31_dutch_auction_sites,
        rep.v31_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 30 Jito Restaking / NCN Slashing, Cross-Chain CCTP / Hyperlane ISM Domain-Replay & Nonce-Bitmap, `WSOL` `SyncNative` / Unwrap Lamport-Sweep, RWA `sRFC-37` Token-ACL Sanctions & MetaDAO Futarchy TWAP Settlement**: `{}` restaking-ncn sites, `{}` cctp-hyperlane sites, `{}` wsol-sync-native sites, `{}` srfc37-token-acl sites, `{}` futarchy-market sites, `{}` Suite 30 findings\n",
        rep.v30_restaking_ncn_sites,
        rep.v30_cctp_hyperlane_sites,
        rep.v30_wsol_sync_native_sites,
        rep.v30_srfc37_token_acl_sites,
        rep.v30_futarchy_market_sites,
        rep.v30_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 29 On-Chain VRF Randomness Callback, Ephemeral Session-Key Delegation, Meteora DLMM `BinArray` Alignment/Dedup, Native `StakeAccount` Authority/Lockup/Commission & Permissionless Keeper/Crank Bounty**: `{}` vrf-callback sites, `{}` session-key sites, `{}` dlmm-bin-array sites, `{}` native-stake sites, `{}` keeper-crank sites, `{}` Suite 29 findings\n",
        rep.v29_vrf_callback_sites,
        rep.v29_session_key_sites,
        rep.v29_dlmm_bin_array_sites,
        rep.v29_native_stake_sites,
        rep.v29_keeper_crank_sites,
        rep.v29_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 28 SIMD-0075 `Secp256r1` Passkey, Squads v4 Multisig Threshold/Dedup/Stale-Batch, SPL Merkle Distributor Claim Bitmap/Domain, Bonding-Curve Graduation/LP Migration & Light-Protocol ZK-Compression Nullifier/Validity Proof**: `{}` passkey-secp256r1 sites, `{}` squads-multisig sites, `{}` merkle-airdrop sites, `{}` bonding-curve sites, `{}` zk-compression sites, `{}` Suite 28 findings\n",
        rep.v28_passkey_secp256r1_sites,
        rep.v28_squads_multisig_sites,
        rep.v28_merkle_airdrop_sites,
        rep.v28_bonding_curve_sites,
        rep.v28_zk_compression_sites,
        rep.v28_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 27 Token-2022 `CpiGuard`/`MemoTransfer`, Lending Liquidation-Bonus/Bad-Debt Rounding, SPL-Governance Flash-Vote Snapshot/Quorum, CLMM Tick-Array Crossing/Fee-Growth Underflow & Metaplex pNFT/Core `RuleSet` Royalty**: `{}` t22-cpi-memo sites, `{}` lending-liq-bad-debt sites, `{}` spl-gov-flash-vote sites, `{}` clmm-tick-array sites, `{}` pnft-ruleset sites, `{}` Suite 27 findings\n",
        rep.v27_t22_cpi_memo_sites,
        rep.v27_lending_liq_bad_debt_sites,
        rep.v27_spl_gov_flash_vote_sites,
        rep.v27_clmm_tick_array_sites,
        rep.v27_pnft_ruleset_sites,
        rep.v27_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 26 Token-2022 Hook Confidential CPI, Bubblegum/cNFT Merkle, Durable Nonce Ordering, `remaining_accounts` Slice Dedup & Stake-Pool Dust**: `{}` hook-conf sites, `{}` cnft-merkle sites, `{}` nonce-order sites, `{}` remaining-slice sites, `{}` stake-pool-dust sites, `{}` Suite 26 findings\n",
        rep.v26_hook_conf_sites,
        rep.v26_cnft_merkle_sites,
        rep.v26_nonce_order_sites,
        rep.v26_remaining_slice_sites,
        rep.v26_stake_pool_dust_sites,
        rep.v26_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 25 BPF Loader v3, ALT Stale-Index Swap, Oracle Neg-Expo/Conf/Staleness, DEX/Jito MEV Slippage & Bytemuck Zero-Copy Realloc**: `{}` bpf-v3 sites, `{}` alt-index sites, `{}` oracle-expo sites, `{}` dex-jito sites, `{}` bytemuck-realloc sites, `{}` Suite 25 findings\n",
        rep.v25_bpf_v3_sites,
        rep.v25_alt_index_sites,
        rep.v25_oracle_expo_sites,
        rep.v25_dex_jito_sites,
        rep.v25_bytemuck_realloc_sites,
        rep.v25_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 24 Token-2022 Deep Real-OSS Triage (Hook Signer-Prop/ExtraMeta PDA, PermDelegate/DefaultState Gov, Scaled/Interest Dust Math, Retained Close/Freeze Authority & Confidential TLV Order/Length)**: `{}` hook-meta sites, `{}` perm-delegate-gov sites, `{}` scaled-fee-dust sites, `{}` mint-auth-revoke sites, `{}` tlv-desync sites, `{}` Suite 24 findings\n",
        rep.v24_hook_meta_signer_sites,
        rep.v24_perm_delegate_gov_sites,
        rep.v24_scaled_fee_dust_sites,
        rep.v24_mint_authority_revoke_sites,
        rep.v24_tlv_desync_sites,
        rep.v24_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 23 CPI Return-Data, Versioned ALT, Durable Nonce, Transfer-Hook Interface & Shared `init_if_needed`**: `{}` return-data sites, `{}` ALT lookup sites, `{}` durable-nonce sites, `{}` transfer-hook-interface sites, `{}` shared-init-if-needed sites, `{}` Suite 23 findings\n",
        rep.v23_return_data_sites,
        rep.v23_alt_lookup_sites,
        rep.v23_durable_nonce_sites,
        rep.v23_transfer_hook_iface_sites,
        rep.v23_shared_init_if_needed_sites,
        rep.v23_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 22 Flash-Loan Vault Invariant, Checked Sysvar Introspection, Partial Lamport Rent, Unbounded Realloc/Vec & Clock Vesting**: `{}` checked-ix sites, `{}` flash-settlement sites, `{}` partial-lamport sites, `{}` dynamic-realloc/vec sites, `{}` clock-schedule sites, `{}` Suite 22 findings\n",
        rep.v22_checked_ix_loader_sites,
        rep.v22_flash_settlement_sites,
        rep.v22_partial_lamport_sub_sites,
        rep.v22_dynamic_realloc_vec_sites,
        rep.v22_clock_schedule_sites,
        rep.v22_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 21 Post-CPI Reload, T22 Mint Accept, Remaining Escalation, Closure Revival & Oracle Ratio**: `{}` post-CPI sites, `{}` T22 mint sites, `{}` remaining-priv sites, `{}` closure-revival sites, `{}` oracle-ratio sites, `{}` Suite 21 findings\n",
        rep.v21_post_cpi_sites_checked,
        rep.v21_t22_mint_accept_sites_checked,
        rep.v21_remaining_priv_sites_checked,
        rep.v21_closure_revival_sites_checked,
        rep.v21_oracle_ratio_sites_checked,
        rep.v21_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 20 Token-2022 Transfer-Hook, Confidential-Transfer, PDA Collision, ALT & Sysvar**: `{}` hook sites, `{}` confidential sites, `{}` PDA seed sites (`{}` cross-ix collisions), `{}` ALT sites, `{}` sysvar-ix sites, `{}` Suite 20 findings\n",
        rep.v20_transfer_hook_sites_checked,
        rep.v20_confidential_sites_checked,
        rep.v20_pda_seed_sites_checked,
        rep.v20_cross_ix_pda_collisions,
        rep.v20_alt_sites_checked,
        rep.v20_sysvar_ix_sites_checked,
        rep.v20_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 19 Interprocedural CPI Taint & Anchor v0.30/v0.31 Safety**: `{}` tainted CPI paths (`{}` cross-file), `{}` zero-copy `AccountLoader`s checked, `{}` `InterfaceAccount`s checked, `{}` Suite 19 findings\n",
        rep.v19_tainted_cpi_paths,
        rep.v19_cross_file_tainted_paths,
        rep.v19_anchor_v031_loaders_checked,
        rep.v19_interface_accounts_checked,
        rep.v19_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 18 Token-2022 Extensions & Auto-Remediation**: `{}` Suite 18 findings, `{}` SARIF 2.1.0 machine-applicable `fixes[]`, `{}` unified-diff patch hunks across `{}` files (`patch_sha256={}`)\n",
        rep.v18_findings_count,
        rep.sarif_fixes_count,
        rep.patch_hunks_count,
        rep.patch_files_count,
        &rep.patch_sha256_hex[..16]
    ));
    s.push_str(&format!(
        "- **Interprocedural Call Graph**: `{}` functions indexed, `{}` call edges (`{}` cross-file), `{}` Suite 14 findings\n",
        rep.interprocedural_functions_indexed,
        rep.interprocedural_call_edges,
        rep.interprocedural_cross_file_edges,
        rep.interprocedural_findings_count
    ));
    s.push_str(&format!(
        "- **Suite 17 `remaining_accounts` & Multi-Hop CPI Graph**: `{}` edges (`{}` cross-file, max depth `{}`), `{}` `remaining_accounts` handlers, `{}` Suite 17 findings\n",
        rep.v17_cpi_graph_edges,
        rep.v17_cross_file_cpi_edges,
        rep.v17_max_transitive_depth,
        rep.v17_remaining_accounts_handlers,
        rep.v17_findings_count
    ));
    s.push_str(&format!(
        "- **Anchor IDL Cross-Check**: `{}` IDL files parsed, `{}` instructions checked, `{}` accounts verified, `{}` drift findings\n",
        rep.idl_files_parsed,
        rep.idl_instructions_checked,
        rep.idl_accounts_checked,
        rep.idl_findings_count
    ));
    s.push_str(&format!(
        "- **Files Scanned**: `{}` (Discovered: `{}`, Excluded: `{}`, `exclude_tests={}`)\n",
        rep.files_scanned, rep.files_discovered, rep.files_excluded, rep.exclude_tests
    ));
    s.push_str(&format!(
        "- **Total Findings**: `{}` (`CRITICAL: {}`, `HIGH: {}`, `MEDIUM: {}`, `LOW: {}`)\n",
        rep.findings.len(),
        rep.critical_count,
        rep.high_count,
        rep.medium_count,
        rep.low_count
    ));
    s.push_str(&format!("- **Unified SARIF SHA-256**: `{}`\n\n", rep.sarif_sha256_hex));
    if rep.findings.is_empty() {
        s.push_str("No findings detected.\n");
    } else {
        s.push_str("| File | Line | Rule | Severity | Message |\n");
        s.push_str("| :--- | :---: | :---: | :---: | :--- |\n");
        for f in &rep.findings {
            s.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | {} |\n",
                f.file_uri,
                f.line,
                f.rule_id,
                f.severity.as_str(),
                f.message.replace('|', "/")
            ));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ws_01_solguardignore_matching() {
        let cfg = WorkspaceScanConfig {
            exclude_tests: true,
            ignore_patterns: DEFAULT_TEST_EXCLUDES.iter().map(|s| s.to_string()).collect(),
        };
        assert!(cfg.should_ignore("tests/integration_swap.rs"));
        assert!(cfg.should_ignore("rust-sdk/whirlpool/src/lib.rs"));
        assert!(cfg.should_ignore("programs/vault/src/math_test.rs"));
        assert!(cfg.should_ignore("programs/vault/src/test_helpers.rs"));
        assert!(!cfg.should_ignore("programs/whirlpool/src/instructions/swap.rs"));
        assert!(!cfg.should_ignore("programs/vault/src/lib.rs"));
    }

    #[test]
    fn test_ws_02_custom_ignore_lines() {
        let raw = "# comment\nlegacy/\n*_generated.rs\nsrc/mocks/fake.rs\n";
        let pats = parse_ignore_lines(raw);
        let cfg = WorkspaceScanConfig {
            exclude_tests: false,
            ignore_patterns: pats,
        };
        assert!(cfg.should_ignore("legacy/old.rs"));
        assert!(cfg.should_ignore("src/idl_generated.rs"));
        assert!(cfg.should_ignore("src/mocks/fake.rs"));
        assert!(!cfg.should_ignore("src/lib.rs"));
    }

    #[test]
    fn test_ws_03_workspace_scan_and_140b_attestation_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "sg_v12_ws_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("programs/app/src")).unwrap();
        fs::create_dir_all(tmp.join("tests")).unwrap();

        fs::write(
            tmp.join("programs/app/src/lib.rs"),
            r#"use anchor_lang::prelude::*;
#[program]
pub mod app {
    use super::*;
    pub fn log_msg(ctx: Context<LogMsg>) -> ProgramResult {
        msg!("GM {}", ctx.accounts.authority.key());
        Ok(())
    }
}
#[derive(Accounts)]
pub struct LogMsg<'info> { authority: Signer<'info> }
"#,
        )
        .unwrap();

        fs::write(
            tmp.join("tests/bad_test.rs"),
            r#"use anchor_lang::prelude::*;
#[program]
pub mod bad {
    use super::*;
    pub fn log_msg(ctx: Context<LogMsg>) -> ProgramResult {
        msg!("GM {}", ctx.accounts.authority.key());
        Ok(())
    }
}
#[derive(Accounts)]
pub struct LogMsg<'info> { authority: AccountInfo<'info> }
"#,
        )
        .unwrap();

        let cfg_raw = WorkspaceScanConfig::load_for_root(&tmp, false, None).unwrap();
        let rep_raw = scan_workspace_dir(&tmp, &cfg_raw).unwrap();
        assert_eq!(rep_raw.files_scanned, 2);
        assert_eq!(rep_raw.critical_count, 1);

        let cfg_prod = WorkspaceScanConfig::load_for_root(&tmp, true, None).unwrap();
        let rep_prod = scan_workspace_dir(&tmp, &cfg_prod).unwrap();
        assert_eq!(rep_prod.files_scanned, 1);
        assert_eq!(rep_prod.files_excluded, 1);
        assert_eq!(rep_prod.critical_count, 0);

        let att = rep_prod
            .build_attestation([0x11; 32], [0x22; 32], [0x33; 20], 254, 42)
            .unwrap();
        let bytes = att.to_bytes();
        assert_eq!(bytes.len(), 140);
        assert!(att.clean_critical_gate_passed());
        assert_eq!(att.sarif_sha256, rep_prod.sarif_sha256_bytes);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_ws_04_cross_file_interprocedural_vuln_and_validated_wrapper_clean() {
        let base = std::env::temp_dir().join(format!("sg_v14_ws_interproc_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/app/src/instructions")).unwrap();
        fs::create_dir_all(vuln_dir.join("programs/app/src/helpers")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/app/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/app/src/helpers")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/app/src/guards")).unwrap();

        fs::write(
            vuln_dir.join("programs/app/src/instructions/swap.rs"),
            r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SwapIxCtx<'info> {
    pub authority: Signer<'info>,
    /// CHECK: arbitrary unvalidated CPI callee
    pub dex_program: UncheckedAccount<'info>,
}
pub fn execute_swap(ctx: Context<SwapIxCtx>, amount: u64) -> Result<()> {
    let prog = ctx.accounts.dex_program.to_account_info();
    cpi_dispatch::invoke_dex(prog, amount)
}
"#,
        )
        .unwrap();
        fs::write(
            vuln_dir.join("programs/app/src/helpers/cpi_dispatch.rs"),
            r#"use anchor_lang::prelude::*;
pub fn invoke_dex(target_prog: AccountInfo, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(target_prog, SwapIx {});
    swap(cpi_ctx, amount)
}
"#,
        )
        .unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep_v.by_rule.get("SG-V14-001").copied().unwrap_or(0), 1);
        assert!(rep_v.interprocedural_cross_file_edges >= 1);
        assert_eq!(rep_v.interprocedural_findings_count, 1);
        let att_v = rep_v
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 100)
            .unwrap();
        assert_eq!(att_v.rule_count, 352);
        assert!(!att_v.clean_critical_gate_passed());

        // Safe cross-file wrapper with dedicated guards/validators.rs
        fs::write(
            safe_dir.join("programs/app/src/guards/validators.rs"),
            r#"use anchor_lang::prelude::*;
pub fn assert_dex_program(prog: &AccountInfo) -> Result<()> {
    require_keys_eq!(prog.key(), ALLOWED_CPI_PROGRAM);
    Ok(())
}
"#,
        )
        .unwrap();
        fs::write(
            safe_dir.join("programs/app/src/instructions/swap.rs"),
            r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SwapIxCtx<'info> {
    pub authority: Signer<'info>,
    /// CHECK: verified by guards/validators.rs
    pub dex_program: UncheckedAccount<'info>,
}
pub fn execute_swap(ctx: Context<SwapIxCtx>, amount: u64) -> Result<()> {
    let prog = ctx.accounts.dex_program.to_account_info();
    validators::assert_dex_program(&prog)?;
    cpi_dispatch::invoke_dex(prog, amount)
}
"#,
        )
        .unwrap();
        fs::write(
            safe_dir.join("programs/app/src/helpers/cpi_dispatch.rs"),
            r#"use anchor_lang::prelude::*;
pub fn invoke_dex(target_prog: AccountInfo, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(target_prog, SwapIx {});
    swap(cpi_ctx, amount)
}
"#,
        )
        .unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP: {:?}", rep_s.findings);
        assert_eq!(rep_s.interprocedural_findings_count, 0);
        assert!(rep_s.interprocedural_cross_file_edges >= 2);
        let att_s = rep_s
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 100)
            .unwrap();
        assert_eq!(att_s.rule_count, 352);
        assert!(att_s.clean_critical_gate_passed());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_05_v15_anchor_idl_workspace_discovery_and_sarif_lsp_validation() {
        let base = std::env::temp_dir().join(format!("sg_v15_ws_idl_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/treasury/src")).unwrap();
        fs::create_dir_all(vuln_dir.join("target/idl")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/treasury/src")).unwrap();
        fs::create_dir_all(safe_dir.join("target/idl")).unwrap();

        let idl = r#"{
          "address": "11111111111111111111111111111111",
          "metadata": { "name": "treasury", "version": "0.1.0", "spec": "0.1.0" },
          "instructions": [{
            "name": "payout_vault",
            "accounts": [
              { "name": "admin", "writable": false, "signer": true },
              { "name": "vault", "writable": true, "signer": false }
            ]
          }]
        }"#;
        fs::write(vuln_dir.join("target/idl/treasury.json"), idl).unwrap();
        fs::write(
            vuln_dir.join("programs/treasury/src/lib.rs"),
            r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct PayoutVault<'info> {
    /// CHECK: missing Signer compared to target/idl/treasury.json
    pub admin: UncheckedAccount<'info>,
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
}
pub fn payout_vault(ctx: Context<PayoutVault>, amt: u64) -> Result<()> {
    let _ = (ctx, amt);
    Ok(())
}
"#,
        )
        .unwrap();

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.idl_files_parsed, 1);
        assert_eq!(rep_v.idl_instructions_checked, 1);
        assert_eq!(rep_v.idl_accounts_checked, 2);
        assert_eq!(rep_v.idl_findings_count, 1);
        assert_eq!(rep_v.by_rule.get("SG-V15-001").copied().unwrap_or(0), 1);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep_v.sarif_json, 352)
                .expect("workspace SARIF valid");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, rep_v.findings.len());
        let (d_cnt, diag_cnt) =
            crate::v15_sarif_lsp_exporter::validate_lsp_diagnostics_json(&rep_v.lsp_json, 352)
                .expect("workspace LSP valid");
        assert_eq!(d_cnt, 1);
        assert_eq!(diag_cnt, rep_v.findings.len());

        // Safe synced IDL workspace -> 0 findings
        fs::write(safe_dir.join("target/idl/treasury.json"), idl).unwrap();
        fs::write(
            safe_dir.join("programs/treasury/src/lib.rs"),
            r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct PayoutVault<'info> {
    pub admin: Signer<'info>,
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
}
pub fn payout_vault(ctx: Context<PayoutVault>, amt: u64) -> Result<()> {
    let _ = (ctx, amt);
    Ok(())
}
"#,
        )
        .unwrap();
        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.idl_files_parsed, 1);
        assert_eq!(rep_s.idl_findings_count, 0);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP: {:?}", rep_s.findings);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_06_v16_suite16_workspace_scan_and_sarif_diff_pr_gate() {
        let base = std::env::temp_dir().join(format!("sg_v16_ws_diff_{}", std::process::id()));
        let base_dir = base.join("base_repo");
        let head_dir = base.join("head_repo");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base_dir.join("programs/defi/src")).unwrap();
        fs::create_dir_all(head_dir.join("programs/defi/src")).unwrap();

        let base_rs = r#"
pub fn price_collateral_direct(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let raw = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    Ok(raw.price as u64)
}
"#;
        let head_rs = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultCtx<'info> {
    pub owner: Signer<'info>,
    #[account(mut, has_one = owner)]
    pub vault: Account<'info, UserVault>,
    pub token_program: Program<'info, Token>,
}
pub fn price_collateral_direct(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let raw = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    Ok(raw.price as u64)
}
pub fn withdraw_vault_bad_cei(ctx: Context<VaultCtx>, amount: u64) -> Result<()> {
    let seeds = &[b"vault", ctx.accounts.owner.key.as_ref(), &[ctx.accounts.vault.bump]];
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)?;
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    Ok(())
}
"#;
        fs::write(base_dir.join("programs/defi/src/lib.rs"), base_rs).unwrap();
        fs::write(head_dir.join("programs/defi/src/lib.rs"), head_rs).unwrap();

        let cfg_b = WorkspaceScanConfig::load_for_root(&base_dir, true, None).unwrap();
        let rep_b = scan_workspace_dir(&base_dir, &cfg_b).unwrap();
        let cfg_h = WorkspaceScanConfig::load_for_root(&head_dir, true, None).unwrap();
        let rep_h = scan_workspace_dir(&head_dir, &cfg_h).unwrap();

        assert_eq!(rep_b.by_rule.get("SG-V16-001").copied().unwrap_or(0), 1);
        assert_eq!(rep_h.by_rule.get("SG-V16-001").copied().unwrap_or(0), 1);
        assert_eq!(rep_h.by_rule.get("SG-V16-003").copied().unwrap_or(0), 1);

        let diff = crate::v16_sarif_diff_engine::compute_sarif_diff(
            &rep_b.sarif_json,
            &rep_h.sarif_json,
            crate::v16_sarif_diff_engine::DiffFailOn::Critical,
        )
        .expect("sarif diff succeeds");
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.new_findings.len(), 1);
        assert_eq!(diff.new_findings[0].rule_id, "SG-V16-003");
        assert!(!diff.gate_passed);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_07_v17_multifile_remaining_accounts_and_multihop_cpi_graph() {
        let base = std::env::temp_dir().join(format!("sg_v17_ws_cpi_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/router/src/instructions")).unwrap();
        fs::create_dir_all(vuln_dir.join("programs/router/src/helpers")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/router/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/router/src/helpers")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/router/src/guards")).unwrap();

        fs::write(
            vuln_dir.join("programs/router/src/instructions/entry.rs"),
            r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct MultiHopVaultCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
pub fn execute_multihop_strategy(ctx: Context<MultiHopVaultCtx>, target_prog: AccountInfo) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[b"vault", ctx.accounts.authority.key.as_ref(), &[ctx.accounts.vault.bump]];
    cpi_relay::relay_signed_hop(&ctx.accounts.authority.to_account_info(), target_prog, &[signer_seeds])
}
"#,
        )
        .unwrap();
        fs::write(
            vuln_dir.join("programs/router/src/helpers/cpi_relay.rs"),
            r#"use anchor_lang::prelude::*;
pub fn relay_signed_hop(auth: &AccountInfo, target_prog: AccountInfo, signer_seeds: &[&[&[u8]]]) -> Result<()> {
    execute_signed_downstream(auth, target_prog, signer_seeds)
}
pub fn execute_signed_downstream(auth: &AccountInfo, target_prog: AccountInfo, seeds: &[&[&[u8]]]) -> Result<()> {
    require!(auth.is_signer, ErrCode::Unauthorized);
    let cpi_ctx = CpiContext::new_with_signer(target_prog, DownstreamIx {}, seeds);
    downstream_cpi(cpi_ctx)?;
    Ok(())
}
"#,
        )
        .unwrap();

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.by_rule.get("SG-V17-004").copied().unwrap_or(0), 1);
        assert!(rep_v.v17_cross_file_cpi_edges >= 1);
        assert!(rep_v.v17_max_transitive_depth >= 2);
        let att_v = rep_v
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 100)
            .unwrap();
        assert_eq!(att_v.rule_count, 352);
        assert!(!att_v.clean_critical_gate_passed());

        fs::write(
            safe_dir.join("programs/router/src/guards/account_guards.rs"),
            r#"use anchor_lang::prelude::*;
pub fn assert_pinned_downstream_target(target_prog: &AccountInfo) -> Result<()> {
    require_keys_eq!(*target_prog.key, EXPECTED_PROGRAM_ID);
    Ok(())
}
"#,
        )
        .unwrap();
        fs::write(
            safe_dir.join("programs/router/src/instructions/entry.rs"),
            r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct MultiHopVaultCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
pub fn execute_multihop_strategy(ctx: Context<MultiHopVaultCtx>, target_prog: AccountInfo) -> Result<()> {
    account_guards::assert_pinned_downstream_target(&target_prog)?;
    let signer_seeds: &[&[u8]] = &[b"vault", ctx.accounts.authority.key.as_ref(), &[ctx.accounts.vault.bump]];
    cpi_relay::relay_signed_hop(&ctx.accounts.authority.to_account_info(), target_prog, &[signer_seeds])
}
"#,
        )
        .unwrap();
        fs::write(
            safe_dir.join("programs/router/src/helpers/cpi_relay.rs"),
            r#"use anchor_lang::prelude::*;
pub fn relay_signed_hop(auth: &AccountInfo, target_prog: AccountInfo, signer_seeds: &[&[&[u8]]]) -> Result<()> {
    execute_signed_downstream(auth, target_prog, signer_seeds)
}
pub fn execute_signed_downstream(auth: &AccountInfo, target_prog: AccountInfo, seeds: &[&[&[u8]]]) -> Result<()> {
    require!(auth.is_signer, ErrCode::Unauthorized);
    let cpi_ctx = CpiContext::new_with_signer(target_prog, DownstreamIx {}, seeds);
    downstream_cpi(cpi_ctx)?;
    Ok(())
}
"#,
        )
        .unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP: {:?}", rep_s.findings);
        assert_eq!(rep_s.v17_findings_count, 0);

        let diff = crate::v16_sarif_diff_engine::compute_sarif_diff(
            &rep_s.sarif_json,
            &rep_v.sarif_json,
            crate::v16_sarif_diff_engine::DiffFailOn::Critical,
        )
        .expect("v17 sarif diff succeeds");
        assert_eq!(diff.new_findings.len(), 1);
        assert_eq!(diff.new_findings[0].rule_id, "SG-V17-004");
        assert!(!diff.gate_passed);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_08_v18_suite18_sarif_fixes_and_unified_patch_workspace_scan() {
        let base = std::env::temp_dir().join(format!("sg_v18_ws_patch_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/t22/src")).unwrap();

        fs::write(
            vuln_dir.join("programs/t22/src/lib.rs"),
            r#"use anchor_lang::prelude::*;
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
pub fn expand_orderbook(book: &AccountInfo, new_len: usize) -> Result<()> {
    book.resize(new_len)?;
    Ok(())
}
"#,
        )
        .unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v18_findings_count, 2);
        assert!(rep.sarif_fixes_count >= 2);
        assert_eq!(rep.patch_files_count, 1);
        assert!(rep.patch_hunks_count >= 1);
        assert!(rep.sarif_json.contains("\"fixes\": ["));
        assert!(rep.patch_unified_diff.contains("--- a/programs/t22/src/lib.rs\n"));
        assert!(rep.patch_unified_diff.contains("+++ b/programs/t22/src/lib.rs\n"));
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("v20 workspace SARIF with fixes[] valid");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, rep.findings.len());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_09_v19_multifile_cpi_taint_anchor_v031_and_sarif_fixes() {
        let base = std::env::temp_dir().join(format!("sg_v19_ws_cpi_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v19vault/src/helpers")).unwrap();
        fs::create_dir_all(vuln_dir.join("programs/v19vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v19vault/src/guards")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v19vault/src/helpers")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v19vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v19vault/src/helpers/remaining_cpi_bridge.rs"),
            r#"use anchor_lang::prelude::*;
pub fn relay_remaining_cpi<'info>(cpi_accounts: &[AccountInfo<'info>], payload: Vec<u8>) -> Result<()> {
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
"#,
        )
        .unwrap();
        fs::write(
            vuln_dir.join("programs/v19vault/src/instructions/vault_entry.rs"),
            r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RouteRemainingCtx<'info> {
    pub authority: Signer<'info>,
}
pub fn route_remaining_action<'info>(ctx: Context<RouteRemainingCtx<'info>>, payload: Vec<u8>) -> Result<()> {
    remaining_cpi_bridge::relay_remaining_cpi(ctx.remaining_accounts, payload)
}
"#,
        )
        .unwrap();
        fs::write(
            vuln_dir.join("programs/v19vault/src/instructions/anchor_v031_accounts.rs"),
            r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, TransferChecked};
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
#[derive(Accounts)]
pub struct MintIfaceShares<'info> {
    #[account(mut)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub dest_ata: InterfaceAccount<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
pub fn mint_iface_shares(ctx: Context<MintIfaceShares>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {
        mint: ctx.accounts.share_mint.to_account_info(),
        to: ctx.accounts.dest_ata.to_account_info(),
        authority: ctx.accounts.authority.to_account_info(),
    });
    token_interface::mint_to(cpi_ctx, amount)?;
    Ok(())
}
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
    let seeds: &[&[u8]] = &[b"vault", &[vault_bump]];
    let signer_seeds = &[seeds];
    let ix = system_instruction::transfer(&ctx.accounts.vault.key(), &ctx.accounts.dest.key(), amount);
    invoke_signed(&ix, &[ctx.accounts.vault.to_account_info(), ctx.accounts.dest.to_account_info()], signer_seeds)?;
    Ok(())
}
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
"#,
        )
        .unwrap();

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.findings.len(), 5, "findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v19_findings_count, 5, "findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v19_cross_file_tainted_paths, 1);
        assert!(rep_v.sarif_fixes_count >= 5);
        assert_eq!(rep_v.patch_files_count, 2);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep_v.sarif_json, 352)
                .expect("v20 workspace SARIF valid");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, rep_v.findings.len());

        // Safe hardened cross-file workspace -> 0 findings
        fs::write(
            safe_dir.join("programs/v19vault/src/guards/cpi_validators.rs"),
            r#"use anchor_lang::prelude::*;
pub fn verify_remaining_cpi_accounts(accounts: &[AccountInfo], expected_owner: &Pubkey) -> Result<()> {
    for acc in accounts.iter() {
        require!(acc.is_signer && acc.owner == expected_owner, ErrCode::IllegalOwner);
    }
    Ok(())
}
"#,
        )
        .unwrap();
        fs::write(
            safe_dir.join("programs/v19vault/src/helpers/remaining_cpi_bridge.rs"),
            r#"use anchor_lang::prelude::*;
pub fn relay_remaining_cpi<'info>(cpi_accounts: &[AccountInfo<'info>], payload: Vec<u8>) -> Result<()> {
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
"#,
        )
        .unwrap();
        fs::write(
            safe_dir.join("programs/v19vault/src/instructions/vault_entry.rs"),
            r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RouteRemainingCtx<'info> {
    pub authority: Signer<'info>,
}
pub fn route_remaining_action<'info>(ctx: Context<RouteRemainingCtx<'info>>, payload: Vec<u8>) -> Result<()> {
    cpi_validators::verify_remaining_cpi_accounts(ctx.remaining_accounts, ctx.program_id)?;
    remaining_cpi_bridge::relay_remaining_cpi(ctx.remaining_accounts, payload)
}
"#,
        )
        .unwrap();
        fs::write(
            safe_dir.join("programs/v19vault/src/instructions/anchor_v031_accounts.rs"),
            r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, TransferChecked};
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
    let (_pda, canonical_bump) = Pubkey::find_program_address(&[b"vault"], ctx.program_id);
    require_eq!(vault_bump, canonical_bump, ErrCode::InvalidBump);
    let seeds: &[&[u8]] = &[b"vault", &[canonical_bump]];
    let signer_seeds = &[seeds];
    let ix = system_instruction::transfer(&ctx.accounts.vault.key(), &ctx.accounts.dest.key(), amount);
    invoke_signed(&ix, &[ctx.accounts.vault.to_account_info(), ctx.accounts.dest.to_account_info()], signer_seeds)?;
    Ok(())
}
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
"#,
        )
        .unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v19 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v19_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_10_v20_suite20_workspace_5_vuln_0_safe_and_sarif_fixes() {
        let base = std::env::temp_dir().join(format!(
            "solguard_v20_ws_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        fs::create_dir_all(vuln_dir.join("programs/v20_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v20_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v20_vault/src/instructions/token2022_hook_and_ct.rs"),
            r#"use anchor_lang::prelude::*;
pub fn on_transfer_hook(vault_total: &mut u64, hook_cpi: &AccountInfo, amount: u64) -> Result<()> {
    *vault_total = vault_total.checked_add(amount).unwrap();
    transfer_checked_with_transfer_hook(hook_cpi, amount)?;
    Ok(())
}
pub fn settle_confidential_withdraw(amount_ct: &[u8]) -> Result<()> {
    let auditor_elgamal_pubkey: Option<[u8; 32]> = None;
    let _ = auditor_elgamal_pubkey;
    withdraw_confidential(amount_ct, 0)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v20_vault/src/instructions/pda_and_alt.rs"),
            r#"use anchor_lang::prelude::*;
pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {
    let (pda, _bump) = Pubkey::find_program_address(&[b"vault", tenant_ns.as_bytes()], program_id);
    pda
}
pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {
    let (pda, _bump) = Pubkey::find_program_address(&[b"vault", escrow_slug.as_bytes()], program_id);
    pda
}
pub fn resolve_versioned_alt(alt_account: &AccountInfo) -> Result<usize> {
    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;
    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);
    Ok(table.addresses.len())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v20_vault/src/instructions/sysvar_introspect.rs"),
            r#"use anchor_lang::prelude::*;
pub fn authorize_via_prev_instruction(ix_sysvar: &AccountInfo) -> Result<()> {
    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);
    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;
    require!(prev_ix.data.starts_with(&[0x55, 0xaa, 0x01, 0x02]), ProgramError::InvalidInstructionData);
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v20_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v20 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v20 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v20_vault/src/instructions/token2022_hook_and_ct.rs"),
            r#"use anchor_lang::prelude::*;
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
pub fn settle_confidential_withdraw(amount_ct: &[u8], proof_ctx: &AccountInfo, auditor_elgamal_pubkey: Option<[u8; 32]>) -> Result<()> {
    require!(auditor_elgamal_pubkey.is_some(), ProgramError::InvalidAccountData);
    verify_proof_context(proof_ctx, &zk_elgamal_proof_program::ID)?;
    withdraw_confidential(amount_ct, 1)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v20_vault/src/instructions/pda_and_alt.rs"),
            r#"use anchor_lang::prelude::*;
pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {
    let ns_len = (tenant_ns.len() as u16).to_le_bytes();
    let (pda, _bump) = Pubkey::find_program_address(&[b"v20_deposit_vault", &ns_len, b":", tenant_ns.as_bytes()], program_id);
    pda
}
pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {
    let slug_len = (escrow_slug.len() as u16).to_le_bytes();
    let (pda, _bump) = Pubkey::find_program_address(&[b"v20_escrow_vault", &slug_len, b":", escrow_slug.as_bytes()], program_id);
    pda
}
pub fn resolve_versioned_alt(alt_account: &AccountInfo, expected_authority: Pubkey) -> Result<usize> {
    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;
    require!(table.meta.authority == Some(expected_authority), ProgramError::IllegalOwner);
    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);
    Ok(table.addresses.len())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v20_vault/src/instructions/sysvar_introspect.rs"),
            r#"use anchor_lang::prelude::*;
pub fn authorize_via_prev_instruction(ix_sysvar: &AccountInfo, expected_program_id: &Pubkey) -> Result<()> {
    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);
    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ProgramError::PrivilegeEscalation);
    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;
    require_keys_eq!(prev_ix.program_id, *expected_program_id);
    require!(prev_ix.data.starts_with(&[0x55, 0xaa, 0x01, 0x02]), ProgramError::InvalidInstructionData);
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v20 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v20_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_11_v21_suite21_post_cpi_t22_mint_remaining_closure_oracle_workspace() {
        let base = std::env::temp_dir().join(format!(
            "solguard_v21_ws_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        fs::create_dir_all(vuln_dir.join("programs/v21_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v21_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v21_vault/src/instructions/post_cpi_and_t22_mint.rs"),
            r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct VaultMintCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_state: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
#[derive(Accounts)]
pub struct OnboardT22MintCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_cfg: Account<'info, VaultConfig>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn execute_staking_emission(ctx: Context<VaultMintCtx>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {});
    token::mint_to(cpi_ctx, amount)?;
    let post_assets = ctx.accounts.vault_state.total_assets;
    require!(post_assets >= amount, ErrCode::Slippage);
    Ok(())
}
pub fn enable_token_mint(ctx: Context<OnboardT22MintCtx>) -> Result<()> {
    ctx.accounts.vault_cfg.collateral_mint = ctx.accounts.mint.key();
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v21_vault/src/instructions/remaining_and_closure.rs"),
            r#"use anchor_lang::prelude::*;
pub fn rotate_treasury_from_extra(ctx: Context<RotateCtx>) -> Result<()> {
    let extra_auth = &ctx.remaining_accounts[0];
    ctx.accounts.config.authority = extra_auth.key();
    Ok(())
}
pub fn settle_and_drain_escrow(escrow: &AccountInfo, dest: &AccountInfo) -> Result<()> {
    let lamports = escrow.lamports();
    escrow.sub_lamports(lamports)?;
    dest.add_lamports(lamports)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v21_vault/src/instructions/oracle_conf_and_slot.rs"),
            r#"use anchor_lang::prelude::*;
pub fn price_collateral_from_pull(msg: &PriceFeedMessage, amount: u64) -> Result<u128> {
    let px = msg.price as u128;
    Ok(px.saturating_mul(amount as u128))
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v21_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v21 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v21 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v21_vault/src/instructions/post_cpi_and_t22_mint.rs"),
            r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct VaultMintSafeCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_state: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
#[derive(Accounts)]
pub struct OnboardT22MintSafeCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_cfg: Account<'info, VaultConfig>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn execute_staking_emission(ctx: Context<VaultMintSafeCtx>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {});
    token::mint_to(cpi_ctx, amount)?;
    ctx.accounts.vault_state.reload()?;
    let post_assets = ctx.accounts.vault_state.total_assets;
    require!(post_assets >= amount, ErrCode::Slippage);
    Ok(())
}
pub fn enable_token_mint(ctx: Context<OnboardT22MintSafeCtx>) -> Result<()> {
    if let Ok(pd) = mint_ext.get_extension::<PermanentDelegate>() {
        require!(Option::<Pubkey>::from(pd.delegate).is_none(), ErrCode::PermDelegate);
    }
    require!(mint_ext.get_extension::<TransferFeeConfig>().is_err(), ErrCode::TransferFee);
    ctx.accounts.vault_cfg.collateral_mint = ctx.accounts.mint.key();
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v21_vault/src/instructions/remaining_and_closure.rs"),
            r#"use anchor_lang::prelude::*;
pub fn rotate_treasury_from_extra(ctx: Context<RotateCtx>, expected_key: Pubkey) -> Result<()> {
    let extra_auth = &ctx.remaining_accounts[0];
    require!(extra_auth.owner == ctx.program_id && extra_auth.key() == expected_key && extra_auth.is_signer, ErrCode::Unauthorized);
    ctx.accounts.config.authority = extra_auth.key();
    Ok(())
}
pub fn settle_and_drain_escrow(escrow: &AccountInfo, dest: &AccountInfo) -> Result<()> {
    let lamports = escrow.lamports();
    **escrow.try_borrow_mut_lamports()? = 0;
    escrow.try_borrow_mut_data()?.fill(0);
    escrow.assign(&system_program::ID);
    escrow.resize(0)?;
    **dest.try_borrow_mut_lamports()? += lamports;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v21_vault/src/instructions/oracle_conf_and_slot.rs"),
            r#"use anchor_lang::prelude::*;
pub fn price_collateral_from_pull(msg: &PriceFeedMessage, clock: &Clock, amount: u64) -> Result<u128> {
    require!((msg.conf as u128).saturating_mul(10_000) <= (msg.price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS) && clock.slot.saturating_sub(msg.publish_slot) <= MAX_STALE_SLOTS, ErrCode::BadOracle);
    let px = msg.price as u128;
    Ok(px.saturating_mul(amount as u128))
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v21 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v21_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v22_multi_file_suite22_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v22_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v22_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v22_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v22_vault/src/instructions/introspection_and_flash.rs"),
            r#"use anchor_lang::prelude::*;
use solana_program::sysvar::instructions::load_instruction_at_checked;
#[derive(Accounts)]
pub struct VerifyRelayerIx<'info> {
    pub caller: Signer<'info>,
    /// CHECK: pinned sysvar
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn verify_relayer_caller_ix(ctx: Context<VerifyRelayerIx>, target_idx: usize) -> Result<()> {
    let ix = load_instruction_at_checked(target_idx, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_RELAYER_ID);
    Ok(())
}
pub fn flash_repay_settlement(ctx: Context<FlashRepayCtx>, repay_amount: u64) -> Result<()> {
    let _ = repay_amount;
    ctx.accounts.pool.flash_loan_active = false;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v22_vault/src/instructions/lamport_and_realloc.rs"),
            r#"use anchor_lang::prelude::*;
pub fn sweep_protocol_fee(ctx: Context<SweepFeeCtx>, fee_lamports: u64) -> Result<()> {
    let vault_info = ctx.accounts.vault.to_account_info();
    let treasury_info = ctx.accounts.treasury.to_account_info();
    **vault_info.try_borrow_mut_lamports()? -= fee_lamports;
    **treasury_info.try_borrow_mut_lamports()? += fee_lamports;
    Ok(())
}
pub fn append_order_entries(ctx: Context<OrderBookCtx>, entries: Vec<u64>) -> Result<()> {
    ctx.accounts.orderbook.entries.extend(entries);
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v22_vault/src/instructions/vesting_clock.rs"),
            r#"use anchor_lang::prelude::*;
pub fn claim_vesting_tranche(ctx: Context<VestingCtx>) -> Result<u64> {
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let start_ts = ctx.accounts.schedule.start_ts;
    let end_ts = ctx.accounts.schedule.end_ts;
    let elapsed = (now - start_ts) as u64;
    let duration = (end_ts - start_ts) as u64;
    let vested = ctx.accounts.schedule.total_amount * elapsed / duration;
    Ok(vested)
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v22_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v22 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v22 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v22_vault/src/instructions/introspection_and_flash.rs"),
            r#"use anchor_lang::prelude::*;
use solana_program::instruction::{get_stack_height, TRANSACTION_LEVEL_STACK_HEIGHT};
use solana_program::sysvar::instructions::{load_current_index_checked, load_instruction_at_checked};
#[derive(Accounts)]
pub struct VerifyRelayerIxSafe<'info> {
    pub caller: Signer<'info>,
    /// CHECK: pinned sysvar
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn verify_relayer_caller_ix(ctx: Context<VerifyRelayerIxSafe>, target_idx: usize) -> Result<()> {
    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ErrCode::CpiNotAllowed);
    let cur_idx = load_current_index_checked(&ctx.accounts.instructions_sysvar)? as usize;
    require!(target_idx > cur_idx, ErrCode::InvalidRelativeIndex);
    let ix = load_instruction_at_checked(target_idx, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_RELAYER_ID);
    Ok(())
}
pub fn flash_repay_settlement(ctx: Context<FlashRepayCtx>, flash_fee: u64) -> Result<()> {
    ctx.accounts.vault.reload()?;
    let balance_before = ctx.accounts.pool.pre_balance;
    let balance_after = ctx.accounts.vault.amount;
    let min_required = balance_before.checked_add(flash_fee).ok_or(ErrCode::Overflow)?;
    require!(balance_after >= min_required, ErrCode::FlashLoanInvariantViolated);
    ctx.accounts.pool.flash_loan_active = false;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v22_vault/src/instructions/lamport_and_realloc.rs"),
            r#"use anchor_lang::prelude::*;
pub const MAX_ENTRIES: usize = 64;
pub fn sweep_protocol_fee(ctx: Context<SweepFeeCtx>, fee_lamports: u64) -> Result<()> {
    let vault_info = ctx.accounts.vault.to_account_info();
    let min_rent = Rent::get()?.minimum_balance(vault_info.data_len());
    let post_bal = vault_info.lamports().checked_sub(fee_lamports).ok_or(ErrCode::InsufficientLamports)?;
    require!(post_bal >= min_rent, ErrCode::RentExemptionViolation);
    vault_info.sub_lamports(fee_lamports)?;
    ctx.accounts.treasury.add_lamports(fee_lamports)?;
    Ok(())
}
pub fn append_order_entries(ctx: Context<OrderBookCtx>, entries: Vec<u64>) -> Result<()> {
    require!(entries.len() <= MAX_ENTRIES, ErrCode::TooManyEntries);
    ctx.accounts.orderbook.entries.extend(entries);
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v22_vault/src/instructions/vesting_clock.rs"),
            r#"use anchor_lang::prelude::*;
pub fn claim_vesting_tranche(ctx: Context<VestingCtx>) -> Result<u64> {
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
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v22 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v22_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v23_multi_file_suite23_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v23_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v23_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v23_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v23_vault/src/instructions/return_data_and_alt.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_quote_via_return_data(buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64> {
    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);
    require!(len >= 8, ErrCode::EmptyReturn);
    Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))
}
pub fn resolve_alt_keys(lookup: &MessageAddressTableLookup, loaded: &LoadedAddresses) -> Result<usize> {
    let _ = lookup.account_key;
    Ok(loaded.writable.len() + loaded.readonly.len())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v23_vault/src/instructions/durable_nonce.rs"),
            r#"use anchor_lang::prelude::*;
pub fn execute_durable_nonce_tx(ctx: Context<NonceCtx>) -> Result<()> {
    let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);
    let _ = ix;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v23_vault/src/instructions/transfer_hook_and_init.rs"),
            r#"use anchor_lang::prelude::*;
pub fn dispatch_hook_cpi<'info>(hook_program: &AccountInfo<'info>, accounts: &[AccountInfo<'info>], amount: u64) -> Result<()> {
    let ix_data = TransferHookInstruction::Execute { amount }.pack();
    execute_transfer_hook_cpi(hook_program.key, &ix_data, accounts)?;
    Ok(())
}
#[derive(Accounts)]
pub struct SharedPoolInit<'info> {
    #[account(init_if_needed, payer = admin, space = 8 + 128, seeds = [b"global_pool"], bump)]
    pub pool: Account<'info, GlobalPool>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}
pub fn init_or_update_pool(ctx: Context<SharedPoolInit>, fee_bps: u16) -> Result<()> {
    if !ctx.accounts.pool.is_initialized {
        ctx.accounts.pool.is_initialized = true;
        ctx.accounts.pool.authority = ctx.accounts.admin.key();
    }
    ctx.accounts.pool.fee_bps = fee_bps;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v23_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v23 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v23 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v23_vault/src/instructions/return_data_and_alt.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_quote_via_return_data(buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64> {
    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);
    require_keys_eq!(*ret_pid, EXPECTED_CALLEE_ID, ErrCode::SpoofedReturnProgram);
    require!(len >= 8, ErrCode::EmptyReturn);
    Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))
}
pub fn resolve_alt_keys(table: &LookupTableMeta, lookup: &MessageAddressTableLookup, loaded: &LoadedAddresses, expected_alt_keys: &[Pubkey]) -> Result<usize> {
    require!(table.authority.is_none(), ErrCode::MutableAltAuthority);
    require!(table.deactivation_slot == u64::MAX, ErrCode::DeactivatingAlt);
    require_keys_eq!(lookup.account_key, expected_alt_keys[0], ErrCode::UnexpectedAlt);
    Ok(loaded.writable.len() + loaded.readonly.len())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v23_vault/src/instructions/durable_nonce.rs"),
            r#"use anchor_lang::prelude::*;
use solana_program::sysvar::instructions::load_current_index_checked;
pub fn execute_durable_nonce_tx(ctx: Context<NonceCtx>) -> Result<()> {
    require_keys_eq!(*ctx.accounts.nonce_account.owner, system_program::ID, ErrCode::InvalidNonceOwner);
    require!(ctx.accounts.nonce_authority.is_signer, ErrCode::MissingNonceSigner);
    require_keys_eq!(nonce_data.authority, ctx.accounts.nonce_authority.key(), ErrCode::NonceAuthorityMismatch);
    require!(load_current_index_checked(&ctx.accounts.instructions_sysvar)? == 0, ErrCode::NonceMustBeFirstIx);
    let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);
    let _ = ix;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v23_vault/src/instructions/transfer_hook_and_init.rs"),
            r#"use anchor_lang::prelude::*;
pub fn dispatch_hook_cpi<'info>(ctx: Context<HookExecCtx<'info>>, accounts: &[AccountInfo<'info>], amount: u64) -> Result<()> {
    require!(!ctx.accounts.vault.reentrancy_guard, ErrCode::ReentrancyDetected);
    ctx.accounts.vault.reentrancy_guard = true;
    let expected_meta = get_extra_account_metas_address(&ctx.accounts.mint.key(), &ctx.accounts.hook_program.key());
    require_keys_eq!(ctx.accounts.extra_metas.key(), expected_meta, ErrCode::SpoofedExtraMetaList);
    let ix_data = TransferHookInstruction::Execute { amount }.pack();
    execute_transfer_hook_cpi(ctx.accounts.hook_program.key, &ix_data, accounts)?;
    ctx.accounts.vault.reentrancy_guard = false;
    Ok(())
}
#[derive(Accounts)]
pub struct SharedPoolInit<'info> {
    #[account(init_if_needed, payer = admin, space = 8 + 128, seeds = [b"global_pool"], bump)]
    pub pool: Account<'info, GlobalPool>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}
pub fn init_or_update_pool(ctx: Context<SharedPoolInit>, fee_bps: u16) -> Result<()> {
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
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v23 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v23_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v24_multi_file_suite24_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v24_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v24_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v24_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v24_vault/src/instructions/hook_and_delegate.rs"),
            r#"use anchor_lang::prelude::*;
pub fn setup_hook_metas(mint: &AccountInfo, hook_program: &AccountInfo, extra_metas: &AccountInfo) -> Result<()> {
    let meta = ExtraAccountMeta::new_with_seeds(&[Seed::Literal { bytes: b"cfg".to_vec() }], true, true)?;
    initialize_extra_account_meta_list(extra_metas, &[meta])?;
    Ok(())
}
pub fn configure_delegate_and_state(mint: &AccountInfo, delegate: &Pubkey) -> Result<()> {
    initialize_permanent_delegate(mint.key, delegate)?;
    update_default_account_state(mint.key, AccountState::Frozen)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v24_vault/src/instructions/scaled_and_mint_auth.rs"),
            r#"use anchor_lang::prelude::*;
pub fn quote_scaled_swap(cfg: &ScaledUiAmountConfig, amount: u64, fee_bps: u64) -> Result<u64> {
    let scaled = compute_scaled_fee_bps(cfg, amount, fee_bps);
    Ok(scaled * fee_bps / 10_000)
}
pub fn launch_lp_mint(mint: &AccountInfo, creator: &AccountInfo) -> Result<()> {
    initialize_mint_close_authority(mint.key, Some(creator.key))?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v24_vault/src/instructions/confidential_tlv.rs"),
            r#"use anchor_lang::prelude::*;
pub fn decode_ext_header(tlv_data: &[u8]) -> Result<u64> {
    let raw = parse_confidential_tlv_slice(&tlv_data[165..197]);
    Ok(u64::from_le_bytes(raw[..8].try_into().unwrap()))
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v24_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v24 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v24 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v24_vault/src/instructions/hook_and_delegate.rs"),
            r#"use anchor_lang::prelude::*;
pub fn setup_hook_metas(authority: &AccountInfo, mint: &AccountInfo, hook_program: &AccountInfo, extra_metas: &AccountInfo, reentrancy_guard: &mut bool) -> Result<()> {
    require!(!*reentrancy_guard, ErrCode::Reentrancy);
    require!(authority.is_signer, ErrCode::MissingSig);
    let expected = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_metas.key, expected);
    let meta = ExtraAccountMeta::new_with_seeds(&[Seed::Literal { bytes: b"cfg".to_vec() }], false, false)?;
    verify_meta_signer_flags(&[meta])?;
    initialize_extra_account_meta_list(extra_metas, &[meta])?;
    Ok(())
}
pub fn configure_delegate_and_state(governance_signer: &AccountInfo, mint: &AccountInfo, delegate: &Pubkey, timelock_elapsed: bool) -> Result<()> {
    require!(governance_signer.is_signer && timelock_elapsed, ErrCode::MissingGovSig);
    require!(is_allowlisted_delegate(delegate), ErrCode::BadDelegate);
    require_multisig_quorum(governance_signer)?;
    initialize_permanent_delegate(mint.key, delegate)?;
    update_default_account_state(mint.key, AccountState::Frozen)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v24_vault/src/instructions/scaled_and_mint_auth.rs"),
            r#"use anchor_lang::prelude::*;
pub fn quote_scaled_swap(cfg: &ScaledUiAmountConfig, amount: u64, fee_bps: u64, min_dust_amount: u64) -> Result<u64> {
    require!(amount >= min_dust_amount && fee_bps <= MAX_FEE_BASIS_POINTS, ErrCode::DustOrFee);
    let scaled = compute_scaled_fee_bps(cfg, amount, fee_bps);
    let fee = ((scaled as u128).checked_mul(fee_bps as u128).unwrap().checked_add(9_999).unwrap() / 10_000u128) as u64;
    Ok(fee)
}
pub fn launch_lp_mint(mint: &AccountInfo, creator: &AccountInfo) -> Result<()> {
    set_authority(mint.key, creator.key, AuthorityType::CloseMint, None)?;
    set_authority(mint.key, creator.key, AuthorityType::FreezeAccount, None)?;
    assert_authorities_revoked(mint)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v24_vault/src/instructions/confidential_tlv.rs"),
            r#"use anchor_lang::prelude::*;
pub fn decode_ext_header(tlv_data: &[u8], acct: &PodStateWithExtensions<PodAccount>) -> Result<u64> {
    let required_tlv_len = ExtensionType::try_calculate_account_len::<Account>(&[ExtensionType::ConfidentialTransferAccount])?;
    require!(tlv_data.len() >= required_tlv_len, ErrCode::ShortTlv);
    let ext = acct.get_extension::<ConfidentialTransferAccount>()?;
    let _ = parse_confidential_tlv_slice(&tlv_data[..required_tlv_len]);
    Ok(ext.pending_balance_credit_counter.into())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v24 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v24_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v25_multi_file_suite25_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v25_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v25_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v25_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v25_vault/src/instructions/bpf_and_alt.rs"),
            r#"use anchor_lang::prelude::*;
pub fn upgrade_vault_program(target_program: &AccountInfo, loader_v3_data: &AccountInfo) -> Result<()> {
    dispatch_upgradeable_cpi(target_program, loader_v3_data)?;
    Ok(())
}
pub fn resolve_vault_alt_route(alt_table: &AltLookupTableSlice, alt_lookup_index: usize) -> Result<Pubkey> {
    let resolved_key = resolve_alt_cpi_account(&alt_table.addresses[alt_lookup_index]);
    Ok(resolved_key)
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v25_vault/src/instructions/oracle_and_mev.rs"),
            r#"use anchor_lang::prelude::*;
pub fn quote_collateral_pyth(price: i64, conf: u64, expo: i32) -> Result<u64> {
    let factor = 10u64.pow((-expo) as u32);
    let _ = scale_oracle_price_exponent(price, conf, factor);
    Ok((price as u64) / factor)
}
pub fn execute_liquidation_bundle(amount_in: u64, min_amount_out: u64, jito_tip_lamports: u64) -> Result<u64> {
    let amount_out = execute_dex_swap_with_tip(amount_in, min_amount_out, jito_tip_lamports)?;
    Ok(amount_out)
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v25_vault/src/instructions/bytemuck_realloc.rs"),
            r#"use anchor_lang::prelude::*;
pub fn grow_orderbook_ring(pda: &AccountInfo, new_len: usize) -> Result<()> {
    resize_zero_copy_pda(pda, new_len)?;
    let _ring: &mut [u64] = bytemuck::cast_slice_mut(&mut pda.try_borrow_mut_data()?);
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v25_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v25 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v25 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v25_vault/src/instructions/bpf_and_alt.rs"),
            r#"use anchor_lang::prelude::*;
pub fn upgrade_vault_program_safe(target_program: &AccountInfo, loader_v3_data: &AccountInfo, loader_v3_authority: Option<Pubkey>) -> Result<()> {
    require!(target_program.executable && *loader_v3_data.owner == LOADER_V3_ID, ErrCode::BadProgram);
    require!(loader_v3_authority.is_none(), ErrCode::MutableProgram);
    dispatch_upgradeable_cpi(target_program, loader_v3_data)?;
    Ok(())
}
pub fn resolve_vault_alt_route_safe(alt_meta: &LookupTableMeta, alt_table: &AltLookupTableSlice, alt_lookup_index: usize, clock: &Clock, expected_cpi_account: Pubkey) -> Result<Pubkey> {
    require!(alt_meta.authority.is_none() && clock.slot > alt_meta.last_extended_slot && alt_meta.deactivation_slot == u64::MAX, ErrCode::StaleAlt);
    let resolved_key = resolve_alt_cpi_account(&alt_table.addresses[alt_lookup_index]);
    require_keys_eq!(resolved_key, expected_cpi_account);
    Ok(resolved_key)
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v25_vault/src/instructions/oracle_and_mev.rs"),
            r#"use anchor_lang::prelude::*;
pub fn quote_collateral_pyth_safe(price: i64, conf: u64, expo: i32, publish_time: i64, clock: &Clock) -> Result<u64> {
    require!(expo >= MIN_ORACLE_EXPO && expo <= 0, ErrCode::BadExpo);
    require!((conf as u128).saturating_mul(10_000) <= (price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS), ErrCode::WideConf);
    require!(clock.unix_timestamp.saturating_sub(publish_time) <= MAX_ORACLE_AGE, ErrCode::StaleOracle);
    let factor = 10u128.checked_pow((-expo) as u32).ok_or(ErrCode::Overflow)?;
    let _ = scale_oracle_price_exponent(price, conf, factor);
    Ok(((price as u128) / factor) as u64)
}
pub fn execute_liquidation_bundle_safe(amount_in: u64, min_amount_out: u64, deadline_ts: i64, jito_tip_lamports: u64, clock: &Clock) -> Result<u64> {
    require!(min_amount_out > 0 && clock.unix_timestamp <= deadline_ts && jito_tip_lamports <= MAX_JITO_TIP_LAMPORTS, ErrCode::BadSwapParams);
    let amount_out = execute_dex_swap_with_tip(amount_in, min_amount_out, jito_tip_lamports)?;
    require!(amount_out >= min_amount_out, ErrCode::SlippageExceeded);
    Ok(amount_out)
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v25_vault/src/instructions/bytemuck_realloc.rs"),
            r#"use anchor_lang::prelude::*;
pub fn grow_orderbook_ring_safe(pda: &AccountInfo, new_len: usize) -> Result<()> {
    require!(new_len <= MAX_ZERO_COPY_BYTES && new_len % core::mem::size_of::<u64>() == 0, ErrCode::InvalidZeroCopyLen);
    let min_rent = Rent::get()?.minimum_balance(new_len);
    let rent_deficit = min_rent.saturating_sub(pda.lamports());
    require!(pda.lamports().saturating_add(rent_deficit) >= min_rent, ErrCode::AccountNotRentExempt);
    resize_zero_copy_pda(pda, new_len)?;
    let _ring: &mut [u64] = bytemuck::cast_slice_mut(&mut pda.try_borrow_mut_data()?);
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v25 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v25_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v26_multi_file_suite26_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v26_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v26_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v26_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v26_vault/src/instructions/hook_and_cnft.rs"),
            r#"use anchor_lang::prelude::*;
pub fn execute_vault_hook_transfer(mint: &AccountInfo, hook_program: &AccountInfo, extra_meta_list: &AccountInfo, hook_authority: &AccountInfo, amount: u64) -> Result<()> {
    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;
    Ok(())
}
pub fn transfer_merkle_asset_leaf(merkle_tree: &AccountInfo, merkle_root: [u8; 32], leaf_hash: [u8; 32], proof_nodes: &[[u8; 32]]) -> Result<()> {
    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v26_vault/src/instructions/nonce_and_remaining.rs"),
            r#"use anchor_lang::prelude::*;
pub fn queue_offline_treasury_nonce(nonce_custodian: &AccountInfo, nonce_blockhash: [u8; 32]) -> Result<()> {
    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;
    Ok(())
}
pub fn settle_remaining_slice_fees(remaining_slice: &[AccountInfo], fee_lamports: u64) -> Result<()> {
    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v26_vault/src/instructions/stake_pool_dust.rs"),
            r#"use anchor_lang::prelude::*;
pub fn issue_liquid_stake_shares(lamports_in: u64, pool_token_supply: u64, total_lamports: u64) -> Result<u64> {
    let shares = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);
    Ok(shares)
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v26_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v26 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v26 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v26_vault/src/instructions/hook_and_cnft.rs"),
            r#"use anchor_lang::prelude::*;
pub fn execute_vault_hook_transfer_safe(mint: &AccountInfo, hook_program: &AccountInfo, extra_meta_list: &AccountInfo, hook_authority: &AccountInfo, expected_hook_authority: Pubkey, hook_reentrancy_locked: bool, amount: u64) -> Result<()> {
    require!(!hook_reentrancy_locked && hook_authority.is_signer, ErrCode::HookReentrancy);
    let expected_meta_list_pda = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_meta_list.key, expected_meta_list_pda);
    require_keys_eq!(*hook_authority.key, expected_hook_authority);
    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;
    Ok(())
}
pub fn transfer_merkle_asset_leaf_safe(merkle_tree: &AccountInfo, leaf_delegate: &AccountInfo, tree_delegate: &AccountInfo, expected_tree_delegate: Pubkey, merkle_root: [u8; 32], expected_merkle_root: [u8; 32], leaf_hash: [u8; 32], proof_nodes: &[[u8; 32]]) -> Result<()> {
    require!(merkle_root == expected_merkle_root && proof_nodes.len() == MAX_TREE_DEPTH, ErrCode::BadMerkle);
    require!(leaf_delegate.is_signer, ErrCode::MissingSig);
    require_keys_eq!(*tree_delegate.key, expected_tree_delegate);
    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v26_vault/src/instructions/nonce_and_remaining.rs"),
            r#"use anchor_lang::prelude::*;
pub fn queue_offline_treasury_nonce_safe(nonce_custodian: &AccountInfo, expected_nonce_custodian: Pubkey, retained_nonce_authority: Option<Pubkey>, nonce_ix_index: usize, first_instruction_is_advance_nonce: bool, nonce_blockhash: [u8; 32], last_used_nonce_hash: [u8; 32]) -> Result<()> {
    require!(nonce_ix_index == 0 && first_instruction_is_advance_nonce, ErrCode::BadNonceOrder);
    require!(nonce_blockhash != last_used_nonce_hash && retained_nonce_authority.is_none(), ErrCode::StaleNonce);
    require_keys_eq!(nonce_custodian.key(), expected_nonce_custodian);
    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;
    Ok(())
}
pub fn settle_remaining_slice_fees_safe(remaining_slice: &[AccountInfo], expected_slice_pda: Pubkey, fee_lamports: u64) -> Result<()> {
    let mut seen_remaining_keys = std::collections::BTreeSet::new();
    for acc in remaining_slice.iter() {
        require!(seen_remaining_keys.insert(acc.key()) && acc.is_writable, ErrCode::DupOrRo);
        require_keys_eq!(*acc.owner, EXPECTED_OWNER);
        require_keys_eq!(acc.key(), expected_slice_pda);
    }
    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v26_vault/src/instructions/stake_pool_dust.rs"),
            r#"use anchor_lang::prelude::*;
pub fn issue_liquid_stake_shares_safe(lamports_in: u64, pool_token_supply: u64, total_lamports: u64) -> Result<u64> {
    require!(lamports_in >= MIN_FIRST_STAKE_LAMPORTS, ErrCode::DustStake);
    let minted_shares = (((lamports_in as u128).checked_mul((pool_token_supply as u128).saturating_add(VIRTUAL_POOL_SHARES)).ok_or(ErrCode::Overflow)?) / ((total_lamports as u128).saturating_add(VIRTUAL_POOL_SHARES))) as u64;
    require!(minted_shares > 0, ErrCode::ZeroShares);
    let _ = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);
    Ok(minted_shares)
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v26 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v26_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v27_multi_file_suite27_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v27_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v27_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v27_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v27_vault/src/instructions/t22_guards_and_lending.rs"),
            r#"use anchor_lang::prelude::*;
pub fn execute_memo_gated_payout(token_account: &AccountInfo, memo_ix: &AccountInfo, amount: u64) -> Result<()> {
    dispatch_cpi_guarded_transfer(token_account, memo_ix, amount)?;
    Ok(())
}
pub fn process_underwater_seize(repay_amount: u64, total_debt: u64, liquidation_bonus_bps: u64) -> Result<u64> {
    let seized = compute_liquidation_bonus_seize(repay_amount, total_debt, liquidation_bonus_bps);
    Ok(seized)
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v27_vault/src/instructions/gov_and_clmm.rs"),
            r#"use anchor_lang::prelude::*;
pub fn submit_dao_ballot(voter_weight_record: &AccountInfo, proposal: &AccountInfo, ballot_weight: u64) -> Result<()> {
    cast_governance_ballot_v27(voter_weight_record, proposal, ballot_weight)?;
    Ok(())
}
pub fn advance_clmm_tick_step(tick_array_curr: &AccountInfo, tick_array_next: &AccountInfo, start_tick_index: i32, fee_growth_global_x64: u128, fee_growth_outside_x64: u128) -> Result<u128> {
    let inside = cross_clmm_tick_array_step(tick_array_curr, tick_array_next, start_tick_index, fee_growth_global_x64, fee_growth_outside_x64)?;
    Ok(inside)
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v27_vault/src/instructions/pnft_ruleset.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_programmable_nft(asset_mint: &AccountInfo, token_record: &AccountInfo, rule_set: &AccountInfo, sale_lamports: u64) -> Result<()> {
    transfer_pnft_with_ruleset(asset_mint, token_record, rule_set, sale_lamports)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v27_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v27 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v27 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v27_vault/src/instructions/t22_guards_and_lending.rs"),
            r#"use anchor_lang::prelude::*;
pub fn execute_memo_gated_payout_safe(token_account: &AccountInfo, memo_program: &AccountInfo, memo_ix: &AccountInfo, cpi_guard_locked: bool, require_incoming_transfer_memos: bool, amount: u64) -> Result<()> {
    require!(cpi_guard_locked && require_incoming_transfer_memos, ErrCode::CpiGuardOrMemoDisabled);
    require_keys_eq!(*memo_program.key, spl_memo::ID);
    dispatch_cpi_guarded_transfer(token_account, memo_ix, amount)?;
    Ok(())
}
pub fn process_underwater_seize_safe(repay_amount: u64, total_debt: u64, max_close_factor_repay: u64, close_factor_bps: u64, liquidation_bonus_bps: u64, protocol_reserves: u64, bad_debt_reserve_floor: u64) -> Result<u64> {
    require!(liquidation_bonus_bps <= MAX_LIQ_BONUS_BPS && close_factor_bps <= MAX_CLOSE_FACTOR_BPS, ErrCode::LiqParam);
    require!(repay_amount <= max_close_factor_repay && protocol_reserves >= bad_debt_reserve_floor, ErrCode::CloseOrFloor);
    let _seized_u128 = (repay_amount as u128).checked_mul(10_000u128 + liquidation_bonus_bps as u128).ok_or(ErrCode::Overflow)?.div_ceil(10_000u128);
    let seized = compute_liquidation_bonus_seize(repay_amount, total_debt, liquidation_bonus_bps);
    Ok(seized)
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v27_vault/src/instructions/gov_and_clmm.rs"),
            r#"use anchor_lang::prelude::*;
pub fn submit_dao_ballot_safe(voter_authority: &AccountInfo, voter_weight_record: &AccountInfo, proposal: &AccountInfo, voter_deposit_slot: u64, proposal_snapshot_slot: u64, votes_cast_bps: u64, ballot_weight: u64) -> Result<()> {
    require!(voter_deposit_slot < proposal_snapshot_slot && votes_cast_bps >= MIN_QUORUM_BPS, ErrCode::FlashOrQuorum);
    require!(voter_authority.is_signer, ErrCode::MissingSig);
    require_keys_eq!(*voter_weight_record.owner, EXPECTED_REALM_GOV_PROGRAM);
    cast_governance_ballot_v27(voter_weight_record, proposal, ballot_weight)?;
    Ok(())
}
pub fn advance_clmm_tick_step_safe(tick_array_curr: &AccountInfo, tick_array_next: &AccountInfo, start_tick_index: i32, tick_spacing: i32, fee_growth_global_x64: u128, fee_growth_outside_x64: u128) -> Result<u128> {
    require!(start_tick_index % (TICK_ARRAY_SIZE * tick_spacing) == 0, ErrCode::BadTickAlign);
    require!(tick_array_next.key() != tick_array_curr.key(), ErrCode::DupTickArray);
    let _delta = fee_growth_global_x64.wrapping_sub(fee_growth_outside_x64);
    let inside = cross_clmm_tick_array_step(tick_array_curr, tick_array_next, start_tick_index, fee_growth_global_x64, fee_growth_outside_x64)?;
    Ok(inside)
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v27_vault/src/instructions/pnft_ruleset.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_programmable_nft_safe(asset_mint: &AccountInfo, token_record: &AccountInfo, auth_rules_program: &AccountInfo, rule_set: &AccountInfo, expected_rule_set_pda: Pubkey, token_record_state: TokenState, royalty_paid: u64, required_royalty_bps_amount: u64, sale_lamports: u64) -> Result<()> {
    require_keys_eq!(*auth_rules_program.key, MPL_TOKEN_AUTH_RULES_ID);
    require_keys_eq!(*rule_set.key, expected_rule_set_pda);
    require!(token_record_state == TokenState::Unlocked && royalty_paid >= required_royalty_bps_amount, ErrCode::RuleSetOrRoyalty);
    transfer_pnft_with_ruleset(asset_mint, token_record, rule_set, sale_lamports)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v27 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v27_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v28_multi_file_suite28_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v28_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v28_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v28_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v28_vault/src/instructions/passkey_and_multisig.rs"),
            r#"use anchor_lang::prelude::*;
pub fn unlock_passkey_wallet(secp256r1_program: &AccountInfo, pubkey_bytes: &[u8; 33], sig_bytes: &[u8; 64]) -> Result<()> {
    verify_secp256r1_passkey_ix(secp256r1_program, pubkey_bytes, sig_bytes)?;
    Ok(())
}
pub fn run_treasury_multisig_batch(multisig_vault: &AccountInfo, transaction_index: u64) -> Result<()> {
    execute_squads_vault_batch(multisig_vault, transaction_index)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v28_vault/src/instructions/airdrop_and_curve.rs"),
            r#"use anchor_lang::prelude::*;
pub fn distribute_airdrop_claim(distributor: &AccountInfo, claimant: &AccountInfo, leaf_index: u64, amount: u64) -> Result<()> {
    claim_merkle_airdrop_tokens(distributor, claimant, leaf_index, amount)?;
    Ok(())
}
pub fn launch_curve_graduation(amm_program: &AccountInfo, virtual_sol_reserves: u64, virtual_token_reserves: u64) -> Result<()> {
    graduate_bonding_curve_pool(amm_program, virtual_sol_reserves, virtual_token_reserves)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v28_vault/src/instructions/zk_compression.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_compressed_note(light_system_program: &AccountInfo, validity_proof: &[u8], compressed_note_hash: [u8; 32]) -> Result<()> {
    verify_zk_compressed_state_tx(light_system_program, validity_proof, compressed_note_hash)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v28_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v28 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v28 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v28_vault/src/instructions/passkey_and_multisig.rs"),
            r#"use anchor_lang::prelude::*;
pub fn unlock_passkey_wallet_safe(secp256r1_program: &AccountInfo, pubkey_bytes: &[u8; 33], sig_bytes: &[u8; 64], sig_s_low_canonical: bool, rp_id_hash: [u8; 32], expected_rp_id_hash: [u8; 32], challenge_nonce: u64, expected_wallet_nonce: u64) -> Result<()> {
    require_keys_eq!(*secp256r1_program.key, SECP256R1_PROGRAM_ID);
    require!(sig_s_low_canonical && rp_id_hash == expected_rp_id_hash && challenge_nonce == expected_wallet_nonce, ErrCode::BadPasskey);
    verify_secp256r1_passkey_ix(secp256r1_program, pubkey_bytes, sig_bytes)?;
    Ok(())
}
pub fn run_treasury_multisig_batch_safe(multisig_vault: &AccountInfo, expected_multisig_vault_pda: Pubkey, members: &[Pubkey], multisig_threshold: usize, transaction_index: u64, stale_transaction_index: u64) -> Result<()> {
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
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v28_vault/src/instructions/airdrop_and_curve.rs"),
            r#"use anchor_lang::prelude::*;
pub fn distribute_airdrop_claim_safe(distributor: &AccountInfo, claimant: &AccountInfo, clock: &Clock, clawback_start_ts: i64, mut claim_status_claimed: bool, leaf_index: u64, amount: u64) -> Result<()> {
    require!(!claim_status_claimed && claimant.is_signer && clock.unix_timestamp < clawback_start_ts, ErrCode::BadClaim);
    let _leaf_domain = (MERKLE_CLAIM_LEAF_PREFIX, distributor.key());
    claim_status_claimed = true;
    let _ = claim_status_claimed;
    claim_merkle_airdrop_tokens(distributor, claimant, leaf_index, amount)?;
    Ok(())
}
pub fn launch_curve_graduation_safe(amm_program: &AccountInfo, migration_authority: &AccountInfo, curve_graduated: bool, lp_mint_burned: bool, virtual_sol_reserves: u64, virtual_token_reserves: u64, prev_k: u128) -> Result<()> {
    require!(!curve_graduated && migration_authority.is_signer && lp_mint_burned, ErrCode::CurveGradState);
    require_keys_eq!(*amm_program.key, EXPECTED_AMM_MIGRATION_PROGRAM);
    let new_k = (virtual_sol_reserves as u128).checked_mul(virtual_token_reserves as u128).ok_or(ErrCode::Overflow)?;
    require!(new_k >= prev_k, ErrCode::CurveKInvariant);
    graduate_bonding_curve_pool(amm_program, virtual_sol_reserves, virtual_token_reserves)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v28_vault/src/instructions/zk_compression.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_compressed_note_safe(light_system_program: &AccountInfo, validity_proof: &[u8], compressed_note_hash: [u8; 32], nullifier_queue_inserted: bool, state_tree_root_seq_idx: u64, active_root_seq: u64) -> Result<()> {
    require_keys_eq!(*light_system_program.key, LIGHT_SYSTEM_PROGRAM_ID);
    require!(verify_groth16_validity_proof(validity_proof) && nullifier_queue_inserted && state_tree_root_seq_idx <= active_root_seq, ErrCode::ZkProofInvalid);
    verify_zk_compressed_state_tx(light_system_program, validity_proof, compressed_note_hash)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v28 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v28_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v29_multi_file_suite29_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v29_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v29_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v29_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v29_vault/src/instructions/vrf_and_session.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_vrf_lottery_draw(vrf_program: &AccountInfo, randomness: [u8; 32]) -> Result<()> {
    fulfill_vrf_randomness_cb(vrf_program, randomness)?;
    Ok(())
}
pub fn dispatch_delegated_session_spend(session_token: &AccountInfo, spend_amount: u64) -> Result<()> {
    execute_session_key_action(session_token, spend_amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v29_vault/src/instructions/dlmm_and_stake.rs"),
            r#"use anchor_lang::prelude::*;
pub fn execute_dlmm_bin_swap(bin_array: &AccountInfo, active_bin_id: i32, amount_in: u64) -> Result<()> {
    swap_dlmm_bin_array(bin_array, active_bin_id, amount_in)?;
    Ok(())
}
pub fn release_delegated_native_stake(native_stake_program: &AccountInfo, lamports: u64) -> Result<()> {
    withdraw_native_stake_account(native_stake_program, lamports)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v29_vault/src/instructions/keeper_crank.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_protocol_crank_payout(keeper: &AccountInfo, crank_bounty_lamports: u64) -> Result<()> {
    settle_keeper_crank_bounty(keeper, crank_bounty_lamports)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v29_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v29 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v29 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v29_vault/src/instructions/vrf_and_session.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_vrf_lottery_draw_safe(vrf_program: &AccountInfo, randomness: [u8; 32], commit_slot: u64, reveal_slot: u64, vrf_status_settled: bool, mut vrf_request_consumed: bool) -> Result<()> {
    require_keys_eq!(*vrf_program.key, EXPECTED_VRF_PROGRAM_ID);
    require!(reveal_slot > commit_slot && vrf_status_settled && !vrf_request_consumed, ErrCode::VrfReplay);
    vrf_request_consumed = true;
    fulfill_vrf_randomness_cb(vrf_program, randomness)?;
    Ok(())
}
pub fn dispatch_delegated_session_spend_safe(session_token: &AccountInfo, session_signer: &AccountInfo, expected_session_token_pda: Pubkey, target_program_id: Pubkey, session_allowed_program: Pubkey, current_session_ts: i64, session_valid_until: i64, session_spent: u64, spend_amount: u64, max_session_cap: u64) -> Result<()> {
    require_keys_eq!(*session_token.key, expected_session_token_pda);
    require!(session_signer.is_signer && current_session_ts < session_valid_until && target_program_id == session_allowed_program, ErrCode::SessionScope);
    let next_spent = session_spent.checked_add(spend_amount).ok_or(ErrCode::Overflow)?;
    require!(next_spent <= max_session_cap, ErrCode::SessionCap);
    execute_session_key_action(session_token, spend_amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v29_vault/src/instructions/dlmm_and_stake.rs"),
            r#"use anchor_lang::prelude::*;
pub fn execute_dlmm_bin_swap_safe(bin_array: &AccountInfo, expected_bin_array_pda: Pubkey, min_bin_id: i32, active_bin_id: i32, max_bin_id: i32, bin_step_bps: u16, amount_in: u64) -> Result<()> {
    require_keys_eq!(*bin_array.key, expected_bin_array_pda);
    let mut seen_bin_arrays: BTreeSet<Pubkey> = BTreeSet::new();
    require!(seen_bin_arrays.insert(*bin_array.key) && min_bin_id <= active_bin_id && active_bin_id <= max_bin_id, ErrCode::BinArrayAlign);
    let _scaled = (amount_in as u128).checked_mul(bin_step_bps as u128).ok_or(ErrCode::Overflow)?;
    swap_dlmm_bin_array(bin_array, active_bin_id, amount_in)?;
    Ok(())
}
pub fn release_delegated_native_stake_safe(native_stake_program: &AccountInfo, stake_withdrawer: &AccountInfo, lockup_custodian: &AccountInfo, stake_epoch: u64, lockup_epoch: u64, validator_commission_pct: u8, lamports: u64) -> Result<()> {
    require_keys_eq!(*native_stake_program.key, NATIVE_STAKE_PROGRAM_ID);
    require!(stake_withdrawer.is_signer && (stake_epoch >= lockup_epoch || lockup_custodian.is_signer) && validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT, ErrCode::StakeGuard);
    withdraw_native_stake_account(native_stake_program, lamports)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v29_vault/src/instructions/keeper_crank.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_protocol_crank_payout_safe(keeper: &AccountInfo, current_crank_slot: u64, next_crank_slot: u64, mut crank_epoch_executed: bool, crank_bounty_lamports: u64, vault_reserve_after: u64) -> Result<()> {
    require!(current_crank_slot >= next_crank_slot && !crank_epoch_executed && crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS && vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR, ErrCode::CrankGuard);
    crank_epoch_executed = true;
    settle_keeper_crank_bounty(keeper, crank_bounty_lamports)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v29 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v29_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v30_multi_file_suite30_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v30_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v30_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v30_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v30_vault/src/instructions/restaking_and_cctp.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_ncn_operator_slash_ws(jito_restaking_program: &AccountInfo, slash_amount: u64) -> Result<()> {
    execute_jito_ncn_slash(jito_restaking_program, slash_amount)?;
    Ok(())
}
pub fn settle_cctp_hyperlane_ws(messenger_program: &AccountInfo, amount: u64) -> Result<()> {
    receive_cctp_attestation_msg(messenger_program, amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v30_vault/src/instructions/wsol_and_token_acl.rs"),
            r#"use anchor_lang::prelude::*;
pub fn unwind_wsol_vault_ws(wsol_mint: &AccountInfo, close_destination: &AccountInfo, amount: u64) -> Result<()> {
    unwrap_wsol_vault_account(wsol_mint, close_destination, amount)?;
    Ok(())
}
pub fn redeem_rwa_acl_ws(token_acl_program: &AccountInfo, amount: u64) -> Result<()> {
    redeem_rwa_stablecoin_srfc37(token_acl_program, amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v30_vault/src/instructions/futarchy_market.rs"),
            r#"use anchor_lang::prelude::*;
pub fn close_futarchy_market_ws(futarchy_autocrat_program: &AccountInfo, pass_twap_u128: u128, fail_twap_u128: u128) -> Result<()> {
    finalize_futarchy_proposal_v30(futarchy_autocrat_program, pass_twap_u128, fail_twap_u128)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v30_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v30 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v30 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v30_vault/src/instructions/restaking_and_cctp.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_ncn_operator_slash_ws_safe(jito_restaking_program: &AccountInfo, ncn_slash_quorum_bps: u16, mut slash_epoch_settled: bool, current_restake_epoch: u64, unbond_cooldown_epoch: u64, slash_amount: u64, max_vault_slashable: u64) -> Result<()> {
    require_keys_eq!(*jito_restaking_program.key, EXPECTED_JITO_RESTAKING_PROGRAM);
    require!(ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS && !slash_epoch_settled && current_restake_epoch >= unbond_cooldown_epoch && slash_amount <= max_vault_slashable, ErrCode::RestakeSlash);
    slash_epoch_settled = true;
    execute_jito_ncn_slash(jito_restaking_program, slash_amount)?;
    Ok(())
}
pub fn settle_cctp_hyperlane_ws_safe(messenger_program: &AccountInfo, source_domain_id: u32, expected_remote_domain: u32, remote_sender_bytes: [u8; 32], expected_remote_sender: [u8; 32], ism_attestation_verified: bool, mut used_crosschain_nonce_bit: bool, amount: u64) -> Result<()> {
    require_keys_eq!(*messenger_program.key, EXPECTED_CCTP_MESSENGER_ID);
    require!(source_domain_id == expected_remote_domain && remote_sender_bytes == expected_remote_sender && ism_attestation_verified && !used_crosschain_nonce_bit, ErrCode::CctpReplay);
    used_crosschain_nonce_bit = true;
    receive_cctp_attestation_msg(messenger_program, amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v30_vault/src/instructions/wsol_and_token_acl.rs"),
            r#"use anchor_lang::prelude::*;
pub fn unwind_wsol_vault_ws_safe(wsol_mint: &AccountInfo, wsol_owner: &AccountInfo, close_destination: &AccountInfo, expected_wsol_recipient: Pubkey, sync_native_invoked: bool, wsol_account_lamports: u64, wsol_rent_exempt_min: u64, amount: u64) -> Result<()> {
    require_keys_eq!(*wsol_mint.key, spl_token::native_mint::ID);
    require_keys_eq!(*close_destination.key, expected_wsol_recipient);
    require!(sync_native_invoked && wsol_owner.is_signer && wsol_account_lamports >= wsol_rent_exempt_min, ErrCode::WsolSync);
    unwrap_wsol_vault_account(wsol_mint, close_destination, amount)?;
    Ok(())
}
pub fn redeem_rwa_acl_ws_safe(token_acl_program: &AccountInfo, rwa_issuer_authority: &AccountInfo, account_on_sanctions_list: bool, token_acl_gate_approved: bool, acl_list_slot_fresh: bool, amount: u64) -> Result<()> {
    require_keys_eq!(*token_acl_program.key, EXPECTED_TOKEN_ACL_PROGRAM);
    require!(!account_on_sanctions_list && token_acl_gate_approved && rwa_issuer_authority.is_signer && acl_list_slot_fresh, ErrCode::TokenAclSanction);
    redeem_rwa_stablecoin_srfc37(token_acl_program, amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v30_vault/src/instructions/futarchy_market.rs"),
            r#"use anchor_lang::prelude::*;
pub fn close_futarchy_market_ws_safe(futarchy_autocrat_program: &AccountInfo, futarchy_twap_slots: u64, pass_twap_u128: u128, fail_twap_u128: u128, min_pass_margin_u128: u128, mut futarchy_proposal_finalized: bool) -> Result<()> {
    require_keys_eq!(*futarchy_autocrat_program.key, EXPECTED_FUTARCHY_AUTOCRAT_ID);
    let fail_twap_threshold = fail_twap_u128.checked_add(min_pass_margin_u128).ok_or(ErrCode::Overflow)?;
    require!(futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS && pass_twap_u128 > fail_twap_threshold && !futarchy_proposal_finalized, ErrCode::FutarchyTwap);
    futarchy_proposal_finalized = true;
    finalize_futarchy_proposal_v30(futarchy_autocrat_program, pass_twap_u128, fail_twap_u128)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v30 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v30_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v31_multi_file_suite31_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v31_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v31_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v31_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v31_vault/src/instructions/ephemeral_and_paymaster.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_er_commit_ws(delegation_program: &AccountInfo, delegation_pda: &AccountInfo, commit_seq: u64) -> Result<()> {
    commit_and_undelegate_rollup_v31(delegation_program, delegation_pda, commit_seq)?;
    Ok(())
}
pub fn sponsor_blinks_ws(paymaster_sponsor: &AccountInfo, tx_fee_lamports: u64) -> Result<()> {
    sponsor_blinks_gasless_tx(paymaster_sponsor, tx_fee_lamports)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v31_vault/src/instructions/clob_and_vesting.rs"),
            r#"use anchor_lang::prelude::*;
pub fn fill_clob_ws(limit_price: u64, order_qty: u64) -> Result<()> {
    match_clob_orderbook_fill(limit_price, order_qty)?;
    Ok(())
}
pub fn revoke_vesting_ws(vesting_admin: &AccountInfo, claimable_amount: u64) -> Result<()> {
    cancel_token_vesting_stream_v31(vesting_admin, claimable_amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v31_vault/src/instructions/dutch_auction.rs"),
            r#"use anchor_lang::prelude::*;
pub fn close_auction_ws(clearing_price: u64, reveal_slot: u64) -> Result<()> {
    settle_dutch_auction_clearing_v31(clearing_price, reveal_slot)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v31_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v31 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v31 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v31_vault/src/instructions/ephemeral_and_paymaster.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_er_commit_ws_safe(delegation_program: &AccountInfo, delegation_pda: &AccountInfo, expected_delegation_pda: Pubkey, undelegate_authority: &AccountInfo, commit_seq: u64, mut last_committed_seq: u64) -> Result<()> {
    require_keys_eq!(*delegation_program.key, EXPECTED_DELEGATION_PROGRAM_ID);
    require_keys_eq!(*delegation_pda.key, expected_delegation_pda);
    require!(commit_seq > last_committed_seq && undelegate_authority.is_signer, ErrCode::ErCommit);
    last_committed_seq = commit_seq;
    let _ = last_committed_seq;
    commit_and_undelegate_rollup_v31(delegation_program, delegation_pda, commit_seq)?;
    Ok(())
}
pub fn sponsor_blinks_ws_safe(paymaster_sponsor: &AccountInfo, expected_paymaster_sponsor: Pubkey, tx_fee_lamports: u64, compute_unit_price: u64, current_slot: u64, sponsor_expiry_slot: u64, mut sponsor_nonce_spent: bool) -> Result<()> {
    require_keys_eq!(*paymaster_sponsor.key, expected_paymaster_sponsor);
    require!(paymaster_sponsor.is_signer && tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS && compute_unit_price <= MAX_COMPUTE_UNIT_PRICE && current_slot <= sponsor_expiry_slot && !sponsor_nonce_spent, ErrCode::PaymasterGuard);
    sponsor_nonce_spent = true;
    let _ = sponsor_nonce_spent;
    sponsor_blinks_gasless_tx(paymaster_sponsor, tx_fee_lamports)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v31_vault/src/instructions/clob_and_vesting.rs"),
            r#"use anchor_lang::prelude::*;
pub fn fill_clob_ws_safe(maker_owner: Pubkey, taker_owner: Pubkey, limit_price: u64, tick_size: u64, is_post_only: bool, bid_price: u64, best_ask_price: u64, order_qty: u64) -> Result<()> {
    require!(maker_owner != taker_owner && tick_size > 0 && limit_price % tick_size == 0 && (!is_post_only || bid_price < best_ask_price), ErrCode::ClobGuard);
    let _order_notional = (limit_price as u128).checked_mul(order_qty as u128).ok_or(ErrCode::Overflow)?;
    match_clob_orderbook_fill(limit_price, order_qty)?;
    Ok(())
}
pub fn revoke_vesting_ws_safe(vesting_admin: &AccountInfo, current_ts: i64, cliff_ts: i64, start_ts: i64, end_ts: i64, total_allocated: u64, withdrawn_amount: u64, claimable_amount: u64, is_cancelable: bool, mut stream_canceled: bool) -> Result<()> {
    let remaining_stream_cap = total_allocated.checked_sub(withdrawn_amount).ok_or(ErrCode::Overflow)?;
    require!(current_ts >= cliff_ts && end_ts > start_ts && claimable_amount <= remaining_stream_cap && vesting_admin.is_signer && is_cancelable && !stream_canceled, ErrCode::VestingCancel);
    stream_canceled = true;
    let _ = stream_canceled;
    cancel_token_vesting_stream_v31(vesting_admin, claimable_amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v31_vault/src/instructions/dutch_auction.rs"),
            r#"use anchor_lang::prelude::*;
pub fn close_auction_ws_safe(clearing_price: u64, reserve_price_floor: u64, start_auction_price: u64, reveal_slot: u64, commit_end_slot: u64, committed_bid_hash: [u8; 32], expected_bid_hash: [u8; 32], mut bid_settled: bool) -> Result<()> {
    require!(clearing_price >= reserve_price_floor && clearing_price <= start_auction_price && reveal_slot > commit_end_slot && committed_bid_hash == expected_bid_hash && !bid_settled, ErrCode::AuctionFloor);
    bid_settled = true;
    let _ = bid_settled;
    settle_dutch_auction_clearing_v31(clearing_price, reveal_slot)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v31 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v31_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v32_multi_file_suite32_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v32_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v32_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v32_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v32_vault/src/instructions/sanctum_and_mplcore.rs"),
            r#"use anchor_lang::prelude::*;
pub fn price_sanctum_ws(lst_amount: u64, sol_per_lst_bps: u64) -> Result<()> {
    lst_to_sol_via_sanctum_v32(lst_amount, sol_per_lst_bps)?;
    Ok(())
}
pub fn attach_core_ws(core_asset: &AccountInfo, plugin_kind: u8) -> Result<()> {
    add_mpl_core_plugin_v32(core_asset, plugin_kind)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v32_vault/src/instructions/perp_and_t22_group.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_perp_ws(drawdown_amount: u64) -> Result<()> {
    drawdown_perp_insurance_fund_v32(drawdown_amount)?;
    Ok(())
}
pub fn enroll_group_ws(group_mint: Pubkey, member_mint: Pubkey) -> Result<()> {
    add_token2022_group_member_v32(group_mint, member_mint)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v32_vault/src/instructions/loader_v4_upgrade.rs"),
            r#"use anchor_lang::prelude::*;
pub fn upgrade_v4_ws(upgrade_buffer: &AccountInfo, close_recipient: Pubkey) -> Result<()> {
    deploy_loader_v4_program_upgrade_v32(upgrade_buffer, close_recipient)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v32_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v32 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v32 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v32_vault/src/instructions/sanctum_and_mplcore.rs"),
            r#"use anchor_lang::prelude::*;
pub fn price_sanctum_ws_safe(sol_value_calculator: &AccountInfo, lst_pool_state: &AccountInfo, expected_lst_pool_state: Pubkey, lst_epoch_updated: u64, current_epoch: u64, lst_amount: u64, sol_per_lst_bps: u64) -> Result<()> {
    require_keys_eq!(*sol_value_calculator.key, EXPECTED_SOL_VALUE_CALCULATOR_ID);
    require_keys_eq!(*lst_pool_state.key, expected_lst_pool_state);
    require!(lst_epoch_updated == current_epoch && sol_per_lst_bps >= MIN_SOL_PER_LST_BPS && sol_per_lst_bps <= MAX_SOL_PER_LST_BPS, ErrCode::LstGuard);
    let _floor = u128::from(lst_amount).checked_mul(u128::from(sol_per_lst_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    lst_to_sol_via_sanctum_v32(lst_amount, sol_per_lst_bps)?;
    Ok(())
}
pub fn attach_core_ws_safe(mpl_core_program: &AccountInfo, core_collection: &AccountInfo, expected_collection_pda: Pubkey, asset_owner: &AccountInfo, update_authority: &AccountInfo, is_permanent_freeze_or_burn_delegate: bool, plugin_kind: u8) -> Result<()> {
    require_keys_eq!(*mpl_core_program.key, EXPECTED_MPL_CORE_PROGRAM_ID);
    require_keys_eq!(*core_collection.key, expected_collection_pda);
    require!(asset_owner.is_signer && update_authority.is_signer && !is_permanent_freeze_or_burn_delegate, ErrCode::CoreGuard);
    add_mpl_core_plugin_v32(core_collection, plugin_kind)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v32_vault/src/instructions/perp_and_t22_group.rs"),
            r#"use anchor_lang::prelude::*;
pub fn settle_perp_ws_safe(drawdown_amount: u64, max_epoch_insurance_drawdown: u64, insurance_fund_balance: u64, adl_rank_score: u64, min_adl_trigger_score: u64, mut deficit_settled: bool) -> Result<()> {
    require!(drawdown_amount <= max_epoch_insurance_drawdown && insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR && adl_rank_score >= min_adl_trigger_score && !deficit_settled, ErrCode::PerpAdl);
    deficit_settled = true;
    let _ = deficit_settled;
    drawdown_perp_insurance_fund_v32(drawdown_amount)?;
    Ok(())
}
pub fn enroll_group_ws_safe(expected_group_update_authority: &AccountInfo, metadata_address: &AccountInfo, group_mint: Pubkey, member_mint: Pubkey, group_size: u64, max_group_size: u64) -> Result<()> {
    require_keys_eq!(*metadata_address.key, EXPECTED_TOKEN_METADATA_PROGRAM);
    require!(expected_group_update_authority.is_signer && member_mint != group_mint && group_size.checked_add(1).ok_or(ErrCode::Overflow)? <= max_group_size, ErrCode::GroupCap);
    add_token2022_group_member_v32(group_mint, member_mint)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v32_vault/src/instructions/loader_v4_upgrade.rs"),
            r#"use anchor_lang::prelude::*;
pub fn upgrade_v4_ws_safe(loader_v4_program: &AccountInfo, program_authority: &AccountInfo, current_slot: u64, upgrade_timelock_eta_slot: u64, loader_status: u8, buffer_hash: [u8; 32], expected_elf_sha256: [u8; 32], close_recipient: Pubkey, expected_treasury_pda: Pubkey) -> Result<()> {
    require_keys_eq!(*loader_v4_program.key, EXPECTED_LOADER_V4_PROGRAM_ID);
    require!(program_authority.is_signer && current_slot >= upgrade_timelock_eta_slot && loader_status != FINALIZED && buffer_hash == expected_elf_sha256 && close_recipient == expected_treasury_pda, ErrCode::LoaderV4);
    deploy_loader_v4_program_upgrade_v32(loader_v4_program, close_recipient)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v32 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v32_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v33_multi_file_suite33_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v33_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v33_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v33_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v33_vault/src/instructions/surge_and_kvault.rs"),
            r#"use anchor_lang::prelude::*;
pub fn read_surge_ws(quote_price: u64, quote_slot: u64) -> Result<()> {
    consume_switchboard_surge_quote_v33(quote_price, quote_slot)?;
    Ok(())
}
pub fn rebalance_kvault_ws(target_alloc_bps: u64, deploy_amount: u64) -> Result<()> {
    rebalance_kamino_kvault_alloc_v33(target_alloc_bps, deploy_amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v33_vault/src/instructions/jupiter_dca_and_dln.rs"),
            r#"use anchor_lang::prelude::*;
pub fn fill_dca_ws(in_amount_per_cycle: u64, fill_out_amount: u64) -> Result<()> {
    fill_jupiter_dca_cycle_v33(in_amount_per_cycle, fill_out_amount)?;
    Ok(())
}
pub fn fulfill_dln_ws(order_id: [u8; 32], take_amount: u64) -> Result<()> {
    fulfill_debridge_dln_order_v33(order_id, take_amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v33_vault/src/instructions/emode_ltv_guard.rs"),
            r#"use anchor_lang::prelude::*;
pub fn borrow_emode_ws(collateral_value: u64, borrow_value: u64) -> Result<()> {
    borrow_under_emode_ltv_v33(collateral_value, borrow_value)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v33_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v33 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v33 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v33_vault/src/instructions/surge_and_kvault.rs"),
            r#"use anchor_lang::prelude::*;
pub fn read_surge_ws_safe(surge_program: &AccountInfo, enclave_mr_enclave: [u8; 32], quote_sig: &[u8; 64], quote_msg: &[u8], current_slot: u64, quote_slot: u64, quote_price: u64, ref_price: u64) -> Result<()> {
    require_keys_eq!(*surge_program.key, EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID);
    require!(verify_ed25519_tee_quote_sig(quote_sig, quote_msg) && enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE, ErrCode::TeeSig);
    require!(current_slot.checked_sub(quote_slot).ok_or(ErrCode::Underflow)? <= MAX_SURGE_QUOTE_AGE_SLOTS, ErrCode::Stale);
    let _dev_bps = u128::from(quote_price.abs_diff(ref_price)).checked_mul(10_000).ok_or(ErrCode::Overflow)? / u128::from(ref_price.max(1));
    require!(_dev_bps <= MAX_SURGE_DEVIATION_BPS, ErrCode::Dev);
    consume_switchboard_surge_quote_v33(quote_price, quote_slot)?;
    Ok(())
}
pub fn rebalance_kvault_ws_safe(kvault_program: &AccountInfo, kvault_admin: &AccountInfo, target_alloc_bps: u64, sum_alloc_bps: u64, idle_liquidity_after: u64, min_idle_liquidity_floor: u64, pending_withdraw_demand: u64, deploy_amount: u64) -> Result<()> {
    require_keys_eq!(*kvault_program.key, EXPECTED_KVAULT_PROGRAM_ID);
    require!(kvault_admin.is_signer && target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS, ErrCode::Alloc);
    require!(sum_alloc_bps.checked_add(target_alloc_bps).ok_or(ErrCode::Overflow)? <= 10_000, ErrCode::Sum);
    require!(idle_liquidity_after >= min_idle_liquidity_floor && idle_liquidity_after >= pending_withdraw_demand, ErrCode::Idle);
    rebalance_kamino_kvault_alloc_v33(target_alloc_bps, deploy_amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v33_vault/src/instructions/jupiter_dca_and_dln.rs"),
            r#"use anchor_lang::prelude::*;
pub fn fill_dca_ws_safe(jupiter_dca_program: &AccountInfo, current_dca_ts: i64, next_cycle_ts: i64, cycle_frequency_secs: i64, in_deposited_remaining: u64, in_amount_per_cycle: u64, fill_out_amount: u64, min_out_amount_per_cycle: u64, max_out_amount_per_cycle: u64, keeper_fee_bps: u64, dca_order_closed: bool) -> Result<()> {
    require_keys_eq!(*jupiter_dca_program.key, EXPECTED_JUPITER_DCA_PROGRAM_ID);
    require!(current_dca_ts >= next_cycle_ts && cycle_frequency_secs >= MIN_DCA_CYCLE_SECS, ErrCode::Cadence);
    require!(fill_out_amount >= min_out_amount_per_cycle && fill_out_amount <= max_out_amount_per_cycle && keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS && !dca_order_closed, ErrCode::Band);
    let _rem = in_deposited_remaining.checked_sub(in_amount_per_cycle).ok_or(ErrCode::Underflow)?;
    fill_jupiter_dca_cycle_v33(in_amount_per_cycle, fill_out_amount)?;
    Ok(())
}
pub fn fulfill_dln_ws_safe(dln_dst_program: &AccountInfo, computed_order_id: [u8; 32], expected_dln_order_id: [u8; 32], src_chain_id: u64, expected_src_chain_id: u64, take_amount_fulfilled: u64, expected_take_amount: u64, receiver_pubkey: Pubkey, expected_receiver_pubkey: Pubkey, mut dln_order_fulfilled: bool) -> Result<()> {
    require_keys_eq!(*dln_dst_program.key, EXPECTED_DLN_DST_PROGRAM_ID);
    require!(computed_order_id == expected_dln_order_id && src_chain_id == expected_src_chain_id && take_amount_fulfilled >= expected_take_amount && receiver_pubkey == expected_receiver_pubkey && !dln_order_fulfilled, ErrCode::Dln);
    dln_order_fulfilled = true;
    let _ = dln_order_fulfilled;
    fulfill_debridge_dln_order_v33(computed_order_id, take_amount_fulfilled)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v33_vault/src/instructions/emode_ltv_guard.rs"),
            r#"use anchor_lang::prelude::*;
pub fn borrow_emode_ws_safe(obligation_owner: &AccountInfo, emode_category_enabled: bool, collateral_emode_category: u8, debt_emode_category: u8, obligation_emode_category: u8, emode_ltv_bps: u64, emode_liq_threshold_bps: u64, collateral_value: u64, borrow_value: u64) -> Result<()> {
    require!(obligation_owner.is_signer && emode_category_enabled && collateral_emode_category == obligation_emode_category && debt_emode_category == obligation_emode_category, ErrCode::EmodeCat);
    require!(emode_ltv_bps < emode_liq_threshold_bps && emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS, ErrCode::EmodeLtv);
    let max_emode_borrow_u128 = u128::from(collateral_value).checked_mul(u128::from(emode_ltv_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    let weighted_borrow_u128 = u128::from(borrow_value).checked_mul(10_000).ok_or(ErrCode::Overflow)? / 10_000;
    require!(weighted_borrow_u128 <= max_emode_borrow_u128, ErrCode::EmodeHealth);
    borrow_under_emode_ltv_v33(collateral_value, borrow_value)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v33 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v33_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v34_multi_file_suite34_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v34_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v34_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v34_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v34_vault/src/instructions/raydium_cpmm_and_meteora_dbc.rs"),
            r#"use anchor_lang::prelude::*;
pub fn swap_cpmm_ws(amount_in: u64, min_cpmm_amount_out: u64) -> Result<()> {
    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;
    Ok(())
}
pub fn migrate_dbc_ws(next_sqrt_price_x64: u128, quote_reserve_accumulated: u64) -> Result<()> {
    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v34_vault/src/instructions/marginfi_and_phoenix_clob.rs"),
            r#"use anchor_lang::prelude::*;
pub fn borrow_marginfi_ws(collateral_usd: u64, borrow_usd: u64) -> Result<()> {
    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;
    Ok(())
}
pub fn place_phoenix_ws(price_in_ticks: u64, num_base_lots: u64) -> Result<()> {
    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v34_vault/src/instructions/fragmetric_restake.rs"),
            r#"use anchor_lang::prelude::*;
pub fn mint_frag_ws(deposit_lamports: u64, receipt_shares_minted: u64) -> Result<()> {
    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v34_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v34 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v34 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v34_vault/src/instructions/raydium_cpmm_and_meteora_dbc.rs"),
            r#"use anchor_lang::prelude::*;
pub fn swap_cpmm_ws_safe(cpmm_program: &AccountInfo, observation_state_owner: Pubkey, reserve_x_before: u64, reserve_y_before: u64, reserve_x_after: u64, reserve_y_after: u64, cpmm_trade_fee_bps: u64, current_cpmm_ts: i64, pool_open_time: i64, cpmm_pool_paused: bool, cpmm_amount_out: u64, min_cpmm_amount_out: u64, amount_in: u64) -> Result<()> {
    require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);
    require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ErrCode::State);
    require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ErrCode::Obs);
    let k_before_u128 = u128::from(reserve_x_before).checked_mul(u128::from(reserve_y_before)).ok_or(ErrCode::Overflow)?;
    let k_after_u128 = u128::from(reserve_x_after).checked_mul(u128::from(reserve_y_after)).ok_or(ErrCode::Overflow)?;
    require!(k_after_u128 >= k_before_u128, ErrCode::K);
    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;
    Ok(())
}
pub fn migrate_dbc_ws_safe(meteora_dbc_program: &AccountInfo, dbc_migration_authority: &AccountInfo, next_sqrt_price_x64: u128, min_sqrt_price_x64: u128, max_sqrt_price_x64: u128, virtual_liq_x64: u128, quote_reserve_accumulated: u64, migration_quote_threshold: u64, dbc_fee_bps: u64, mut dbc_pool_migrated: bool) -> Result<()> {
    require_keys_eq!(*meteora_dbc_program.key, EXPECTED_METEORA_DBC_PROGRAM_ID);
    require!(next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64, ErrCode::Sqrt);
    let _scaled = u128::from(quote_reserve_accumulated).checked_mul(virtual_liq_x64).ok_or(ErrCode::Overflow)?;
    require!(quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS && dbc_migration_authority.is_signer && !dbc_pool_migrated, ErrCode::Mig);
    dbc_pool_migrated = true;
    let _ = dbc_pool_migrated;
    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v34_vault/src/instructions/marginfi_and_phoenix_clob.rs"),
            r#"use anchor_lang::prelude::*;
pub fn borrow_marginfi_ws_safe(marginfi_program: &AccountInfo, marginfi_authority: &AccountInfo, asset_weight_maint_bps: u64, asset_weight_init_max_bps: u64, liability_weight_maint_bps: u64, bank_is_isolated: bool, active_liability_banks: u64, collateral_usd: u64, borrow_usd: u64, bank_borrow_after: u64, bank_borrow_limit: u64, marginfi_account_disabled: bool) -> Result<()> {
    require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID);
    require!(asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1), ErrCode::Weight);
    let weighted_assets_u128 = u128::from(collateral_usd).checked_mul(u128::from(asset_weight_maint_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    let weighted_liabilities_u128 = u128::from(borrow_usd).checked_mul(u128::from(liability_weight_maint_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    require!(weighted_assets_u128 >= weighted_liabilities_u128 && marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled, ErrCode::Health);
    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;
    Ok(())
}
pub fn place_phoenix_ws_safe(phoenix_program: &AccountInfo, phoenix_trader: &AccountInfo, seat_status: u64, phoenix_market_status: u64, price_in_ticks: u64, num_base_lots: u64, phoenix_maker_key: Pubkey, phoenix_taker_key: Pubkey, quote_lots_filled: u64, min_quote_lots_out: u64) -> Result<()> {
    require_keys_eq!(*phoenix_program.key, EXPECTED_PHOENIX_CLOB_PROGRAM_ID);
    require!(phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE && price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key, ErrCode::Seat);
    let _notional = u128::from(price_in_ticks).checked_mul(u128::from(num_base_lots)).ok_or(ErrCode::Overflow)?;
    require!(quote_lots_filled >= min_quote_lots_out, ErrCode::MinQ);
    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v34_vault/src/instructions/fragmetric_restake.rs"),
            r#"use anchor_lang::prelude::*;
pub fn mint_frag_ws_safe(fragmetric_program: &AccountInfo, frag_user_authority: &AccountInfo, deposit_lamports: u64, fund_receipt_supply: u64, fund_net_nav_lamports: u64, min_receipt_shares_out: u64, current_frag_epoch: u64, withdrawal_claimable_epoch: u64, frag_withdrawal_fee_bps: u64, ncn_slash_snapshot_synced: bool, mut frag_batch_settled: bool) -> Result<()> {
    require_keys_eq!(*fragmetric_program.key, EXPECTED_FRAGMETRIC_PROGRAM_ID);
    let receipt_shares_minted = (u128::from(deposit_lamports).checked_mul(u128::from(fund_receipt_supply.max(1))).ok_or(ErrCode::Overflow)? / u128::from(fund_net_nav_lamports.max(1))) as u64;
    require!(receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out && current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced && frag_user_authority.is_signer && !frag_batch_settled, ErrCode::Frag);
    frag_batch_settled = true;
    let _ = frag_batch_settled;
    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v34 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v34_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v35_multi_file_suite35_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v35_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v35_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v35_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v35_vault/src/instructions/jito_tip_and_jup_perps.rs"),
            r#"use anchor_lang::prelude::*;
pub fn claim_jito_ws(tip_claim_amount: u64, ballot_epoch: u64) -> Result<()> {
    claim_jito_tip_router_merkle_v35(tip_claim_amount, ballot_epoch)?;
    Ok(())
}
pub fn open_jup_ws(collateral_usd: u64, leverage_x: u64) -> Result<()> {
    open_jup_perps_position_v35(collateral_usd, leverage_x)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v35_vault/src/instructions/wormhole_ntt_and_pump_amm.rs"),
            r#"use anchor_lang::prelude::*;
pub fn release_ntt_ws(inbound_transfer_amount: u64, source_chain_id: u16) -> Result<()> {
    release_wormhole_ntt_inbound_v35(inbound_transfer_amount, source_chain_id)?;
    Ok(())
}
pub fn swap_pump_ws(base_in: u64, min_pump_quote_out: u64) -> Result<()> {
    swap_pump_amm_sell_v35(base_in, min_pump_quote_out)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v35_vault/src/instructions/drift_vault_if_stake.rs"),
            r#"use anchor_lang::prelude::*;
pub fn withdraw_drift_ws(withdraw_shares: u64) -> Result<()> {
    remove_drift_vault_if_stake_v35(withdraw_shares)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v35_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v35 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v35 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v35_vault/src/instructions/jito_tip_and_jup_perps.rs"),
            r#"use anchor_lang::prelude::*;
pub fn claim_jito_ws_safe(jito_tip_router_program: &AccountInfo, tip_router_operator: &AccountInfo, operator_votes: u64, operator_stake_weight: u64, total_ncn_stake_weight: u64, ballot_epoch: u64, current_ncn_epoch: u64, merkle_proof_valid: bool, ncn_tip_fee_bps: u64, tip_claim_amount: u64, mut tip_claim_settled: bool) -> Result<()> {
    require_keys_eq!(*jito_tip_router_program.key, EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID);
    let ballot_stake_weight_u128 = u128::from(operator_votes).checked_mul(u128::from(operator_stake_weight)).ok_or(ErrCode::Overflow)?;
    let consensus_quorum_weight_u128 = u128::from(total_ncn_stake_weight).checked_mul(6_667).ok_or(ErrCode::Overflow)? / 10_000;
    require!(ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch && merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0 && tip_router_operator.is_signer && !tip_claim_settled, ErrCode::Quorum);
    tip_claim_settled = true;
    let _ = tip_claim_settled;
    claim_jito_tip_router_merkle_v35(tip_claim_amount, ballot_epoch)?;
    Ok(())
}
pub fn open_jup_ws_safe(jup_perps_program: &AccountInfo, jup_perps_owner: &AccountInfo, oracle_spread_bps: u64, current_jup_ts: i64, oracle_publish_ts: i64, custody_aum_usd: u64, min_jlp_aum_usd: u64, collateral_usd: u64, leverage_x: u64, max_leverage_x: u64, jlp_amount_out: u64, min_jlp_amount_out: u64, jup_pool_frozen: bool) -> Result<()> {
    require_keys_eq!(*jup_perps_program.key, EXPECTED_JUP_PERPS_PROGRAM_ID);
    require!(oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS && current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS && custody_aum_usd >= min_jlp_aum_usd, ErrCode::Oracle);
    let position_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(leverage_x)).ok_or(ErrCode::Overflow)?;
    let max_leverage_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_leverage_x)).ok_or(ErrCode::Overflow)?;
    require!(position_notional_u128 <= max_leverage_notional_u128 && jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen, ErrCode::Leverage);
    open_jup_perps_position_v35(collateral_usd, leverage_x)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v35_vault/src/instructions/wormhole_ntt_and_pump_amm.rs"),
            r#"use anchor_lang::prelude::*;
pub fn release_ntt_ws_safe(wormhole_ntt_program: &AccountInfo, ntt_relayer_payer: &AccountInfo, valid_transceiver_attestations: u64, ntt_quorum_threshold: u64, source_chain_id: u16, expected_ntt_peer_chain: u16, inbound_transfer_amount: u64, inbound_rate_capacity: u64, rate_scale_factor: u64, ntt_manager_paused: bool, mut ntt_digest_executed: bool) -> Result<()> {
    require_keys_eq!(*wormhole_ntt_program.key, EXPECTED_WORMHOLE_NTT_PROGRAM_ID);
    require!(valid_transceiver_attestations >= ntt_quorum_threshold && ntt_quorum_threshold > 0 && source_chain_id == expected_ntt_peer_chain, ErrCode::Quorum);
    let _scaled = u128::from(inbound_transfer_amount).checked_mul(u128::from(rate_scale_factor.max(1))).ok_or(ErrCode::Overflow)?;
    require!(inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused && ntt_relayer_payer.is_signer && !ntt_digest_executed, ErrCode::Rate);
    ntt_digest_executed = true;
    let _ = ntt_digest_executed;
    release_wormhole_ntt_inbound_v35(inbound_transfer_amount, source_chain_id)?;
    Ok(())
}
pub fn swap_pump_ws_safe(pump_amm_program: &AccountInfo, pump_pool_authority: &AccountInfo, pump_base_before: u64, pump_quote_before: u64, pump_base_after: u64, pump_quote_after: u64, coin_creator_fee_bps: u64, migration_lp_burned: bool, pump_quote_out: u64, min_pump_quote_out: u64, pump_canonical_pool_pda: Pubkey, expected_pump_pool_pda: Pubkey, pump_pool_disabled: bool, base_in: u64) -> Result<()> {
    require_keys_eq!(*pump_amm_program.key, EXPECTED_PUMP_AMM_PROGRAM_ID);
    let pump_k_before_u128 = u128::from(pump_base_before).checked_mul(u128::from(pump_quote_before)).ok_or(ErrCode::Overflow)?;
    let pump_k_after_u128 = u128::from(pump_base_after).checked_mul(u128::from(pump_quote_after)).ok_or(ErrCode::Overflow)?;
    require!(pump_k_after_u128 >= pump_k_before_u128 && coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned && min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out && pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled, ErrCode::K);
    swap_pump_amm_sell_v35(base_in, min_pump_quote_out)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v35_vault/src/instructions/drift_vault_if_stake.rs"),
            r#"use anchor_lang::prelude::*;
pub fn withdraw_drift_ws_safe(drift_vault_program: &AccountInfo, drift_depositor_authority: &AccountInfo, current_drift_ts: i64, withdraw_requested_ts: i64, spot_market_deficit_u128: u128, vault_profit_share_bps: u64, withdraw_shares: u64, vault_equity_per_share: u64, vault_free_equity_u128: u128, mut withdraw_request_settled: bool) -> Result<()> {
    require_keys_eq!(*drift_vault_program.key, EXPECTED_DRIFT_VAULT_PROGRAM_ID);
    require!(current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS && spot_market_deficit_u128 == 0 && vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS, ErrCode::Cooldown);
    let redeemed_assets_u128 = u128::from(withdraw_shares).checked_mul(u128::from(vault_equity_per_share)).ok_or(ErrCode::Overflow)? / 1_000_000;
    require!(redeemed_assets_u128 <= vault_free_equity_u128 && drift_depositor_authority.is_signer && !withdraw_request_settled, ErrCode::Equity);
    withdraw_request_settled = true;
    let _ = withdraw_request_settled;
    remove_drift_vault_if_stake_v35(withdraw_shares)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v35 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v35_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v36_multi_file_suite36_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v36_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v36_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v36_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v36_vault/src/instructions/kamino_mult_and_meteora_damm.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_kamino_ws(collateral_usd: u64, borrow_amt: u64) -> Result<()> {
    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;
    Ok(())
}
pub fn run_damm_ws(amount_in: u64, min_damm_v2_out: u64) -> Result<u64> {
    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;
    Ok(min_damm_v2_out)
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v36_vault/src/instructions/solayer_susd_and_exponent.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_susd_ws(deposit_usdc: u64) -> Result<()> {
    mint_solayer_susd_v36(deposit_usdc)?;
    Ok(())
}
pub fn run_exponent_ws(sy_amount: u64) -> Result<()> {
    strip_exponent_pt_yt_v36(sy_amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v36_vault/src/instructions/squads_smart_acct.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_smart_acct_ws(spend_lamports: u64) -> Result<()> {
    execute_squads_smart_account_v36(spend_lamports)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v36_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v36 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v36 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v36_vault/src/instructions/kamino_mult_and_meteora_damm.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_kamino_ws_safe(kamino_multiply_program: &AccountInfo, multiply_user_owner: &AccountInfo, multiply_ltv_bps: u64, max_multiply_ltv_bps: u64, multiply_flash_fee_bps: u64, collateral_usd: u64, borrow_amt: u64, multiply_swap_out: u64, min_multiply_swap_out: u64, multiply_loop_paused: bool) -> Result<()> {
    require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);
    require!(multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS, ErrCode::Ltv);
    let leveraged_debt_u128 = u128::from(borrow_amt).checked_mul(10_000).ok_or(ErrCode::Overflow)?;
    let max_leveraged_debt_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_multiply_ltv_bps)).ok_or(ErrCode::Overflow)?;
    require!(leveraged_debt_u128 <= max_leveraged_debt_u128 && multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused, ErrCode::Auth);
    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;
    Ok(())
}
pub fn run_damm_ws_safe(meteora_damm_program: &AccountInfo, damm_v2_position_owner: &AccountInfo, damm_v2_fee_bps: u64, min_damm_v2_fee_bps: u64, max_damm_v2_fee_bps: u64, current_damm_v2_ts: i64, damm_v2_activation_ts: i64, damm_v2_sqrt_price_x64: u128, min_damm_v2_sqrt_x64: u128, max_damm_v2_sqrt_x64: u128, split_numerator_bps: u64, damm_v2_out: u64, min_damm_v2_out: u64, damm_v2_pool_locked: bool, amount_in: u64) -> Result<u64> {
    require_keys_eq!(*meteora_damm_program.key, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID);
    require!(damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts, ErrCode::Fee);
    let _net = u128::from(amount_in).checked_mul(u128::from(10_000u64.saturating_sub(damm_v2_fee_bps))).ok_or(ErrCode::Overflow)?;
    require!(damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64 && damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64 && split_numerator_bps <= 10_000 && damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked, ErrCode::Sqrt);
    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;
    Ok(damm_v2_out)
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v36_vault/src/instructions/solayer_susd_and_exponent.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_susd_ws_safe(solayer_susd_program: &AccountInfo, susd_holder_authority: &AccountInfo, susd_yield_index: u64, prev_susd_yield_index: u64, max_susd_yield_index: u64, epoch_redeemed_susd: u64, max_epoch_susd_cap: u64, tbill_reserve_usd: u64, susd_total_supply: u64, mut susd_epoch_settled: bool, deposit_usdc: u64) -> Result<()> {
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
pub fn run_exponent_ws_safe(exponent_pt_yt_program: &AccountInfo, exponent_user_signer: &AccountInfo, current_pt_yt_ts: i64, pt_yt_maturity_ts: i64, is_maturity_redeem: bool, implied_apy_bps: u64, sy_amount: u64, sy_exchange_rate: u64, pt_amount_out: u64, min_pt_amount_out: u64, pt_yt_market_expired_for_strip: bool) -> Result<()> {
    require_keys_eq!(*exponent_pt_yt_program.key, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID);
    require!((current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS, ErrCode::Mat);
    let pt_minted_u128 = u128::from(sy_amount).checked_mul(u128::from(sy_exchange_rate)).ok_or(ErrCode::Overflow)?;
    let yt_minted_u128 = pt_minted_u128;
    require!(pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out && exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip, ErrCode::Strip);
    strip_exponent_pt_yt_v36(sy_amount)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v36_vault/src/instructions/squads_smart_acct.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_smart_acct_ws_safe(squads_smart_acct_program: &AccountInfo, smart_acct_member: &AccountInfo, smart_acct_role_allowed: bool, smart_acct_frozen: bool, spent_before: u64, spend_lamports: u64, smart_acct_period_cap: u128, current_policy_ts: i64, policy_window_start_ts: i64, policy_window_end_ts: i64, smart_acct_dest_whitelisted: bool) -> Result<()> {
    require_keys_eq!(*squads_smart_acct_program.key, EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID);
    require!(smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen, ErrCode::Role);
    let weighted_spend_u128 = u128::from(spend_lamports).checked_mul(1).ok_or(ErrCode::Overflow)?;
    let smart_acct_spent_u128 = u128::from(spent_before).checked_add(weighted_spend_u128).ok_or(ErrCode::Overflow)?;
    require!(smart_acct_spent_u128 <= smart_acct_period_cap && current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted, ErrCode::Cap);
    execute_squads_smart_account_v36(spend_lamports)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v36 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v36_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v37_multi_file_suite37_workspace_scan_and_safe_zero_fp() {
        let base = std::env::temp_dir().join(format!("solguard_v37_ws_test_{}", std::process::id()));
        let vuln_dir = base.join("vuln");
        let safe_dir = base.join("safe");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(vuln_dir.join("programs/v37_vault/src/instructions")).unwrap();
        fs::create_dir_all(safe_dir.join("programs/v37_vault/src/instructions")).unwrap();

        fs::write(
            vuln_dir.join("programs/v37_vault/src/instructions/perena_and_loopscale.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_perena_ws(amount_in: u64, min_numeraire_swap_out: u64) -> Result<u64> {
    swap_perena_numeraire_seed_pool_v37(amount_in, min_numeraire_swap_out)?;
    Ok(min_numeraire_swap_out)
}
pub fn run_loopscale_ws(principal: u64, collateral_usd: u64) -> Result<()> {
    fill_loopscale_orderbook_loan_v37(principal, collateral_usd)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v37_vault/src/instructions/launchlab_and_tensorswap.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_launchlab_ws(quote_raised: u64, min_launchlab_amount_out: u64) -> Result<u64> {
    migrate_launchlab_to_cpswap_v37(quote_raised, min_launchlab_amount_out)?;
    Ok(min_launchlab_amount_out)
}
pub fn run_tensorswap_ws(spot_price_lamports: u64) -> Result<()> {
    buy_tensor_swap_nft_pool_v37(spot_price_lamports)?;
    Ok(())
}
"#,
        ).unwrap();
        fs::write(
            vuln_dir.join("programs/v37_vault/src/instructions/helium_subdao.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_helium_ws(dc_burn_amount: u64) -> Result<()> {
    claim_helium_subdao_epoch_v37(dc_burn_amount)?;
    Ok(())
}
"#,
        ).unwrap();

        let cfg = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep = scan_workspace_dir(&vuln_dir, &cfg).unwrap();
        assert_eq!(rep.v37_findings_count, 5, "findings={:?}", rep.findings);
        assert_eq!(rep.findings.len(), 5, "unexpected non-v37 findings: {:?}", rep.findings);
        assert_eq!(rep.sarif_fixes_count, 5);
        assert_eq!(rep.patch_files_count, 3);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep.sarif_json, 352)
                .expect("valid v37 workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 5);

        fs::write(
            safe_dir.join("programs/v37_vault/src/instructions/perena_and_loopscale.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_perena_ws_safe(perena_numeraire_program: &AccountInfo, numeraire_lp_signer: &AccountInfo, numeraire_amp_factor: u64, seed_pool_peg_dev_bps: u64, virtual_price_before: u64, virtual_price_after: u64, amount_in: u64, numeraire_swap_out: u64, min_numeraire_swap_out: u64, seed_pool_paused: bool) -> Result<u64> {
    require_keys_eq!(*perena_numeraire_program.key, EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID);
    require!(numeraire_amp_factor >= MIN_NUMERAIRE_AMP_FACTOR && numeraire_amp_factor <= MAX_NUMERAIRE_AMP_FACTOR && seed_pool_peg_dev_bps <= MAX_SEED_POOL_PEG_DEV_BPS, ErrCode::Amp);
    let virtual_price_before_u128 = u128::from(virtual_price_before).checked_mul(1_000_000).ok_or(ErrCode::Overflow)?;
    let virtual_price_after_u128 = u128::from(virtual_price_after).checked_mul(1_000_000).ok_or(ErrCode::Overflow)?;
    require!(virtual_price_after_u128 >= virtual_price_before_u128 && numeraire_swap_out >= min_numeraire_swap_out && numeraire_lp_signer.is_signer && !seed_pool_paused, ErrCode::Peg);
    swap_perena_numeraire_seed_pool_v37(amount_in, min_numeraire_swap_out)?;
    Ok(numeraire_swap_out)
}
pub fn run_loopscale_ws_safe(loopscale_program: &AccountInfo, loopscale_borrower_signer: &AccountInfo, loopscale_apr_bps: u64, collateral_haircut_bps: u64, current_loan_ts: i64, loan_maturity_ts: i64, principal: u64, collateral_usd: u64, mut loopscale_loan_settled: bool) -> Result<()> {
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
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v37_vault/src/instructions/launchlab_and_tensorswap.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_launchlab_ws_safe(raydium_launchlab_program: &AccountInfo, launchlab_migrator_signer: &AccountInfo, launchlab_quote_raised: u64, launchlab_migrate_threshold: u64, launchlab_platform_fee_bps: u64, current_launchlab_ts: i64, launchlab_vesting_cliff_ts: i64, base_res_before: u64, quote_res_before: u64, base_res_after: u64, quote_res_after: u64, launchlab_amount_out: u64, min_launchlab_amount_out: u64, mut launchlab_curve_migrated: bool) -> Result<u64> {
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
pub fn run_tensorswap_ws_safe(tensor_swap_program: &AccountInfo, tensor_pool_owner: &AccountInfo, tensor_curve_delta_bps: u64, creator_royalty_bps: u64, min_creator_royalty_bps: u64, tensor_maker_fee_bps: u64, escrow_lamports: u64, spot_price_lamports: u64, nft_qty: u64, mut tensor_order_filled: bool) -> Result<()> {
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
"#,
        ).unwrap();
        fs::write(
            safe_dir.join("programs/v37_vault/src/instructions/helium_subdao.rs"),
            r#"use anchor_lang::prelude::*;
pub fn run_helium_ws_safe(helium_subdao_program: &AccountInfo, subdao_delegator_signer: &AccountInfo, vehnt_lockup_end_ts: i64, current_subdao_ts: i64, dc_burn_amount: u64, subdao_epoch_id: u64, current_subdao_epoch: u64, dc_prior: u64, expected_dc_burn_u128: u128, staked_hnt: u64, lockup_multiplier: u64, max_vehnt_voting_power_u128: u128, mut subdao_epoch_claimed: bool) -> Result<()> {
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
"#,
        ).unwrap();

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v37 workspace: {:?}", rep_s.findings);
        assert_eq!(rep_s.v37_findings_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ws_v40_multi_file_suites38_42_workspace_scan_and_safe_zero_fp() {
        let fix_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/v40_202rule_bicentennial_suites38_42");
        let vuln_dir = fix_root.join("vulnerable_v40_vault");
        let safe_dir = fix_root.join("safe_v40_vault");

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.v38_findings_count, 5, "v38 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v39_findings_count, 5, "v39 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v40_findings_count, 5, "v40 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v41_findings_count, 5, "v41 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v42_findings_count, 5, "v42 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.findings.len(), 25, "unexpected non-v40 findings: {:?}", rep_v.findings);
        assert_eq!(rep_v.sarif_fixes_count, 25);
        assert_eq!(rep_v.patch_files_count, 5);
        assert!(rep_v.patch_hunks_count >= 5);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep_v.sarif_json, 352)
                .expect("valid v40 bicentennial workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 25);
        let att_v = rep_v
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 400_000_000)
            .unwrap();
        assert_eq!(att_v.rule_count, 352);
        assert!(!att_v.clean_critical_gate_passed());

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(
            rep_s.findings.len(),
            0,
            "unexpected FP on safe v40 bicentennial workspace: {:?}",
            rep_s.findings
        );
        assert_eq!(rep_s.v38_findings_count, 0);
        assert_eq!(rep_s.v39_findings_count, 0);
        assert_eq!(rep_s.v40_findings_count, 0);
        assert_eq!(rep_s.v41_findings_count, 0);
        assert_eq!(rep_s.v42_findings_count, 0);
        let att_s = rep_s
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 400_000_000)
            .unwrap();
        assert_eq!(att_s.rule_count, 352);
        assert!(att_s.clean_critical_gate_passed());
    }

    #[test]
    fn test_ws_v50_multi_file_interproc_suites43_47_and_cross_file_guards_zero_fp() {
        let fix_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/v50_interproc_taint_suites43_47");
        let vuln_dir = fix_root.join("vulnerable_v50_interproc_vault");
        let safe_dir = fix_root.join("safe_v50_interproc_vault");

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.files_scanned, 15, "expected 15 vuln files");
        assert!(rep_v.v50_graph_functions_indexed >= 75, "fn_indexed={}", rep_v.v50_graph_functions_indexed);
        assert!(rep_v.v50_graph_cross_file_edges_resolved >= 50, "cross_edges={}", rep_v.v50_graph_cross_file_edges_resolved);
        assert!(rep_v.v50_graph_max_call_depth >= 2, "max_depth={}", rep_v.v50_graph_max_call_depth);
        assert_eq!(rep_v.v50_graph_multi_hop_taint_paths, 25, "multi_hop={}", rep_v.v50_graph_multi_hop_taint_paths);
        assert_eq!(rep_v.v50_graph_cross_file_taint_paths, 25, "cross_file={}", rep_v.v50_graph_cross_file_taint_paths);
        assert_eq!(rep_v.v43_findings_count, 5, "v43 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v44_findings_count, 5, "v44 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v45_findings_count, 5, "v45 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v46_findings_count, 5, "v46 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.v47_findings_count, 5, "v47 findings={:?}", rep_v.findings);
        assert_eq!(rep_v.findings.len(), 25, "unexpected non-v50 findings: {:?}", rep_v.findings);
        assert_eq!(rep_v.sarif_fixes_count, 25);
        assert_eq!(rep_v.patch_files_count, 5);
        assert!(rep_v.patch_hunks_count >= 5);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep_v.sarif_json, 352)
                .expect("valid v50 interprocedural workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 25);
        let att_v = rep_v
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 500_000_000)
            .unwrap();
        assert_eq!(att_v.rule_count, 352);
        assert!(!att_v.clean_critical_gate_passed());

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.files_scanned, 20, "expected 20 safe files (incl. 5 cross-file guard modules)");
        assert!(rep_s.v50_graph_cross_file_edges_resolved >= 75, "safe_cross_edges={}", rep_s.v50_graph_cross_file_edges_resolved);
        assert_eq!(
            rep_s.findings.len(),
            0,
            "unexpected FP on safe v50 cross-file guarded workspace: {:?}",
            rep_s.findings
        );
        assert_eq!(rep_s.v43_findings_count, 0);
        assert_eq!(rep_s.v44_findings_count, 0);
        assert_eq!(rep_s.v45_findings_count, 0);
        assert_eq!(rep_s.v46_findings_count, 0);
        assert_eq!(rep_s.v47_findings_count, 0);
        let att_s = rep_s
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 500_000_000)
            .unwrap();
        assert_eq!(att_s.rule_count, 352);
        assert!(att_s.clean_critical_gate_passed());
    }

    #[test]
    fn test_ws_v60_multi_file_symbolic_suites48_52_and_cross_file_guards_zero_fp() {
        let fix_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/v60_suites48_52_vault");
        let vuln_dir = fix_root.join("vulnerable_v60_vault");
        let safe_dir = fix_root.join("safe_v60_vault");

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.files_scanned, 15, "expected 15 v60 vuln files");
        assert!(rep_v.v50_graph_functions_indexed >= 75);
        assert!(rep_v.v50_graph_cross_file_edges_resolved >= 50);
        assert_eq!(rep_v.v60_symbolic_multi_hop_paths, 25);
        assert_eq!(rep_v.v60_symbolic_cross_file_paths, 25);
        assert_eq!(rep_v.v60_symbolic_provenance_verified_paths, 0);
        assert_eq!(rep_v.v48_findings_count, 5, "v48={:?}", rep_v.findings);
        assert_eq!(rep_v.v49_findings_count, 5, "v49={:?}", rep_v.findings);
        assert_eq!(rep_v.v50_clmm_findings_count, 5, "v50={:?}", rep_v.findings);
        assert_eq!(rep_v.v51_findings_count, 5, "v51={:?}", rep_v.findings);
        assert_eq!(rep_v.v52_findings_count, 5, "v52={:?}", rep_v.findings);
        assert_eq!(rep_v.findings.len(), 25, "unexpected non-v60 findings: {:?}", rep_v.findings);
        assert_eq!(rep_v.sarif_fixes_count, 25);
        assert_eq!(rep_v.patch_files_count, 5);
        assert!(rep_v.patch_hunks_count >= 5);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep_v.sarif_json, 352)
                .expect("valid v60 symbolic workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 25);
        let att_v = rep_v
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 600_000_000)
            .unwrap();
        assert_eq!(att_v.rule_count, 352);
        assert!(!att_v.clean_critical_gate_passed());

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.files_scanned, 20, "expected 20 v60 safe files");
        assert!(rep_s.v50_graph_cross_file_edges_resolved >= 75);
        assert_eq!(rep_s.v60_symbolic_provenance_verified_paths, 25);
        assert_eq!(rep_s.v60_symbolic_checked_u128_verified_paths, 25);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v60: {:?}", rep_s.findings);
        let att_s = rep_s
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 600_000_000)
            .unwrap();
        assert_eq!(att_s.rule_count, 352);
        assert!(att_s.clean_critical_gate_passed());
    }

    #[test]
    fn test_ws_v70_multi_file_ast_suites53_57_and_cross_file_guards_zero_fp() {
        let fix_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/v70_suites53_57_vault");
        let vuln_dir = fix_root.join("vulnerable_v70_vault");
        let safe_dir = fix_root.join("safe_v70_vault");

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.files_scanned, 15, "expected 15 v70 vuln files");
        assert!(rep_v.v50_graph_functions_indexed >= 75);
        assert!(rep_v.v50_graph_cross_file_edges_resolved >= 50);
        assert_eq!(rep_v.v70_ast_multi_hop_paths, 25);
        assert_eq!(rep_v.v70_ast_cross_file_paths, 25);
        assert_eq!(rep_v.v70_ast_provenance_5bit_verified_paths, 0);
        assert_eq!(rep_v.v53_findings_count, 5, "v53={:?}", rep_v.findings);
        assert_eq!(rep_v.v54_findings_count, 5, "v54={:?}", rep_v.findings);
        assert_eq!(rep_v.v55_findings_count, 5, "v55={:?}", rep_v.findings);
        assert_eq!(rep_v.v56_findings_count, 5, "v56={:?}", rep_v.findings);
        assert_eq!(rep_v.v57_findings_count, 5, "v57={:?}", rep_v.findings);
        assert_eq!(rep_v.findings.len(), 25, "unexpected non-v70 findings: {:?}", rep_v.findings);
        assert_eq!(rep_v.sarif_fixes_count, 25);
        assert_eq!(rep_v.patch_files_count, 5);
        assert!(rep_v.patch_hunks_count >= 5);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep_v.sarif_json, 352)
                .expect("valid v70 AST workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 25);
        let att_v = rep_v
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 700_000_000)
            .unwrap();
        assert_eq!(att_v.rule_count, 352);
        assert!(!att_v.clean_critical_gate_passed());

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.files_scanned, 20, "expected 20 v70 safe files");
        assert!(rep_s.v50_graph_cross_file_edges_resolved >= 75);
        assert_eq!(rep_s.v70_ast_provenance_5bit_verified_paths, 25);
        assert_eq!(rep_s.v70_ast_checked_u128_verified_paths, 25);
        assert_eq!(rep_s.v70_ast_hazard_blocked_paths, 0);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v70: {:?}", rep_s.findings);
        let att_s = rep_s
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 700_000_000)
            .unwrap();
        assert_eq!(att_s.rule_count, 352);
        assert!(att_s.clean_critical_gate_passed());
    }

    #[test]
    fn test_ws_v80_multi_file_cfg_suites58_62_and_cross_file_guards_zero_fp() {
        let fix_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/v80_suites58_62_vault");
        let vuln_dir = fix_root.join("vulnerable_v80_vault");
        let safe_dir = fix_root.join("safe_v80_vault");

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.files_scanned, 15, "expected 15 v80 vuln files");
        assert!(rep_v.v50_graph_functions_indexed >= 75);
        assert!(rep_v.v50_graph_cross_file_edges_resolved >= 50);
        assert_eq!(rep_v.v80_cfg_multi_hop_paths, 25);
        assert_eq!(rep_v.v80_cfg_cross_file_paths, 25);
        assert_eq!(rep_v.v80_cfg_provenance_6bit_verified_paths, 0);
        assert_eq!(rep_v.v58_findings_count, 5, "v58={:?}", rep_v.findings);
        assert_eq!(rep_v.v59_findings_count, 5, "v59={:?}", rep_v.findings);
        assert_eq!(rep_v.v60_findings_count, 5, "v60={:?}", rep_v.findings);
        assert_eq!(rep_v.v61_findings_count, 5, "v61={:?}", rep_v.findings);
        assert_eq!(rep_v.v62_findings_count, 5, "v62={:?}", rep_v.findings);
        assert_eq!(rep_v.findings.len(), 25, "unexpected non-v80 findings: {:?}", rep_v.findings);
        assert_eq!(rep_v.sarif_fixes_count, 25);
        assert_eq!(rep_v.patch_files_count, 5);
        assert!(rep_v.patch_hunks_count >= 5);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep_v.sarif_json, 352)
                .expect("valid v80 CFG workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 25);
        let att_v = rep_v
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 800_000_000)
            .unwrap();
        assert_eq!(att_v.rule_count, 352);
        assert!(!att_v.clean_critical_gate_passed());

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.files_scanned, 20, "expected 20 v80 safe files");
        assert!(rep_s.v50_graph_cross_file_edges_resolved >= 75);
        assert_eq!(rep_s.v80_cfg_provenance_6bit_verified_paths, 25);
        assert_eq!(rep_s.v80_cfg_checked_u128_verified_paths, 25);
        assert_eq!(rep_s.v80_cfg_ast_hazard_blocked_paths, 0);
        assert_eq!(rep_s.v80_cfg_order_violation_paths, 0);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v80: {:?}", rep_s.findings);
        let att_s = rep_s
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 800_000_000)
            .unwrap();
        assert_eq!(att_s.rule_count, 352);
        assert!(att_s.clean_critical_gate_passed());
    }

    #[test]
    fn test_ws_v90_multi_file_sbf_suites63_67_and_cross_file_guards_zero_fp() {
        let fix_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/v90_suites63_67_vault");
        let vuln_dir = fix_root.join("vulnerable_v90_vault");
        let safe_dir = fix_root.join("safe_v90_vault");

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.files_scanned, 15, "expected 15 v90 vuln files");
        assert!(rep_v.v50_graph_functions_indexed >= 75);
        assert!(rep_v.v50_graph_cross_file_edges_resolved >= 50);
        assert_eq!(rep_v.v90_sbf_multi_hop_paths, 25);
        assert_eq!(rep_v.v90_sbf_cross_file_paths, 25);
        assert_eq!(rep_v.v90_sbf_provenance_7bit_verified_paths, 0);
        assert_eq!(rep_v.v63_findings_count, 5, "v63={:?}", rep_v.findings);
        assert_eq!(rep_v.v64_findings_count, 5, "v64={:?}", rep_v.findings);
        assert_eq!(rep_v.v65_findings_count, 5, "v65={:?}", rep_v.findings);
        assert_eq!(rep_v.v66_findings_count, 5, "v66={:?}", rep_v.findings);
        assert_eq!(rep_v.v67_findings_count, 5, "v67={:?}", rep_v.findings);
        assert_eq!(rep_v.findings.len(), 25, "unexpected non-v90 findings: {:?}", rep_v.findings);
        assert_eq!(rep_v.sarif_fixes_count, 25);
        assert_eq!(rep_v.patch_files_count, 5);
        assert!(rep_v.patch_hunks_count >= 5);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep_v.sarif_json, 352)
                .expect("valid v90 SBF workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 25);
        let att_v = rep_v
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 900_000_000)
            .unwrap();
        assert_eq!(att_v.rule_count, 352);
        assert!(!att_v.clean_critical_gate_passed());

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.files_scanned, 20, "expected 20 v90 safe files");
        assert!(rep_s.v50_graph_cross_file_edges_resolved >= 75);
        assert_eq!(rep_s.v90_sbf_provenance_7bit_verified_paths, 25);
        assert_eq!(rep_s.v90_sbf_checked_u128_verified_paths, 25);
        assert_eq!(rep_s.v90_sbf_ast_hazard_blocked_paths, 0);
        assert_eq!(rep_s.v90_sbf_cfg_order_violation_paths, 0);
        assert_eq!(rep_s.v90_sbf_cei_lifecycle_violation_paths, 0);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v90: {:?}", rep_s.findings);
        let att_s = rep_s
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 900_000_000)
            .unwrap();
        assert_eq!(att_s.rule_count, 352);
        assert!(att_s.clean_critical_gate_passed());
    }

    #[test]
    fn test_ws_v100_multi_file_sbf_cpi_suites68_72_and_cross_file_guards_zero_fp() {
        let fix_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/v100_suites68_72_vault");
        let vuln_dir = fix_root.join("vulnerable_v100_vault");
        let safe_dir = fix_root.join("safe_v100_vault");

        let cfg_v = WorkspaceScanConfig::load_for_root(&vuln_dir, true, None).unwrap();
        let rep_v = scan_workspace_dir(&vuln_dir, &cfg_v).unwrap();
        assert_eq!(rep_v.files_scanned, 15, "expected 15 v100 vuln files");
        assert!(rep_v.v50_graph_functions_indexed >= 75);
        assert!(rep_v.v50_graph_cross_file_edges_resolved >= 50);
        assert_eq!(rep_v.v100_sbf_cpi_multi_hop_paths, 25);
        assert_eq!(rep_v.v100_sbf_cpi_cross_file_paths, 25);
        assert_eq!(rep_v.v100_sbf_cpi_provenance_8bit_verified_paths, 0);
        assert_eq!(rep_v.v68_findings_count, 5, "v68={:?}", rep_v.findings);
        assert_eq!(rep_v.v69_findings_count, 5, "v69={:?}", rep_v.findings);
        assert_eq!(rep_v.v70_findings_count, 5, "v70={:?}", rep_v.findings);
        assert_eq!(rep_v.v71_findings_count, 5, "v71={:?}", rep_v.findings);
        assert_eq!(rep_v.v72_findings_count, 5, "v72={:?}", rep_v.findings);
        assert_eq!(rep_v.findings.len(), 25, "unexpected non-v100 findings: {:?}", rep_v.findings);
        assert_eq!(rep_v.sarif_fixes_count, 25);
        assert_eq!(rep_v.patch_files_count, 5);
        assert!(rep_v.patch_hunks_count >= 5);
        let (r_cnt, res_cnt) =
            crate::v15_sarif_lsp_exporter::validate_sarif_v2_1_0_json(&rep_v.sarif_json, 352)
                .expect("valid v100 SBF/CPI workspace SARIF with fixes[]");
        assert_eq!(r_cnt, 352);
        assert_eq!(res_cnt, 25);
        let att_v = rep_v
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 1_000_000_000)
            .unwrap();
        assert_eq!(att_v.rule_count, 352);
        assert!(!att_v.clean_critical_gate_passed());

        let cfg_s = WorkspaceScanConfig::load_for_root(&safe_dir, true, None).unwrap();
        let rep_s = scan_workspace_dir(&safe_dir, &cfg_s).unwrap();
        assert_eq!(rep_s.files_scanned, 20, "expected 20 v100 safe files");
        assert!(rep_s.v50_graph_cross_file_edges_resolved >= 75);
        assert_eq!(rep_s.v100_sbf_cpi_provenance_8bit_verified_paths, 25);
        assert_eq!(rep_s.v100_sbf_cpi_checked_u128_verified_paths, 25);
        assert_eq!(rep_s.v100_sbf_cpi_ast_hazard_blocked_paths, 0);
        assert_eq!(rep_s.v100_sbf_cpi_cfg_order_violation_paths, 0);
        assert_eq!(rep_s.v100_sbf_cpi_cei_lifecycle_violation_paths, 0);
        assert_eq!(rep_s.v100_sbf_cpi_authority_pda_violation_paths, 0);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP on safe v100: {:?}", rep_s.findings);
        let att_s = rep_s
            .build_attestation([0x00; 32], [0x11; 32], [0x22; 20], 255, 1_000_000_000)
            .unwrap();
        assert_eq!(att_s.rule_count, 352);
        assert!(att_s.clean_critical_gate_passed());
    }
}
