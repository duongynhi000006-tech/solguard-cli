// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v4.0.0 -- Bicentennial 202-Rule Milestone Autofix Synthesizer & 50-Case
//! Built-In Corpus Extension for Suites 38..42 (SG-V38-001 .. SG-V42-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::sarif_benchmark::CorpusFixture;
use crate::solana_ir::Finding;
use crate::v18_sarif_fixes_and_patch::{make_single_line_fix, SarifFix};

/// Returns true iff `id` belongs to the 50-fixture SolGuard v4.0.0 Bicentennial corpus extension
/// (`V170..V194` vulnerable fixtures and `C158..C182` clean hardened fixtures across Suites 38..42).
pub fn is_v40_bicentennial_fixture(id: &str) -> bool {
    if let Some(rest) = id.strip_prefix('V') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (170..=194).contains(&n);
            }
        }
    } else if let Some(rest) = id.strip_prefix('C') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (158..=182).contains(&n);
            }
        }
    }
    false
}

pub fn build_v40_bicentennial_fix(
    finding: &Finding,
    orig_line: &str,
    indent: &str,
) -> Option<SarifFix> {
    match finding.rule_id {
        "SG-V38-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*pyth_pull_receiver_program.key, EXPECTED_PYTH_PULL_RECEIVER_ID);\n{}    require!(pull_feed_digest == EXPECTED_PULL_FEED_DIGEST && pyth_verification_level_full && pyth_publish_age_secs <= MAX_PYTH_PULL_STALE_SECS, ProgramError::InvalidArgument);\n{}    let pyth_conf_scaled_u128 = u128::from(pyth_conf).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let pyth_price_conf_limit_u128 = u128::from(pyth_price).checked_mul(u128::from(max_pyth_conf_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(pyth_conf_scaled_u128 <= pyth_price_conf_limit_u128 && pyth_price > 0 && !pyth_pull_oracle_paused, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*pyth_pull_receiver_program.key, EXPECTED_PYTH_PULL_RECEIVER_ID);\n{}require!(pull_feed_digest == EXPECTED_PULL_FEED_DIGEST && pyth_verification_level_full && pyth_publish_age_secs <= MAX_PYTH_PULL_STALE_SECS, ProgramError::InvalidArgument);\n{}let pyth_conf_scaled_u128 = u128::from(pyth_conf).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let pyth_price_conf_limit_u128 = u128::from(pyth_price).checked_mul(u128::from(max_pyth_conf_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(pyth_conf_scaled_u128 <= pyth_price_conf_limit_u128 && pyth_price > 0 && !pyth_pull_oracle_paused, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_PYTH_PULL_RECEIVER_ID`, enforce protocol bounds, checked `u128` invariant `pyth_conf_scaled_u128 <= pyth_price_conf_limit_u128`, and signer/pause/replay lock in `{}` (SG-V38-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V38-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*wormhole_core_bridge_program.key, EXPECTED_WORMHOLE_CORE_BRIDGE_ID);\n{}    require!(guardian_sig_count >= MIN_WORMHOLE_GUARDIAN_QUORUM && vaa_guardian_set_idx == current_guardian_set_idx, ProgramError::InvalidArgument);\n{}    let vaa_publish_ts_u128 = u128::from(vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let last_vaa_publish_ts_u128 = u128::from(last_vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(vaa_publish_ts_u128 > last_vaa_publish_ts_u128 && vaa_relayer_signer.is_signer && !vaa_digest_consumed, ProgramError::InvalidAccountData);\n{}    vaa_digest_consumed = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*wormhole_core_bridge_program.key, EXPECTED_WORMHOLE_CORE_BRIDGE_ID);\n{}require!(guardian_sig_count >= MIN_WORMHOLE_GUARDIAN_QUORUM && vaa_guardian_set_idx == current_guardian_set_idx, ProgramError::InvalidArgument);\n{}let vaa_publish_ts_u128 = u128::from(vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let last_vaa_publish_ts_u128 = u128::from(last_vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(vaa_publish_ts_u128 > last_vaa_publish_ts_u128 && vaa_relayer_signer.is_signer && !vaa_digest_consumed, ProgramError::InvalidAccountData);\n{}vaa_digest_consumed = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_WORMHOLE_CORE_BRIDGE_ID`, enforce protocol bounds, checked `u128` invariant `vaa_publish_ts_u128 > last_vaa_publish_ts_u128`, and signer/pause/replay lock in `{}` (SG-V38-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V38-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);\n{}    require!(sb_mr_enclave == EXPECTED_SB_MR_ENCLAVE && sb_oracle_samples >= MIN_SB_ONDEMAND_QUORUM && sb_quote_slot_age <= MAX_SB_ONDEMAND_SLOT_AGE, ProgramError::InvalidArgument);\n{}    let sb_std_dev_scaled_u128 = u128::from(sb_std_dev).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let sb_max_spread_limit_u128 = u128::from(sb_median_price).checked_mul(u128::from(max_sb_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(sb_std_dev_scaled_u128 <= sb_max_spread_limit_u128 && sb_median_price > 0 && !sb_feed_circuit_tripped, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);\n{}require!(sb_mr_enclave == EXPECTED_SB_MR_ENCLAVE && sb_oracle_samples >= MIN_SB_ONDEMAND_QUORUM && sb_quote_slot_age <= MAX_SB_ONDEMAND_SLOT_AGE, ProgramError::InvalidArgument);\n{}let sb_std_dev_scaled_u128 = u128::from(sb_std_dev).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let sb_max_spread_limit_u128 = u128::from(sb_median_price).checked_mul(u128::from(max_sb_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(sb_std_dev_scaled_u128 <= sb_max_spread_limit_u128 && sb_median_price > 0 && !sb_feed_circuit_tripped, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SB_ONDEMAND_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `sb_std_dev_scaled_u128 <= sb_max_spread_limit_u128`, and signer/pause/replay lock in `{}` (SG-V38-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V38-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);\n{}    require!(sb_seed_slot < current_sb_slot && sb_reveal_slot >= sb_seed_slot, ProgramError::InvalidArgument);\n{}    let sb_rand_word_u128 = u128::from(sb_rand_word).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let sb_unbiased_ceiling_u128 = u128::from(sb_range_buckets).checked_mul(u128::from(sb_bucket_width)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(sb_rand_word_u128 < sb_unbiased_ceiling_u128 && sb_reveal_authority.is_signer && !sb_randomness_consumed, ProgramError::InvalidAccountData);\n{}    sb_randomness_consumed = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);\n{}require!(sb_seed_slot < current_sb_slot && sb_reveal_slot >= sb_seed_slot, ProgramError::InvalidArgument);\n{}let sb_rand_word_u128 = u128::from(sb_rand_word).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let sb_unbiased_ceiling_u128 = u128::from(sb_range_buckets).checked_mul(u128::from(sb_bucket_width)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(sb_rand_word_u128 < sb_unbiased_ceiling_u128 && sb_reveal_authority.is_signer && !sb_randomness_consumed, ProgramError::InvalidAccountData);\n{}sb_randomness_consumed = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SB_ONDEMAND_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `sb_rand_word_u128 < sb_unbiased_ceiling_u128`, and signer/pause/replay lock in `{}` (SG-V38-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V38-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*dual_oracle_guard_program.key, EXPECTED_DUAL_ORACLE_GUARD_ID);\n{}    require!(pyth_age_ok && sb_age_ok && dual_oracle_min_price > 0, ProgramError::InvalidArgument);\n{}    let dual_oracle_delta_bps_u128 = u128::from(dual_oracle_diff).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let max_dual_oracle_spread_bps_u128 = u128::from(dual_oracle_min_price).checked_mul(u128::from(max_dual_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(dual_oracle_delta_bps_u128 <= max_dual_oracle_spread_bps_u128 && oracle_guardian_signer.is_signer && !dual_oracle_frozen, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*dual_oracle_guard_program.key, EXPECTED_DUAL_ORACLE_GUARD_ID);\n{}require!(pyth_age_ok && sb_age_ok && dual_oracle_min_price > 0, ProgramError::InvalidArgument);\n{}let dual_oracle_delta_bps_u128 = u128::from(dual_oracle_diff).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let max_dual_oracle_spread_bps_u128 = u128::from(dual_oracle_min_price).checked_mul(u128::from(max_dual_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(dual_oracle_delta_bps_u128 <= max_dual_oracle_spread_bps_u128 && oracle_guardian_signer.is_signer && !dual_oracle_frozen, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_DUAL_ORACLE_GUARD_ID`, enforce protocol bounds, checked `u128` invariant `dual_oracle_delta_bps_u128 <= max_dual_oracle_spread_bps_u128`, and signer/pause/replay lock in `{}` (SG-V38-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V39-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);\n{}    require!(zk_elgamal_range_proof_verified && zk_ciphertext_validity_verified && ct_auditor_pubkey == EXPECTED_CT_AUDITOR_PUBKEY, ProgramError::InvalidArgument);\n{}    let pending_credit_count_u128 = u128::from(pending_credits_before).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let max_pending_credit_cap_u128 = u128::from(max_pending_credits).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(pending_credit_count_u128 <= max_pending_credit_cap_u128 && ct_owner_signer.is_signer && !ct_transfers_paused, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);\n{}require!(zk_elgamal_range_proof_verified && zk_ciphertext_validity_verified && ct_auditor_pubkey == EXPECTED_CT_AUDITOR_PUBKEY, ProgramError::InvalidArgument);\n{}let pending_credit_count_u128 = u128::from(pending_credits_before).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let max_pending_credit_cap_u128 = u128::from(max_pending_credits).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(pending_credit_count_u128 <= max_pending_credit_cap_u128 && ct_owner_signer.is_signer && !ct_transfers_paused, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_TOKEN_2022_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `pending_credit_count_u128 <= max_pending_credit_cap_u128`, and signer/pause/replay lock in `{}` (SG-V39-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V39-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);\n{}    require!(supply_elgamal_equality_proof_ok && ct_supply_pubkey == EXPECTED_CT_SUPPLY_PUBKEY, ProgramError::InvalidArgument);\n{}    let ct_new_supply_u128 = u128::from(ct_current_supply).checked_add(u128::from(ct_mint_delta)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ct_max_supply_cap_u128 = u128::from(ct_supply_cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ct_new_supply_u128 <= ct_max_supply_cap_u128 && ct_mint_authority.is_signer && !ct_mint_burn_paused, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);\n{}require!(supply_elgamal_equality_proof_ok && ct_supply_pubkey == EXPECTED_CT_SUPPLY_PUBKEY, ProgramError::InvalidArgument);\n{}let ct_new_supply_u128 = u128::from(ct_current_supply).checked_add(u128::from(ct_mint_delta)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ct_max_supply_cap_u128 = u128::from(ct_supply_cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ct_new_supply_u128 <= ct_max_supply_cap_u128 && ct_mint_authority.is_signer && !ct_mint_burn_paused, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_TOKEN_2022_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `ct_new_supply_u128 <= ct_max_supply_cap_u128`, and signer/pause/replay lock in `{}` (SG-V39-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V39-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);\n{}    require!(t22_cpi_guard_enabled && !t22_delegate_close_allowed && close_dest_key == expected_owner_close_dest, ProgramError::InvalidArgument);\n{}    let t22_cpi_transfer_amount_u128 = u128::from(transfer_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let t22_cpi_allowance_u128 = u128::from(approved_allowance).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(t22_cpi_transfer_amount_u128 <= t22_cpi_allowance_u128 && t22_account_owner.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);\n{}require!(t22_cpi_guard_enabled && !t22_delegate_close_allowed && close_dest_key == expected_owner_close_dest, ProgramError::InvalidArgument);\n{}let t22_cpi_transfer_amount_u128 = u128::from(transfer_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let t22_cpi_allowance_u128 = u128::from(approved_allowance).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(t22_cpi_transfer_amount_u128 <= t22_cpi_allowance_u128 && t22_account_owner.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_TOKEN_2022_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `t22_cpi_transfer_amount_u128 <= t22_cpi_allowance_u128`, and signer/pause/replay lock in `{}` (SG-V39-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V39-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*spl_memo_program.key, EXPECTED_SPL_MEMO_PROGRAM_ID);\n{}    require!(preceding_ix_is_spl_memo && t22_ui_multiplier_bps >= MIN_SCALED_UI_BPS && t22_ui_multiplier_bps <= MAX_SCALED_UI_BPS, ProgramError::InvalidArgument);\n{}    let t22_raw_amount_u128 = u128::from(ui_amount).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(t22_ui_multiplier_bps.max(1));\n{}    let min_t22_raw_amount_u128 = u128::from(min_raw_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(t22_raw_amount_u128 >= min_t22_raw_amount_u128 && t22_memo_signer.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*spl_memo_program.key, EXPECTED_SPL_MEMO_PROGRAM_ID);\n{}require!(preceding_ix_is_spl_memo && t22_ui_multiplier_bps >= MIN_SCALED_UI_BPS && t22_ui_multiplier_bps <= MAX_SCALED_UI_BPS, ProgramError::InvalidArgument);\n{}let t22_raw_amount_u128 = u128::from(ui_amount).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(t22_ui_multiplier_bps.max(1));\n{}let min_t22_raw_amount_u128 = u128::from(min_raw_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(t22_raw_amount_u128 >= min_t22_raw_amount_u128 && t22_memo_signer.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SPL_MEMO_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `t22_raw_amount_u128 >= min_t22_raw_amount_u128`, and signer/pause/replay lock in `{}` (SG-V39-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V39-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);\n{}    require!(t22_kyc_allowlist_verified && t22_group_address == EXPECTED_T22_GROUP_ADDRESS, ProgramError::InvalidArgument);\n{}    let t22_member_index_u128 = u128::from(member_number).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let t22_group_max_size_u128 = u128::from(group_max_size).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(t22_member_index_u128 <= t22_group_max_size_u128 && t22_freeze_or_group_authority.is_signer && !t22_member_revoked, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);\n{}require!(t22_kyc_allowlist_verified && t22_group_address == EXPECTED_T22_GROUP_ADDRESS, ProgramError::InvalidArgument);\n{}let t22_member_index_u128 = u128::from(member_number).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let t22_group_max_size_u128 = u128::from(group_max_size).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(t22_member_index_u128 <= t22_group_max_size_u128 && t22_freeze_or_group_authority.is_signer && !t22_member_revoked, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_TOKEN_2022_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `t22_member_index_u128 <= t22_group_max_size_u128`, and signer/pause/replay lock in `{}` (SG-V39-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V40-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);\n{}    require!(bgum_v2_schema_ver == 2 && bgum_tree_root_valid, ProgramError::InvalidArgument);\n{}    let bgum_proof_depth_u128 = u128::from(proof_nodes_len).checked_add(u128::from(canopy_depth)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let bgum_required_depth_u128 = u128::from(tree_max_depth).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(bgum_proof_depth_u128 >= bgum_required_depth_u128 && bgum_leaf_owner_or_delegate.is_signer && !bgum_tree_paused, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);\n{}require!(bgum_v2_schema_ver == 2 && bgum_tree_root_valid, ProgramError::InvalidArgument);\n{}let bgum_proof_depth_u128 = u128::from(proof_nodes_len).checked_add(u128::from(canopy_depth)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let bgum_required_depth_u128 = u128::from(tree_max_depth).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(bgum_proof_depth_u128 >= bgum_required_depth_u128 && bgum_leaf_owner_or_delegate.is_signer && !bgum_tree_paused, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_BUBBLEGUM_V2_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `bgum_proof_depth_u128 >= bgum_required_depth_u128`, and signer/pause/replay lock in `{}` (SG-V40-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V40-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);\n{}    require!(bgum_collection_verified && !bgum_asset_soulbound && bgum_perm_delegate_key == EXPECTED_BGUM_PERM_DELEGATE, ProgramError::InvalidArgument);\n{}    let bgum_asset_nonce_u128 = u128::from(asset_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let expected_bgum_nonce_u128 = u128::from(expected_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(bgum_asset_nonce_u128 == expected_bgum_nonce_u128 && bgum_collection_authority.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);\n{}require!(bgum_collection_verified && !bgum_asset_soulbound && bgum_perm_delegate_key == EXPECTED_BGUM_PERM_DELEGATE, ProgramError::InvalidArgument);\n{}let bgum_asset_nonce_u128 = u128::from(asset_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let expected_bgum_nonce_u128 = u128::from(expected_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(bgum_asset_nonce_u128 == expected_bgum_nonce_u128 && bgum_collection_authority.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_BUBBLEGUM_V2_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `bgum_asset_nonce_u128 == expected_bgum_nonce_u128`, and signer/pause/replay lock in `{}` (SG-V40-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V40-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*light_system_v2_program.key, EXPECTED_LIGHT_SYSTEM_V2_ID);\n{}    require!(light_groth16_proof_valid && light_addr_tree_key == EXPECTED_LIGHT_ADDR_TREE_KEY, ProgramError::InvalidArgument);\n{}    let light_root_history_idx_u128 = u128::from(root_history_idx).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let light_max_root_window_u128 = u128::from(max_root_window).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(light_root_history_idx_u128 <= light_max_root_window_u128 && light_zk_signer.is_signer && !light_nullifier_spent, ProgramError::InvalidAccountData);\n{}    light_nullifier_spent = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*light_system_v2_program.key, EXPECTED_LIGHT_SYSTEM_V2_ID);\n{}require!(light_groth16_proof_valid && light_addr_tree_key == EXPECTED_LIGHT_ADDR_TREE_KEY, ProgramError::InvalidArgument);\n{}let light_root_history_idx_u128 = u128::from(root_history_idx).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let light_max_root_window_u128 = u128::from(max_root_window).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(light_root_history_idx_u128 <= light_max_root_window_u128 && light_zk_signer.is_signer && !light_nullifier_spent, ProgramError::InvalidAccountData);\n{}light_nullifier_spent = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_LIGHT_SYSTEM_V2_ID`, enforce protocol bounds, checked `u128` invariant `light_root_history_idx_u128 <= light_max_root_window_u128`, and signer/pause/replay lock in `{}` (SG-V40-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V40-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*light_compressed_token_program.key, EXPECTED_LIGHT_COMPRESSED_TOKEN_ID);\n{}    require!(light_pool_pda == expected_light_pool_pda && light_pool_mint == expected_light_mint, ProgramError::InvalidArgument);\n{}    let light_compressed_out_u128 = u128::from(compressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let light_uncompressed_in_u128 = u128::from(uncompressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(light_compressed_out_u128 == light_uncompressed_in_u128 && light_token_owner.is_signer && !light_pool_paused, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*light_compressed_token_program.key, EXPECTED_LIGHT_COMPRESSED_TOKEN_ID);\n{}require!(light_pool_pda == expected_light_pool_pda && light_pool_mint == expected_light_mint, ProgramError::InvalidArgument);\n{}let light_compressed_out_u128 = u128::from(compressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let light_uncompressed_in_u128 = u128::from(uncompressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(light_compressed_out_u128 == light_uncompressed_in_u128 && light_token_owner.is_signer && !light_pool_paused, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_LIGHT_COMPRESSED_TOKEN_ID`, enforce protocol bounds, checked `u128` invariant `light_compressed_out_u128 == light_uncompressed_in_u128`, and signer/pause/replay lock in `{}` (SG-V40-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V40-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*spl_account_compression_program.key, EXPECTED_SPL_ACCOUNT_COMPRESSION_ID);\n{}    require!(cnft_asset_digest == expected_cnft_asset_digest && cnft_post_cpi_root_matches, ProgramError::InvalidArgument);\n{}    let cnft_tree_nonce_u128 = u128::from(tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let expected_cnft_nonce_u128 = u128::from(expected_tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(cnft_tree_nonce_u128 == expected_cnft_nonce_u128 && cnft_escrow_authority.is_signer && !cnft_escrow_settled, ProgramError::InvalidAccountData);\n{}    cnft_escrow_settled = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*spl_account_compression_program.key, EXPECTED_SPL_ACCOUNT_COMPRESSION_ID);\n{}require!(cnft_asset_digest == expected_cnft_asset_digest && cnft_post_cpi_root_matches, ProgramError::InvalidArgument);\n{}let cnft_tree_nonce_u128 = u128::from(tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let expected_cnft_nonce_u128 = u128::from(expected_tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(cnft_tree_nonce_u128 == expected_cnft_nonce_u128 && cnft_escrow_authority.is_signer && !cnft_escrow_settled, ProgramError::InvalidAccountData);\n{}cnft_escrow_settled = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SPL_ACCOUNT_COMPRESSION_ID`, enforce protocol bounds, checked `u128` invariant `cnft_tree_nonce_u128 == expected_cnft_nonce_u128`, and signer/pause/replay lock in `{}` (SG-V40-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V41-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*blink_router_program.key, EXPECTED_BLINK_DOMAIN_HASH);\n{}    require!(current_blink_ts <= blink_quote_expiry_ts && blink_chain_id == EXPECTED_SOLANA_MAINNET_CHAIN, ProgramError::InvalidArgument);\n{}    let blink_amount_out_u128 = u128::from(blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let min_blink_amount_out_u128 = u128::from(min_blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(blink_amount_out_u128 >= min_blink_amount_out_u128 && blink_user_signer.is_signer && !blink_nonce_used, ProgramError::InvalidAccountData);\n{}    blink_nonce_used = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*blink_router_program.key, EXPECTED_BLINK_DOMAIN_HASH);\n{}require!(current_blink_ts <= blink_quote_expiry_ts && blink_chain_id == EXPECTED_SOLANA_MAINNET_CHAIN, ProgramError::InvalidArgument);\n{}let blink_amount_out_u128 = u128::from(blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let min_blink_amount_out_u128 = u128::from(min_blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(blink_amount_out_u128 >= min_blink_amount_out_u128 && blink_user_signer.is_signer && !blink_nonce_used, ProgramError::InvalidAccountData);\n{}blink_nonce_used = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_BLINK_DOMAIN_HASH`, enforce protocol bounds, checked `u128` invariant `blink_amount_out_u128 >= min_blink_amount_out_u128`, and signer/pause/replay lock in `{}` (SG-V41-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V41-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*system_program_ref.key, EXPECTED_SYSTEM_PROGRAM_ID);\n{}    require!(ix0_is_blink_nonce_advance && blink_fee_payer_key == EXPECTED_BLINK_FEE_PAYER, ProgramError::InvalidArgument);\n{}    let blink_relayer_tip_u128 = u128::from(relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let max_blink_relayer_tip_u128 = u128::from(max_relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(blink_relayer_tip_u128 <= max_blink_relayer_tip_u128 && blink_nonce_authority.is_signer && !blink_tx_replayed, ProgramError::InvalidAccountData);\n{}    blink_tx_replayed = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*system_program_ref.key, EXPECTED_SYSTEM_PROGRAM_ID);\n{}require!(ix0_is_blink_nonce_advance && blink_fee_payer_key == EXPECTED_BLINK_FEE_PAYER, ProgramError::InvalidArgument);\n{}let blink_relayer_tip_u128 = u128::from(relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let max_blink_relayer_tip_u128 = u128::from(max_relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(blink_relayer_tip_u128 <= max_blink_relayer_tip_u128 && blink_nonce_authority.is_signer && !blink_tx_replayed, ProgramError::InvalidAccountData);\n{}blink_tx_replayed = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SYSTEM_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `blink_relayer_tip_u128 <= max_blink_relayer_tip_u128`, and signer/pause/replay lock in `{}` (SG-V41-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V41-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*anchor_disc_tag.key, EXPECTED_ANCHOR_V031_DISC);\n{}    require!(anchor_alloc_space >= expected_init_space_with_disc && realloc_zero_init_enabled, ProgramError::InvalidArgument);\n{}    let account_lamports_after_u128 = u128::from(lamports_before).checked_add(u128::from(rent_topup_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let required_rent_exempt_u128 = u128::from(required_rent_exempt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(account_lamports_after_u128 >= required_rent_exempt_u128 && anchor_payer_signer.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*anchor_disc_tag.key, EXPECTED_ANCHOR_V031_DISC);\n{}require!(anchor_alloc_space >= expected_init_space_with_disc && realloc_zero_init_enabled, ProgramError::InvalidArgument);\n{}let account_lamports_after_u128 = u128::from(lamports_before).checked_add(u128::from(rent_topup_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let required_rent_exempt_u128 = u128::from(required_rent_exempt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(account_lamports_after_u128 >= required_rent_exempt_u128 && anchor_payer_signer.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_ANCHOR_V031_DISC`, enforce protocol bounds, checked `u128` invariant `account_lamports_after_u128 >= required_rent_exempt_u128`, and signer/pause/replay lock in `{}` (SG-V41-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V41-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*event_cpi_program.key, EXPECTED_SELF_PROGRAM_ID);\n{}    require!(event_authority_pda == expected_event_authority_pda && event_discriminator_valid, ProgramError::InvalidArgument);\n{}    let event_payload_len_u128 = u128::from(event_payload_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let max_event_payload_bytes_u128 = u128::from(max_event_payload_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(event_payload_len_u128 <= max_event_payload_bytes_u128 && event_authority_account.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*event_cpi_program.key, EXPECTED_SELF_PROGRAM_ID);\n{}require!(event_authority_pda == expected_event_authority_pda && event_discriminator_valid, ProgramError::InvalidArgument);\n{}let event_payload_len_u128 = u128::from(event_payload_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let max_event_payload_bytes_u128 = u128::from(max_event_payload_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(event_payload_len_u128 <= max_event_payload_bytes_u128 && event_authority_account.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SELF_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `event_payload_len_u128 <= max_event_payload_bytes_u128`, and signer/pause/replay lock in `{}` (SG-V41-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V41-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*token_interface_program.key, EXPECTED_TOKEN_INTERFACE_PROGRAM_ID);\n{}    require!(rem_acc_owner == EXPECTED_REMAINING_OWNER_ID && rem_acc_disc == EXPECTED_REMAINING_DISC && rem_accounts_deduped, ProgramError::InvalidArgument);\n{}    let rem_accounts_count_u128 = u128::from(rem_accounts_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let max_remaining_accounts_u128 = u128::from(max_remaining_accounts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(rem_accounts_count_u128 <= max_remaining_accounts_u128 && rem_batch_authority.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*token_interface_program.key, EXPECTED_TOKEN_INTERFACE_PROGRAM_ID);\n{}require!(rem_acc_owner == EXPECTED_REMAINING_OWNER_ID && rem_acc_disc == EXPECTED_REMAINING_DISC && rem_accounts_deduped, ProgramError::InvalidArgument);\n{}let rem_accounts_count_u128 = u128::from(rem_accounts_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let max_remaining_accounts_u128 = u128::from(max_remaining_accounts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(rem_accounts_count_u128 <= max_remaining_accounts_u128 && rem_batch_authority.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_TOKEN_INTERFACE_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `rem_accounts_count_u128 <= max_remaining_accounts_u128`, and signer/pause/replay lock in `{}` (SG-V41-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V42-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*alut_program_ref.key, EXPECTED_ADDRESS_LOOKUP_TABLE_PROGRAM_ID);\n{}    require!(alut_authority_is_none && alut_deactivation_slot == u64::MAX && alut_last_extended_slot < current_agave_slot && alut_resolved_key == EXPECTED_ALUT_TARGET_KEY, ProgramError::InvalidArgument);\n{}    let alut_index_u128 = u128::from(alut_index).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let alut_addresses_len_u128 = u128::from(alut_addresses_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(alut_index_u128 < alut_addresses_len_u128 && alut_tx_signer.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*alut_program_ref.key, EXPECTED_ADDRESS_LOOKUP_TABLE_PROGRAM_ID);\n{}require!(alut_authority_is_none && alut_deactivation_slot == u64::MAX && alut_last_extended_slot < current_agave_slot && alut_resolved_key == EXPECTED_ALUT_TARGET_KEY, ProgramError::InvalidArgument);\n{}let alut_index_u128 = u128::from(alut_index).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let alut_addresses_len_u128 = u128::from(alut_addresses_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(alut_index_u128 < alut_addresses_len_u128 && alut_tx_signer.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_ADDRESS_LOOKUP_TABLE_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `alut_index_u128 < alut_addresses_len_u128`, and signer/pause/replay lock in `{}` (SG-V42-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V42-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*compute_budget_program.key, EXPECTED_COMPUTE_BUDGET_PROGRAM_ID);\n{}    require!(requested_cu_limit <= MAX_ALLOWED_CU_LIMIT && requested_cu_price <= MAX_CU_PRICE_MICRO_LAMPORTS, ProgramError::InvalidArgument);\n{}    let computed_priority_fee_u128 = u128::from(requested_cu_limit).checked_mul(u128::from(requested_cu_price)).ok_or(ProgramError::ArithmeticOverflow)? / 1_000_000;\n{}    let max_priority_fee_cap_u128 = u128::from(max_priority_fee_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(computed_priority_fee_u128 <= max_priority_fee_cap_u128 && cu_budget_payer.is_signer && !priority_fee_grief_detected, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*compute_budget_program.key, EXPECTED_COMPUTE_BUDGET_PROGRAM_ID);\n{}require!(requested_cu_limit <= MAX_ALLOWED_CU_LIMIT && requested_cu_price <= MAX_CU_PRICE_MICRO_LAMPORTS, ProgramError::InvalidArgument);\n{}let computed_priority_fee_u128 = u128::from(requested_cu_limit).checked_mul(u128::from(requested_cu_price)).ok_or(ProgramError::ArithmeticOverflow)? / 1_000_000;\n{}let max_priority_fee_cap_u128 = u128::from(max_priority_fee_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(computed_priority_fee_u128 <= max_priority_fee_cap_u128 && cu_budget_payer.is_signer && !priority_fee_grief_detected, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_COMPUTE_BUDGET_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `computed_priority_fee_u128 <= max_priority_fee_cap_u128`, and signer/pause/replay lock in `{}` (SG-V42-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V42-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*bpf_upgrade_loader_v3_program.key, EXPECTED_BPF_UPGRADE_LOADER_V3_ID);\n{}    require!(programdata_auth_key == EXPECTED_MULTISIG_UPGRADE_AUTH && buffer_close_dest == EXPECTED_TREASURY_VAULT && current_upgrade_slot >= upgrade_timelock_slot, ProgramError::InvalidArgument);\n{}    let upgrade_buffer_len_u128 = u128::from(upgrade_buffer_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let max_upgrade_binary_bytes_u128 = u128::from(max_upgrade_binary_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(upgrade_buffer_len_u128 <= max_upgrade_binary_bytes_u128 && upgrade_multisig_signer.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*bpf_upgrade_loader_v3_program.key, EXPECTED_BPF_UPGRADE_LOADER_V3_ID);\n{}require!(programdata_auth_key == EXPECTED_MULTISIG_UPGRADE_AUTH && buffer_close_dest == EXPECTED_TREASURY_VAULT && current_upgrade_slot >= upgrade_timelock_slot, ProgramError::InvalidArgument);\n{}let upgrade_buffer_len_u128 = u128::from(upgrade_buffer_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let max_upgrade_binary_bytes_u128 = u128::from(max_upgrade_binary_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(upgrade_buffer_len_u128 <= max_upgrade_binary_bytes_u128 && upgrade_multisig_signer.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_BPF_UPGRADE_LOADER_V3_ID`, enforce protocol bounds, checked `u128` invariant `upgrade_buffer_len_u128 <= max_upgrade_binary_bytes_u128`, and signer/pause/replay lock in `{}` (SG-V42-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V42-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*stake_v4_program.key, EXPECTED_STAKE_PROGRAM_ID);\n{}    require!(stake_merge_state_compatible && current_stake_epoch >= stake_cooldown_epoch && lockup_custodian_signer.is_signer, ProgramError::InvalidArgument);\n{}    let merged_stake_lamports_u128 = u128::from(src_stake_lamports).checked_add(u128::from(dst_stake_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let expected_merged_stake_u128 = u128::from(expected_merged_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(merged_stake_lamports_u128 == expected_merged_stake_u128 && !stake_op_replayed, ProgramError::InvalidAccountData);\n{}    stake_op_replayed = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*stake_v4_program.key, EXPECTED_STAKE_PROGRAM_ID);\n{}require!(stake_merge_state_compatible && current_stake_epoch >= stake_cooldown_epoch && lockup_custodian_signer.is_signer, ProgramError::InvalidArgument);\n{}let merged_stake_lamports_u128 = u128::from(src_stake_lamports).checked_add(u128::from(dst_stake_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let expected_merged_stake_u128 = u128::from(expected_merged_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(merged_stake_lamports_u128 == expected_merged_stake_u128 && !stake_op_replayed, ProgramError::InvalidAccountData);\n{}stake_op_replayed = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_STAKE_PROGRAM_ID`, enforce protocol bounds, checked `u128` invariant `merged_stake_lamports_u128 == expected_merged_stake_u128`, and signer/pause/replay lock in `{}` (SG-V42-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V42-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*svm_cpi_router_program.key, EXPECTED_SVM_CPI_ROUTER_ID);\n{}    require!(loaded_accounts_data_bytes <= MAX_SVM_LOADED_DATA_BYTES && svm_cpi_depth <= MAX_SVM_CPI_DEPTH && svm_return_data_len <= MAX_SVM_RETURN_DATA_BYTES, ProgramError::InvalidArgument);\n{}    let total_lamports_after_u128 = u128::from(vault_lamports_after).checked_add(u128::from(fee_lamports_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let total_lamports_before_u128 = u128::from(vault_lamports_before).checked_add(u128::from(fee_lamports_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(total_lamports_after_u128 == total_lamports_before_u128 && svm_cpi_caller_signer.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*svm_cpi_router_program.key, EXPECTED_SVM_CPI_ROUTER_ID);\n{}require!(loaded_accounts_data_bytes <= MAX_SVM_LOADED_DATA_BYTES && svm_cpi_depth <= MAX_SVM_CPI_DEPTH && svm_return_data_len <= MAX_SVM_RETURN_DATA_BYTES, ProgramError::InvalidArgument);\n{}let total_lamports_after_u128 = u128::from(vault_lamports_after).checked_add(u128::from(fee_lamports_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let total_lamports_before_u128 = u128::from(vault_lamports_before).checked_add(u128::from(fee_lamports_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(total_lamports_after_u128 == total_lamports_before_u128 && svm_cpi_caller_signer.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SVM_CPI_ROUTER_ID`, enforce protocol bounds, checked `u128` invariant `total_lamports_after_u128 == total_lamports_before_u128`, and signer/pause/replay lock in `{}` (SG-V42-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        _ => None,
    }
}

pub fn v40_bicentennial_corpus_fixtures() -> Vec<CorpusFixture> {
    vec![
        // ---------------- 5 Suite 38 Vulnerable Fixtures ----------------
        CorpusFixture {
            id: "V170_v38_pyth_pull_v2_feed_id_verification_and_conf_bypass",
            uri: "corpus/vulnerable/v170_v38_pyth_pull_v2_feed_id_verification_and_conf_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V38-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn consume_pyth_v38(pyth_price: u64, pyth_conf: u64) -> Result<()> {
    consume_pyth_pull_v2_price_v38(pyth_price, pyth_conf)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V171_v38_pyth_wormhole_vaa_quorum_and_replay_bypass",
            uri: "corpus/vulnerable/v171_v38_pyth_wormhole_vaa_quorum_and_replay_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V38-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn ingest_vaa_v38(vaa_publish_ts: u64, guardian_sig_count: u64) -> Result<()> {
    verify_pyth_wormhole_vaa_v38(vaa_publish_ts, guardian_sig_count)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V172_v38_switchboard_ondemand_mrenclave_quorum_and_spread_bypass",
            uri: "corpus/vulnerable/v172_v38_switchboard_ondemand_mrenclave_quorum_and_spread_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V38-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn consume_sb_feed_v38(sb_median_price: u64, sb_std_dev: u64) -> Result<()> {
    consume_sb_ondemand_pull_feed_v38(sb_median_price, sb_std_dev)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V173_v38_switchboard_ondemand_vrf_slot_and_bias_bypass",
            uri: "corpus/vulnerable/v173_v38_switchboard_ondemand_vrf_slot_and_bias_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V38-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn reveal_sb_vrf_v38(sb_rand_word: u64, sb_seed_slot: u64) -> Result<()> {
    reveal_sb_ondemand_randomness_v38(sb_rand_word, sb_seed_slot)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V174_v38_dual_oracle_pyth_switchboard_spread_circuit_breaker_bypass",
            uri: "corpus/vulnerable/v174_v38_dual_oracle_pyth_switchboard_spread_circuit_breaker_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V38-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn reconcile_dual_v38(dual_oracle_diff: u64, dual_oracle_min_price: u64) -> Result<()> {
    reconcile_pyth_sb_dual_oracle_v38(dual_oracle_diff, dual_oracle_min_price)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 38 Clean Hardened Fixtures ----------------
        CorpusFixture {
            id: "C158_clean_v38_pyth_pull_v2_feed_id_verification_and_conf_safe",
            uri: "corpus/clean/c158_clean_v38_pyth_pull_v2_feed_id_verification_and_conf_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn consume_pyth_v38_safe(pyth_price: u64, pyth_conf: u64) -> Result<()> {
    require_keys_eq!(*pyth_pull_receiver_program.key, EXPECTED_PYTH_PULL_RECEIVER_ID);
    require!(pull_feed_digest == EXPECTED_PULL_FEED_DIGEST && pyth_verification_level_full && pyth_publish_age_secs <= MAX_PYTH_PULL_STALE_SECS, ProgramError::InvalidArgument);
    let pyth_conf_scaled_u128 = u128::from(pyth_conf).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let pyth_price_conf_limit_u128 = u128::from(pyth_price).checked_mul(u128::from(max_pyth_conf_bps)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(pyth_conf_scaled_u128 <= pyth_price_conf_limit_u128 && pyth_price > 0 && !pyth_pull_oracle_paused, ProgramError::InvalidAccountData);
    consume_pyth_pull_v2_price_v38(pyth_price, pyth_conf)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C159_clean_v38_pyth_wormhole_vaa_quorum_and_replay_safe",
            uri: "corpus/clean/c159_clean_v38_pyth_wormhole_vaa_quorum_and_replay_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn ingest_vaa_v38_safe(vaa_publish_ts: u64, guardian_sig_count: u64) -> Result<()> {
    require_keys_eq!(*wormhole_core_bridge_program.key, EXPECTED_WORMHOLE_CORE_BRIDGE_ID);
    require!(guardian_sig_count >= MIN_WORMHOLE_GUARDIAN_QUORUM && vaa_guardian_set_idx == current_guardian_set_idx, ProgramError::InvalidArgument);
    let vaa_publish_ts_u128 = u128::from(vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let last_vaa_publish_ts_u128 = u128::from(last_vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(vaa_publish_ts_u128 > last_vaa_publish_ts_u128 && vaa_relayer_signer.is_signer && !vaa_digest_consumed, ProgramError::InvalidAccountData);
    vaa_digest_consumed = true;
    let _ = vaa_digest_consumed;
    verify_pyth_wormhole_vaa_v38(vaa_publish_ts, guardian_sig_count)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C160_clean_v38_switchboard_ondemand_mrenclave_quorum_and_spread_safe",
            uri: "corpus/clean/c160_clean_v38_switchboard_ondemand_mrenclave_quorum_and_spread_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn consume_sb_feed_v38_safe(sb_median_price: u64, sb_std_dev: u64) -> Result<()> {
    require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);
    require!(sb_mr_enclave == EXPECTED_SB_MR_ENCLAVE && sb_oracle_samples >= MIN_SB_ONDEMAND_QUORUM && sb_quote_slot_age <= MAX_SB_ONDEMAND_SLOT_AGE, ProgramError::InvalidArgument);
    let sb_std_dev_scaled_u128 = u128::from(sb_std_dev).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let sb_max_spread_limit_u128 = u128::from(sb_median_price).checked_mul(u128::from(max_sb_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(sb_std_dev_scaled_u128 <= sb_max_spread_limit_u128 && sb_median_price > 0 && !sb_feed_circuit_tripped, ProgramError::InvalidAccountData);
    consume_sb_ondemand_pull_feed_v38(sb_median_price, sb_std_dev)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C161_clean_v38_switchboard_ondemand_vrf_slot_and_bias_safe",
            uri: "corpus/clean/c161_clean_v38_switchboard_ondemand_vrf_slot_and_bias_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn reveal_sb_vrf_v38_safe(sb_rand_word: u64, sb_seed_slot: u64) -> Result<()> {
    require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);
    require!(sb_seed_slot < current_sb_slot && sb_reveal_slot >= sb_seed_slot, ProgramError::InvalidArgument);
    let sb_rand_word_u128 = u128::from(sb_rand_word).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let sb_unbiased_ceiling_u128 = u128::from(sb_range_buckets).checked_mul(u128::from(sb_bucket_width)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(sb_rand_word_u128 < sb_unbiased_ceiling_u128 && sb_reveal_authority.is_signer && !sb_randomness_consumed, ProgramError::InvalidAccountData);
    sb_randomness_consumed = true;
    let _ = sb_randomness_consumed;
    reveal_sb_ondemand_randomness_v38(sb_rand_word, sb_seed_slot)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C162_clean_v38_dual_oracle_pyth_switchboard_spread_circuit_breaker_safe",
            uri: "corpus/clean/c162_clean_v38_dual_oracle_pyth_switchboard_spread_circuit_breaker_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn reconcile_dual_v38_safe(dual_oracle_diff: u64, dual_oracle_min_price: u64) -> Result<()> {
    require_keys_eq!(*dual_oracle_guard_program.key, EXPECTED_DUAL_ORACLE_GUARD_ID);
    require!(pyth_age_ok && sb_age_ok && dual_oracle_min_price > 0, ProgramError::InvalidArgument);
    let dual_oracle_delta_bps_u128 = u128::from(dual_oracle_diff).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_dual_oracle_spread_bps_u128 = u128::from(dual_oracle_min_price).checked_mul(u128::from(max_dual_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(dual_oracle_delta_bps_u128 <= max_dual_oracle_spread_bps_u128 && oracle_guardian_signer.is_signer && !dual_oracle_frozen, ProgramError::InvalidAccountData);
    reconcile_pyth_sb_dual_oracle_v38(dual_oracle_diff, dual_oracle_min_price)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 39 Vulnerable Fixtures ----------------
        CorpusFixture {
            id: "V175_v39_t22_confidential_transfer_zk_range_proof_and_auditor_bypass",
            uri: "corpus/vulnerable/v175_v39_t22_confidential_transfer_zk_range_proof_and_auditor_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V39-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_ct_transfer_v39(pending_credits_before: u64, max_pending_credits: u64) -> Result<()> {
    execute_t22_confidential_transfer_v39(pending_credits_before, max_pending_credits)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V176_v39_t22_confidential_mint_burn_supply_equivalence_bypass",
            uri: "corpus/vulnerable/v176_v39_t22_confidential_mint_burn_supply_equivalence_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V39-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_ct_mint_v39(ct_current_supply: u64, ct_mint_delta: u64) -> Result<()> {
    execute_t22_confidential_mint_v39(ct_current_supply, ct_mint_delta)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V177_v39_t22_cpi_guard_lock_and_delegate_close_sweep_bypass",
            uri: "corpus/vulnerable/v177_v39_t22_cpi_guard_lock_and_delegate_close_sweep_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V39-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_cpi_guard_v39(transfer_amount: u64, approved_allowance: u64) -> Result<()> {
    invoke_t22_cpi_guarded_transfer_v39(transfer_amount, approved_allowance)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V178_v39_t22_required_memo_and_scaled_ui_precision_bypass",
            uri: "corpus/vulnerable/v178_v39_t22_required_memo_and_scaled_ui_precision_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V39-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_memo_ui_v39(ui_amount: u64, min_raw_amount: u64) -> Result<()> {
    deposit_t22_scaled_ui_memo_v39(ui_amount, min_raw_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V179_v39_t22_default_frozen_thaw_and_group_member_pointer_bypass",
            uri: "corpus/vulnerable/v179_v39_t22_default_frozen_thaw_and_group_member_pointer_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V39-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_frozen_grp_v39(member_number: u64, group_max_size: u64) -> Result<()> {
    thaw_t22_default_frozen_v39(member_number, group_max_size)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 39 Clean Hardened Fixtures ----------------
        CorpusFixture {
            id: "C163_clean_v39_t22_confidential_transfer_zk_range_proof_and_auditor_safe",
            uri: "corpus/clean/c163_clean_v39_t22_confidential_transfer_zk_range_proof_and_auditor_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_ct_transfer_v39_safe(pending_credits_before: u64, max_pending_credits: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(zk_elgamal_range_proof_verified && zk_ciphertext_validity_verified && ct_auditor_pubkey == EXPECTED_CT_AUDITOR_PUBKEY, ProgramError::InvalidArgument);
    let pending_credit_count_u128 = u128::from(pending_credits_before).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_pending_credit_cap_u128 = u128::from(max_pending_credits).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(pending_credit_count_u128 <= max_pending_credit_cap_u128 && ct_owner_signer.is_signer && !ct_transfers_paused, ProgramError::InvalidAccountData);
    execute_t22_confidential_transfer_v39(pending_credits_before, max_pending_credits)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C164_clean_v39_t22_confidential_mint_burn_supply_equivalence_safe",
            uri: "corpus/clean/c164_clean_v39_t22_confidential_mint_burn_supply_equivalence_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_ct_mint_v39_safe(ct_current_supply: u64, ct_mint_delta: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(supply_elgamal_equality_proof_ok && ct_supply_pubkey == EXPECTED_CT_SUPPLY_PUBKEY, ProgramError::InvalidArgument);
    let ct_new_supply_u128 = u128::from(ct_current_supply).checked_add(u128::from(ct_mint_delta)).ok_or(ProgramError::ArithmeticOverflow)?;
    let ct_max_supply_cap_u128 = u128::from(ct_supply_cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ct_new_supply_u128 <= ct_max_supply_cap_u128 && ct_mint_authority.is_signer && !ct_mint_burn_paused, ProgramError::InvalidAccountData);
    execute_t22_confidential_mint_v39(ct_current_supply, ct_mint_delta)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C165_clean_v39_t22_cpi_guard_lock_and_delegate_close_sweep_safe",
            uri: "corpus/clean/c165_clean_v39_t22_cpi_guard_lock_and_delegate_close_sweep_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_cpi_guard_v39_safe(transfer_amount: u64, approved_allowance: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(t22_cpi_guard_enabled && !t22_delegate_close_allowed && close_dest_key == expected_owner_close_dest, ProgramError::InvalidArgument);
    let t22_cpi_transfer_amount_u128 = u128::from(transfer_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let t22_cpi_allowance_u128 = u128::from(approved_allowance).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(t22_cpi_transfer_amount_u128 <= t22_cpi_allowance_u128 && t22_account_owner.is_signer, ProgramError::InvalidAccountData);
    invoke_t22_cpi_guarded_transfer_v39(transfer_amount, approved_allowance)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C166_clean_v39_t22_required_memo_and_scaled_ui_precision_safe",
            uri: "corpus/clean/c166_clean_v39_t22_required_memo_and_scaled_ui_precision_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_memo_ui_v39_safe(ui_amount: u64, min_raw_amount: u64) -> Result<()> {
    require_keys_eq!(*spl_memo_program.key, EXPECTED_SPL_MEMO_PROGRAM_ID);
    require!(preceding_ix_is_spl_memo && t22_ui_multiplier_bps >= MIN_SCALED_UI_BPS && t22_ui_multiplier_bps <= MAX_SCALED_UI_BPS, ProgramError::InvalidArgument);
    let t22_raw_amount_u128 = u128::from(ui_amount).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(t22_ui_multiplier_bps.max(1));
    let min_t22_raw_amount_u128 = u128::from(min_raw_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(t22_raw_amount_u128 >= min_t22_raw_amount_u128 && t22_memo_signer.is_signer, ProgramError::InvalidAccountData);
    deposit_t22_scaled_ui_memo_v39(ui_amount, min_raw_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C167_clean_v39_t22_default_frozen_thaw_and_group_member_pointer_safe",
            uri: "corpus/clean/c167_clean_v39_t22_default_frozen_thaw_and_group_member_pointer_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_frozen_grp_v39_safe(member_number: u64, group_max_size: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(t22_kyc_allowlist_verified && t22_group_address == EXPECTED_T22_GROUP_ADDRESS, ProgramError::InvalidArgument);
    let t22_member_index_u128 = u128::from(member_number).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let t22_group_max_size_u128 = u128::from(group_max_size).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(t22_member_index_u128 <= t22_group_max_size_u128 && t22_freeze_or_group_authority.is_signer && !t22_member_revoked, ProgramError::InvalidAccountData);
    thaw_t22_default_frozen_v39(member_number, group_max_size)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 40 Vulnerable Fixtures ----------------
        CorpusFixture {
            id: "V180_v40_bubblegum_v2_leaf_schema_root_and_canopy_bypass",
            uri: "corpus/vulnerable/v180_v40_bubblegum_v2_leaf_schema_root_and_canopy_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V40-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn transfer_bgum_v40(proof_nodes_len: u64, tree_max_depth: u64) -> Result<()> {
    transfer_bubblegum_v2_cnft_v40(proof_nodes_len, tree_max_depth)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V181_v40_bubblegum_v2_collection_soulbound_and_delegate_bypass",
            uri: "corpus/vulnerable/v181_v40_bubblegum_v2_collection_soulbound_and_delegate_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V40-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn freeze_bgum_v40(asset_nonce: u64, expected_nonce: u64) -> Result<()> {
    freeze_bubblegum_v2_asset_v40(asset_nonce, expected_nonce)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V182_v40_light_zk_v2_groth16_validity_and_nullifier_bypass",
            uri: "corpus/vulnerable/v182_v40_light_zk_v2_groth16_validity_and_nullifier_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V40-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn verify_light_v40(root_history_idx: u64, max_root_window: u64) -> Result<()> {
    verify_light_zk_v2_transition_v40(root_history_idx, max_root_window)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V183_v40_light_compressed_token_pool_conservation_bypass",
            uri: "corpus/vulnerable/v183_v40_light_compressed_token_pool_conservation_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V40-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn compress_light_v40(compressed_amount: u64, uncompressed_amount: u64) -> Result<()> {
    compress_light_spl_token_v40(compressed_amount, uncompressed_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V184_v40_cnft_escrow_concurrent_merkle_nonce_race_bypass",
            uri: "corpus/vulnerable/v184_v40_cnft_escrow_concurrent_merkle_nonce_race_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V40-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_cnft_escrow_v40(tree_nonce: u64, expected_tree_nonce: u64) -> Result<()> {
    lock_cnft_escrow_collateral_v40(tree_nonce, expected_tree_nonce)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 40 Clean Hardened Fixtures ----------------
        CorpusFixture {
            id: "C168_clean_v40_bubblegum_v2_leaf_schema_root_and_canopy_safe",
            uri: "corpus/clean/c168_clean_v40_bubblegum_v2_leaf_schema_root_and_canopy_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn transfer_bgum_v40_safe(proof_nodes_len: u64, tree_max_depth: u64) -> Result<()> {
    require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);
    require!(bgum_v2_schema_ver == 2 && bgum_tree_root_valid, ProgramError::InvalidArgument);
    let bgum_proof_depth_u128 = u128::from(proof_nodes_len).checked_add(u128::from(canopy_depth)).ok_or(ProgramError::ArithmeticOverflow)?;
    let bgum_required_depth_u128 = u128::from(tree_max_depth).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(bgum_proof_depth_u128 >= bgum_required_depth_u128 && bgum_leaf_owner_or_delegate.is_signer && !bgum_tree_paused, ProgramError::InvalidAccountData);
    transfer_bubblegum_v2_cnft_v40(proof_nodes_len, tree_max_depth)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C169_clean_v40_bubblegum_v2_collection_soulbound_and_delegate_safe",
            uri: "corpus/clean/c169_clean_v40_bubblegum_v2_collection_soulbound_and_delegate_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn freeze_bgum_v40_safe(asset_nonce: u64, expected_nonce: u64) -> Result<()> {
    require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);
    require!(bgum_collection_verified && !bgum_asset_soulbound && bgum_perm_delegate_key == EXPECTED_BGUM_PERM_DELEGATE, ProgramError::InvalidArgument);
    let bgum_asset_nonce_u128 = u128::from(asset_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_bgum_nonce_u128 = u128::from(expected_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(bgum_asset_nonce_u128 == expected_bgum_nonce_u128 && bgum_collection_authority.is_signer, ProgramError::InvalidAccountData);
    freeze_bubblegum_v2_asset_v40(asset_nonce, expected_nonce)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C170_clean_v40_light_zk_v2_groth16_validity_and_nullifier_safe",
            uri: "corpus/clean/c170_clean_v40_light_zk_v2_groth16_validity_and_nullifier_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn verify_light_v40_safe(root_history_idx: u64, max_root_window: u64) -> Result<()> {
    require_keys_eq!(*light_system_v2_program.key, EXPECTED_LIGHT_SYSTEM_V2_ID);
    require!(light_groth16_proof_valid && light_addr_tree_key == EXPECTED_LIGHT_ADDR_TREE_KEY, ProgramError::InvalidArgument);
    let light_root_history_idx_u128 = u128::from(root_history_idx).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let light_max_root_window_u128 = u128::from(max_root_window).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(light_root_history_idx_u128 <= light_max_root_window_u128 && light_zk_signer.is_signer && !light_nullifier_spent, ProgramError::InvalidAccountData);
    light_nullifier_spent = true;
    let _ = light_nullifier_spent;
    verify_light_zk_v2_transition_v40(root_history_idx, max_root_window)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C171_clean_v40_light_compressed_token_pool_conservation_safe",
            uri: "corpus/clean/c171_clean_v40_light_compressed_token_pool_conservation_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn compress_light_v40_safe(compressed_amount: u64, uncompressed_amount: u64) -> Result<()> {
    require_keys_eq!(*light_compressed_token_program.key, EXPECTED_LIGHT_COMPRESSED_TOKEN_ID);
    require!(light_pool_pda == expected_light_pool_pda && light_pool_mint == expected_light_mint, ProgramError::InvalidArgument);
    let light_compressed_out_u128 = u128::from(compressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let light_uncompressed_in_u128 = u128::from(uncompressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(light_compressed_out_u128 == light_uncompressed_in_u128 && light_token_owner.is_signer && !light_pool_paused, ProgramError::InvalidAccountData);
    compress_light_spl_token_v40(compressed_amount, uncompressed_amount)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C172_clean_v40_cnft_escrow_concurrent_merkle_nonce_race_safe",
            uri: "corpus/clean/c172_clean_v40_cnft_escrow_concurrent_merkle_nonce_race_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn settle_cnft_escrow_v40_safe(tree_nonce: u64, expected_tree_nonce: u64) -> Result<()> {
    require_keys_eq!(*spl_account_compression_program.key, EXPECTED_SPL_ACCOUNT_COMPRESSION_ID);
    require!(cnft_asset_digest == expected_cnft_asset_digest && cnft_post_cpi_root_matches, ProgramError::InvalidArgument);
    let cnft_tree_nonce_u128 = u128::from(tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_cnft_nonce_u128 = u128::from(expected_tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(cnft_tree_nonce_u128 == expected_cnft_nonce_u128 && cnft_escrow_authority.is_signer && !cnft_escrow_settled, ProgramError::InvalidAccountData);
    cnft_escrow_settled = true;
    let _ = cnft_escrow_settled;
    lock_cnft_escrow_collateral_v40(tree_nonce, expected_tree_nonce)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 41 Vulnerable Fixtures ----------------
        CorpusFixture {
            id: "V185_v41_solana_actions_blink_domain_expiry_and_slippage_bypass",
            uri: "corpus/vulnerable/v185_v41_solana_actions_blink_domain_expiry_and_slippage_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V41-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_blink_v41(blink_amount_out: u64, min_blink_amount_out: u64) -> Result<()> {
    execute_solana_blink_action_v41(blink_amount_out, min_blink_amount_out)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V186_v41_blink_durable_nonce_first_ix_and_fee_payer_bypass",
            uri: "corpus/vulnerable/v186_v41_blink_durable_nonce_first_ix_and_fee_payer_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V41-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn relay_blink_nonce_v41(relayer_tip_lamports: u64, max_relayer_tip_lamports: u64) -> Result<()> {
    execute_durable_nonce_blink_v41(relayer_tip_lamports, max_relayer_tip_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V187_v41_anchor_v031_init_space_disc_and_realloc_zero_init_bypass",
            uri: "corpus/vulnerable/v187_v41_anchor_v031_init_space_disc_and_realloc_zero_init_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V41-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn realloc_v031_v41(lamports_before: u64, required_rent_exempt: u64) -> Result<()> {
    init_anchor_v031_space_v41(lamports_before, required_rent_exempt)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V188_v41_anchor_v031_event_cpi_authority_pda_spoof_bypass",
            uri: "corpus/vulnerable/v188_v41_anchor_v031_event_cpi_authority_pda_spoof_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V41-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn emit_event_v41(event_payload_len: u64, max_event_payload_bytes: u64) -> Result<()> {
    emit_anchor_v031_event_cpi_v41(event_payload_len, max_event_payload_bytes)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V189_v41_anchor_v031_remaining_accounts_interface_cosplay_bypass",
            uri: "corpus/vulnerable/v189_v41_anchor_v031_remaining_accounts_interface_cosplay_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V41-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn batch_rem_v41(rem_accounts_len: u64, max_remaining_accounts: u64) -> Result<()> {
    process_anchor_v031_remaining_v41(rem_accounts_len, max_remaining_accounts)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 41 Clean Hardened Fixtures ----------------
        CorpusFixture {
            id: "C173_clean_v41_solana_actions_blink_domain_expiry_and_slippage_safe",
            uri: "corpus/clean/c173_clean_v41_solana_actions_blink_domain_expiry_and_slippage_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn exec_blink_v41_safe(blink_amount_out: u64, min_blink_amount_out: u64) -> Result<()> {
    require_keys_eq!(*blink_router_program.key, EXPECTED_BLINK_DOMAIN_HASH);
    require!(current_blink_ts <= blink_quote_expiry_ts && blink_chain_id == EXPECTED_SOLANA_MAINNET_CHAIN, ProgramError::InvalidArgument);
    let blink_amount_out_u128 = u128::from(blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_blink_amount_out_u128 = u128::from(min_blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(blink_amount_out_u128 >= min_blink_amount_out_u128 && blink_user_signer.is_signer && !blink_nonce_used, ProgramError::InvalidAccountData);
    blink_nonce_used = true;
    let _ = blink_nonce_used;
    execute_solana_blink_action_v41(blink_amount_out, min_blink_amount_out)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C174_clean_v41_blink_durable_nonce_first_ix_and_fee_payer_safe",
            uri: "corpus/clean/c174_clean_v41_blink_durable_nonce_first_ix_and_fee_payer_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn relay_blink_nonce_v41_safe(relayer_tip_lamports: u64, max_relayer_tip_lamports: u64) -> Result<()> {
    require_keys_eq!(*system_program_ref.key, EXPECTED_SYSTEM_PROGRAM_ID);
    require!(ix0_is_blink_nonce_advance && blink_fee_payer_key == EXPECTED_BLINK_FEE_PAYER, ProgramError::InvalidArgument);
    let blink_relayer_tip_u128 = u128::from(relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_blink_relayer_tip_u128 = u128::from(max_relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(blink_relayer_tip_u128 <= max_blink_relayer_tip_u128 && blink_nonce_authority.is_signer && !blink_tx_replayed, ProgramError::InvalidAccountData);
    blink_tx_replayed = true;
    let _ = blink_tx_replayed;
    execute_durable_nonce_blink_v41(relayer_tip_lamports, max_relayer_tip_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C175_clean_v41_anchor_v031_init_space_disc_and_realloc_zero_init_safe",
            uri: "corpus/clean/c175_clean_v41_anchor_v031_init_space_disc_and_realloc_zero_init_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn realloc_v031_v41_safe(lamports_before: u64, required_rent_exempt: u64) -> Result<()> {
    require_keys_eq!(*anchor_disc_tag.key, EXPECTED_ANCHOR_V031_DISC);
    require!(anchor_alloc_space >= expected_init_space_with_disc && realloc_zero_init_enabled, ProgramError::InvalidArgument);
    let account_lamports_after_u128 = u128::from(lamports_before).checked_add(u128::from(rent_topup_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;
    let required_rent_exempt_u128 = u128::from(required_rent_exempt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(account_lamports_after_u128 >= required_rent_exempt_u128 && anchor_payer_signer.is_signer, ProgramError::InvalidAccountData);
    init_anchor_v031_space_v41(lamports_before, required_rent_exempt)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C176_clean_v41_anchor_v031_event_cpi_authority_pda_spoof_safe",
            uri: "corpus/clean/c176_clean_v41_anchor_v031_event_cpi_authority_pda_spoof_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn emit_event_v41_safe(event_payload_len: u64, max_event_payload_bytes: u64) -> Result<()> {
    require_keys_eq!(*event_cpi_program.key, EXPECTED_SELF_PROGRAM_ID);
    require!(event_authority_pda == expected_event_authority_pda && event_discriminator_valid, ProgramError::InvalidArgument);
    let event_payload_len_u128 = u128::from(event_payload_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_event_payload_bytes_u128 = u128::from(max_event_payload_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(event_payload_len_u128 <= max_event_payload_bytes_u128 && event_authority_account.is_signer, ProgramError::InvalidAccountData);
    emit_anchor_v031_event_cpi_v41(event_payload_len, max_event_payload_bytes)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C177_clean_v41_anchor_v031_remaining_accounts_interface_cosplay_safe",
            uri: "corpus/clean/c177_clean_v41_anchor_v031_remaining_accounts_interface_cosplay_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn batch_rem_v41_safe(rem_accounts_len: u64, max_remaining_accounts: u64) -> Result<()> {
    require_keys_eq!(*token_interface_program.key, EXPECTED_TOKEN_INTERFACE_PROGRAM_ID);
    require!(rem_acc_owner == EXPECTED_REMAINING_OWNER_ID && rem_acc_disc == EXPECTED_REMAINING_DISC && rem_accounts_deduped, ProgramError::InvalidArgument);
    let rem_accounts_count_u128 = u128::from(rem_accounts_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_remaining_accounts_u128 = u128::from(max_remaining_accounts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rem_accounts_count_u128 <= max_remaining_accounts_u128 && rem_batch_authority.is_signer, ProgramError::InvalidAccountData);
    process_anchor_v031_remaining_v41(rem_accounts_len, max_remaining_accounts)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 42 Vulnerable Fixtures ----------------
        CorpusFixture {
            id: "V190_v42_agave_v2_alut_mutable_authority_and_index_swap_bypass",
            uri: "corpus/vulnerable/v190_v42_agave_v2_alut_mutable_authority_and_index_swap_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V42-001"],
            source: "\
use anchor_lang::prelude::*;
pub fn verify_alut_v42(alut_index: u64, alut_addresses_len: u64) -> Result<()> {
    verify_agave_v2_alut_lookup_v42(alut_index, alut_addresses_len)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V191_v42_compute_budget_priority_fee_and_cu_limit_grief_bypass",
            uri: "corpus/vulnerable/v191_v42_compute_budget_priority_fee_and_cu_limit_grief_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V42-002"],
            source: "\
use anchor_lang::prelude::*;
pub fn guard_cu_fee_v42(requested_cu_limit: u64, requested_cu_price: u64) -> Result<()> {
    enforce_compute_budget_fee_v42(requested_cu_limit, requested_cu_price)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V192_v42_bpf_upgradeable_buffer_authority_and_close_drain_bypass",
            uri: "corpus/vulnerable/v192_v42_bpf_upgradeable_buffer_authority_and_close_drain_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V42-003"],
            source: "\
use anchor_lang::prelude::*;
pub fn auth_bpf_upg_v42(upgrade_buffer_len: u64, max_upgrade_binary_bytes: u64) -> Result<()> {
    authorize_bpf_upgrade_v42(upgrade_buffer_len, max_upgrade_binary_bytes)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V193_v42_stake_program_v4_lockup_custodian_merge_and_epoch_bypass",
            uri: "corpus/vulnerable/v193_v42_stake_program_v4_lockup_custodian_merge_and_epoch_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V42-004"],
            source: "\
use anchor_lang::prelude::*;
pub fn merge_stake_v42(src_stake_lamports: u64, dst_stake_lamports: u64) -> Result<()> {
    merge_stake_v4_accounts_v42(src_stake_lamports, dst_stake_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "V194_v42_svm_agave_v2_loaded_data_cpi_depth_and_lamports_bypass",
            uri: "corpus/vulnerable/v194_v42_svm_agave_v2_loaded_data_cpi_depth_and_lamports_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V42-005"],
            source: "\
use anchor_lang::prelude::*;
pub fn dispatch_cpi_v42(vault_lamports_before: u64, vault_lamports_after: u64) -> Result<()> {
    dispatch_agave_v2_deep_cpi_v42(vault_lamports_before, vault_lamports_after)?;
    Ok(())
}
",
        },
        // ---------------- 5 Suite 42 Clean Hardened Fixtures ----------------
        CorpusFixture {
            id: "C178_clean_v42_agave_v2_alut_mutable_authority_and_index_swap_safe",
            uri: "corpus/clean/c178_clean_v42_agave_v2_alut_mutable_authority_and_index_swap_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn verify_alut_v42_safe(alut_index: u64, alut_addresses_len: u64) -> Result<()> {
    require_keys_eq!(*alut_program_ref.key, EXPECTED_ADDRESS_LOOKUP_TABLE_PROGRAM_ID);
    require!(alut_authority_is_none && alut_deactivation_slot == u64::MAX && alut_last_extended_slot < current_agave_slot && alut_resolved_key == EXPECTED_ALUT_TARGET_KEY, ProgramError::InvalidArgument);
    let alut_index_u128 = u128::from(alut_index).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let alut_addresses_len_u128 = u128::from(alut_addresses_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(alut_index_u128 < alut_addresses_len_u128 && alut_tx_signer.is_signer, ProgramError::InvalidAccountData);
    verify_agave_v2_alut_lookup_v42(alut_index, alut_addresses_len)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C179_clean_v42_compute_budget_priority_fee_and_cu_limit_grief_safe",
            uri: "corpus/clean/c179_clean_v42_compute_budget_priority_fee_and_cu_limit_grief_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn guard_cu_fee_v42_safe(requested_cu_limit: u64, requested_cu_price: u64) -> Result<()> {
    require_keys_eq!(*compute_budget_program.key, EXPECTED_COMPUTE_BUDGET_PROGRAM_ID);
    require!(requested_cu_limit <= MAX_ALLOWED_CU_LIMIT && requested_cu_price <= MAX_CU_PRICE_MICRO_LAMPORTS, ProgramError::InvalidArgument);
    let computed_priority_fee_u128 = u128::from(requested_cu_limit).checked_mul(u128::from(requested_cu_price)).ok_or(ProgramError::ArithmeticOverflow)? / 1_000_000;
    let max_priority_fee_cap_u128 = u128::from(max_priority_fee_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(computed_priority_fee_u128 <= max_priority_fee_cap_u128 && cu_budget_payer.is_signer && !priority_fee_grief_detected, ProgramError::InvalidAccountData);
    enforce_compute_budget_fee_v42(requested_cu_limit, requested_cu_price)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C180_clean_v42_bpf_upgradeable_buffer_authority_and_close_drain_safe",
            uri: "corpus/clean/c180_clean_v42_bpf_upgradeable_buffer_authority_and_close_drain_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn auth_bpf_upg_v42_safe(upgrade_buffer_len: u64, max_upgrade_binary_bytes: u64) -> Result<()> {
    require_keys_eq!(*bpf_upgrade_loader_v3_program.key, EXPECTED_BPF_UPGRADE_LOADER_V3_ID);
    require!(programdata_auth_key == EXPECTED_MULTISIG_UPGRADE_AUTH && buffer_close_dest == EXPECTED_TREASURY_VAULT && current_upgrade_slot >= upgrade_timelock_slot, ProgramError::InvalidArgument);
    let upgrade_buffer_len_u128 = u128::from(upgrade_buffer_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_upgrade_binary_bytes_u128 = u128::from(max_upgrade_binary_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(upgrade_buffer_len_u128 <= max_upgrade_binary_bytes_u128 && upgrade_multisig_signer.is_signer, ProgramError::InvalidAccountData);
    authorize_bpf_upgrade_v42(upgrade_buffer_len, max_upgrade_binary_bytes)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C181_clean_v42_stake_program_v4_lockup_custodian_merge_and_epoch_safe",
            uri: "corpus/clean/c181_clean_v42_stake_program_v4_lockup_custodian_merge_and_epoch_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn merge_stake_v42_safe(src_stake_lamports: u64, dst_stake_lamports: u64) -> Result<()> {
    require_keys_eq!(*stake_v4_program.key, EXPECTED_STAKE_PROGRAM_ID);
    require!(stake_merge_state_compatible && current_stake_epoch >= stake_cooldown_epoch && lockup_custodian_signer.is_signer, ProgramError::InvalidArgument);
    let merged_stake_lamports_u128 = u128::from(src_stake_lamports).checked_add(u128::from(dst_stake_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_merged_stake_u128 = u128::from(expected_merged_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(merged_stake_lamports_u128 == expected_merged_stake_u128 && !stake_op_replayed, ProgramError::InvalidAccountData);
    stake_op_replayed = true;
    let _ = stake_op_replayed;
    merge_stake_v4_accounts_v42(src_stake_lamports, dst_stake_lamports)?;
    Ok(())
}
",
        },
        CorpusFixture {
            id: "C182_clean_v42_svm_agave_v2_loaded_data_cpi_depth_and_lamports_safe",
            uri: "corpus/clean/c182_clean_v42_svm_agave_v2_loaded_data_cpi_depth_and_lamports_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "\
use anchor_lang::prelude::*;
pub fn dispatch_cpi_v42_safe(vault_lamports_before: u64, vault_lamports_after: u64) -> Result<()> {
    require_keys_eq!(*svm_cpi_router_program.key, EXPECTED_SVM_CPI_ROUTER_ID);
    require!(loaded_accounts_data_bytes <= MAX_SVM_LOADED_DATA_BYTES && svm_cpi_depth <= MAX_SVM_CPI_DEPTH && svm_return_data_len <= MAX_SVM_RETURN_DATA_BYTES, ProgramError::InvalidArgument);
    let total_lamports_after_u128 = u128::from(vault_lamports_after).checked_add(u128::from(fee_lamports_after)).ok_or(ProgramError::ArithmeticOverflow)?;
    let total_lamports_before_u128 = u128::from(vault_lamports_before).checked_add(u128::from(fee_lamports_before)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(total_lamports_after_u128 == total_lamports_before_u128 && svm_cpi_caller_signer.is_signer, ProgramError::InvalidAccountData);
    dispatch_agave_v2_deep_cpi_v42(vault_lamports_before, vault_lamports_after)?;
    Ok(())
}
",
        },
    ]
}

#[cfg(test)]
mod tests {
    use crate::sarif_benchmark::analyze_solana_source;
    use crate::v18_sarif_fixes_and_patch::{
        apply_sarif_fixes_to_source, build_sarif_fixes_map, SarifFix,
    };
    use std::collections::BTreeMap;

    #[test]
    fn test_v40_fix_29_all_25_suites38_to_42_rules_roundtrip_25_to_0() {
        let cases = [
            (
                "SG-V38-001",
                "programs/v38/src/consume_pyth_v38.rs",
                "use anchor_lang::prelude::*;\npub fn consume_pyth_v38(pyth_price: u64, pyth_conf: u64) -> Result<()> {\n    consume_pyth_pull_v2_price_v38(pyth_price, pyth_conf)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V38-002",
                "programs/v38/src/ingest_vaa_v38.rs",
                "use anchor_lang::prelude::*;\npub fn ingest_vaa_v38(vaa_publish_ts: u64, guardian_sig_count: u64) -> Result<()> {\n    verify_pyth_wormhole_vaa_v38(vaa_publish_ts, guardian_sig_count)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V38-003",
                "programs/v38/src/consume_sb_feed_v38.rs",
                "use anchor_lang::prelude::*;\npub fn consume_sb_feed_v38(sb_median_price: u64, sb_std_dev: u64) -> Result<()> {\n    consume_sb_ondemand_pull_feed_v38(sb_median_price, sb_std_dev)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V38-004",
                "programs/v38/src/reveal_sb_vrf_v38.rs",
                "use anchor_lang::prelude::*;\npub fn reveal_sb_vrf_v38(sb_rand_word: u64, sb_seed_slot: u64) -> Result<()> {\n    reveal_sb_ondemand_randomness_v38(sb_rand_word, sb_seed_slot)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V38-005",
                "programs/v38/src/reconcile_dual_v38.rs",
                "use anchor_lang::prelude::*;\npub fn reconcile_dual_v38(dual_oracle_diff: u64, dual_oracle_min_price: u64) -> Result<()> {\n    reconcile_pyth_sb_dual_oracle_v38(dual_oracle_diff, dual_oracle_min_price)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V39-001",
                "programs/v39/src/exec_ct_transfer_v39.rs",
                "use anchor_lang::prelude::*;\npub fn exec_ct_transfer_v39(pending_credits_before: u64, max_pending_credits: u64) -> Result<()> {\n    execute_t22_confidential_transfer_v39(pending_credits_before, max_pending_credits)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V39-002",
                "programs/v39/src/exec_ct_mint_v39.rs",
                "use anchor_lang::prelude::*;\npub fn exec_ct_mint_v39(ct_current_supply: u64, ct_mint_delta: u64) -> Result<()> {\n    execute_t22_confidential_mint_v39(ct_current_supply, ct_mint_delta)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V39-003",
                "programs/v39/src/exec_cpi_guard_v39.rs",
                "use anchor_lang::prelude::*;\npub fn exec_cpi_guard_v39(transfer_amount: u64, approved_allowance: u64) -> Result<()> {\n    invoke_t22_cpi_guarded_transfer_v39(transfer_amount, approved_allowance)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V39-004",
                "programs/v39/src/exec_memo_ui_v39.rs",
                "use anchor_lang::prelude::*;\npub fn exec_memo_ui_v39(ui_amount: u64, min_raw_amount: u64) -> Result<()> {\n    deposit_t22_scaled_ui_memo_v39(ui_amount, min_raw_amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V39-005",
                "programs/v39/src/exec_frozen_grp_v39.rs",
                "use anchor_lang::prelude::*;\npub fn exec_frozen_grp_v39(member_number: u64, group_max_size: u64) -> Result<()> {\n    thaw_t22_default_frozen_v39(member_number, group_max_size)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V40-001",
                "programs/v40/src/transfer_bgum_v40.rs",
                "use anchor_lang::prelude::*;\npub fn transfer_bgum_v40(proof_nodes_len: u64, tree_max_depth: u64) -> Result<()> {\n    transfer_bubblegum_v2_cnft_v40(proof_nodes_len, tree_max_depth)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V40-002",
                "programs/v40/src/freeze_bgum_v40.rs",
                "use anchor_lang::prelude::*;\npub fn freeze_bgum_v40(asset_nonce: u64, expected_nonce: u64) -> Result<()> {\n    freeze_bubblegum_v2_asset_v40(asset_nonce, expected_nonce)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V40-003",
                "programs/v40/src/verify_light_v40.rs",
                "use anchor_lang::prelude::*;\npub fn verify_light_v40(root_history_idx: u64, max_root_window: u64) -> Result<()> {\n    verify_light_zk_v2_transition_v40(root_history_idx, max_root_window)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V40-004",
                "programs/v40/src/compress_light_v40.rs",
                "use anchor_lang::prelude::*;\npub fn compress_light_v40(compressed_amount: u64, uncompressed_amount: u64) -> Result<()> {\n    compress_light_spl_token_v40(compressed_amount, uncompressed_amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V40-005",
                "programs/v40/src/settle_cnft_escrow_v40.rs",
                "use anchor_lang::prelude::*;\npub fn settle_cnft_escrow_v40(tree_nonce: u64, expected_tree_nonce: u64) -> Result<()> {\n    lock_cnft_escrow_collateral_v40(tree_nonce, expected_tree_nonce)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V41-001",
                "programs/v41/src/exec_blink_v41.rs",
                "use anchor_lang::prelude::*;\npub fn exec_blink_v41(blink_amount_out: u64, min_blink_amount_out: u64) -> Result<()> {\n    execute_solana_blink_action_v41(blink_amount_out, min_blink_amount_out)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V41-002",
                "programs/v41/src/relay_blink_nonce_v41.rs",
                "use anchor_lang::prelude::*;\npub fn relay_blink_nonce_v41(relayer_tip_lamports: u64, max_relayer_tip_lamports: u64) -> Result<()> {\n    execute_durable_nonce_blink_v41(relayer_tip_lamports, max_relayer_tip_lamports)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V41-003",
                "programs/v41/src/realloc_v031_v41.rs",
                "use anchor_lang::prelude::*;\npub fn realloc_v031_v41(lamports_before: u64, required_rent_exempt: u64) -> Result<()> {\n    init_anchor_v031_space_v41(lamports_before, required_rent_exempt)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V41-004",
                "programs/v41/src/emit_event_v41.rs",
                "use anchor_lang::prelude::*;\npub fn emit_event_v41(event_payload_len: u64, max_event_payload_bytes: u64) -> Result<()> {\n    emit_anchor_v031_event_cpi_v41(event_payload_len, max_event_payload_bytes)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V41-005",
                "programs/v41/src/batch_rem_v41.rs",
                "use anchor_lang::prelude::*;\npub fn batch_rem_v41(rem_accounts_len: u64, max_remaining_accounts: u64) -> Result<()> {\n    process_anchor_v031_remaining_v41(rem_accounts_len, max_remaining_accounts)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V42-001",
                "programs/v42/src/verify_alut_v42.rs",
                "use anchor_lang::prelude::*;\npub fn verify_alut_v42(alut_index: u64, alut_addresses_len: u64) -> Result<()> {\n    verify_agave_v2_alut_lookup_v42(alut_index, alut_addresses_len)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V42-002",
                "programs/v42/src/guard_cu_fee_v42.rs",
                "use anchor_lang::prelude::*;\npub fn guard_cu_fee_v42(requested_cu_limit: u64, requested_cu_price: u64) -> Result<()> {\n    enforce_compute_budget_fee_v42(requested_cu_limit, requested_cu_price)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V42-003",
                "programs/v42/src/auth_bpf_upg_v42.rs",
                "use anchor_lang::prelude::*;\npub fn auth_bpf_upg_v42(upgrade_buffer_len: u64, max_upgrade_binary_bytes: u64) -> Result<()> {\n    authorize_bpf_upgrade_v42(upgrade_buffer_len, max_upgrade_binary_bytes)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V42-004",
                "programs/v42/src/merge_stake_v42.rs",
                "use anchor_lang::prelude::*;\npub fn merge_stake_v42(src_stake_lamports: u64, dst_stake_lamports: u64) -> Result<()> {\n    merge_stake_v4_accounts_v42(src_stake_lamports, dst_stake_lamports)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V42-005",
                "programs/v42/src/dispatch_cpi_v42.rs",
                "use anchor_lang::prelude::*;\npub fn dispatch_cpi_v42(vault_lamports_before: u64, vault_lamports_after: u64) -> Result<()> {\n    dispatch_agave_v2_deep_cpi_v42(vault_lamports_before, vault_lamports_after)?;\n    Ok(())\n}\n",
            ),
        ];
        assert_eq!(cases.len(), 25);
        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(
                findings.len(),
                1,
                "expected 1 {} finding on {}, got {:?}",
                rule_id,
                uri,
                findings
            );
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(
                post.is_empty(),
                "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}",
                rule_id,
                post,
                patched
            );
        }
    }
}
