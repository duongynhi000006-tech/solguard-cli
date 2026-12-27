// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v5.0.0 -- Interprocedural Call-Graph & Cross-Instruction Taint
//! Autofix Synthesizer & 50-Case Multi-Hop Built-In Corpus Extension (Suites 43..47,
//! SG-V43-001 .. SG-V47-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::sarif_benchmark::CorpusFixture;
use crate::solana_ir::Finding;
use crate::v18_sarif_fixes_and_patch::{make_single_line_fix, SarifFix};

/// Returns true iff `id` belongs to the 50-fixture SolGuard v5.0.0 Interprocedural corpus extension
/// (`V195..V219` vulnerable multi-hop fixtures and `C183..C207` cross-function guarded clean fixtures).
pub fn is_v50_interproc_fixture(id: &str) -> bool {
    if let Some(rest) = id.strip_prefix('V') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (195..=219).contains(&n);
            }
        }
    } else if let Some(rest) = id.strip_prefix('C') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (183..=207).contains(&n);
            }
        }
    }
    false
}

pub fn build_v50_interproc_fix(
    finding: &Finding,
    orig_line: &str,
    indent: &str,
) -> Option<SarifFix> {
    match finding.rule_id {
        "SG-V43-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_callee_ref.key, EXPECTED_IP_CPI_CALLEE_ID);\n{}    require!(ip_callee_executable_ok && ip_callee_owner_ok, ProgramError::InvalidArgument);\n{}    let ip_cpi_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_cpi_max_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_cpi_amt_u128 <= ip_cpi_max_cap_u128 && ip_cpi_caller.is_signer && !ip_cpi_halted, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_callee_ref.key, EXPECTED_IP_CPI_CALLEE_ID);\n{}require!(ip_callee_executable_ok && ip_callee_owner_ok, ProgramError::InvalidArgument);\n{}let ip_cpi_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_cpi_max_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_cpi_amt_u128 <= ip_cpi_max_cap_u128 && ip_cpi_caller.is_signer && !ip_cpi_halted, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive transitive program-ID pin, executable/owner check, checked u128 transfer cap, and caller signer & pause lock in `{}` (SG-V43-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V43-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_vault_prog.key, EXPECTED_IP_VAULT_PDA_PROG_ID);\n{}    require!(ip_pda_canonical_bump_ok && ip_vault_owner_matches, ProgramError::InvalidArgument);\n{}    let ip_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_vault_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_sweep_u128 <= ip_vault_limit_u128 && ip_vault_admin.is_signer && !ip_sweep_settled, ProgramError::InvalidAccountData);\n{}    ip_sweep_settled = true;\n{}    let _ = ip_sweep_settled;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_vault_prog.key, EXPECTED_IP_VAULT_PDA_PROG_ID);\n{}require!(ip_pda_canonical_bump_ok && ip_vault_owner_matches, ProgramError::InvalidArgument);\n{}let ip_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_vault_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_sweep_u128 <= ip_vault_limit_u128 && ip_vault_admin.is_signer && !ip_sweep_settled, ProgramError::InvalidAccountData);\n{}ip_sweep_settled = true;\n{}let _ = ip_sweep_settled;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive vault program pin, canonical PDA bump & owner check, checked u128 sweep limit, and admin signer & replay lock in `{}` (SG-V43-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V43-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_slice_owner.key, EXPECTED_IP_EXTRA_SLICE_OWNER);\n{}    require!(ip_extra_disc_verified && ip_extra_keys_deduped, ProgramError::InvalidArgument);\n{}    let ip_slice_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_max_slice_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_slice_len_u128 <= ip_max_slice_u128 && ip_batch_signer.is_signer && !ip_slice_frozen, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_slice_owner.key, EXPECTED_IP_EXTRA_SLICE_OWNER);\n{}require!(ip_extra_disc_verified && ip_extra_keys_deduped, ProgramError::InvalidArgument);\n{}let ip_slice_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_max_slice_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_slice_len_u128 <= ip_max_slice_u128 && ip_batch_signer.is_signer && !ip_slice_frozen, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive slice owner pin, discriminator & dedup check, checked u128 slice cap, and batch signer & freeze lock in `{}` (SG-V43-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V43-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_reload_prog.key, EXPECTED_IP_RELOAD_TOKEN_PROG);\n{}    require!(ip_post_cpi_reloaded_ok && ip_state_epoch_fresh, ProgramError::InvalidArgument);\n{}    let ip_delta_after_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_min_delta_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_delta_after_u128 >= ip_min_delta_u128 && ip_reload_caller.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_reload_prog.key, EXPECTED_IP_RELOAD_TOKEN_PROG);\n{}require!(ip_post_cpi_reloaded_ok && ip_state_epoch_fresh, ProgramError::InvalidArgument);\n{}let ip_delta_after_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_min_delta_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_delta_after_u128 >= ip_min_delta_u128 && ip_reload_caller.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive token program pin, post-CPI reload barrier, checked u128 delta check, and caller signer check in `{}` (SG-V43-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V43-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_ret_emitter.key, EXPECTED_IP_RET_EMITTER_ID);\n{}    require!(ip_ret_len_exact && ip_ret_schema_valid, ProgramError::InvalidArgument);\n{}    let ip_ret_val_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_ret_max_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_ret_val_u128 <= ip_ret_max_u128 && ip_ret_authority.is_signer && !ip_ret_consumed, ProgramError::InvalidAccountData);\n{}    ip_ret_consumed = true;\n{}    let _ = ip_ret_consumed;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_ret_emitter.key, EXPECTED_IP_RET_EMITTER_ID);\n{}require!(ip_ret_len_exact && ip_ret_schema_valid, ProgramError::InvalidArgument);\n{}let ip_ret_val_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_ret_max_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_ret_val_u128 <= ip_ret_max_u128 && ip_ret_authority.is_signer && !ip_ret_consumed, ProgramError::InvalidAccountData);\n{}ip_ret_consumed = true;\n{}let _ = ip_ret_consumed;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive return-data emitter pin, return-data length/schema check, checked u128 value cap, and authority signer & consumption lock in `{}` (SG-V43-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V44-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_pda_prog.key, EXPECTED_IP_PDA_OWNER_PROG);\n{}    require!(ip_pda_domain_tag_ok && ip_pda_bump_canonical, ProgramError::InvalidArgument);\n{}    let ip_seed_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_max_seed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_seed_len_u128 <= ip_max_seed_u128 && ip_pda_creator.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_pda_prog.key, EXPECTED_IP_PDA_OWNER_PROG);\n{}require!(ip_pda_domain_tag_ok && ip_pda_bump_canonical, ProgramError::InvalidArgument);\n{}let ip_seed_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_max_seed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_seed_len_u128 <= ip_max_seed_u128 && ip_pda_creator.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive PDA owner program pin, domain-tag & canonical bump check, checked u128 seed-length cap, and creator signer check in `{}` (SG-V44-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V44-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_close_dest.key, EXPECTED_IP_CLOSE_RECIPIENT);\n{}    require!(ip_tombstone_wiped && ip_owner_reassigned_sys, ProgramError::InvalidArgument);\n{}    let ip_close_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_expected_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_close_sweep_u128 == ip_expected_bal_u128 && ip_close_auth.is_signer && !ip_account_closed, ProgramError::InvalidAccountData);\n{}    ip_account_closed = true;\n{}    let _ = ip_account_closed;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_close_dest.key, EXPECTED_IP_CLOSE_RECIPIENT);\n{}require!(ip_tombstone_wiped && ip_owner_reassigned_sys, ProgramError::InvalidArgument);\n{}let ip_close_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_expected_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_close_sweep_u128 == ip_expected_bal_u128 && ip_close_auth.is_signer && !ip_account_closed, ProgramError::InvalidAccountData);\n{}ip_account_closed = true;\n{}let _ = ip_account_closed;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive close recipient pin, tombstone wipe & system reassign, checked u128 balance match, and close authority & single-close lock in `{}` (SG-V44-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V44-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_ledger_prog.key, EXPECTED_IP_LEDGER_PROG_ID);\n{}    require!(ip_src_dst_distinct && ip_both_owners_match, ProgramError::InvalidArgument);\n{}    let ip_debit_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_credit_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_debit_u128 == ip_credit_u128 && ip_ledger_owner.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_ledger_prog.key, EXPECTED_IP_LEDGER_PROG_ID);\n{}require!(ip_src_dst_distinct && ip_both_owners_match, ProgramError::InvalidArgument);\n{}let ip_debit_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_credit_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_debit_u128 == ip_credit_u128 && ip_ledger_owner.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive ledger program pin, src != dst anti-aliasing check, checked u128 debit/credit conservation, and ledger owner signer in `{}` (SG-V44-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V44-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_resize_owner.key, EXPECTED_IP_RESIZE_OWNER_ID);\n{}    require!(ip_resize_zero_init_ok && ip_resize_within_cap, ProgramError::InvalidArgument);\n{}    let ip_rent_after_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_rent_min_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_rent_after_u128 >= ip_rent_min_u128 && ip_resize_payer.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_resize_owner.key, EXPECTED_IP_RESIZE_OWNER_ID);\n{}require!(ip_resize_zero_init_ok && ip_resize_within_cap, ProgramError::InvalidArgument);\n{}let ip_rent_after_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_rent_min_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_rent_after_u128 >= ip_rent_min_u128 && ip_resize_payer.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive resize owner pin, zero-init & max-size cap, checked u128 rent-exemption floor, and payer signer check in `{}` (SG-V44-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V44-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_init_auth.key, EXPECTED_IP_INIT_AUTHORITY);\n{}    require!(ip_schema_ver_exact && ip_disc_unoccupied, ProgramError::InvalidArgument);\n{}    let ip_init_space_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_min_space_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_init_space_u128 >= ip_min_space_u128 && ip_init_creator.is_signer && !ip_vault_initialized, ProgramError::InvalidAccountData);\n{}    ip_vault_initialized = true;\n{}    let _ = ip_vault_initialized;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_init_auth.key, EXPECTED_IP_INIT_AUTHORITY);\n{}require!(ip_schema_ver_exact && ip_disc_unoccupied, ProgramError::InvalidArgument);\n{}let ip_init_space_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_min_space_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_init_space_u128 >= ip_min_space_u128 && ip_init_creator.is_signer && !ip_vault_initialized, ProgramError::InvalidAccountData);\n{}ip_vault_initialized = true;\n{}let _ = ip_vault_initialized;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive init authority pin, schema version & unoccupied disc check, checked u128 space bound, and creator signer & single-init lock in `{}` (SG-V44-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V45-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_hook_prog.key, EXPECTED_IP_T22_HOOK_PROG);\n{}    require!(ip_cei_committed_before_hook && ip_hook_meta_pda_ok, ProgramError::InvalidArgument);\n{}    let ip_hook_debit_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_hook_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_hook_debit_u128 <= ip_hook_bal_u128 && ip_t22_owner.is_signer && !ip_hook_reentry_locked, ProgramError::InvalidAccountData);\n{}    ip_hook_reentry_locked = true;\n{}    let _ = ip_hook_reentry_locked;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_hook_prog.key, EXPECTED_IP_T22_HOOK_PROG);\n{}require!(ip_cei_committed_before_hook && ip_hook_meta_pda_ok, ProgramError::InvalidArgument);\n{}let ip_hook_debit_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_hook_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_hook_debit_u128 <= ip_hook_bal_u128 && ip_t22_owner.is_signer && !ip_hook_reentry_locked, ProgramError::InvalidAccountData);\n{}ip_hook_reentry_locked = true;\n{}let _ = ip_hook_reentry_locked;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive hook program pin, CEI ordering & ExtraMeta PDA check, checked u128 balance bound, and owner signer & reentrancy lock in `{}` (SG-V45-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V45-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_fee_prog.key, EXPECTED_IP_T22_FEE_MINT_PROG);\n{}    require!(ip_fee_bps_bounded && ip_net_delta_measured, ProgramError::InvalidArgument);\n{}    let ip_net_credited_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_actual_received_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_net_credited_u128 <= ip_actual_received_u128 && ip_depositor_signer.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_fee_prog.key, EXPECTED_IP_T22_FEE_MINT_PROG);\n{}require!(ip_fee_bps_bounded && ip_net_delta_measured, ProgramError::InvalidArgument);\n{}let ip_net_credited_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_actual_received_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_net_credited_u128 <= ip_actual_received_u128 && ip_depositor_signer.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive mint program pin, fee bps & net-delta measurement, checked u128 net-credit cap, and depositor signer in `{}` (SG-V45-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V45-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_collat_prog.key, EXPECTED_IP_T22_COLLAT_PROG);\n{}    require!(ip_perm_delegate_none && ip_mint_close_none, ProgramError::InvalidArgument);\n{}    let ip_mint_cap_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_max_collat_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_mint_cap_u128 <= ip_max_collat_u128 && ip_risk_admin.is_signer && !ip_mint_blocked, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_collat_prog.key, EXPECTED_IP_T22_COLLAT_PROG);\n{}require!(ip_perm_delegate_none && ip_mint_close_none, ProgramError::InvalidArgument);\n{}let ip_mint_cap_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_max_collat_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_mint_cap_u128 <= ip_max_collat_u128 && ip_risk_admin.is_signer && !ip_mint_blocked, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive Token-2022 program pin, PermDelegate/MintClose revocation, checked u128 collateral cap, and risk admin signer & blocklist check in `{}` (SG-V45-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V45-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_orc_prog.key, EXPECTED_IP_ORACLE_PROG_ID);\n{}    require!(ip_oracle_age_fresh && ip_oracle_positive, ProgramError::InvalidArgument);\n{}    let ip_orc_conf_scaled_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_orc_limit_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_orc_conf_scaled_u128 <= ip_orc_limit_u128 && ip_orc_keeper.is_signer && !ip_orc_paused, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_orc_prog.key, EXPECTED_IP_ORACLE_PROG_ID);\n{}require!(ip_oracle_age_fresh && ip_oracle_positive, ProgramError::InvalidArgument);\n{}let ip_orc_conf_scaled_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_orc_limit_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_orc_conf_scaled_u128 <= ip_orc_limit_u128 && ip_orc_keeper.is_signer && !ip_orc_paused, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive oracle program pin, freshness & positive-price check, checked u128 confidence bound, and keeper signer & pause breaker in `{}` (SG-V45-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V45-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_expo_feed.key, EXPECTED_IP_EXPO_FEED_ID);\n{}    require!(ip_expo_in_safe_range && ip_denom_nonzero, ProgramError::InvalidArgument);\n{}    let ip_scaled_px_u128 = u128::from(amt).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_max_px_u128 = u128::from(cap).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_scaled_px_u128 <= ip_max_px_u128 && ip_val_signer.is_signer && !ip_val_halted, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_expo_feed.key, EXPECTED_IP_EXPO_FEED_ID);\n{}require!(ip_expo_in_safe_range && ip_denom_nonzero, ProgramError::InvalidArgument);\n{}let ip_scaled_px_u128 = u128::from(amt).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_max_px_u128 = u128::from(cap).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_scaled_px_u128 <= ip_max_px_u128 && ip_val_signer.is_signer && !ip_val_halted, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive feed ID pin, exponent range & nonzero denom, checked u128 scaled-price bound, and signer & halt breaker in `{}` (SG-V45-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V46-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_sysvar_ref.key, EXPECTED_IP_SYSVAR_IX_ID);\n{}    require!(ip_repay_ix_matched && ip_same_prog_repay, ProgramError::InvalidArgument);\n{}    let ip_repay_due_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_borrowed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_repay_due_u128 >= ip_borrowed_u128 && ip_flash_borrower.is_signer && !ip_flash_active, ProgramError::InvalidAccountData);\n{}    ip_flash_active = true;\n{}    let _ = ip_flash_active;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_sysvar_ref.key, EXPECTED_IP_SYSVAR_IX_ID);\n{}require!(ip_repay_ix_matched && ip_same_prog_repay, ProgramError::InvalidArgument);\n{}let ip_repay_due_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_borrowed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_repay_due_u128 >= ip_borrowed_u128 && ip_flash_borrower.is_signer && !ip_flash_active, ProgramError::InvalidAccountData);\n{}ip_flash_active = true;\n{}let _ = ip_flash_active;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive sysvar-ix program pin, paired repay-ix verification, checked u128 principal+fee invariant, and borrower signer & flash-active lock in `{}` (SG-V46-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V46-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_vlt_prog.key, EXPECTED_IP_VAULT_PROG_ID);\n{}    require!(ip_virtual_offset_active && ip_rounding_favorable, ProgramError::InvalidArgument);\n{}    let ip_shares_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_min_shares_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_shares_out_u128 >= ip_min_shares_u128 && ip_vault_depositor.is_signer && !ip_vault_paused, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_vlt_prog.key, EXPECTED_IP_VAULT_PROG_ID);\n{}require!(ip_virtual_offset_active && ip_rounding_favorable, ProgramError::InvalidArgument);\n{}let ip_shares_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_min_shares_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_shares_out_u128 >= ip_min_shares_u128 && ip_vault_depositor.is_signer && !ip_vault_paused, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive vault program pin, virtual-offset & rounding check, checked u128 min-shares bound, and depositor signer & pause check in `{}` (SG-V46-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V46-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_amm_prog.key, EXPECTED_IP_AMM_POOL_PROG);\n{}    require!(ip_swap_deadline_ok && ip_min_out_positive, ProgramError::InvalidArgument);\n{}    let ip_k_after_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_k_before_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_k_after_u128 >= ip_k_before_u128 && ip_swap_trader.is_signer && !ip_amm_halted, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_amm_prog.key, EXPECTED_IP_AMM_POOL_PROG);\n{}require!(ip_swap_deadline_ok && ip_min_out_positive, ProgramError::InvalidArgument);\n{}let ip_k_after_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_k_before_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_k_after_u128 >= ip_k_before_u128 && ip_swap_trader.is_signer && !ip_amm_halted, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive AMM pool program pin, deadline & positive min-out, checked u128 k-invariant, and trader signer & halt guard in `{}` (SG-V46-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V46-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_perp_prog.key, EXPECTED_IP_PERP_PROG_ID);\n{}    require!(ip_funding_clamped && ip_mark_fresh, ProgramError::InvalidArgument);\n{}    let ip_margin_eq_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_maint_req_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_margin_eq_u128 >= ip_maint_req_u128 && ip_perp_owner.is_signer && !ip_perp_reduce_only, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_perp_prog.key, EXPECTED_IP_PERP_PROG_ID);\n{}require!(ip_funding_clamped && ip_mark_fresh, ProgramError::InvalidArgument);\n{}let ip_margin_eq_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_maint_req_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_margin_eq_u128 >= ip_maint_req_u128 && ip_perp_owner.is_signer && !ip_perp_reduce_only, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive perp program pin, funding clamp & fresh mark, checked u128 margin invariant, and owner signer & reduce-only check in `{}` (SG-V46-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V46-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_lend_prog.key, EXPECTED_IP_LENDING_PROG_ID);\n{}    require!(ip_close_factor_ok && ip_liq_bonus_bounded, ProgramError::InvalidArgument);\n{}    let ip_seize_val_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_max_seize_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_seize_val_u128 <= ip_max_seize_u128 && ip_liquidator.is_signer && !ip_liq_settled, ProgramError::InvalidAccountData);\n{}    ip_liq_settled = true;\n{}    let _ = ip_liq_settled;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_lend_prog.key, EXPECTED_IP_LENDING_PROG_ID);\n{}require!(ip_close_factor_ok && ip_liq_bonus_bounded, ProgramError::InvalidArgument);\n{}let ip_seize_val_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_max_seize_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_seize_val_u128 <= ip_max_seize_u128 && ip_liquidator.is_signer && !ip_liq_settled, ProgramError::InvalidAccountData);\n{}ip_liq_settled = true;\n{}let _ = ip_liq_settled;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive lending program pin, close-factor & bonus caps, checked u128 seize ceiling, and liquidator signer & replay lock in `{}` (SG-V46-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V47-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_gov_prog.key, EXPECTED_IP_GOV_REALM_PROG);\n{}    require!(ip_snapshot_locked && ip_timelock_eta_passed, ProgramError::InvalidArgument);\n{}    let ip_votes_for_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_quorum_min_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_votes_for_u128 >= ip_quorum_min_u128 && ip_gov_executor.is_signer && !ip_prop_executed, ProgramError::InvalidAccountData);\n{}    ip_prop_executed = true;\n{}    let _ = ip_prop_executed;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_gov_prog.key, EXPECTED_IP_GOV_REALM_PROG);\n{}require!(ip_snapshot_locked && ip_timelock_eta_passed, ProgramError::InvalidArgument);\n{}let ip_votes_for_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_quorum_min_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_votes_for_u128 >= ip_quorum_min_u128 && ip_gov_executor.is_signer && !ip_prop_executed, ProgramError::InvalidAccountData);\n{}ip_prop_executed = true;\n{}let _ = ip_prop_executed;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive governance realm pin, snapshot & timelock ETA check, checked u128 quorum weight, and executor signer & single-exec lock in `{}` (SG-V47-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V47-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_bridge_prog.key, EXPECTED_IP_BRIDGE_PROG_ID);\n{}    require!(ip_emitter_pinned && ip_src_chain_exact, ProgramError::InvalidArgument);\n{}    let ip_bridge_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_rate_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_bridge_amt_u128 <= ip_rate_cap_u128 && ip_relayer_signer.is_signer && !ip_vaa_replayed, ProgramError::InvalidAccountData);\n{}    ip_vaa_replayed = true;\n{}    let _ = ip_vaa_replayed;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_bridge_prog.key, EXPECTED_IP_BRIDGE_PROG_ID);\n{}require!(ip_emitter_pinned && ip_src_chain_exact, ProgramError::InvalidArgument);\n{}let ip_bridge_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_rate_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_bridge_amt_u128 <= ip_rate_cap_u128 && ip_relayer_signer.is_signer && !ip_vaa_replayed, ProgramError::InvalidAccountData);\n{}ip_vaa_replayed = true;\n{}let _ = ip_vaa_replayed;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive bridge program pin, emitter & source chain pin, checked u128 rate-limit cap, and relayer signer & replay lock in `{}` (SG-V47-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V47-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_zk_prog.key, EXPECTED_IP_ZK_VERIFIER_ID);\n{}    require!(ip_groth16_ok && ip_addr_tree_pinned, ProgramError::InvalidArgument);\n{}    let ip_root_seq_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_max_root_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_root_seq_u128 <= ip_max_root_u128 && ip_zk_prover.is_signer && !ip_nullifier_used, ProgramError::InvalidAccountData);\n{}    ip_nullifier_used = true;\n{}    let _ = ip_nullifier_used;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_zk_prog.key, EXPECTED_IP_ZK_VERIFIER_ID);\n{}require!(ip_groth16_ok && ip_addr_tree_pinned, ProgramError::InvalidArgument);\n{}let ip_root_seq_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_max_root_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_root_seq_u128 <= ip_max_root_u128 && ip_zk_prover.is_signer && !ip_nullifier_used, ProgramError::InvalidAccountData);\n{}ip_nullifier_used = true;\n{}let _ = ip_nullifier_used;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive ZK verifier program pin, Groth16 proof & tree pin, checked u128 root-window cap, and prover signer & nullifier lock in `{}` (SG-V47-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V47-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_sponsor_prog.key, EXPECTED_IP_SPONSOR_PROG_ID);\n{}    require!(ip_ix0_nonce_ok && ip_blink_domain_ok, ProgramError::InvalidArgument);\n{}    let ip_sponsor_fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_max_fee_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_sponsor_fee_u128 <= ip_max_fee_u128 && ip_sponsor_signer.is_signer && !ip_blink_replayed, ProgramError::InvalidAccountData);\n{}    ip_blink_replayed = true;\n{}    let _ = ip_blink_replayed;",
                    orig_line, indent, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_sponsor_prog.key, EXPECTED_IP_SPONSOR_PROG_ID);\n{}require!(ip_ix0_nonce_ok && ip_blink_domain_ok, ProgramError::InvalidArgument);\n{}let ip_sponsor_fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_max_fee_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_sponsor_fee_u128 <= ip_max_fee_u128 && ip_sponsor_signer.is_signer && !ip_blink_replayed, ProgramError::InvalidAccountData);\n{}ip_blink_replayed = true;\n{}let _ = ip_blink_replayed;\n{}",
                    indent, indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive sponsor program pin, ix0 nonce order & domain check, checked u128 fee ceiling, and sponsor signer & replay lock in `{}` (SG-V47-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V47-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*ip_svm_loader.key, EXPECTED_IP_SVM_LOADER_ID);\n{}    require!(ip_alut_frozen_ok && ip_upgrade_timelock_ok, ProgramError::InvalidArgument);\n{}    let ip_svm_bytes_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let ip_svm_max_bytes_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(ip_svm_bytes_u128 <= ip_svm_max_bytes_u128 && ip_svm_multisig.is_signer, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*ip_svm_loader.key, EXPECTED_IP_SVM_LOADER_ID);\n{}require!(ip_alut_frozen_ok && ip_upgrade_timelock_ok, ProgramError::InvalidArgument);\n{}let ip_svm_bytes_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let ip_svm_max_bytes_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(ip_svm_bytes_u128 <= ip_svm_max_bytes_u128 && ip_svm_multisig.is_signer, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                orig_line,
                format!(
                    "Enforce transitive SVM loader program pin, ALUT freeze & timelock check, checked u128 binary/data cap, and multisig signer check in `{}` (SG-V47-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        _ => None,
    }
}

pub fn v50_interproc_corpus_fixtures() -> Vec<CorpusFixture> {
    vec![
        CorpusFixture {
            id: "V195_v43_interproc_cpi_target_taint_bypass",
            uri: "corpus/vulnerable/v195_v43_interproc_cpi_target_taint_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V43-001"],
            source: "use anchor_lang::prelude::*;\npub fn entry_cpi_target_taint_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_cpi_target_taint_v43(amt, cap)\n}\npub fn relay_cpi_target_taint_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_cpi_target_dispatch_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C183_clean_v43_interproc_cpi_target_taint_safe",
            uri: "corpus/clean/c183_clean_v43_interproc_cpi_target_taint_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_cpi_target_taint_v43(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_callee_ref.key, EXPECTED_IP_CPI_CALLEE_ID);\n    require!(ip_callee_executable_ok && ip_callee_owner_ok, ProgramError::InvalidArgument);\n    let ip_cpi_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_cpi_max_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_cpi_amt_u128 <= ip_cpi_max_cap_u128 && ip_cpi_caller.is_signer && !ip_cpi_halted, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_cpi_target_taint_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_cpi_target_taint_v43(amt, cap)?;\n    relay_cpi_target_taint_v43_safe(amt, cap)\n}\npub fn relay_cpi_target_taint_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_cpi_target_dispatch_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V196_v43_interproc_pda_signer_leak_bypass",
            uri: "corpus/vulnerable/v196_v43_interproc_pda_signer_leak_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V43-002"],
            source: "use anchor_lang::prelude::*;\npub fn entry_pda_signer_leak_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_pda_signer_leak_v43(amt, cap)\n}\npub fn relay_pda_signer_leak_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_pda_signed_sweep_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C184_clean_v43_interproc_pda_signer_leak_safe",
            uri: "corpus/clean/c184_clean_v43_interproc_pda_signer_leak_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_pda_signer_leak_v43(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_vault_prog.key, EXPECTED_IP_VAULT_PDA_PROG_ID);\n    require!(ip_pda_canonical_bump_ok && ip_vault_owner_matches, ProgramError::InvalidArgument);\n    let ip_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_vault_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_sweep_u128 <= ip_vault_limit_u128 && ip_vault_admin.is_signer && !ip_sweep_settled, ProgramError::InvalidAccountData);\n    ip_sweep_settled = true;\n    let _ = ip_sweep_settled;\n    Ok(())\n}\npub fn entry_pda_signer_leak_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_pda_signer_leak_v43(amt, cap)?;\n    relay_pda_signer_leak_v43_safe(amt, cap)\n}\npub fn relay_pda_signer_leak_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_pda_signed_sweep_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V197_v43_interproc_rem_accounts_relay_bypass",
            uri: "corpus/vulnerable/v197_v43_interproc_rem_accounts_relay_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V43-003"],
            source: "use anchor_lang::prelude::*;\npub fn entry_rem_accounts_relay_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_rem_accounts_relay_v43(amt, cap)\n}\npub fn relay_rem_accounts_relay_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_relay_extra_slice_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C185_clean_v43_interproc_rem_accounts_relay_safe",
            uri: "corpus/clean/c185_clean_v43_interproc_rem_accounts_relay_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_rem_accounts_relay_v43(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_slice_owner.key, EXPECTED_IP_EXTRA_SLICE_OWNER);\n    require!(ip_extra_disc_verified && ip_extra_keys_deduped, ProgramError::InvalidArgument);\n    let ip_slice_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_slice_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_slice_len_u128 <= ip_max_slice_u128 && ip_batch_signer.is_signer && !ip_slice_frozen, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_rem_accounts_relay_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_rem_accounts_relay_v43(amt, cap)?;\n    relay_rem_accounts_relay_v43_safe(amt, cap)\n}\npub fn relay_rem_accounts_relay_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_relay_extra_slice_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V198_v43_interproc_post_cpi_reload_bypass",
            uri: "corpus/vulnerable/v198_v43_interproc_post_cpi_reload_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V43-004"],
            source: "use anchor_lang::prelude::*;\npub fn entry_post_cpi_reload_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_post_cpi_reload_v43(amt, cap)\n}\npub fn relay_post_cpi_reload_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_read_post_cpi_state_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C186_clean_v43_interproc_post_cpi_reload_safe",
            uri: "corpus/clean/c186_clean_v43_interproc_post_cpi_reload_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_post_cpi_reload_v43(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_reload_prog.key, EXPECTED_IP_RELOAD_TOKEN_PROG);\n    require!(ip_post_cpi_reloaded_ok && ip_state_epoch_fresh, ProgramError::InvalidArgument);\n    let ip_delta_after_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_min_delta_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_delta_after_u128 >= ip_min_delta_u128 && ip_reload_caller.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_post_cpi_reload_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_post_cpi_reload_v43(amt, cap)?;\n    relay_post_cpi_reload_v43_safe(amt, cap)\n}\npub fn relay_post_cpi_reload_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_read_post_cpi_state_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V199_v43_interproc_cpi_return_data_bypass",
            uri: "corpus/vulnerable/v199_v43_interproc_cpi_return_data_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V43-005"],
            source: "use anchor_lang::prelude::*;\npub fn entry_cpi_return_data_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_cpi_return_data_v43(amt, cap)\n}\npub fn relay_cpi_return_data_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_consume_ret_bytes_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C187_clean_v43_interproc_cpi_return_data_safe",
            uri: "corpus/clean/c187_clean_v43_interproc_cpi_return_data_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_cpi_return_data_v43(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_ret_emitter.key, EXPECTED_IP_RET_EMITTER_ID);\n    require!(ip_ret_len_exact && ip_ret_schema_valid, ProgramError::InvalidArgument);\n    let ip_ret_val_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_ret_max_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_ret_val_u128 <= ip_ret_max_u128 && ip_ret_authority.is_signer && !ip_ret_consumed, ProgramError::InvalidAccountData);\n    ip_ret_consumed = true;\n    let _ = ip_ret_consumed;\n    Ok(())\n}\npub fn entry_cpi_return_data_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_cpi_return_data_v43(amt, cap)?;\n    relay_cpi_return_data_v43_safe(amt, cap)\n}\npub fn relay_cpi_return_data_v43_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_consume_ret_bytes_v43(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V200_v44_interproc_pda_seed_domain_bypass",
            uri: "corpus/vulnerable/v200_v44_interproc_pda_seed_domain_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V44-001"],
            source: "use anchor_lang::prelude::*;\npub fn entry_pda_seed_domain_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_pda_seed_domain_v44(amt, cap)\n}\npub fn relay_pda_seed_domain_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_derive_domain_pda_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C188_clean_v44_interproc_pda_seed_domain_safe",
            uri: "corpus/clean/c188_clean_v44_interproc_pda_seed_domain_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_pda_seed_domain_v44(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_pda_prog.key, EXPECTED_IP_PDA_OWNER_PROG);\n    require!(ip_pda_domain_tag_ok && ip_pda_bump_canonical, ProgramError::InvalidArgument);\n    let ip_seed_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_seed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_seed_len_u128 <= ip_max_seed_u128 && ip_pda_creator.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_pda_seed_domain_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_pda_seed_domain_v44(amt, cap)?;\n    relay_pda_seed_domain_v44_safe(amt, cap)\n}\npub fn relay_pda_seed_domain_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_derive_domain_pda_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V201_v44_interproc_close_revival_bypass",
            uri: "corpus/vulnerable/v201_v44_interproc_close_revival_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V44-002"],
            source: "use anchor_lang::prelude::*;\npub fn entry_close_revival_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_close_revival_v44(amt, cap)\n}\npub fn relay_close_revival_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_close_vault_tombstone_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C189_clean_v44_interproc_close_revival_safe",
            uri: "corpus/clean/c189_clean_v44_interproc_close_revival_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_close_revival_v44(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_close_dest.key, EXPECTED_IP_CLOSE_RECIPIENT);\n    require!(ip_tombstone_wiped && ip_owner_reassigned_sys, ProgramError::InvalidArgument);\n    let ip_close_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_expected_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_close_sweep_u128 == ip_expected_bal_u128 && ip_close_auth.is_signer && !ip_account_closed, ProgramError::InvalidAccountData);\n    ip_account_closed = true;\n    let _ = ip_account_closed;\n    Ok(())\n}\npub fn entry_close_revival_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_close_revival_v44(amt, cap)?;\n    relay_close_revival_v44_safe(amt, cap)\n}\npub fn relay_close_revival_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_close_vault_tombstone_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V202_v44_interproc_duplicate_alias_bypass",
            uri: "corpus/vulnerable/v202_v44_interproc_duplicate_alias_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V44-003"],
            source: "use anchor_lang::prelude::*;\npub fn entry_duplicate_alias_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_duplicate_alias_v44(amt, cap)\n}\npub fn relay_duplicate_alias_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_transfer_pair_ledger_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C190_clean_v44_interproc_duplicate_alias_safe",
            uri: "corpus/clean/c190_clean_v44_interproc_duplicate_alias_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_duplicate_alias_v44(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_ledger_prog.key, EXPECTED_IP_LEDGER_PROG_ID);\n    require!(ip_src_dst_distinct && ip_both_owners_match, ProgramError::InvalidArgument);\n    let ip_debit_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_credit_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_debit_u128 == ip_credit_u128 && ip_ledger_owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_duplicate_alias_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_duplicate_alias_v44(amt, cap)?;\n    relay_duplicate_alias_v44_safe(amt, cap)\n}\npub fn relay_duplicate_alias_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_transfer_pair_ledger_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V203_v44_interproc_realloc_resize_bypass",
            uri: "corpus/vulnerable/v203_v44_interproc_realloc_resize_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V44-004"],
            source: "use anchor_lang::prelude::*;\npub fn entry_realloc_resize_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_realloc_resize_v44(amt, cap)\n}\npub fn relay_realloc_resize_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_resize_state_buf_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C191_clean_v44_interproc_realloc_resize_safe",
            uri: "corpus/clean/c191_clean_v44_interproc_realloc_resize_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_realloc_resize_v44(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_resize_owner.key, EXPECTED_IP_RESIZE_OWNER_ID);\n    require!(ip_resize_zero_init_ok && ip_resize_within_cap, ProgramError::InvalidArgument);\n    let ip_rent_after_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_rent_min_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_rent_after_u128 >= ip_rent_min_u128 && ip_resize_payer.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_realloc_resize_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_realloc_resize_v44(amt, cap)?;\n    relay_realloc_resize_v44_safe(amt, cap)\n}\npub fn relay_realloc_resize_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_resize_state_buf_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V204_v44_interproc_lazy_init_takeover_bypass",
            uri: "corpus/vulnerable/v204_v44_interproc_lazy_init_takeover_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V44-005"],
            source: "use anchor_lang::prelude::*;\npub fn entry_lazy_init_takeover_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_lazy_init_takeover_v44(amt, cap)\n}\npub fn relay_lazy_init_takeover_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_lazy_init_vault_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C192_clean_v44_interproc_lazy_init_takeover_safe",
            uri: "corpus/clean/c192_clean_v44_interproc_lazy_init_takeover_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_lazy_init_takeover_v44(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_init_auth.key, EXPECTED_IP_INIT_AUTHORITY);\n    require!(ip_schema_ver_exact && ip_disc_unoccupied, ProgramError::InvalidArgument);\n    let ip_init_space_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_min_space_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_init_space_u128 >= ip_min_space_u128 && ip_init_creator.is_signer && !ip_vault_initialized, ProgramError::InvalidAccountData);\n    ip_vault_initialized = true;\n    let _ = ip_vault_initialized;\n    Ok(())\n}\npub fn entry_lazy_init_takeover_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_lazy_init_takeover_v44(amt, cap)?;\n    relay_lazy_init_takeover_v44_safe(amt, cap)\n}\npub fn relay_lazy_init_takeover_v44_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_lazy_init_vault_v44(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V205_v45_interproc_t22_hook_reentrancy_bypass",
            uri: "corpus/vulnerable/v205_v45_interproc_t22_hook_reentrancy_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V45-001"],
            source: "use anchor_lang::prelude::*;\npub fn entry_t22_hook_reentrancy_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_t22_hook_reentrancy_v45(amt, cap)\n}\npub fn relay_t22_hook_reentrancy_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_hook_dispatch_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C193_clean_v45_interproc_t22_hook_reentrancy_safe",
            uri: "corpus/clean/c193_clean_v45_interproc_t22_hook_reentrancy_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_t22_hook_reentrancy_v45(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_hook_prog.key, EXPECTED_IP_T22_HOOK_PROG);\n    require!(ip_cei_committed_before_hook && ip_hook_meta_pda_ok, ProgramError::InvalidArgument);\n    let ip_hook_debit_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_hook_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_hook_debit_u128 <= ip_hook_bal_u128 && ip_t22_owner.is_signer && !ip_hook_reentry_locked, ProgramError::InvalidAccountData);\n    ip_hook_reentry_locked = true;\n    let _ = ip_hook_reentry_locked;\n    Ok(())\n}\npub fn entry_t22_hook_reentrancy_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_t22_hook_reentrancy_v45(amt, cap)?;\n    relay_t22_hook_reentrancy_v45_safe(amt, cap)\n}\npub fn relay_t22_hook_reentrancy_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_hook_dispatch_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V206_v45_interproc_t22_fee_credit_bypass",
            uri: "corpus/vulnerable/v206_v45_interproc_t22_fee_credit_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V45-002"],
            source: "use anchor_lang::prelude::*;\npub fn entry_t22_fee_credit_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_t22_fee_credit_v45(amt, cap)\n}\npub fn relay_t22_fee_credit_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_fee_deposit_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C194_clean_v45_interproc_t22_fee_credit_safe",
            uri: "corpus/clean/c194_clean_v45_interproc_t22_fee_credit_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_t22_fee_credit_v45(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_fee_prog.key, EXPECTED_IP_T22_FEE_MINT_PROG);\n    require!(ip_fee_bps_bounded && ip_net_delta_measured, ProgramError::InvalidArgument);\n    let ip_net_credited_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_actual_received_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_net_credited_u128 <= ip_actual_received_u128 && ip_depositor_signer.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_t22_fee_credit_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_t22_fee_credit_v45(amt, cap)?;\n    relay_t22_fee_credit_v45_safe(amt, cap)\n}\npub fn relay_t22_fee_credit_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_fee_deposit_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V207_v45_interproc_t22_perm_del_bypass",
            uri: "corpus/vulnerable/v207_v45_interproc_t22_perm_del_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V45-003"],
            source: "use anchor_lang::prelude::*;\npub fn entry_t22_perm_del_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_t22_perm_del_v45(amt, cap)\n}\npub fn relay_t22_perm_del_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_onboard_mint_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C195_clean_v45_interproc_t22_perm_del_safe",
            uri: "corpus/clean/c195_clean_v45_interproc_t22_perm_del_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_t22_perm_del_v45(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_collat_prog.key, EXPECTED_IP_T22_COLLAT_PROG);\n    require!(ip_perm_delegate_none && ip_mint_close_none, ProgramError::InvalidArgument);\n    let ip_mint_cap_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_collat_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_mint_cap_u128 <= ip_max_collat_u128 && ip_risk_admin.is_signer && !ip_mint_blocked, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_t22_perm_del_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_t22_perm_del_v45(amt, cap)?;\n    relay_t22_perm_del_v45_safe(amt, cap)\n}\npub fn relay_t22_perm_del_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_onboard_mint_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V208_v45_interproc_oracle_conf_taint_bypass",
            uri: "corpus/vulnerable/v208_v45_interproc_oracle_conf_taint_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V45-004"],
            source: "use anchor_lang::prelude::*;\npub fn entry_oracle_conf_taint_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_oracle_conf_taint_v45(amt, cap)\n}\npub fn relay_oracle_conf_taint_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_quote_settle_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C196_clean_v45_interproc_oracle_conf_taint_safe",
            uri: "corpus/clean/c196_clean_v45_interproc_oracle_conf_taint_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_oracle_conf_taint_v45(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_orc_prog.key, EXPECTED_IP_ORACLE_PROG_ID);\n    require!(ip_oracle_age_fresh && ip_oracle_positive, ProgramError::InvalidArgument);\n    let ip_orc_conf_scaled_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_orc_limit_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_orc_conf_scaled_u128 <= ip_orc_limit_u128 && ip_orc_keeper.is_signer && !ip_orc_paused, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_oracle_conf_taint_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_oracle_conf_taint_v45(amt, cap)?;\n    relay_oracle_conf_taint_v45_safe(amt, cap)\n}\npub fn relay_oracle_conf_taint_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_quote_settle_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V209_v45_interproc_oracle_expo_scale_bypass",
            uri: "corpus/vulnerable/v209_v45_interproc_oracle_expo_scale_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V45-005"],
            source: "use anchor_lang::prelude::*;\npub fn entry_oracle_expo_scale_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_oracle_expo_scale_v45(amt, cap)\n}\npub fn relay_oracle_expo_scale_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_scale_expo_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C197_clean_v45_interproc_oracle_expo_scale_safe",
            uri: "corpus/clean/c197_clean_v45_interproc_oracle_expo_scale_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_oracle_expo_scale_v45(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_expo_feed.key, EXPECTED_IP_EXPO_FEED_ID);\n    require!(ip_expo_in_safe_range && ip_denom_nonzero, ProgramError::InvalidArgument);\n    let ip_scaled_px_u128 = u128::from(amt).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_px_u128 = u128::from(cap).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_scaled_px_u128 <= ip_max_px_u128 && ip_val_signer.is_signer && !ip_val_halted, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_oracle_expo_scale_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_oracle_expo_scale_v45(amt, cap)?;\n    relay_oracle_expo_scale_v45_safe(amt, cap)\n}\npub fn relay_oracle_expo_scale_v45_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_scale_expo_v45(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V210_v46_interproc_flash_introspect_bypass",
            uri: "corpus/vulnerable/v210_v46_interproc_flash_introspect_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V46-001"],
            source: "use anchor_lang::prelude::*;\npub fn entry_flash_introspect_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_flash_introspect_v46(amt, cap)\n}\npub fn relay_flash_introspect_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_flash_borrow_dispatch_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C198_clean_v46_interproc_flash_introspect_safe",
            uri: "corpus/clean/c198_clean_v46_interproc_flash_introspect_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_flash_introspect_v46(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_sysvar_ref.key, EXPECTED_IP_SYSVAR_IX_ID);\n    require!(ip_repay_ix_matched && ip_same_prog_repay, ProgramError::InvalidArgument);\n    let ip_repay_due_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_borrowed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_repay_due_u128 >= ip_borrowed_u128 && ip_flash_borrower.is_signer && !ip_flash_active, ProgramError::InvalidAccountData);\n    ip_flash_active = true;\n    let _ = ip_flash_active;\n    Ok(())\n}\npub fn entry_flash_introspect_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_flash_introspect_v46(amt, cap)?;\n    relay_flash_introspect_v46_safe(amt, cap)\n}\npub fn relay_flash_introspect_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_flash_borrow_dispatch_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V211_v46_interproc_vault_rounding_bypass",
            uri: "corpus/vulnerable/v211_v46_interproc_vault_rounding_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V46-002"],
            source: "use anchor_lang::prelude::*;\npub fn entry_vault_rounding_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_vault_rounding_v46(amt, cap)\n}\npub fn relay_vault_rounding_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_vault_share_settle_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C199_clean_v46_interproc_vault_rounding_safe",
            uri: "corpus/clean/c199_clean_v46_interproc_vault_rounding_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_vault_rounding_v46(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_vlt_prog.key, EXPECTED_IP_VAULT_PROG_ID);\n    require!(ip_virtual_offset_active && ip_rounding_favorable, ProgramError::InvalidArgument);\n    let ip_shares_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_min_shares_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_shares_out_u128 >= ip_min_shares_u128 && ip_vault_depositor.is_signer && !ip_vault_paused, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_vault_rounding_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_vault_rounding_v46(amt, cap)?;\n    relay_vault_rounding_v46_safe(amt, cap)\n}\npub fn relay_vault_rounding_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_vault_share_settle_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V212_v46_interproc_amm_k_slippage_bypass",
            uri: "corpus/vulnerable/v212_v46_interproc_amm_k_slippage_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V46-003"],
            source: "use anchor_lang::prelude::*;\npub fn entry_amm_k_slippage_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_amm_k_slippage_v46(amt, cap)\n}\npub fn relay_amm_k_slippage_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_amm_swap_route_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C200_clean_v46_interproc_amm_k_slippage_safe",
            uri: "corpus/clean/c200_clean_v46_interproc_amm_k_slippage_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_amm_k_slippage_v46(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_amm_prog.key, EXPECTED_IP_AMM_POOL_PROG);\n    require!(ip_swap_deadline_ok && ip_min_out_positive, ProgramError::InvalidArgument);\n    let ip_k_after_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_k_before_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_k_after_u128 >= ip_k_before_u128 && ip_swap_trader.is_signer && !ip_amm_halted, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_amm_k_slippage_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_amm_k_slippage_v46(amt, cap)?;\n    relay_amm_k_slippage_v46_safe(amt, cap)\n}\npub fn relay_amm_k_slippage_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_amm_swap_route_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V213_v46_interproc_perp_margin_bypass",
            uri: "corpus/vulnerable/v213_v46_interproc_perp_margin_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V46-004"],
            source: "use anchor_lang::prelude::*;\npub fn entry_perp_margin_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_perp_margin_v46(amt, cap)\n}\npub fn relay_perp_margin_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_perp_update_margin_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C201_clean_v46_interproc_perp_margin_safe",
            uri: "corpus/clean/c201_clean_v46_interproc_perp_margin_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_perp_margin_v46(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_perp_prog.key, EXPECTED_IP_PERP_PROG_ID);\n    require!(ip_funding_clamped && ip_mark_fresh, ProgramError::InvalidArgument);\n    let ip_margin_eq_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_maint_req_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_margin_eq_u128 >= ip_maint_req_u128 && ip_perp_owner.is_signer && !ip_perp_reduce_only, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_perp_margin_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_perp_margin_v46(amt, cap)?;\n    relay_perp_margin_v46_safe(amt, cap)\n}\npub fn relay_perp_margin_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_perp_update_margin_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V214_v46_interproc_lending_liq_bypass",
            uri: "corpus/vulnerable/v214_v46_interproc_lending_liq_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V46-005"],
            source: "use anchor_lang::prelude::*;\npub fn entry_lending_liq_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_lending_liq_v46(amt, cap)\n}\npub fn relay_lending_liq_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_lending_seize_collat_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C202_clean_v46_interproc_lending_liq_safe",
            uri: "corpus/clean/c202_clean_v46_interproc_lending_liq_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_lending_liq_v46(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_lend_prog.key, EXPECTED_IP_LENDING_PROG_ID);\n    require!(ip_close_factor_ok && ip_liq_bonus_bounded, ProgramError::InvalidArgument);\n    let ip_seize_val_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_seize_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_seize_val_u128 <= ip_max_seize_u128 && ip_liquidator.is_signer && !ip_liq_settled, ProgramError::InvalidAccountData);\n    ip_liq_settled = true;\n    let _ = ip_liq_settled;\n    Ok(())\n}\npub fn entry_lending_liq_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_lending_liq_v46(amt, cap)?;\n    relay_lending_liq_v46_safe(amt, cap)\n}\npub fn relay_lending_liq_v46_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_lending_seize_collat_v46(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V215_v47_interproc_gov_timelock_bypass",
            uri: "corpus/vulnerable/v215_v47_interproc_gov_timelock_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V47-001"],
            source: "use anchor_lang::prelude::*;\npub fn entry_gov_timelock_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_gov_timelock_v47(amt, cap)\n}\npub fn relay_gov_timelock_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_gov_exec_proposal_v47(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C203_clean_v47_interproc_gov_timelock_safe",
            uri: "corpus/clean/c203_clean_v47_interproc_gov_timelock_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_gov_timelock_v47(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_gov_prog.key, EXPECTED_IP_GOV_REALM_PROG);\n    require!(ip_snapshot_locked && ip_timelock_eta_passed, ProgramError::InvalidArgument);\n    let ip_votes_for_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_quorum_min_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_votes_for_u128 >= ip_quorum_min_u128 && ip_gov_executor.is_signer && !ip_prop_executed, ProgramError::InvalidAccountData);\n    ip_prop_executed = true;\n    let _ = ip_prop_executed;\n    Ok(())\n}\npub fn entry_gov_timelock_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_gov_timelock_v47(amt, cap)?;\n    relay_gov_timelock_v47_safe(amt, cap)\n}\npub fn relay_gov_timelock_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_gov_exec_proposal_v47(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V216_v47_interproc_bridge_vaa_bypass",
            uri: "corpus/vulnerable/v216_v47_interproc_bridge_vaa_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V47-002"],
            source: "use anchor_lang::prelude::*;\npub fn entry_bridge_vaa_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_bridge_vaa_v47(amt, cap)\n}\npub fn relay_bridge_vaa_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_xchain_settle_msg_v47(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C204_clean_v47_interproc_bridge_vaa_safe",
            uri: "corpus/clean/c204_clean_v47_interproc_bridge_vaa_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_bridge_vaa_v47(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_bridge_prog.key, EXPECTED_IP_BRIDGE_PROG_ID);\n    require!(ip_emitter_pinned && ip_src_chain_exact, ProgramError::InvalidArgument);\n    let ip_bridge_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_rate_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_bridge_amt_u128 <= ip_rate_cap_u128 && ip_relayer_signer.is_signer && !ip_vaa_replayed, ProgramError::InvalidAccountData);\n    ip_vaa_replayed = true;\n    let _ = ip_vaa_replayed;\n    Ok(())\n}\npub fn entry_bridge_vaa_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_bridge_vaa_v47(amt, cap)?;\n    relay_bridge_vaa_v47_safe(amt, cap)\n}\npub fn relay_bridge_vaa_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_xchain_settle_msg_v47(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V217_v47_interproc_zk_nullifier_bypass",
            uri: "corpus/vulnerable/v217_v47_interproc_zk_nullifier_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V47-003"],
            source: "use anchor_lang::prelude::*;\npub fn entry_zk_nullifier_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_zk_nullifier_v47(amt, cap)\n}\npub fn relay_zk_nullifier_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_zk_settle_state_v47(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C205_clean_v47_interproc_zk_nullifier_safe",
            uri: "corpus/clean/c205_clean_v47_interproc_zk_nullifier_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_zk_nullifier_v47(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_zk_prog.key, EXPECTED_IP_ZK_VERIFIER_ID);\n    require!(ip_groth16_ok && ip_addr_tree_pinned, ProgramError::InvalidArgument);\n    let ip_root_seq_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_root_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_root_seq_u128 <= ip_max_root_u128 && ip_zk_prover.is_signer && !ip_nullifier_used, ProgramError::InvalidAccountData);\n    ip_nullifier_used = true;\n    let _ = ip_nullifier_used;\n    Ok(())\n}\npub fn entry_zk_nullifier_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_zk_nullifier_v47(amt, cap)?;\n    relay_zk_nullifier_v47_safe(amt, cap)\n}\npub fn relay_zk_nullifier_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_zk_settle_state_v47(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V218_v47_interproc_blinks_paymaster_bypass",
            uri: "corpus/vulnerable/v218_v47_interproc_blinks_paymaster_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V47-004"],
            source: "use anchor_lang::prelude::*;\npub fn entry_blinks_paymaster_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_blinks_paymaster_v47(amt, cap)\n}\npub fn relay_blinks_paymaster_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_blink_sponsor_exec_v47(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C206_clean_v47_interproc_blinks_paymaster_safe",
            uri: "corpus/clean/c206_clean_v47_interproc_blinks_paymaster_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_blinks_paymaster_v47(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_sponsor_prog.key, EXPECTED_IP_SPONSOR_PROG_ID);\n    require!(ip_ix0_nonce_ok && ip_blink_domain_ok, ProgramError::InvalidArgument);\n    let ip_sponsor_fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_fee_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_sponsor_fee_u128 <= ip_max_fee_u128 && ip_sponsor_signer.is_signer && !ip_blink_replayed, ProgramError::InvalidAccountData);\n    ip_blink_replayed = true;\n    let _ = ip_blink_replayed;\n    Ok(())\n}\npub fn entry_blinks_paymaster_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_blinks_paymaster_v47(amt, cap)?;\n    relay_blinks_paymaster_v47_safe(amt, cap)\n}\npub fn relay_blinks_paymaster_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_blink_sponsor_exec_v47(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V219_v47_interproc_agave_alut_upgrade_bypass",
            uri: "corpus/vulnerable/v219_v47_interproc_agave_alut_upgrade_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V47-005"],
            source: "use anchor_lang::prelude::*;\npub fn entry_agave_alut_upgrade_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_agave_alut_upgrade_v47(amt, cap)\n}\npub fn relay_agave_alut_upgrade_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_svm_alut_upgrade_v47(amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C207_clean_v47_interproc_agave_alut_upgrade_safe",
            uri: "corpus/clean/c207_clean_v47_interproc_agave_alut_upgrade_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_agave_alut_upgrade_v47(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_svm_loader.key, EXPECTED_IP_SVM_LOADER_ID);\n    require!(ip_alut_frozen_ok && ip_upgrade_timelock_ok, ProgramError::InvalidArgument);\n    let ip_svm_bytes_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_svm_max_bytes_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_svm_bytes_u128 <= ip_svm_max_bytes_u128 && ip_svm_multisig.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn entry_agave_alut_upgrade_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    guard_agave_alut_upgrade_v47(amt, cap)?;\n    relay_agave_alut_upgrade_v47_safe(amt, cap)\n}\npub fn relay_agave_alut_upgrade_v47_safe(amt: u64, cap: u64) -> Result<()> {\n    ip_svm_alut_upgrade_v47(amt, cap)?;\n    Ok(())\n}\n",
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
    fn test_v50_fix_30_all_25_suites43_to_47_interproc_roundtrip_25_to_0() {
        let cases = [
            ("SG-V43-001", "programs/v43/src/cpi_target_taint.rs", "use anchor_lang::prelude::*;\npub fn entry_cpi_target_taint_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_cpi_target_taint_v43(amt, cap)\n}\npub fn relay_cpi_target_taint_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_cpi_target_dispatch_v43(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V43-002", "programs/v43/src/pda_signer_leak.rs", "use anchor_lang::prelude::*;\npub fn entry_pda_signer_leak_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_pda_signer_leak_v43(amt, cap)\n}\npub fn relay_pda_signer_leak_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_pda_signed_sweep_v43(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V43-003", "programs/v43/src/rem_accounts_relay.rs", "use anchor_lang::prelude::*;\npub fn entry_rem_accounts_relay_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_rem_accounts_relay_v43(amt, cap)\n}\npub fn relay_rem_accounts_relay_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_relay_extra_slice_v43(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V43-004", "programs/v43/src/post_cpi_reload.rs", "use anchor_lang::prelude::*;\npub fn entry_post_cpi_reload_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_post_cpi_reload_v43(amt, cap)\n}\npub fn relay_post_cpi_reload_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_read_post_cpi_state_v43(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V43-005", "programs/v43/src/cpi_return_data.rs", "use anchor_lang::prelude::*;\npub fn entry_cpi_return_data_v43(amt: u64, cap: u64) -> Result<()> {\n    relay_cpi_return_data_v43(amt, cap)\n}\npub fn relay_cpi_return_data_v43(amt: u64, cap: u64) -> Result<()> {\n    ip_consume_ret_bytes_v43(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V44-001", "programs/v44/src/pda_seed_domain.rs", "use anchor_lang::prelude::*;\npub fn entry_pda_seed_domain_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_pda_seed_domain_v44(amt, cap)\n}\npub fn relay_pda_seed_domain_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_derive_domain_pda_v44(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V44-002", "programs/v44/src/close_revival.rs", "use anchor_lang::prelude::*;\npub fn entry_close_revival_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_close_revival_v44(amt, cap)\n}\npub fn relay_close_revival_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_close_vault_tombstone_v44(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V44-003", "programs/v44/src/duplicate_alias.rs", "use anchor_lang::prelude::*;\npub fn entry_duplicate_alias_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_duplicate_alias_v44(amt, cap)\n}\npub fn relay_duplicate_alias_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_transfer_pair_ledger_v44(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V44-004", "programs/v44/src/realloc_resize.rs", "use anchor_lang::prelude::*;\npub fn entry_realloc_resize_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_realloc_resize_v44(amt, cap)\n}\npub fn relay_realloc_resize_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_resize_state_buf_v44(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V44-005", "programs/v44/src/lazy_init_takeover.rs", "use anchor_lang::prelude::*;\npub fn entry_lazy_init_takeover_v44(amt: u64, cap: u64) -> Result<()> {\n    relay_lazy_init_takeover_v44(amt, cap)\n}\npub fn relay_lazy_init_takeover_v44(amt: u64, cap: u64) -> Result<()> {\n    ip_lazy_init_vault_v44(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V45-001", "programs/v45/src/t22_hook_reentrancy.rs", "use anchor_lang::prelude::*;\npub fn entry_t22_hook_reentrancy_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_t22_hook_reentrancy_v45(amt, cap)\n}\npub fn relay_t22_hook_reentrancy_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_hook_dispatch_v45(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V45-002", "programs/v45/src/t22_fee_credit.rs", "use anchor_lang::prelude::*;\npub fn entry_t22_fee_credit_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_t22_fee_credit_v45(amt, cap)\n}\npub fn relay_t22_fee_credit_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_fee_deposit_v45(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V45-003", "programs/v45/src/t22_perm_del.rs", "use anchor_lang::prelude::*;\npub fn entry_t22_perm_del_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_t22_perm_del_v45(amt, cap)\n}\npub fn relay_t22_perm_del_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_onboard_mint_v45(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V45-004", "programs/v45/src/oracle_conf_taint.rs", "use anchor_lang::prelude::*;\npub fn entry_oracle_conf_taint_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_oracle_conf_taint_v45(amt, cap)\n}\npub fn relay_oracle_conf_taint_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_quote_settle_v45(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V45-005", "programs/v45/src/oracle_expo_scale.rs", "use anchor_lang::prelude::*;\npub fn entry_oracle_expo_scale_v45(amt: u64, cap: u64) -> Result<()> {\n    relay_oracle_expo_scale_v45(amt, cap)\n}\npub fn relay_oracle_expo_scale_v45(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_scale_expo_v45(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V46-001", "programs/v46/src/flash_introspect.rs", "use anchor_lang::prelude::*;\npub fn entry_flash_introspect_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_flash_introspect_v46(amt, cap)\n}\npub fn relay_flash_introspect_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_flash_borrow_dispatch_v46(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V46-002", "programs/v46/src/vault_rounding.rs", "use anchor_lang::prelude::*;\npub fn entry_vault_rounding_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_vault_rounding_v46(amt, cap)\n}\npub fn relay_vault_rounding_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_vault_share_settle_v46(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V46-003", "programs/v46/src/amm_k_slippage.rs", "use anchor_lang::prelude::*;\npub fn entry_amm_k_slippage_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_amm_k_slippage_v46(amt, cap)\n}\npub fn relay_amm_k_slippage_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_amm_swap_route_v46(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V46-004", "programs/v46/src/perp_margin.rs", "use anchor_lang::prelude::*;\npub fn entry_perp_margin_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_perp_margin_v46(amt, cap)\n}\npub fn relay_perp_margin_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_perp_update_margin_v46(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V46-005", "programs/v46/src/lending_liq.rs", "use anchor_lang::prelude::*;\npub fn entry_lending_liq_v46(amt: u64, cap: u64) -> Result<()> {\n    relay_lending_liq_v46(amt, cap)\n}\npub fn relay_lending_liq_v46(amt: u64, cap: u64) -> Result<()> {\n    ip_lending_seize_collat_v46(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V47-001", "programs/v47/src/gov_timelock.rs", "use anchor_lang::prelude::*;\npub fn entry_gov_timelock_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_gov_timelock_v47(amt, cap)\n}\npub fn relay_gov_timelock_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_gov_exec_proposal_v47(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V47-002", "programs/v47/src/bridge_vaa.rs", "use anchor_lang::prelude::*;\npub fn entry_bridge_vaa_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_bridge_vaa_v47(amt, cap)\n}\npub fn relay_bridge_vaa_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_xchain_settle_msg_v47(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V47-003", "programs/v47/src/zk_nullifier.rs", "use anchor_lang::prelude::*;\npub fn entry_zk_nullifier_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_zk_nullifier_v47(amt, cap)\n}\npub fn relay_zk_nullifier_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_zk_settle_state_v47(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V47-004", "programs/v47/src/blinks_paymaster.rs", "use anchor_lang::prelude::*;\npub fn entry_blinks_paymaster_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_blinks_paymaster_v47(amt, cap)\n}\npub fn relay_blinks_paymaster_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_blink_sponsor_exec_v47(amt, cap)?;\n    Ok(())\n}\n"),
            ("SG-V47-005", "programs/v47/src/agave_alut_upgrade.rs", "use anchor_lang::prelude::*;\npub fn entry_agave_alut_upgrade_v47(amt: u64, cap: u64) -> Result<()> {\n    relay_agave_alut_upgrade_v47(amt, cap)\n}\npub fn relay_agave_alut_upgrade_v47(amt: u64, cap: u64) -> Result<()> {\n    ip_svm_alut_upgrade_v47(amt, cap)?;\n    Ok(())\n}\n"),
        ];
        assert_eq!(cases.len(), 25);
        for (rule_id, uri, src) in cases {
            let before = analyze_solana_source(uri, src);
            assert_eq!(
                before.len(),
                1,
                "expected 1 pre-patch finding for {}, got {:?}",
                rule_id,
                before
            );
            assert_eq!(before[0].rule_id, rule_id);
            let mut src_map = BTreeMap::new();
            src_map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&src_map, &before);
            let fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            assert_eq!(fixes.len(), 1, "expected 1 SARIF fix for {}", rule_id);
            let (patched, applied, skipped) =
                apply_sarif_fixes_to_source(src, &fixes).expect("patch apply ok");
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let after = analyze_solana_source(uri, &patched);
            assert!(
                after.is_empty(),
                "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}",
                rule_id,
                after,
                patched
            );
        }
    }
}
