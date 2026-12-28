// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v9.0.0 -- Suite 66: Anchor / Pinocchio Account Reallocation, Manual Close-Revival
//! Discriminator Zeroing, BorrowMut Aliasing, `init_if_needed` Dust Frontrun & `remaining_accounts` Cosplay (`SG-V66-001..SG-V66-005`).
//!
//! Powered by `v90_sbf_reentrancy_invariant_engine::evaluate_v90_sbf_suite` atop `InterprocCallGraph`
//! with Bit 6 (`0x40`) Account-Lifecycle Ordering Enforcement.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v90_sbf_reentrancy_invariant_engine::{
    evaluate_v90_sbf_suite, V90HazardKind, V90SbfRuleSpec,
};

pub const V66_ANCHOR_PINOCCHIO_REALLOC_CLOSE_V90_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V66-001",
        name: "V90AccountReallocZeroInitAndRentTopupInvariant",
        category: AnalyzerCategory::AnchorPinocchioReallocCloseV90,
        default_severity: Severity::Critical,
        cwe: "CWE-908",
        short_description: "Cross-file account reallocation (`realloc_account_with_rent` / `resize_account_buffer` / `pinocchio::account_info::AccountInfo::resize`) lacks owner/program pin, `zero_init=true` & `MAX_PERMITTED_DATA_INCREASE` + `Rent::minimum_balance` top-up, checked `u128` size/rent bound, payer/authority signer, or violates lifecycle rent/zero-init invariants",
        remediation: "Pin account owner (`crate::ID`), bound growth `<= MAX_PERMITTED_DATA_INCREASE` (10 KB), pass `zero_init = true`, transfer `Rent::get()?.minimum_balance(new_len).saturating_sub(acct.lamports())` from signer payer, and verify checked `u128` size math.",
    },
    RuleDescriptor {
        id: "SG-V66-002",
        name: "V90AccountCloseRevivalDiscriminatorZeroing",
        category: AnalyzerCategory::AnchorPinocchioReallocCloseV90,
        default_severity: Severity::Critical,
        cwe: "CWE-672",
        short_description: "Cross-file manual account closure (`close_vault_account_manual` / `drain_lamports_and_close` / `manual_close_pda_account`) lacks owner pin, 8-byte `CLOSED_ACCOUNT_DISCRIMINATOR`/data wipe + `assign(&system_program::ID)` + `dest != closed_acct`, checked `u128` rent bound, authority signer, or drains lamports without wiping discriminator",
        remediation: "Before/when draining lamports to `dest != closed_acct`, overwrite the 8-byte discriminator with `CLOSED_ACCOUNT_DISCRIMINATOR` (`[255; 8]`) or `data.fill(0)`, call `resize(0)` & `assign(&system_program::ID)`, verify checked `u128` lamports, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V66-003",
        name: "V90PinocchioBorrowMutAliasingAndOwnerTagCheck",
        category: AnalyzerCategory::AnchorPinocchioReallocCloseV90,
        default_severity: Severity::Critical,
        cwe: "CWE-704",
        short_description: "Cross-file Pinocchio raw mutable data borrow (`pinocchio_load_mut_checked` / `pinocchio_mut_account_pair` / `pinocchio::account_info::AccountInfo::borrow_mut_data_unchecked`) lacks explicit `account.owner() == &crate::ID` pin, `a.key() != b.key()` anti-aliasing & discriminator/length check, checked `u128` offset bound, authority signer, or contains unsafe/unchecked zerocopy hazard",
        remediation: "Verify `account.owner() == &crate::ID`, `src.key() != dst.key()` before dual mutable borrows, check exact `data_len() >= EXPECTED_LEN` and 8-byte discriminator using safe `try_borrow_mut_data()`, and require authority `Signer`.",
    },
    RuleDescriptor {
        id: "SG-V66-004",
        name: "V90AnchorInitIfNeededFrontrunAndDustRentLock",
        category: AnalyzerCategory::AnchorPinocchioReallocCloseV90,
        default_severity: Severity::High,
        cwe: "CWE-362",
        short_description: "Cross-file `init_if_needed` / lazy account reuse (`initialize_or_reuse_pda_account` / `anchor_init_if_needed_vault` / `lazy_init_if_needed_pda`) lacks program/PDA pin, `!state.is_initialized` & expected-authority check on reused account, checked `u128` rent delta, payer signer, or uses non-canonical `create_program_address` fallback",
        remediation: "Pin canonical PDA via `find_program_address`, assert `!state.is_initialized` (or verify `state.authority == payer.key()`) whenever reusing a pre-funded account, handle 1-lamport dust top-ups via checked `u128` rent delta, and require payer `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V66-005",
        name: "V90AnchorRemainingAccountsDuplicateAndTypeCosplay",
        category: AnalyzerCategory::AnchorPinocchioReallocCloseV90,
        default_severity: Severity::Critical,
        cwe: "CWE-843",
        short_description: "Cross-file `remaining_accounts` batch processing (`dispatch_remaining_accounts_batch` / `load_remaining_accounts_slice` / `process_extra_remaining_accounts`) lacks owner-program pin, pairwise duplicate-key rejection & typed discriminator deserialization, checked `u128` batch cap, authority signer, or contains unchecked raw borrow / silent unwrap hazard",
        remediation: "Pin `acc.owner == &expected_program` for every remaining account, reject duplicate pubkeys across the slice (`seen_keys.insert(*acc.key)`), validate 8-byte Anchor/Pinocchio account discriminators via `try_deserialize`, cap batch length in checked `u128`, and require signer.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V66AnchorPinocchioReallocCloseReport {
    pub realloc_zero_init_rent_sites: usize,
    pub close_revival_disc_sites: usize,
    pub pinocchio_borrow_mut_sites: usize,
    pub init_if_needed_dust_sites: usize,
    pub remaining_accounts_cosplay_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_7bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub cei_lifecycle_violation_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V90SbfRuleSpec; 5] = [
    V90SbfRuleSpec {
        rule: &V66_ANCHOR_PINOCCHIO_REALLOC_CLOSE_V90_RULES[0],
        sink_markers: &[
            "realloc_account_with_rent(",
            "resize_account_buffer(",
            "pinocchio::account_info::AccountInfo::resize(",
            "expand_pda_account_space(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "realloc", "resize", "rent"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "crate::ID",
            "system_program::ID",
            "Program<",
            "Account<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "MAX_PERMITTED_DATA_INCREASE",
            "rent_topup_ok",
            "zero_init_enforced",
            "minimum_balance(",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["new_len", "rent", "amt", "cap", "size", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "payer", "authority"],
        forbidden_hazards: &[
            V90HazardKind::UnzeroedReallocFalse,
            V90HazardKind::UnboundedReallocSizeHazard,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: true,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "account owner / system_program pin",
        missing_invariant_label: "zero_init=true, MAX_PERMITTED_DATA_INCREASE & rent top-up",
        missing_u128_label: "checked u128 size/rent bound",
        missing_signer_label: "payer/authority signer",
    },
    V90SbfRuleSpec {
        rule: &V66_ANCHOR_PINOCCHIO_REALLOC_CLOSE_V90_RULES[1],
        sink_markers: &[
            "close_vault_account_manual(",
            "drain_lamports_and_close(",
            "sweep_account_lamports_to_dest(",
            "manual_close_pda_account(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "close", "lamports", "dest"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "crate::ID",
            "system_program::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "CLOSED_ACCOUNT_DISCRIMINATOR",
            "discriminator_zeroed",
            "dest_not_self_verified",
            "assign(&system_program::ID)",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["lamports", "rent", "amt", "cap", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "owner", "authority"],
        forbidden_hazards: &[
            V90HazardKind::CloseAccountWithoutDiscriminatorZero,
            V90HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: true,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "owner / system_program pin",
        missing_invariant_label: "CLOSED_ACCOUNT_DISCRIMINATOR wipe, resize(0) & dest!=self",
        missing_u128_label: "checked u128 lamport sweep bound",
        missing_signer_label: "account owner signer",
    },
    V90SbfRuleSpec {
        rule: &V66_ANCHOR_PINOCCHIO_REALLOC_CLOSE_V90_RULES[2],
        sink_markers: &[
            "pinocchio_load_mut_checked(",
            "pinocchio_mut_account_pair(",
            "pinocchio::account_info::AccountInfo::borrow_mut_data_unchecked(",
            "pinocchio_zerocopy_mut_cast(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "pinocchio", "borrow_mut", "data"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "require_keys_eq!", "owner() =="],
        protocol_invariant_guards: &[
            "distinct_keys_verified",
            "discriminator_matched",
            "data_len_verified",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["len", "offset", "amt", "cap", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "owner"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedZeroCopyRawAccess,
            V90HazardKind::UnsafeMemoryMutation,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "Pinocchio account owner pin",
        missing_invariant_label: "anti-aliasing distinct-key, length & discriminator check",
        missing_u128_label: "checked u128 buffer offset bound",
        missing_signer_label: "authority signer",
    },
    V90SbfRuleSpec {
        rule: &V66_ANCHOR_PINOCCHIO_REALLOC_CLOSE_V90_RULES[3],
        sink_markers: &[
            "initialize_or_reuse_pda_account(",
            "anchor_init_if_needed_vault(",
            "create_or_reinit_user_state(",
            "lazy_init_if_needed_pda(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "init", "pda", "vault"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "crate::ID",
            "system_program::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "not_already_initialized",
            "canonical_bump_verified",
            "dust_rent_delta_ok",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["rent", "lamports", "amt", "cap", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "payer", "authority"],
        forbidden_hazards: &[
            V90HazardKind::NonCanonicalCreatePdaFallback,
            V90HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "program / PDA owner pin",
        missing_invariant_label: "!is_initialized guard, canonical bump & dust-rent check",
        missing_u128_label: "checked u128 rent-delta bound",
        missing_signer_label: "payer signer",
    },
    V90SbfRuleSpec {
        rule: &V66_ANCHOR_PINOCCHIO_REALLOC_CLOSE_V90_RULES[4],
        sink_markers: &[
            "dispatch_remaining_accounts_batch(",
            "load_remaining_accounts_slice(",
            "process_extra_remaining_accounts(",
            "iter_remaining_accounts_mut(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "remaining_accounts", "slice", "batch"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "crate::ID",
            "spl_token::ID",
            "spl_token_2022::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "remaining_keys_deduped",
            "account_discriminator_verified",
            "owner_pinned_all",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["count", "batch", "amt", "cap", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "payer"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedZeroCopyRawAccess,
            V90HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "remaining-accounts owner program pin",
        missing_invariant_label: "pairwise duplicate-key rejection & discriminator check",
        missing_u128_label: "checked u128 batch-size bound",
        missing_signer_label: "authority signer",
    },
];

pub fn analyze_v66_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V66AnchorPinocchioReallocCloseReport {
    let ev = evaluate_v90_sbf_suite(parsed_files, graph, &SPECS);
    V66AnchorPinocchioReallocCloseReport {
        realloc_zero_init_rent_sites: ev.site_counts[0],
        close_revival_disc_sites: ev.site_counts[1],
        pinocchio_borrow_mut_sites: ev.site_counts[2],
        init_if_needed_dust_sites: ev.site_counts[3],
        remaining_accounts_cosplay_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_7bit_verified_paths: ev.provenance_7bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        cfg_order_violation_paths: ev.cfg_order_violation_paths,
        cei_lifecycle_violation_paths: ev.cei_lifecycle_violation_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v66_workspace(
    parsed_files: &[ParsedSource],
) -> V66AnchorPinocchioReallocCloseReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v66_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v66_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v66/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v66/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v66/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        let rep_v = analyze_v66_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v66/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v66/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v66_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_7bit_verified_paths, 1);

        let sink_hz = ParsedSource::parse(
            "programs/v66/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v66_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert_eq!(rep_hz.ast_hazard_blocked_paths, 1);
        assert!(rep_hz.findings[0].message.contains(expected_hazard_label));

        let entry_post = ParsedSource::parse(
            "programs/v66/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v66_workspace(&[entry_post, guard, relay, sink_clean]);
        assert_eq!(rep_ord.findings.len(), 1, "CFG order bypass failed to block {}", expected_rule);
        assert_eq!(rep_ord.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v66_01_account_realloc_zero_init_rent_quadruple() {
        assert_v66_quadruple(
            1,
            "    realloc_account_with_rent(acct, amt as usize, true)?;\n    let _ = cap;",
            "    acct.realloc(new_len, true)?;\n    realloc_account_with_rent(acct, amt as usize, true)?;\n    let _ = cap;",
            "    require_keys_eq!(*acct.owner, crate::ID);\n    require!(zero_init_enforced && rent_topup_ok && new_len <= MAX_PERMITTED_DATA_INCREASE, ProgramError::InvalidArgument);\n    let rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rent_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rent_u128 <= rent_cap_u128 && payer.is_signer, ProgramError::InvalidAccountData);",
            "SG-V66-001",
            "lifecycle_hazard:unbounded_realloc_size_without_rent_check",
        );
    }

    #[test]
    fn test_v66_02_account_close_revival_disc_zero_quadruple() {
        assert_v66_quadruple(
            2,
            "    close_vault_account_manual(acct, dest)?;\n    let _ = (amt, cap);",
            "    **acct.try_borrow_mut_lamports()? = 0;\n    close_vault_account_manual(acct, dest)?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*acct.owner, crate::ID);\n    require!(discriminator_zeroed && dest_not_self_verified, ProgramError::InvalidArgument);\n    let lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let lamports_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(lamports_u128 <= lamports_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V66-002",
            "lifecycle_hazard:close_account_without_discriminator_zero",
        );
    }

    #[test]
    fn test_v66_03_pinocchio_borrow_mut_aliasing_quadruple() {
        assert_v66_quadruple(
            3,
            "    let _buf = pinocchio_load_mut_checked(acct, amt as usize)?;\n    let _ = (cap, _buf);",
            "    let _raw = acct.borrow_mut_data_unchecked();\n    let _buf = pinocchio_load_mut_checked(acct, amt as usize)?;\n    let _ = (cap, _raw, _buf);",
            "    require_keys_eq!(*acct.owner, crate::ID);\n    require!(distinct_keys_verified && discriminator_matched && data_len_verified, ProgramError::InvalidArgument);\n    let len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let len_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(len_u128 <= len_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V66-003",
            "ast_hazard:unchecked_zerocopy_raw_access",
        );
    }

    #[test]
    fn test_v66_04_anchor_init_if_needed_dust_frontrun_quadruple() {
        assert_v66_quadruple(
            4,
            "    initialize_or_reuse_pda_account(acct, amt)?;\n    let _ = cap;",
            "    let _pda = Pubkey::create_program_address(&[b\"vault\", &[bump]], &crate::ID).unwrap_or_default();\n    initialize_or_reuse_pda_account(acct, amt)?;\n    let _ = (cap, _pda);",
            "    require_keys_eq!(*sys_prog.key, system_program::ID);\n    require!(not_already_initialized && canonical_bump_verified && dust_rent_delta_ok, ProgramError::InvalidArgument);\n    let rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rent_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rent_u128 <= rent_cap_u128 && payer.is_signer, ProgramError::InvalidAccountData);",
            "SG-V66-004",
            "ast_hazard:non_canonical_create_pda_fallback",
        );
    }

    #[test]
    fn test_v66_05_remaining_accounts_duplicate_cosplay_quadruple() {
        assert_v66_quadruple(
            5,
            "    dispatch_remaining_accounts_batch(acct, remaining_accounts, amt)?;\n    let _ = cap;",
            "    let _ok = dispatch_remaining_accounts_batch(acct, remaining_accounts, amt).unwrap_or_default();\n    let _ = (cap, _ok);",
            "    require_keys_eq!(*acct.owner, crate::ID);\n    require!(remaining_keys_deduped && account_discriminator_verified && owner_pinned_all, ProgramError::InvalidArgument);\n    let batch_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let batch_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(batch_u128 <= batch_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V66-005",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }
}
