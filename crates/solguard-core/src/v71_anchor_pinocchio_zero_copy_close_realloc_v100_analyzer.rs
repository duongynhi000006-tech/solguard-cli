// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v10.0.0 -- Suite 71: Anchor/Pinocchio Zero-Copy Pod Alignment, Borrow-Mut Aliasing,
//! Borsh Trailing-Bytes Truncation, Post-CPI Close-Account Revival & Dynamic `init` Space Overflow
//! (`SG-V71-001..SG-V71-005`).
//!
//! Powered by `v100_sbf_cpi_authority_invariant_engine::evaluate_v100_sbf_cpi_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v100_sbf_cpi_authority_invariant_engine::{
    evaluate_v100_sbf_cpi_suite, V100HazardKind, V100SbfCpiRuleSpec,
};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;

pub const V71_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC_V100_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V71-001",
        name: "V100AnchorZeroCopyPodAlignmentAndDiscriminatorGuard",
        category: AnalyzerCategory::AnchorPinocchioZeroCopyCloseReallocV100,
        default_severity: Severity::Critical,
        cwe: "CWE-704",
        short_description: "Cross-file zero-copy `AccountLoader` / `bytemuck` pod cast (`load_zero_copy_vault_state` / `cast_account_bytes_zero_copy` / `deserialize_pod_state_unchecked`) lacks program-owner pin, 8-byte discriminator + `data.len() >= size_of` + alignment validation, checked `u128` offset math, authority signer, or contains `UnsafeMemoryMutation` / raw-slice hazard",
        remediation: "Pin account owner (`crate::ID`), verify the 8-byte Anchor discriminator, exact `size_of` length, and alignment before safe `bytemuck::try_from_bytes` decoding (forbid `unsafe` transmute/raw pointers), bound offsets with checked `u128` math, and require authority signer.",
    },
    RuleDescriptor {
        id: "SG-V71-002",
        name: "V100PinocchioAccountBorrowMutAliasAndReallocGuard",
        category: AnalyzerCategory::AnchorPinocchioZeroCopyCloseReallocV100,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Cross-file Pinocchio low-level `AccountInfo` resize/write (`pinocchio_resize_account_buffer` / `pinocchio_mutate_dual_accounts` / `pinocchio_realloc_state_unchecked`) lacks program-owner pin, `a.key() != b.key()` anti-aliasing + `MAX_PERMITTED_DATA_INCREASE` + `Rent::minimum_balance` check, checked `u128` size math, authority signer, or contains `UnboundedReallocSizeHazard` / unsafe pointer hazard",
        remediation: "Pin account owner (`crate::ID`), assert `a.key() != b.key()` before dual mutable borrows, enforce `MAX_PERMITTED_DATA_INCREASE` and `Rent::minimum_balance(new_len)` with checked `u128` arithmetic, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V71-003",
        name: "V100BorshTrailingBytesAndTruncatedDeserialization",
        category: AnalyzerCategory::AnchorPinocchioZeroCopyCloseReallocV100,
        default_severity: Severity::High,
        cwe: "CWE-20",
        short_description: "Cross-file manual Borsh / binary decoding (`decode_borsh_instruction_payload` / `deserialize_partial_account_slice` / `unpack_trailing_account_bytes`) lacks program-owner pin, exhaustive `try_from_slice` / `remaining.is_empty()` & version-header verification, checked `u128` payload-length bound, authority signer, or contains silent-unwrap / raw-slice hazard",
        remediation: "Pin account owner (`crate::ID`), decode with exhaustive `try_from_slice` verifying `remaining.is_empty()` and schema version header, check length bounds with checked `u128` math, forbid `.unwrap_or_default()`, and require authority signer.",
    },
    RuleDescriptor {
        id: "SG-V71-004",
        name: "V100PostCpiCloseAccountRevivalAndRentSkim",
        category: AnalyzerCategory::AnchorPinocchioZeroCopyCloseReallocV100,
        default_severity: Severity::Critical,
        cwe: "CWE-416",
        short_description: "Cross-file account closure with CPI refund (`close_vault_and_cpi_refund` / `reclaim_closed_account_rent_cpi` / `teardown_program_account_v100`) lacks program-owner pin, `CLOSED_ACCOUNT_DISCRIMINATOR` 8-byte wipe + `data.fill(0)` + `assign(&system_program::ID)` + `dest.key() != src.key()` check pre-CPI, checked `u128` lamport conservation, authority signer, or contains `CloseAccountWithoutDiscriminatorZero` / CEI violation",
        remediation: "Pin account owner (`crate::ID`), assert `dest.key() != src.key()`, zero account data and write `CLOSED_ACCOUNT_DISCRIMINATOR` + reassign to `system_program::ID` BEFORE draining lamports or executing CPI, verify lamport conservation with checked `u128` math, and require authority signer.",
    },
    RuleDescriptor {
        id: "SG-V71-005",
        name: "V100AnchorInitSpaceOverflowAndPayerDrain",
        category: AnalyzerCategory::AnchorPinocchioZeroCopyCloseReallocV100,
        default_severity: Severity::High,
        cwe: "CWE-190",
        short_description: "Cross-file dynamic account allocation (`allocate_dynamic_account_space` / `compute_init_account_rent_space` / `provision_pda_account_storage`) lacks `system_program::ID` pin, bounded `space <= MAX_ACCOUNT_SPACE` + `lamports == 0` / canonical PDA seed check, checked `u128` rent/space arithmetic, payer signer, or contains `UnboundedReallocSizeHazard` / narrowing cast hazard",
        remediation: "Pin `system_program::ID`, bound `space <= MAX_ACCOUNT_SPACE`, verify `lamports == 0` and canonical PDA derivation, compute rent & space strictly with checked `u128` arithmetic, and require payer `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V71AnchorPinocchioZeroCopyCloseReallocReport {
    pub zero_copy_alignment_sites: usize,
    pub pinocchio_alias_realloc_sites: usize,
    pub borsh_trailing_bytes_sites: usize,
    pub post_cpi_close_revival_sites: usize,
    pub init_space_overflow_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_8bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub cei_lifecycle_violation_paths: usize,
    pub cpi_authority_pda_violation_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V100SbfCpiRuleSpec; 5] = [
    V100SbfCpiRuleSpec {
        rule: &V71_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC_V100_RULES[0],
        sink_markers: &[
            "load_zero_copy_vault_state(",
            "cast_account_bytes_zero_copy(",
            "deserialize_pod_state_unchecked(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "AccountLoader", "pod", "bytes"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "require_keys_eq!", "AccountLoader<"],
        protocol_invariant_guards: &[
            "discriminator_verified",
            "pod_alignment_verified",
            "try_from_bytes",
        ],
        checked_u128_guards: &["offset_u128", "data_len", "size", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnsafeMemoryMutation,
            V100HazardKind::UncheckedZeroCopyRawAccess,
            V100HazardKind::UncheckedNarrowingCast,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["pod_alignment_verified"],
        catch_single_fn_hazard: true,
        missing_authority_label: "program-owner pin",
        missing_invariant_label: "8-byte discriminator & zero-copy pod alignment check",
        missing_u128_label: "checked u128 byte-offset bound",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V71_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC_V100_RULES[1],
        sink_markers: &[
            "pinocchio_resize_account_buffer(",
            "pinocchio_mutate_dual_accounts(",
            "pinocchio_realloc_state_unchecked(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "pinocchio", "realloc", "len"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "distinct_account_keys_verified",
            "MAX_PERMITTED_DATA_INCREASE",
            "rent_minimum_balance_verified",
        ],
        checked_u128_guards: &["new_len", "size_u128", "cap", "max_len"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnboundedReallocSizeHazard,
            V100HazardKind::UnsafeMemoryMutation,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: true,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["distinct_account_keys_verified"],
        catch_single_fn_hazard: true,
        missing_authority_label: "program-owner pin",
        missing_invariant_label: "distinct-key anti-aliasing & MAX_PERMITTED_DATA_INCREASE / Rent check",
        missing_u128_label: "checked u128 realloc size bound",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V71_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC_V100_RULES[2],
        sink_markers: &[
            "decode_borsh_instruction_payload(",
            "deserialize_partial_account_slice(",
            "unpack_trailing_account_bytes(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "borsh", "payload", "slice"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "exhaustive_slice_verified",
            "remaining.is_empty()",
            "schema_version_verified",
        ],
        checked_u128_guards: &["payload_len", "len_u128", "cap", "max_bytes"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::SilentUnwrapOrFallback,
            V100HazardKind::UncheckedZeroCopyRawAccess,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["exhaustive_slice_verified"],
        catch_single_fn_hazard: true,
        missing_authority_label: "program-owner pin",
        missing_invariant_label: "exhaustive Borsh decoding & trailing-bytes rejection",
        missing_u128_label: "checked u128 payload-length bound",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V71_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC_V100_RULES[3],
        sink_markers: &[
            "close_vault_and_cpi_refund(",
            "reclaim_closed_account_rent_cpi(",
            "teardown_program_account_v100(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "close", "rent", "vault"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "system_program::ID", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "closed_discriminator_wiped",
            "CLOSED_ACCOUNT_DISCRIMINATOR",
            "dest_ne_src_verified",
        ],
        checked_u128_guards: &["lamports_u128", "lamports", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::CloseAccountWithoutDiscriminatorZero,
            V100HazardKind::StateMutationAfterExternalCpi,
        ],
        enforce_cei_reentrancy_order: true,
        enforce_lifecycle_order: true,
        enforce_cpi_target_pinning: true,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["closed_discriminator_wiped"],
        catch_single_fn_hazard: true,
        missing_authority_label: "program-owner & system_program::ID pin",
        missing_invariant_label: "CLOSED_ACCOUNT_DISCRIMINATOR wipe & dest != src check",
        missing_u128_label: "checked u128 lamport conservation bound",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V71_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC_V100_RULES[4],
        sink_markers: &[
            "allocate_dynamic_account_space(",
            "compute_init_account_rent_space(",
            "provision_pda_account_storage(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "space", "rent", "payer"],
        skip_path_substrings: &[],
        authority_pin_guards: &["system_program::ID", "Program<", "require_keys_eq!", "crate::ID"],
        protocol_invariant_guards: &[
            "init_space_bounded",
            "MAX_ACCOUNT_SPACE",
            "zero_lamports_verified",
            "canonical_bump",
        ],
        checked_u128_guards: &["space_u128", "space", "rent_lamports", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "payer", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnboundedReallocSizeHazard,
            V100HazardKind::UncheckedNarrowingCast,
            V100HazardKind::UnvalidatedUserBumpSeedInPda,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: true,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: true,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["init_space_bounded"],
        catch_single_fn_hazard: true,
        missing_authority_label: "system_program::ID pin",
        missing_invariant_label: "bounded space <= MAX_ACCOUNT_SPACE & canonical PDA init check",
        missing_u128_label: "checked u128 rent/space arithmetic",
        missing_signer_label: "payer signer lock",
    },
];

pub fn analyze_v71_anchor_pinocchio_zerocopy_close_realloc_v100(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V71AnchorPinocchioZeroCopyCloseReallocReport {
    let ev = evaluate_v100_sbf_cpi_suite(parsed_files, graph, &SPECS);
    V71AnchorPinocchioZeroCopyCloseReallocReport {
        zero_copy_alignment_sites: ev.site_counts[0],
        pinocchio_alias_realloc_sites: ev.site_counts[1],
        borsh_trailing_bytes_sites: ev.site_counts[2],
        post_cpi_close_revival_sites: ev.site_counts[3],
        init_space_overflow_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_8bit_verified_paths: ev.provenance_8bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        cfg_order_violation_paths: ev.cfg_order_violation_paths,
        cei_lifecycle_violation_paths: ev.cei_lifecycle_violation_paths,
        cpi_authority_pda_violation_paths: ev.cpi_authority_pda_violation_paths,
        findings: ev.findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_pair(entry: &str, guard: &str, sink: &str) -> V71AnchorPinocchioZeroCopyCloseReallocReport {
        let files = vec![
            ParsedSource::parse("programs/v71/src/instructions/entry.rs", entry),
            ParsedSource::parse("programs/v71/src/guards/guards.rs", guard),
            ParsedSource::parse("programs/v71/src/sinks/sinks.rs", sink),
        ];
        let g = InterprocCallGraph::build(&files);
        analyze_v71_anchor_pinocchio_zerocopy_close_realloc_v100(&files, &g)
    }

    #[test]
    fn test_v71_01_zero_copy_pod_alignment_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_zc(acct: &AccountInfo, size: u64) -> Result<()> {\n    load_zero_copy_vault_state(acct, size)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_zc(acct: &AccountInfo, auth: &AccountInfo, size: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*acct.owner, crate::ID);\n    require!(discriminator_verified && pod_alignment_verified);\n    let s = u128::from(size).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(s <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(acct: &AccountInfo, size: u64) -> Result<()> { sinks::do_zc(acct, size) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V71-001"));
        let r_s = run_pair("pub fn run(acct: &AccountInfo, auth: &AccountInfo, size: u64, cap: u64) -> Result<()> {\n    guards::check_zc(acct, auth, size, cap)?;\n    sinks::do_zc(acct, size)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_zc(acct: &AccountInfo, size: u64) -> Result<()> {\n    unsafe { std::ptr::write(acct.data.borrow_mut().as_mut_ptr(), 0); }\n    load_zero_copy_vault_state(acct, size)?;\n    Ok(())\n}\n";
        let r_h = run_pair("pub fn run(acct: &AccountInfo, auth: &AccountInfo, size: u64, cap: u64) -> Result<()> {\n    guards::check_zc(acct, auth, size, cap)?;\n    sinks::do_zc(acct, size)\n}\n", guard_safe, sink_hz);
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V71-001"));
        let r_cfg = run_pair("pub fn run(acct: &AccountInfo, auth: &AccountInfo, size: u64, cap: u64) -> Result<()> {\n    sinks::do_zc(acct, size)?;\n    guards::check_zc(acct, auth, size, cap)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v71_02_pinocchio_alias_realloc_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_pin(acct: &AccountInfo, new_len: u64) -> Result<()> {\n    pinocchio_resize_account_buffer(acct, new_len)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_pin(acct: &AccountInfo, auth: &AccountInfo, new_len: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*acct.owner, crate::ID);\n    require!(distinct_account_keys_verified && rent_minimum_balance_verified);\n    let l = u128::from(new_len).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(l <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(acct: &AccountInfo, new_len: u64) -> Result<()> { sinks::do_pin(acct, new_len) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V71-002"));
        let r_s = run_pair("pub fn run(acct: &AccountInfo, auth: &AccountInfo, new_len: u64, cap: u64) -> Result<()> {\n    guards::check_pin(acct, auth, new_len, cap)?;\n    sinks::do_pin(acct, new_len)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_pin(acct: &AccountInfo, new_len: u64) -> Result<()> {\n    acct.realloc(new_len as usize, true)?;\n    pinocchio_resize_account_buffer(acct, new_len)?;\n    Ok(())\n}\n";
        let r_h = run_pair("pub fn run(acct: &AccountInfo, auth: &AccountInfo, new_len: u64, cap: u64) -> Result<()> {\n    guards::check_pin(acct, auth, new_len, cap)?;\n    sinks::do_pin(acct, new_len)\n}\n", guard_safe, sink_hz);
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V71-002"));
        let r_cfg = run_pair("pub fn run(acct: &AccountInfo, auth: &AccountInfo, new_len: u64, cap: u64) -> Result<()> {\n    sinks::do_pin(acct, new_len)?;\n    guards::check_pin(acct, auth, new_len, cap)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v71_03_borsh_trailing_bytes_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_borsh(acct: &AccountInfo, payload_len: u64) -> Result<()> {\n    decode_borsh_instruction_payload(acct, payload_len)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_borsh(acct: &AccountInfo, auth: &AccountInfo, payload_len: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*acct.owner, crate::ID);\n    require!(exhaustive_slice_verified && schema_version_verified);\n    let l = u128::from(payload_len).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(l <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(acct: &AccountInfo, payload_len: u64) -> Result<()> { sinks::do_borsh(acct, payload_len) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V71-003"));
        let r_s = run_pair("pub fn run(acct: &AccountInfo, auth: &AccountInfo, payload_len: u64, cap: u64) -> Result<()> {\n    guards::check_borsh(acct, auth, payload_len, cap)?;\n    sinks::do_borsh(acct, payload_len)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_borsh(acct: &AccountInfo, payload_len: u64) -> Result<()> {\n    let _v = parse_payload(acct).unwrap_or_default();\n    decode_borsh_instruction_payload(acct, payload_len)?;\n    Ok(())\n}\n";
        let r_h = run_pair("pub fn run(acct: &AccountInfo, auth: &AccountInfo, payload_len: u64, cap: u64) -> Result<()> {\n    guards::check_borsh(acct, auth, payload_len, cap)?;\n    sinks::do_borsh(acct, payload_len)\n}\n", guard_safe, sink_hz);
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V71-003"));
        let r_cfg = run_pair("pub fn run(acct: &AccountInfo, auth: &AccountInfo, payload_len: u64, cap: u64) -> Result<()> {\n    sinks::do_borsh(acct, payload_len)?;\n    guards::check_borsh(acct, auth, payload_len, cap)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v71_04_post_cpi_close_revival_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_close(vault: &AccountInfo, lamports: u64) -> Result<()> {\n    close_vault_and_cpi_refund(vault, lamports)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_close(vault: &AccountInfo, auth: &AccountInfo, lamports: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*vault.owner, crate::ID);\n    require!(closed_discriminator_wiped && dest_ne_src_verified);\n    let l = u128::from(lamports).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(l <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(vault: &AccountInfo, lamports: u64) -> Result<()> { sinks::do_close(vault, lamports) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V71-004"));
        let r_s = run_pair("pub fn run(vault: &AccountInfo, auth: &AccountInfo, lamports: u64, cap: u64) -> Result<()> {\n    guards::check_close(vault, auth, lamports, cap)?;\n    sinks::do_close(vault, lamports)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_close(vault: &AccountInfo, dest: &AccountInfo, lamports: u64) -> Result<()> {\n    **dest.try_borrow_mut_lamports()? += lamports;\n    **vault.try_borrow_mut_lamports()? = 0;\n    close_vault_and_cpi_refund(vault, lamports)?;\n    Ok(())\n}\n";
        let r_h = run_pair("pub fn run(vault: &AccountInfo, dest: &AccountInfo, auth: &AccountInfo, lamports: u64, cap: u64) -> Result<()> {\n    guards::check_close(vault, auth, lamports, cap)?;\n    sinks::do_close(vault, dest, lamports)\n}\n", guard_safe, sink_hz);
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V71-004"));
        let r_cfg = run_pair("pub fn run(vault: &AccountInfo, auth: &AccountInfo, lamports: u64, cap: u64) -> Result<()> {\n    sinks::do_close(vault, lamports)?;\n    guards::check_close(vault, auth, lamports, cap)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v71_05_init_space_overflow_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_init(acct: &AccountInfo, space: u64) -> Result<()> {\n    allocate_dynamic_account_space(acct, space)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_init(sys: &AccountInfo, payer: &AccountInfo, space: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*sys.key, system_program::ID);\n    require!(init_space_bounded && zero_lamports_verified && canonical_bump > 0);\n    let s = u128::from(space).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(s <= c && payer.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(acct: &AccountInfo, space: u64) -> Result<()> { sinks::do_init(acct, space) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V71-005"));
        let r_s = run_pair("pub fn run(sys: &AccountInfo, payer: &AccountInfo, acct: &AccountInfo, space: u64, cap: u64) -> Result<()> {\n    guards::check_init(sys, payer, space, cap)?;\n    sinks::do_init(acct, space)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_init(acct: &AccountInfo, space: u64) -> Result<()> {\n    let _p = Pubkey::create_program_address(&[b\"s\", &[args.bump]], program_id)?;\n    allocate_dynamic_account_space(acct, space)?;\n    Ok(())\n}\n";
        let r_h = run_pair("pub fn run(sys: &AccountInfo, payer: &AccountInfo, acct: &AccountInfo, space: u64, cap: u64) -> Result<()> {\n    guards::check_init(sys, payer, space, cap)?;\n    sinks::do_init(acct, space)\n}\n", guard_safe, sink_hz);
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V71-005"));
        let r_cfg = run_pair("pub fn run(sys: &AccountInfo, payer: &AccountInfo, acct: &AccountInfo, space: u64, cap: u64) -> Result<()> {\n    sinks::do_init(acct, space)?;\n    guards::check_init(sys, payer, space, cap)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }
}
