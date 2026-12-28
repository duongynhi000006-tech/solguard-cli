// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v10.0.0 -- Suite 68: Versioned v0 LUT Spoofing, Instruction-Sysvar Introspection,
//! Dynamic CPI Target Substitution, Unvalidated PDA User-Bump & `remaining_accounts` Privilege Containment
//! (`SG-V68-001..SG-V68-005`).
//!
//! Powered by `v100_sbf_cpi_authority_invariant_engine::evaluate_v100_sbf_cpi_suite` atop `InterprocCallGraph`
//! (full-byte 8-bit `0xff` provenance mask + 22 structural AST/CFG/CEI/CPI/PDA/LUT hazard detectors).
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v100_sbf_cpi_authority_invariant_engine::{
    evaluate_v100_sbf_cpi_suite, V100HazardKind, V100SbfCpiRuleSpec,
};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;

pub const V68_LUT_V0_TX_SYSVAR_CPI_SIGNER_V100_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V68-001",
        name: "V100LutAddressLookupTableExtensionAndAuthoritySpoof",
        category: AnalyzerCategory::LutV0TxSysvarCpiSignerV100,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file v0 `AddressLookupTable` extension/deactivation (`v100_alut_extend_accounts` / `deactivate_lookup_table_v100` / `freeze_lookup_table_v100` / `validate_lookup_table_accounts`) lacks `address_lookup_table::program::ID` pin, LUT authority & deactivation cooldown check, checked `u128` slot/index bound, authority signer, or contains `UnverifiedSysvarOrLutAccountKey` / silent-unwrap hazard",
        remediation: "Pin `address_lookup_table::program::ID`, verify LUT authority and freeze/deactivation cooldown slots before resolving v0 accounts, bound table indices with checked `u128` math, and require governance `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V68-002",
        name: "V100VersionedV0SysvarInstructionProgramSpoof",
        category: AnalyzerCategory::LutV0TxSysvarCpiSignerV100,
        default_severity: Severity::Critical,
        cwe: "CWE-290",
        short_description: "Cross-file v0 transaction `Instructions` sysvar introspection (`verify_v0_sysvar_instruction_chain` / `inspect_v0_sysvar_instructions` / `load_v0_relative_instruction`) lacks `sysvar::instructions::ID` pin, `ix.program_id` & discriminator parity check, checked `u128` index bound, authority signer, or contains `UnverifiedSysvarOrLutAccountKey` / raw-slice hazard",
        remediation: "Pin `sysvar::instructions::ID` (or `Sysvar<'info, Instructions>`), verify `ix.program_id`, 8-byte discriminator, and account keys on every introspected instruction with checked index math, and require authority signer.",
    },
    RuleDescriptor {
        id: "SG-V68-003",
        name: "V100CpiDynamicProgramIdAccountSubstitution",
        category: AnalyzerCategory::LutV0TxSysvarCpiSignerV100,
        default_severity: Severity::Critical,
        cwe: "CWE-285",
        short_description: "Cross-file arbitrary CPI dispatch (`invoke_dynamic_cpi_program` / `dispatch_cross_program_instruction` / `forward_arbitrary_cpi_call`) lacks allowlisted target program-ID pin, instruction-discriminator & writable-account bounds, checked `u128` transfer cap, authority signer, or contains `UnpinnedCpiTargetProgramId` / post-CPI state mutation hazard",
        remediation: "Pin the target CPI executable against an immutable program constant (`require_keys_eq!` / `Program<'info, T>`), commit state pre-CPI, enforce checked `u128` transfer limits, and require authority signer.",
    },
    RuleDescriptor {
        id: "SG-V68-004",
        name: "V100PdaCrossTenantSeedCollisionAndUnvalidatedBump",
        category: AnalyzerCategory::LutV0TxSysvarCpiSignerV100,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file PDA derivation or signing (`derive_vault_pda_with_user_bump` / `sign_cross_tenant_pda_transfer` / `resolve_pda_authority_seeds`) lacks program-ID pin, canonical bump (`find_program_address` / stored `state.bump`) & tenant/mint domain-separator seeds, checked `u128` cap, authority signer, or contains `UnvalidatedUserBumpSeedInPda` / non-canonical fallback hazard",
        remediation: "Derive PDAs with canonical bumps (`ctx.bumps` / `find_program_address` / stored `vault.bump`), include explicit domain-separator seeds (`mint`, `pool`, `owner`), enforce checked `u128` bounds, and never pass raw user-supplied bump parameters into `create_program_address`.",
    },
    RuleDescriptor {
        id: "SG-V68-005",
        name: "V100RemainingAccountsWritablePrivilegeEscalation",
        category: AnalyzerCategory::LutV0TxSysvarCpiSignerV100,
        default_severity: Severity::High,
        cwe: "CWE-269",
        short_description: "Cross-file `remaining_accounts` forwarding into CPI (`forward_remaining_accounts_cpi` / `process_dynamic_remaining_accounts` / `propagate_remaining_signer_flags`) lacks program-ID pin, explicit `is_signer == false` / `is_writable` scrubbing & duplicate-key check, checked `u128` account-count cap, authority signer, or violates Bit `0x80` CPI containment",
        remediation: "Pin the target CPI program ID, scrub every forwarded `remaining_accounts` entry (`!acct.is_signer`, allowlisted owner/writable flags, unique key deduplication), bound count with checked `u128` math, and require authority signer.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V68LutV0TxSysvarCpiSignerReport {
    pub lut_authority_sites: usize,
    pub sysvar_introspection_sites: usize,
    pub dynamic_cpi_dispatch_sites: usize,
    pub pda_user_bump_sites: usize,
    pub remaining_accounts_cpi_sites: usize,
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
        rule: &V68_LUT_V0_TX_SYSVAR_CPI_SIGNER_V100_RULES[0],
        sink_markers: &[
            "v100_alut_extend_accounts(",
            "deactivate_lookup_table_v100(",
            "freeze_lookup_table_v100(",
            "validate_lookup_table_accounts(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "lookup_table", "lut"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "address_lookup_table::program::ID",
            "ADDRESS_LOOKUP_TABLE_PROGRAM_ID",
            "require_keys_eq!",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "lut_authority_verified",
            "lut_cooldown_elapsed",
            "lookup_table_verified",
            "deactivation_slot",
        ],
        checked_u128_guards: &["lut_idx", "slot", "cap", "max_entries", "count"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnverifiedSysvarOrLutAccountKey,
            V100HazardKind::SilentUnwrapOrFallback,
            V100HazardKind::UncheckedZeroCopyRawAccess,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: true,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["lut_authority_verified"],
        catch_single_fn_hazard: true,
        missing_authority_label: "address_lookup_table::program::ID pin",
        missing_invariant_label: "LUT authority & deactivation-slot cooldown check",
        missing_u128_label: "checked u128 LUT slot/index bound",
        missing_signer_label: "LUT authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V68_LUT_V0_TX_SYSVAR_CPI_SIGNER_V100_RULES[1],
        sink_markers: &[
            "verify_v0_sysvar_instruction_chain(",
            "inspect_v0_sysvar_instructions(",
            "load_v0_relative_instruction(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "sysvar", "ix"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "sysvar::instructions::ID",
            "Sysvar<'info, Instructions>",
            "require_keys_eq!",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "sysvar_instructions_pinned",
            "ix_program_id_verified",
            "ix.program_id ==",
            "discriminator_matched",
        ],
        checked_u128_guards: &["ix_idx", "current_idx", "cap", "max_ix", "len"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnverifiedSysvarOrLutAccountKey,
            V100HazardKind::UncheckedZeroCopyRawAccess,
            V100HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: true,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["sysvar_instructions_pinned"],
        catch_single_fn_hazard: true,
        missing_authority_label: "sysvar::instructions::ID pin",
        missing_invariant_label: "ix.program_id & discriminator parity check",
        missing_u128_label: "checked u128 instruction-index bound",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V68_LUT_V0_TX_SYSVAR_CPI_SIGNER_V100_RULES[2],
        sink_markers: &[
            "invoke_dynamic_cpi_program(",
            "dispatch_cross_program_instruction(",
            "forward_arbitrary_cpi_call(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "CpiContext", "program"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "spl_token::ID",
            "spl_token_2022::ID",
            "system_program::ID",
            "allowlisted_program",
            "require_keys_eq!",
            "Program<",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "cpi_program_pinned",
            "cpi_discriminator_allowlisted",
            "writable_accounts_bounded",
        ],
        checked_u128_guards: &["cpi_u128", "amount", "cap", "limit"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnpinnedCpiTargetProgramId,
            V100HazardKind::StateMutationAfterExternalCpi,
            V100HazardKind::PostCpiStaleStateRead,
        ],
        enforce_cei_reentrancy_order: true,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: true,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["cpi_program_pinned"],
        catch_single_fn_hazard: true,
        missing_authority_label: "allowlisted CPI target program-ID pin",
        missing_invariant_label: "CPI discriminator & writable-account policy",
        missing_u128_label: "checked u128 CPI transfer bound",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V68_LUT_V0_TX_SYSVAR_CPI_SIGNER_V100_RULES[3],
        sink_markers: &[
            "derive_vault_pda_with_user_bump(",
            "sign_cross_tenant_pda_transfer(",
            "resolve_pda_authority_seeds(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "pda", "bump", "seeds"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "crate::ID",
            "require_keys_eq!",
            "Program<",
            "Account<",
        ],
        protocol_invariant_guards: &[
            "pda_domain_separated",
            "canonical_bump",
            "find_program_address(",
            "ctx.bumps",
            "state.bump",
        ],
        checked_u128_guards: &["pda_u128", "amount", "cap", "limit"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnvalidatedUserBumpSeedInPda,
            V100HazardKind::NonCanonicalCreatePdaFallback,
            V100HazardKind::EmptyOrUncheckedSignerSeeds,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: true,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["pda_domain_separated"],
        catch_single_fn_hazard: true,
        missing_authority_label: "program-ID pin",
        missing_invariant_label: "canonical PDA bump & cross-tenant domain-separator seeds",
        missing_u128_label: "checked u128 vault cap",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V68_LUT_V0_TX_SYSVAR_CPI_SIGNER_V100_RULES[4],
        sink_markers: &[
            "forward_remaining_accounts_cpi(",
            "process_dynamic_remaining_accounts(",
            "propagate_remaining_signer_flags(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "remaining_accounts"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "spl_token::ID",
            "require_keys_eq!",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "remaining_scrubbed",
            "remaining_writable_allowlisted",
            "is_signer == false",
            "unique_keys.insert",
        ],
        checked_u128_guards: &["rem_count", "count", "cap", "max_accounts"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnpinnedCpiTargetProgramId,
            V100HazardKind::UncheckedZeroCopyRawAccess,
            V100HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: true,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["remaining_scrubbed"],
        catch_single_fn_hazard: true,
        missing_authority_label: "CPI target program-ID pin",
        missing_invariant_label: "remaining_accounts signer/writable scrubbing & key dedup",
        missing_u128_label: "checked u128 remaining_accounts count cap",
        missing_signer_label: "authority signer lock",
    },
];

pub fn analyze_v68_lut_v0_tx_sysvar_cpi_signer_v100(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V68LutV0TxSysvarCpiSignerReport {
    let ev = evaluate_v100_sbf_cpi_suite(parsed_files, graph, &SPECS);
    V68LutV0TxSysvarCpiSignerReport {
        lut_authority_sites: ev.site_counts[0],
        sysvar_introspection_sites: ev.site_counts[1],
        dynamic_cpi_dispatch_sites: ev.site_counts[2],
        pda_user_bump_sites: ev.site_counts[3],
        remaining_accounts_cpi_sites: ev.site_counts[4],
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

    fn run_pair(entry: &str, guard: &str, sink: &str) -> V68LutV0TxSysvarCpiSignerReport {
        let files = vec![
            ParsedSource::parse("programs/v68/src/instructions/entry.rs", entry),
            ParsedSource::parse("programs/v68/src/guards/guards.rs", guard),
            ParsedSource::parse("programs/v68/src/sinks/sinks.rs", sink),
        ];
        let g = InterprocCallGraph::build(&files);
        analyze_v68_lut_v0_tx_sysvar_cpi_signer_v100(&files, &g)
    }

    #[test]
    fn test_v68_01_lut_extension_authority_spoof_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_lut(lut: &AccountInfo, slot: u64) -> Result<()> {\n    v100_alut_extend_accounts(lut, slot)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_lut(prog: &AccountInfo, auth: &AccountInfo, slot: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*prog.key, address_lookup_table::program::ID);\n    require!(lut_authority_verified && lut_cooldown_elapsed);\n    let s = u128::from(slot).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(s <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(lut: &AccountInfo, slot: u64) -> Result<()> { sinks::do_lut(lut, slot) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V68-001"));
        let r_s = run_pair(
            "pub fn run(prog: &AccountInfo, auth: &AccountInfo, lut: &AccountInfo, slot: u64, cap: u64) -> Result<()> {\n    guards::check_lut(prog, auth, slot, cap)?;\n    sinks::do_lut(lut, slot)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0, "{:?}", r_s.findings);
        assert_eq!(r_s.provenance_8bit_verified_paths, 1);

        let sink_hz = "pub fn do_lut(lut: &AccountInfo, slot: u64) -> Result<()> {\n    let _x = extend_lookup_table(lut, slot).unwrap_or_default();\n    v100_alut_extend_accounts(lut, slot)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(prog: &AccountInfo, auth: &AccountInfo, lut: &AccountInfo, slot: u64, cap: u64) -> Result<()> {\n    guards::check_lut(prog, auth, slot, cap)?;\n    sinks::do_lut(lut, slot)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V68-001"));
        assert_eq!(r_h.ast_hazard_blocked_paths, 1);

        let r_cfg = run_pair(
            "pub fn run(prog: &AccountInfo, auth: &AccountInfo, lut: &AccountInfo, slot: u64, cap: u64) -> Result<()> {\n    sinks::do_lut(lut, slot)?;\n    guards::check_lut(prog, auth, slot, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert!(r_cfg.findings.iter().any(|f| f.rule_id == "SG-V68-001"));
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v68_02_sysvar_instruction_program_spoof_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_ix(ix_acct: &AccountInfo, ix_idx: u64) -> Result<()> {\n    verify_v0_sysvar_instruction_chain(ix_acct, ix_idx)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_ix(ix_acct: &AccountInfo, auth: &AccountInfo, ix_idx: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ix_acct.key, sysvar::instructions::ID);\n    require!(sysvar_instructions_pinned && ix_program_id_verified);\n    let i = u128::from(ix_idx).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(i <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(ix_acct: &AccountInfo, ix_idx: u64) -> Result<()> { sinks::do_ix(ix_acct, ix_idx) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V68-002"));
        let r_s = run_pair(
            "pub fn run(ix_acct: &AccountInfo, auth: &AccountInfo, ix_idx: u64, cap: u64) -> Result<()> {\n    guards::check_ix(ix_acct, auth, ix_idx, cap)?;\n    sinks::do_ix(ix_acct, ix_idx)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_ix(ix_acct: &AccountInfo, ix_idx: u64) -> Result<()> {\n    let _raw = load_instruction_at_checked(0, ix_acct)?;\n    verify_v0_sysvar_instruction_chain(ix_acct, ix_idx)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(ix_acct: &AccountInfo, auth: &AccountInfo, ix_idx: u64, cap: u64) -> Result<()> {\n    guards::check_ix(ix_acct, auth, ix_idx, cap)?;\n    sinks::do_ix(ix_acct, ix_idx)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V68-002"));
        let r_cfg = run_pair(
            "pub fn run(ix_acct: &AccountInfo, auth: &AccountInfo, ix_idx: u64, cap: u64) -> Result<()> {\n    sinks::do_ix(ix_acct, ix_idx)?;\n    guards::check_ix(ix_acct, auth, ix_idx, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v68_03_dynamic_cpi_program_substitution_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_cpi(prog: &AccountInfo, vault: &AccountInfo, amount: u64) -> Result<()> {\n    invoke_dynamic_cpi_program(prog, vault, amount)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_cpi(prog: &AccountInfo, auth: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*prog.key, spl_token_2022::ID);\n    require!(cpi_program_pinned && cpi_discriminator_allowlisted);\n    let a = u128::from(amount).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(a <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(prog: &AccountInfo, vault: &AccountInfo, amount: u64) -> Result<()> { sinks::do_cpi(prog, vault, amount) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V68-003"));
        let r_s = run_pair(
            "pub fn run(prog: &AccountInfo, auth: &AccountInfo, vault: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_cpi(prog, auth, amount, cap)?;\n    sinks::do_cpi(prog, vault, amount)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_cpi(target_program: &AccountInfo, vault: &AccountInfo, amount: u64) -> Result<()> {\n    invoke(&ix, &[target_program.clone(), vault.clone()])?;\n    invoke_dynamic_cpi_program(target_program, vault, amount)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(prog: &AccountInfo, auth: &AccountInfo, vault: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_cpi(prog, auth, amount, cap)?;\n    sinks::do_cpi(prog, vault, amount)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V68-003"));
        let r_cfg = run_pair(
            "pub fn run(prog: &AccountInfo, auth: &AccountInfo, vault: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    sinks::do_cpi(prog, vault, amount)?;\n    guards::check_cpi(prog, auth, amount, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v68_04_pda_unvalidated_user_bump_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_pda(vault: &AccountInfo, amount: u64) -> Result<()> {\n    derive_vault_pda_with_user_bump(vault, amount)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_pda(vault: &AccountInfo, auth: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*vault.owner, crate::ID);\n    require!(pda_domain_separated && canonical_bump > 0);\n    let a = u128::from(amount).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(a <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(vault: &AccountInfo, amount: u64) -> Result<()> { sinks::do_pda(vault, amount) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V68-004"));
        let r_s = run_pair(
            "pub fn run(vault: &AccountInfo, auth: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_pda(vault, auth, amount, cap)?;\n    sinks::do_pda(vault, amount)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_pda(vault: &AccountInfo, amount: u64) -> Result<()> {\n    let _p = Pubkey::create_program_address(&[b\"vault\", &[args.bump]], program_id)?;\n    derive_vault_pda_with_user_bump(vault, amount)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(vault: &AccountInfo, auth: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_pda(vault, auth, amount, cap)?;\n    sinks::do_pda(vault, amount)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V68-004"));
        let r_cfg = run_pair(
            "pub fn run(vault: &AccountInfo, auth: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    sinks::do_pda(vault, amount)?;\n    guards::check_pda(vault, auth, amount, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v68_05_remaining_accounts_escalation_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_rem(remaining_accounts: &[AccountInfo], count: u64) -> Result<()> {\n    forward_remaining_accounts_cpi(remaining_accounts, count)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_rem(prog: &AccountInfo, auth: &AccountInfo, count: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*prog.key, spl_token_2022::ID);\n    require!(remaining_scrubbed && remaining_writable_allowlisted);\n    let n = u128::from(count).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(n <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(remaining_accounts: &[AccountInfo], count: u64) -> Result<()> { sinks::do_rem(remaining_accounts, count) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V68-005"));
        let r_s = run_pair(
            "pub fn run(prog: &AccountInfo, auth: &AccountInfo, remaining_accounts: &[AccountInfo], count: u64, cap: u64) -> Result<()> {\n    guards::check_rem(prog, auth, count, cap)?;\n    sinks::do_rem(remaining_accounts, count)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_rem(target_program: &AccountInfo, remaining_accounts: &[AccountInfo], count: u64) -> Result<()> {\n    invoke(&ix, &[target_program.clone()])?;\n    forward_remaining_accounts_cpi(remaining_accounts, count)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(prog: &AccountInfo, auth: &AccountInfo, target_program: &AccountInfo, remaining_accounts: &[AccountInfo], count: u64, cap: u64) -> Result<()> {\n    guards::check_rem(prog, auth, count, cap)?;\n    sinks::do_rem(target_program, remaining_accounts, count)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V68-005"));
        let r_cfg = run_pair(
            "pub fn run(prog: &AccountInfo, auth: &AccountInfo, remaining_accounts: &[AccountInfo], count: u64, cap: u64) -> Result<()> {\n    sinks::do_rem(remaining_accounts, count)?;\n    guards::check_rem(prog, auth, count, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }
}
