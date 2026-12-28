// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v10.0.0 -- Suite 70: Token-2022 CPI-Guard, Scaled-UI-Amount Multiplier Drift,
//! Interest-Bearing Rate Desync, MetadataPointer/GroupMember Spoof & Transfer-Hook ExtraAccountMeta Tamper
//! (`SG-V70-001..SG-V70-005`).
//!
//! Powered by `v100_sbf_cpi_authority_invariant_engine::evaluate_v100_sbf_cpi_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v100_sbf_cpi_authority_invariant_engine::{
    evaluate_v100_sbf_cpi_suite, V100HazardKind, V100SbfCpiRuleSpec,
};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;

pub const V70_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT_V100_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V70-001",
        name: "V100Token2022CpiGuardBypassAndDelegateDrain",
        category: AnalyzerCategory::Token2022CpiGuardTransferHookExtV100,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file Token-2022 `CpiGuard` / delegated transfer (`configure_t22_cpi_guard_policy` / `execute_t22_delegated_transfer` / `toggle_t22_cpi_guard_mode`) lacks `spl_token_2022::ID` pin, `CpiGuard` enabled & delegate-cap enforcement, checked `u128` transfer bound, owner signer, or contains explicit `disable_cpi_guard` / silent-unwrap hazard",
        remediation: "Pin `spl_token_2022::ID`, require `CpiGuard` enabled on user/vault token accounts (never call `disable_cpi_guard` in delegate flows), enforce checked `u128` transfer caps, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V70-002",
        name: "V100Token2022ScaledUiAmountMultiplierAccountingDrift",
        category: AnalyzerCategory::Token2022CpiGuardTransferHookExtV100,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file Token-2022 `ScaledUiAmount` accounting (`convert_scaled_ui_amount_to_raw` / `price_scaled_ui_token_collateral` / `update_t22_ui_amount_multiplier`) lacks `spl_token_2022::ID` pin, raw-base-units accounting & multiplier-cap check, checked `u128` conversion math, authority signer, or contains float / unchecked narrowing cast hazard",
        remediation: "Pin `spl_token_2022::ID`, perform all collateral/debt accounting strictly in raw base token units (never UI-scaled floats), validate multiplier bounds with checked `u128` arithmetic, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V70-003",
        name: "V100Token2022InterestBearingRateOracleDesync",
        category: AnalyzerCategory::Token2022CpiGuardTransferHookExtV100,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Cross-file Token-2022 `InterestBearingConfig` valuation (`accrue_t22_interest_bearing_balance` / `update_interest_bearing_mint_rate` / `value_interest_bearing_collateral`) lacks `spl_token_2022::ID` pin, rate-authority & monotonic timestamp + max-APR cap check, checked `u128` compounding math, rate-authority signer, or contains signed-time-cast / float hazard",
        remediation: "Pin `spl_token_2022::ID`, verify rate authority, monotonic `clock.unix_timestamp >= last_update_timestamp`, and bounded APR cap using checked `u128` integer math (no float or raw `as u64` timestamp casts), and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V70-004",
        name: "V100Token2022MetadataPointerAndGroupMemberSpoof",
        category: AnalyzerCategory::Token2022CpiGuardTransferHookExtV100,
        default_severity: Severity::High,
        cwe: "CWE-345",
        short_description: "Cross-file Token-2022 `MetadataPointer` / `TokenGroupMember` validation (`verify_t22_metadata_pointer_mint` / `bind_t22_token_group_member` / `validate_t22_collection_extension`) lacks `spl_token_2022::ID` pin, `metadata_address == mint.key()` & group-authority / `member_number <= max_size` check, checked `u128` size bound, authority signer, or contains silent-unwrap / raw-slice hazard",
        remediation: "Pin `spl_token_2022::ID`, verify `metadata_address == mint.key()` and group update authority plus `member_number <= max_size` with checked `u128` math, and require collection/group authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V70-005",
        name: "V100Token2022TransferHookExtraAccountMetaTamper",
        category: AnalyzerCategory::Token2022CpiGuardTransferHookExtV100,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file Token-2022 `ExtraAccountMetaList` setup (`v100_t22_hook_meta_list_setup` / `update_transfer_hook_extra_metas` / `resolve_t22_hook_extra_accounts`) lacks `spl_token_2022::ID` / hook program pin, canonical `[\"extra-account-metas\", mint]` PDA & `is_signer == false` extra-meta scrubbing, checked `u128` meta-count bound, mint-authority signer, or violates Bit `0x80` PDA/CPI proof",
        remediation: "Pin `spl_token_2022::ID` and hook program ID, derive `ExtraAccountMetaList` strictly via canonical PDA `[\"extra-account-metas\", mint]`, forbid signer escalation in extra metas, bound meta count with checked `u128` math, and require mint authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V70Token2022CpiGuardTransferHookExtReport {
    pub cpi_guard_sites: usize,
    pub scaled_ui_amount_sites: usize,
    pub interest_bearing_sites: usize,
    pub metadata_group_sites: usize,
    pub extra_account_meta_sites: usize,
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

const T22_SKIP: &[&str] = &[
    "token-2022/program/",
    "token-2022/interface/",
    "program/src/processor.rs",
    "program/src/extension/",
    "interface/src/",
];

const SPECS: [V100SbfCpiRuleSpec; 5] = [
    V100SbfCpiRuleSpec {
        rule: &V70_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT_V100_RULES[0],
        sink_markers: &[
            "configure_t22_cpi_guard_policy(",
            "execute_t22_delegated_transfer(",
            "toggle_t22_cpi_guard_mode(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "cpi_guard", "token"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &["spl_token_2022::ID", "Interface<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "cpi_guard_enforced",
            "delegate_cap_verified",
            "CpiGuard",
        ],
        checked_u128_guards: &["transfer_u128", "amount", "cap", "limit"],
        signer_replay_guards: &["is_signer", "Signer<", "owner", "authority"],
        forbidden_hazards: &[
            V100HazardKind::DisableCpiGuardCall,
            V100HazardKind::SilentUnwrapOrFallback,
            V100HazardKind::UnpinnedCpiTargetProgramId,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: true,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["cpi_guard_enforced"],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID pin",
        missing_invariant_label: "CpiGuard enforcement & delegate transfer cap",
        missing_u128_label: "checked u128 delegated transfer cap",
        missing_signer_label: "owner signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V70_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT_V100_RULES[1],
        sink_markers: &[
            "convert_scaled_ui_amount_to_raw(",
            "price_scaled_ui_token_collateral(",
            "update_t22_ui_amount_multiplier(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "scaled", "multiplier", "mint"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &["spl_token_2022::ID", "Interface<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "raw_base_units_only",
            "multiplier_bounds_ok",
            "ScaledUiAmountConfig",
        ],
        checked_u128_guards: &["raw_u128", "multiplier", "amount", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::FloatMathInFinancialPath,
            V100HazardKind::UncheckedNarrowingCast,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["raw_base_units_only"],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID pin",
        missing_invariant_label: "raw-base-units accounting & multiplier cap check",
        missing_u128_label: "checked u128 scaled-UI conversion math",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V70_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT_V100_RULES[2],
        sink_markers: &[
            "accrue_t22_interest_bearing_balance(",
            "update_interest_bearing_mint_rate(",
            "value_interest_bearing_collateral(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "interest", "rate", "mint"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &["spl_token_2022::ID", "Interface<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "rate_authority_verified",
            "apr_cap_verified",
            "timestamp_monotonic_ok",
        ],
        checked_u128_guards: &["interest_u128", "rate_bps", "amount", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "rate_authority", "authority"],
        forbidden_hazards: &[
            V100HazardKind::FloatMathInFinancialPath,
            V100HazardKind::ClockUnixTimestampUncheckedCast,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["rate_authority_verified"],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID pin",
        missing_invariant_label: "rate-authority, monotonic timestamp & max-APR cap check",
        missing_u128_label: "checked u128 interest compounding bound",
        missing_signer_label: "rate-authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V70_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT_V100_RULES[3],
        sink_markers: &[
            "verify_t22_metadata_pointer_mint(",
            "bind_t22_token_group_member(",
            "validate_t22_collection_extension(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "metadata", "group", "mint"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &["spl_token_2022::ID", "Interface<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "metadata_pointer_self_mint",
            "group_authority_verified",
            "member_size_within_cap",
        ],
        checked_u128_guards: &["size_u128", "member_count", "max_size", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "group_authority", "authority"],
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
        anchor_declarative_safe_markers: &["metadata_pointer_self_mint"],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID pin",
        missing_invariant_label: "metadata_address == mint & group max_size verification",
        missing_u128_label: "checked u128 group size bound",
        missing_signer_label: "group-authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V70_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT_V100_RULES[4],
        sink_markers: &[
            "v100_t22_hook_meta_list_setup(",
            "update_transfer_hook_extra_metas(",
            "resolve_t22_hook_extra_accounts(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "extra", "meta", "hook"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "spl_transfer_hook_interface::ID",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "extra_metas_canonical_pda",
            "extra_metas_no_signer_escalation",
            "find_program_address(",
            "canonical_bump",
        ],
        checked_u128_guards: &["meta_u128", "meta_count", "max_metas", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "mint_authority", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnvalidatedUserBumpSeedInPda,
            V100HazardKind::UnpinnedCpiTargetProgramId,
            V100HazardKind::UncheckedZeroCopyRawAccess,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: true,
        enforce_pda_canonical_bump_and_domain: true,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["extra_metas_canonical_pda"],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID / hook program pin",
        missing_invariant_label: "canonical ExtraAccountMetaList PDA & signer-flag scrubbing",
        missing_u128_label: "checked u128 extra-meta count cap",
        missing_signer_label: "mint-authority signer lock",
    },
];

pub fn analyze_v70_token2022_cpi_guard_transfer_hook_ext_v100(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V70Token2022CpiGuardTransferHookExtReport {
    let ev = evaluate_v100_sbf_cpi_suite(parsed_files, graph, &SPECS);
    V70Token2022CpiGuardTransferHookExtReport {
        cpi_guard_sites: ev.site_counts[0],
        scaled_ui_amount_sites: ev.site_counts[1],
        interest_bearing_sites: ev.site_counts[2],
        metadata_group_sites: ev.site_counts[3],
        extra_account_meta_sites: ev.site_counts[4],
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

    fn run_pair(entry: &str, guard: &str, sink: &str) -> V70Token2022CpiGuardTransferHookExtReport {
        let files = vec![
            ParsedSource::parse("programs/v70/src/instructions/entry.rs", entry),
            ParsedSource::parse("programs/v70/src/guards/guards.rs", guard),
            ParsedSource::parse("programs/v70/src/sinks/sinks.rs", sink),
        ];
        let g = InterprocCallGraph::build(&files);
        analyze_v70_token2022_cpi_guard_transfer_hook_ext_v100(&files, &g)
    }

    #[test]
    fn test_v70_01_cpi_guard_bypass_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_cg(token: &AccountInfo, amount: u64) -> Result<()> {\n    configure_t22_cpi_guard_policy(token, amount)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_cg(t22: &AccountInfo, owner: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*t22.key, spl_token_2022::ID);\n    require!(cpi_guard_enforced && delegate_cap_verified);\n    let a = u128::from(amount).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(a <= c && owner.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(token: &AccountInfo, amount: u64) -> Result<()> { sinks::do_cg(token, amount) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V70-001"));
        let r_s = run_pair(
            "pub fn run(t22: &AccountInfo, owner: &AccountInfo, token: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_cg(t22, owner, amount, cap)?;\n    sinks::do_cg(token, amount)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_cg(token: &AccountInfo, amount: u64) -> Result<()> {\n    disable_cpi_guard(token)?;\n    configure_t22_cpi_guard_policy(token, amount)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(t22: &AccountInfo, owner: &AccountInfo, token: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_cg(t22, owner, amount, cap)?;\n    sinks::do_cg(token, amount)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V70-001"));
        let r_cfg = run_pair(
            "pub fn run(t22: &AccountInfo, owner: &AccountInfo, token: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    sinks::do_cg(token, amount)?;\n    guards::check_cg(t22, owner, amount, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v70_02_scaled_ui_amount_drift_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_ui(mint: &AccountInfo, amount: u64) -> Result<()> {\n    convert_scaled_ui_amount_to_raw(mint, amount)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_ui(t22: &AccountInfo, auth: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*t22.key, spl_token_2022::ID);\n    require!(raw_base_units_only && multiplier_bounds_ok);\n    let a = u128::from(amount).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(a <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(mint: &AccountInfo, amount: u64) -> Result<()> { sinks::do_ui(mint, amount) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V70-002"));
        let r_s = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_ui(t22, auth, amount, cap)?;\n    sinks::do_ui(mint, amount)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_ui(mint: &AccountInfo, amount: u64) -> Result<()> {\n    let _scaled = (amount as f64) * 1.05;\n    convert_scaled_ui_amount_to_raw(mint, amount)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_ui(t22, auth, amount, cap)?;\n    sinks::do_ui(mint, amount)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V70-002"));
        let r_cfg = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    sinks::do_ui(mint, amount)?;\n    guards::check_ui(t22, auth, amount, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v70_03_interest_bearing_desync_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_ib(mint: &AccountInfo, amount: u64) -> Result<()> {\n    accrue_t22_interest_bearing_balance(mint, amount)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_ib(t22: &AccountInfo, auth: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*t22.key, spl_token_2022::ID);\n    require!(rate_authority_verified && apr_cap_verified && timestamp_monotonic_ok);\n    let a = u128::from(amount).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(a <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(mint: &AccountInfo, amount: u64) -> Result<()> { sinks::do_ib(mint, amount) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V70-003"));
        let r_s = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_ib(t22, auth, amount, cap)?;\n    sinks::do_ib(mint, amount)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_ib(mint: &AccountInfo, amount: u64) -> Result<()> {\n    let _ts = clock.unix_timestamp as u64;\n    accrue_t22_interest_bearing_balance(mint, amount)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_ib(t22, auth, amount, cap)?;\n    sinks::do_ib(mint, amount)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V70-003"));
        let r_cfg = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    sinks::do_ib(mint, amount)?;\n    guards::check_ib(t22, auth, amount, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v70_04_metadata_pointer_group_spoof_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_meta(mint: &AccountInfo, member_count: u64) -> Result<()> {\n    verify_t22_metadata_pointer_mint(mint, member_count)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_meta(t22: &AccountInfo, auth: &AccountInfo, member_count: u64, max_size: u64) -> Result<()> {\n    require_keys_eq!(*t22.key, spl_token_2022::ID);\n    require!(metadata_pointer_self_mint && group_authority_verified && member_size_within_cap);\n    let n = u128::from(member_count).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let m = u128::from(max_size).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(n <= m && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(mint: &AccountInfo, member_count: u64) -> Result<()> { sinks::do_meta(mint, member_count) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V70-004"));
        let r_s = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, member_count: u64, max_size: u64) -> Result<()> {\n    guards::check_meta(t22, auth, member_count, max_size)?;\n    sinks::do_meta(mint, member_count)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_meta(mint: &AccountInfo, member_count: u64) -> Result<()> {\n    let _m = read_meta(mint).unwrap_or_default();\n    verify_t22_metadata_pointer_mint(mint, member_count)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, member_count: u64, max_size: u64) -> Result<()> {\n    guards::check_meta(t22, auth, member_count, max_size)?;\n    sinks::do_meta(mint, member_count)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V70-004"));
        let r_cfg = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, member_count: u64, max_size: u64) -> Result<()> {\n    sinks::do_meta(mint, member_count)?;\n    guards::check_meta(t22, auth, member_count, max_size)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v70_05_extra_account_meta_tamper_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_em(mint: &AccountInfo, meta_count: u64) -> Result<()> {\n    v100_t22_hook_meta_list_setup(mint, meta_count)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_em(t22: &AccountInfo, auth: &AccountInfo, meta_count: u64, max_metas: u64) -> Result<()> {\n    require_keys_eq!(*t22.key, spl_token_2022::ID);\n    require!(extra_metas_canonical_pda && extra_metas_no_signer_escalation && canonical_bump > 0);\n    let n = u128::from(meta_count).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let m = u128::from(max_metas).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(n <= m && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(mint: &AccountInfo, meta_count: u64) -> Result<()> { sinks::do_em(mint, meta_count) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V70-005"));
        let r_s = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, meta_count: u64, max_metas: u64) -> Result<()> {\n    guards::check_em(t22, auth, meta_count, max_metas)?;\n    sinks::do_em(mint, meta_count)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_em(mint: &AccountInfo, meta_count: u64) -> Result<()> {\n    let _p = Pubkey::create_program_address(&[b\"extra\", &[args.bump]], program_id)?;\n    v100_t22_hook_meta_list_setup(mint, meta_count)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, meta_count: u64, max_metas: u64) -> Result<()> {\n    guards::check_em(t22, auth, meta_count, max_metas)?;\n    sinks::do_em(mint, meta_count)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V70-005"));
        let r_cfg = run_pair(
            "pub fn run(t22: &AccountInfo, auth: &AccountInfo, mint: &AccountInfo, meta_count: u64, max_metas: u64) -> Result<()> {\n    sinks::do_em(mint, meta_count)?;\n    guards::check_em(t22, auth, meta_count, max_metas)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }
}
