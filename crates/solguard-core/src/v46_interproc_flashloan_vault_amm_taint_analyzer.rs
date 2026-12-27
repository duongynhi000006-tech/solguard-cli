// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v5.0.0 -- Suite 46: Cross-Instruction Flash-Loan, Vault Share-Math & AMM/Perp Invariant Taint (SG-V46-001..SG-V46-005).
//!
//! Powered by `v50_interproc_callgraph_taint_engine::InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::{
    evaluate_interproc_suite, InterprocCallGraph, InterprocRuleSpec,
};

pub const V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V46-001",
        name: "CrossIxFlashLoanBorrowRepayIntrospectionGraph",
        category: AnalyzerCategory::InterprocFlashloanVaultAmmTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-841",
        short_description: "Cross-file flash-borrow helper lacks transitive sysvar-ix program pin, paired repay-instruction match, checked u128 principal+fee invariant, or active lock",
        remediation: "Enforce transitive sysvar-ix program pin, paired repay-ix verification, checked u128 principal+fee invariant, and borrower signer & flash-active lock across the interprocedural call graph before reaching `ip_flash_borrow_dispatch_v46`.",
    },
    RuleDescriptor {
        id: "SG-V46-002",
        name: "CrossIxVaultDepositWithdrawRoundingAsymmetry",
        category: AnalyzerCategory::InterprocFlashloanVaultAmmTaint,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Cross-file vault share helper lacks transitive vault pin, virtual-offset anti-inflation guard, checked u128 protocol-favorable rounding, or signer",
        remediation: "Enforce transitive vault program pin, virtual-offset & rounding check, checked u128 min-shares bound, and depositor signer & pause check across the interprocedural call graph before reaching `ip_vault_share_settle_v46`.",
    },
    RuleDescriptor {
        id: "SG-V46-003",
        name: "InterprocAmmConstantProductSlippageBypassTaint",
        category: AnalyzerCategory::InterprocFlashloanVaultAmmTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Multi-hop AMM swap router lacks transitive pool-program pin, deadline & min-out check, checked u128 constant-product invariant, or trader signer",
        remediation: "Enforce transitive AMM pool program pin, deadline & positive min-out, checked u128 k-invariant, and trader signer & halt guard across the interprocedural call graph before reaching `ip_amm_swap_route_v46`.",
    },
    RuleDescriptor {
        id: "SG-V46-004",
        name: "InterprocPerpHealthMarginAndFundingSkewTaint",
        category: AnalyzerCategory::InterprocFlashloanVaultAmmTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file perp position helper lacks transitive perp-program pin, funding-rate clamp, checked u128 maintenance-margin check, or signer",
        remediation: "Enforce transitive perp program pin, funding clamp & fresh mark, checked u128 margin invariant, and owner signer & reduce-only check across the interprocedural call graph before reaching `ip_perp_update_margin_v46`.",
    },
    RuleDescriptor {
        id: "SG-V46-005",
        name: "InterprocLendingLiquidationBadDebtSeizeTaint",
        category: AnalyzerCategory::InterprocFlashloanVaultAmmTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file lending liquidation helper lacks transitive lending-program pin, close-factor & bonus bounds, checked u128 seize ceiling, or replay lock",
        remediation: "Enforce transitive lending program pin, close-factor & bonus caps, checked u128 seize ceiling, and liquidator signer & replay lock across the interprocedural call graph before reaching `ip_lending_seize_collat_v46`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V46InterprocReport {
    pub flash_introspect_sites: usize,
    pub vault_rounding_sites: usize,
    pub amm_k_slippage_sites: usize,
    pub perp_margin_sites: usize,
    pub lending_liq_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [InterprocRuleSpec; 5] = [
    InterprocRuleSpec {
        rule: &V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES[0],
        sink_markers: &["ip_flash_borrow_dispatch_v46"],
        guard_group_1: &["EXPECTED_IP_SYSVAR_IX_ID"],
        guard_group_2: &["ip_repay_ix_matched && ip_same_prog_repay"],
        guard_group_3: &["ip_repay_due_u128 >= ip_borrowed_u128"],
        guard_group_4: &["ip_flash_borrower.is_signer && !ip_flash_active"],
        missing_label_1: "sysvar-ix program pin",
        missing_label_2: "paired repay-ix verification",
        missing_label_3: "checked u128 principal+fee invariant",
        missing_label_4: "borrower signer & flash-active lock",
    },
    InterprocRuleSpec {
        rule: &V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES[1],
        sink_markers: &["ip_vault_share_settle_v46"],
        guard_group_1: &["EXPECTED_IP_VAULT_PROG_ID"],
        guard_group_2: &["ip_virtual_offset_active && ip_rounding_favorable"],
        guard_group_3: &["ip_shares_out_u128 >= ip_min_shares_u128"],
        guard_group_4: &["ip_vault_depositor.is_signer && !ip_vault_paused"],
        missing_label_1: "vault program pin",
        missing_label_2: "virtual-offset & rounding check",
        missing_label_3: "checked u128 min-shares bound",
        missing_label_4: "depositor signer & pause check",
    },
    InterprocRuleSpec {
        rule: &V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES[2],
        sink_markers: &["ip_amm_swap_route_v46"],
        guard_group_1: &["EXPECTED_IP_AMM_POOL_PROG"],
        guard_group_2: &["ip_swap_deadline_ok && ip_min_out_positive"],
        guard_group_3: &["ip_k_after_u128 >= ip_k_before_u128"],
        guard_group_4: &["ip_swap_trader.is_signer && !ip_amm_halted"],
        missing_label_1: "AMM pool program pin",
        missing_label_2: "deadline & positive min-out",
        missing_label_3: "checked u128 k-invariant",
        missing_label_4: "trader signer & halt guard",
    },
    InterprocRuleSpec {
        rule: &V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES[3],
        sink_markers: &["ip_perp_update_margin_v46"],
        guard_group_1: &["EXPECTED_IP_PERP_PROG_ID"],
        guard_group_2: &["ip_funding_clamped && ip_mark_fresh"],
        guard_group_3: &["ip_margin_eq_u128 >= ip_maint_req_u128"],
        guard_group_4: &["ip_perp_owner.is_signer && !ip_perp_reduce_only"],
        missing_label_1: "perp program pin",
        missing_label_2: "funding clamp & fresh mark",
        missing_label_3: "checked u128 margin invariant",
        missing_label_4: "owner signer & reduce-only check",
    },
    InterprocRuleSpec {
        rule: &V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES[4],
        sink_markers: &["ip_lending_seize_collat_v46"],
        guard_group_1: &["EXPECTED_IP_LENDING_PROG_ID"],
        guard_group_2: &["ip_close_factor_ok && ip_liq_bonus_bounded"],
        guard_group_3: &["ip_seize_val_u128 <= ip_max_seize_u128"],
        guard_group_4: &["ip_liquidator.is_signer && !ip_liq_settled"],
        missing_label_1: "lending program pin",
        missing_label_2: "close-factor & bonus caps",
        missing_label_3: "checked u128 seize ceiling",
        missing_label_4: "liquidator signer & replay lock",
    },
];

pub fn analyze_v46_with_graph(parsed_files: &[ParsedSource], graph: &InterprocCallGraph) -> V46InterprocReport {
    let ev = evaluate_interproc_suite(parsed_files, graph, &SPECS);
    V46InterprocReport {
        flash_introspect_sites: ev.site_counts[0],
        vault_rounding_sites: ev.site_counts[1],
        amm_k_slippage_sites: ev.site_counts[2],
        perp_margin_sites: ev.site_counts[3],
        lending_liq_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v46_interproc_flashloan_vault_amm_taint_workspace(parsed_files: &[ParsedSource]) -> V46InterprocReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v46_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v46_01_vuln_multihop_flash_introspect_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_0(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_flash_borrow_dispatch_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.flash_introspect_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V46-001");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v46_02_safe_cross_file_guard_flash_introspect_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_0(amt, cap)?;\n    relay::hop_0(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v46/src/guards/guards.rs",
            "pub fn guard_0(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_sysvar_ref.key, EXPECTED_IP_SYSVAR_IX_ID);\n    require!(ip_repay_ix_matched && ip_same_prog_repay, ProgramError::InvalidArgument);\n    let ip_repay_due_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_borrowed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_repay_due_u128 >= ip_borrowed_u128 && ip_flash_borrower.is_signer && !ip_flash_active, ProgramError::InvalidAccountData);\n    ip_flash_active = true;\n    let _ = ip_flash_active;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_flash_borrow_dispatch_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.flash_introspect_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v46_03_vuln_multihop_vault_rounding_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_1(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_vault_share_settle_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.vault_rounding_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V46-002");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v46_04_safe_cross_file_guard_vault_rounding_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_1(amt, cap)?;\n    relay::hop_1(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v46/src/guards/guards.rs",
            "pub fn guard_1(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_vlt_prog.key, EXPECTED_IP_VAULT_PROG_ID);\n    require!(ip_virtual_offset_active && ip_rounding_favorable, ProgramError::InvalidArgument);\n    let ip_shares_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_min_shares_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_shares_out_u128 >= ip_min_shares_u128 && ip_vault_depositor.is_signer && !ip_vault_paused, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_vault_share_settle_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.vault_rounding_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v46_05_vuln_multihop_amm_k_slippage_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_2(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_amm_swap_route_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.amm_k_slippage_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V46-003");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v46_06_safe_cross_file_guard_amm_k_slippage_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_2(amt, cap)?;\n    relay::hop_2(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v46/src/guards/guards.rs",
            "pub fn guard_2(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_amm_prog.key, EXPECTED_IP_AMM_POOL_PROG);\n    require!(ip_swap_deadline_ok && ip_min_out_positive, ProgramError::InvalidArgument);\n    let ip_k_after_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_k_before_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_k_after_u128 >= ip_k_before_u128 && ip_swap_trader.is_signer && !ip_amm_halted, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_amm_swap_route_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.amm_k_slippage_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v46_07_vuln_multihop_perp_margin_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_3(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_perp_update_margin_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.perp_margin_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V46-004");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v46_08_safe_cross_file_guard_perp_margin_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_3(amt, cap)?;\n    relay::hop_3(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v46/src/guards/guards.rs",
            "pub fn guard_3(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_perp_prog.key, EXPECTED_IP_PERP_PROG_ID);\n    require!(ip_funding_clamped && ip_mark_fresh, ProgramError::InvalidArgument);\n    let ip_margin_eq_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_maint_req_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_margin_eq_u128 >= ip_maint_req_u128 && ip_perp_owner.is_signer && !ip_perp_reduce_only, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_perp_update_margin_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.perp_margin_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v46_09_vuln_multihop_lending_liq_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_4(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_lending_seize_collat_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.lending_liq_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V46-005");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v46_10_safe_cross_file_guard_lending_liq_sites() {
        let entry = ParsedSource::parse(
            "programs/v46/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_4(amt, cap)?;\n    relay::hop_4(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v46/src/guards/guards.rs",
            "pub fn guard_4(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_lend_prog.key, EXPECTED_IP_LENDING_PROG_ID);\n    require!(ip_close_factor_ok && ip_liq_bonus_bounded, ProgramError::InvalidArgument);\n    let ip_seize_val_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_seize_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_seize_val_u128 <= ip_max_seize_u128 && ip_liquidator.is_signer && !ip_liq_settled, ProgramError::InvalidAccountData);\n    ip_liq_settled = true;\n    let _ = ip_liq_settled;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v46/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v46/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_lending_seize_collat_v46(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.lending_liq_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v46_11_catalog_five_unique_rules() {
        assert_eq!(V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES.len(), 5);
        let mut ids: Vec<&str> = V46_INTERPROC_FLASHLOAN_VAULT_AMM_TAINT_RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 5);
    }

    #[test]
    fn test_v46_12_comments_and_strings_zero_fp() {
        let clean = ParsedSource::parse(
            "programs/v46/src/clean.rs",
            "// ip_flash_borrow_dispatch_v46(1, 2)\npub fn noop() -> u64 { let _s = \"ip_vault_share_settle_v46(1, 2)\"; 42 }\n",
        );
        let rep = analyze_v46_interproc_flashloan_vault_amm_taint_workspace(&[clean]);
        assert_eq!(rep.findings.len(), 0);
    }

}
