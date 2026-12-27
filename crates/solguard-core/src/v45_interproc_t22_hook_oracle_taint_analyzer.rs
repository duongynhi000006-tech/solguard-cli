// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v5.0.0 -- Suite 45: Interprocedural Token-2022 Hook/Extension & Multi-Hop Oracle Taint (SG-V45-001..SG-V45-005).
//!
//! Powered by `v50_interproc_callgraph_taint_engine::InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::{
    evaluate_interproc_suite, InterprocCallGraph, InterprocRuleSpec,
};

pub const V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V45-001",
        name: "InterprocToken2022TransferHookReentrancyCeiTaint",
        category: AnalyzerCategory::InterprocT22HookOracleTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-841",
        short_description: "Cross-file Token-2022 hook transfer lacks transitive hook-program pin, CEI pre-commit state ordering, checked u128 vault debit, or reentrancy mutex",
        remediation: "Enforce transitive hook program pin, CEI ordering & ExtraMeta PDA check, checked u128 balance bound, and owner signer & reentrancy lock across the interprocedural call graph before reaching `ip_t22_hook_dispatch_v45`.",
    },
    RuleDescriptor {
        id: "SG-V45-002",
        name: "InterprocToken2022TransferFeeNominalCreditTaint",
        category: AnalyzerCategory::InterprocT22HookOracleTaint,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Cross-file Token-2022 fee-bearing deposit lacks transitive mint-program pin, post-fee net-delta verification, checked u128 fee deduction, or signer",
        remediation: "Enforce transitive mint program pin, fee bps & net-delta measurement, checked u128 net-credit cap, and depositor signer across the interprocedural call graph before reaching `ip_t22_fee_deposit_v45`.",
    },
    RuleDescriptor {
        id: "SG-V45-003",
        name: "InterprocToken2022PermDelegateAndCloseAuthTaint",
        category: AnalyzerCategory::InterprocT22HookOracleTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Cross-file Token-2022 collateral onboarding lacks transitive Token-2022 pin, PermanentDelegate/MintClose revocation check, checked u128 cap, or signer",
        remediation: "Enforce transitive Token-2022 program pin, PermDelegate/MintClose revocation, checked u128 collateral cap, and risk admin signer & blocklist check across the interprocedural call graph before reaching `ip_t22_onboard_mint_v45`.",
    },
    RuleDescriptor {
        id: "SG-V45-004",
        name: "InterprocMultiHopOracleStalenessAndConfTaint",
        category: AnalyzerCategory::InterprocT22HookOracleTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Multi-hop oracle pricing chain lacks transitive feed-program pin, slot-age freshness check, checked u128 confidence-ratio clamp, or circuit-breaker check",
        remediation: "Enforce transitive oracle program pin, freshness & positive-price check, checked u128 confidence bound, and keeper signer & pause breaker across the interprocedural call graph before reaching `ip_oracle_quote_settle_v45`.",
    },
    RuleDescriptor {
        id: "SG-V45-005",
        name: "InterprocOracleExponentScalingOverflowTaint",
        category: AnalyzerCategory::InterprocT22HookOracleTaint,
        default_severity: Severity::High,
        cwe: "CWE-190",
        short_description: "Cross-file oracle exponent normalizer lacks transitive feed pin, exponent-range clamp, checked u128 scaling math, or valuation breaker",
        remediation: "Enforce transitive feed ID pin, exponent range & nonzero denom, checked u128 scaled-price bound, and signer & halt breaker across the interprocedural call graph before reaching `ip_oracle_scale_expo_v45`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V45InterprocReport {
    pub t22_hook_reentrancy_sites: usize,
    pub t22_fee_credit_sites: usize,
    pub t22_perm_del_sites: usize,
    pub oracle_conf_taint_sites: usize,
    pub oracle_expo_scale_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [InterprocRuleSpec; 5] = [
    InterprocRuleSpec {
        rule: &V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES[0],
        sink_markers: &["ip_t22_hook_dispatch_v45"],
        guard_group_1: &["EXPECTED_IP_T22_HOOK_PROG"],
        guard_group_2: &["ip_cei_committed_before_hook && ip_hook_meta_pda_ok"],
        guard_group_3: &["ip_hook_debit_u128 <= ip_hook_bal_u128"],
        guard_group_4: &["ip_t22_owner.is_signer && !ip_hook_reentry_locked"],
        missing_label_1: "hook program pin",
        missing_label_2: "CEI ordering & ExtraMeta PDA check",
        missing_label_3: "checked u128 balance bound",
        missing_label_4: "owner signer & reentrancy lock",
    },
    InterprocRuleSpec {
        rule: &V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES[1],
        sink_markers: &["ip_t22_fee_deposit_v45"],
        guard_group_1: &["EXPECTED_IP_T22_FEE_MINT_PROG"],
        guard_group_2: &["ip_fee_bps_bounded && ip_net_delta_measured"],
        guard_group_3: &["ip_net_credited_u128 <= ip_actual_received_u128"],
        guard_group_4: &["ip_depositor_signer.is_signer"],
        missing_label_1: "mint program pin",
        missing_label_2: "fee bps & net-delta measurement",
        missing_label_3: "checked u128 net-credit cap",
        missing_label_4: "depositor signer",
    },
    InterprocRuleSpec {
        rule: &V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES[2],
        sink_markers: &["ip_t22_onboard_mint_v45"],
        guard_group_1: &["EXPECTED_IP_T22_COLLAT_PROG"],
        guard_group_2: &["ip_perm_delegate_none && ip_mint_close_none"],
        guard_group_3: &["ip_mint_cap_u128 <= ip_max_collat_u128"],
        guard_group_4: &["ip_risk_admin.is_signer && !ip_mint_blocked"],
        missing_label_1: "Token-2022 program pin",
        missing_label_2: "PermDelegate/MintClose revocation",
        missing_label_3: "checked u128 collateral cap",
        missing_label_4: "risk admin signer & blocklist check",
    },
    InterprocRuleSpec {
        rule: &V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES[3],
        sink_markers: &["ip_oracle_quote_settle_v45"],
        guard_group_1: &["EXPECTED_IP_ORACLE_PROG_ID"],
        guard_group_2: &["ip_oracle_age_fresh && ip_oracle_positive"],
        guard_group_3: &["ip_orc_conf_scaled_u128 <= ip_orc_limit_u128"],
        guard_group_4: &["ip_orc_keeper.is_signer && !ip_orc_paused"],
        missing_label_1: "oracle program pin",
        missing_label_2: "freshness & positive-price check",
        missing_label_3: "checked u128 confidence bound",
        missing_label_4: "keeper signer & pause breaker",
    },
    InterprocRuleSpec {
        rule: &V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES[4],
        sink_markers: &["ip_oracle_scale_expo_v45"],
        guard_group_1: &["EXPECTED_IP_EXPO_FEED_ID"],
        guard_group_2: &["ip_expo_in_safe_range && ip_denom_nonzero"],
        guard_group_3: &["ip_scaled_px_u128 <= ip_max_px_u128"],
        guard_group_4: &["ip_val_signer.is_signer && !ip_val_halted"],
        missing_label_1: "feed ID pin",
        missing_label_2: "exponent range & nonzero denom",
        missing_label_3: "checked u128 scaled-price bound",
        missing_label_4: "signer & halt breaker",
    },
];

pub fn analyze_v45_with_graph(parsed_files: &[ParsedSource], graph: &InterprocCallGraph) -> V45InterprocReport {
    let ev = evaluate_interproc_suite(parsed_files, graph, &SPECS);
    V45InterprocReport {
        t22_hook_reentrancy_sites: ev.site_counts[0],
        t22_fee_credit_sites: ev.site_counts[1],
        t22_perm_del_sites: ev.site_counts[2],
        oracle_conf_taint_sites: ev.site_counts[3],
        oracle_expo_scale_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v45_interproc_t22_hook_oracle_taint_workspace(parsed_files: &[ParsedSource]) -> V45InterprocReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v45_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v45_01_vuln_multihop_t22_hook_reentrancy_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_0(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_hook_dispatch_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.t22_hook_reentrancy_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V45-001");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v45_02_safe_cross_file_guard_t22_hook_reentrancy_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_0(amt, cap)?;\n    relay::hop_0(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v45/src/guards/guards.rs",
            "pub fn guard_0(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_hook_prog.key, EXPECTED_IP_T22_HOOK_PROG);\n    require!(ip_cei_committed_before_hook && ip_hook_meta_pda_ok, ProgramError::InvalidArgument);\n    let ip_hook_debit_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_hook_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_hook_debit_u128 <= ip_hook_bal_u128 && ip_t22_owner.is_signer && !ip_hook_reentry_locked, ProgramError::InvalidAccountData);\n    ip_hook_reentry_locked = true;\n    let _ = ip_hook_reentry_locked;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_hook_dispatch_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.t22_hook_reentrancy_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v45_03_vuln_multihop_t22_fee_credit_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_1(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_fee_deposit_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.t22_fee_credit_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V45-002");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v45_04_safe_cross_file_guard_t22_fee_credit_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_1(amt, cap)?;\n    relay::hop_1(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v45/src/guards/guards.rs",
            "pub fn guard_1(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_fee_prog.key, EXPECTED_IP_T22_FEE_MINT_PROG);\n    require!(ip_fee_bps_bounded && ip_net_delta_measured, ProgramError::InvalidArgument);\n    let ip_net_credited_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_actual_received_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_net_credited_u128 <= ip_actual_received_u128 && ip_depositor_signer.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_fee_deposit_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.t22_fee_credit_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v45_05_vuln_multihop_t22_perm_del_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_2(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_onboard_mint_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.t22_perm_del_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V45-003");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v45_06_safe_cross_file_guard_t22_perm_del_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_2(amt, cap)?;\n    relay::hop_2(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v45/src/guards/guards.rs",
            "pub fn guard_2(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_collat_prog.key, EXPECTED_IP_T22_COLLAT_PROG);\n    require!(ip_perm_delegate_none && ip_mint_close_none, ProgramError::InvalidArgument);\n    let ip_mint_cap_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_collat_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_mint_cap_u128 <= ip_max_collat_u128 && ip_risk_admin.is_signer && !ip_mint_blocked, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_t22_onboard_mint_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.t22_perm_del_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v45_07_vuln_multihop_oracle_conf_taint_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_3(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_quote_settle_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.oracle_conf_taint_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V45-004");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v45_08_safe_cross_file_guard_oracle_conf_taint_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_3(amt, cap)?;\n    relay::hop_3(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v45/src/guards/guards.rs",
            "pub fn guard_3(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_orc_prog.key, EXPECTED_IP_ORACLE_PROG_ID);\n    require!(ip_oracle_age_fresh && ip_oracle_positive, ProgramError::InvalidArgument);\n    let ip_orc_conf_scaled_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_orc_limit_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_orc_conf_scaled_u128 <= ip_orc_limit_u128 && ip_orc_keeper.is_signer && !ip_orc_paused, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_quote_settle_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.oracle_conf_taint_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v45_09_vuln_multihop_oracle_expo_scale_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_4(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_scale_expo_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.oracle_expo_scale_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V45-005");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v45_10_safe_cross_file_guard_oracle_expo_scale_sites() {
        let entry = ParsedSource::parse(
            "programs/v45/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_4(amt, cap)?;\n    relay::hop_4(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v45/src/guards/guards.rs",
            "pub fn guard_4(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_expo_feed.key, EXPECTED_IP_EXPO_FEED_ID);\n    require!(ip_expo_in_safe_range && ip_denom_nonzero, ProgramError::InvalidArgument);\n    let ip_scaled_px_u128 = u128::from(amt).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_px_u128 = u128::from(cap).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_scaled_px_u128 <= ip_max_px_u128 && ip_val_signer.is_signer && !ip_val_halted, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v45/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v45/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_oracle_scale_expo_v45(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.oracle_expo_scale_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v45_11_catalog_five_unique_rules() {
        assert_eq!(V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES.len(), 5);
        let mut ids: Vec<&str> = V45_INTERPROC_T22_HOOK_ORACLE_TAINT_RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 5);
    }

    #[test]
    fn test_v45_12_comments_and_strings_zero_fp() {
        let clean = ParsedSource::parse(
            "programs/v45/src/clean.rs",
            "// ip_t22_hook_dispatch_v45(1, 2)\npub fn noop() -> u64 { let _s = \"ip_t22_fee_deposit_v45(1, 2)\"; 42 }\n",
        );
        let rep = analyze_v45_interproc_t22_hook_oracle_taint_workspace(&[clean]);
        assert_eq!(rep.findings.len(), 0);
    }

}
