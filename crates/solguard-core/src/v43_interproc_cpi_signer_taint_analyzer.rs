// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v5.0.0 -- Suite 43: Multi-Hop Cross-File CPI & Signer Privilege Escalation Taint (SG-V43-001..SG-V43-005).
//!
//! Powered by `v50_interproc_callgraph_taint_engine::InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::{
    evaluate_interproc_suite, InterprocCallGraph, InterprocRuleSpec,
};

pub const V43_INTERPROC_CPI_SIGNER_TAINT_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V43-001",
        name: "InterprocMultiHopUnvalidatedCpiTargetTaint",
        category: AnalyzerCategory::InterprocCpiSignerTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Multi-hop interprocedural CPI dispatch lacks transitive target program-ID pin, executable check, checked u128 transfer cap, or caller signer",
        remediation: "Enforce transitive program-ID pin, executable/owner check, checked u128 transfer cap, and caller signer & pause lock across the interprocedural call graph before reaching `ip_cpi_target_dispatch_v43`.",
    },
    RuleDescriptor {
        id: "SG-V43-002",
        name: "InterprocCrossFilePdaSignerPrivilegeLeak",
        category: AnalyzerCategory::InterprocCpiSignerTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file signed-PDA vault helper lacks transitive authority pin, canonical PDA seed verification, checked u128 withdrawal limit, or signer lock",
        remediation: "Enforce transitive vault program pin, canonical PDA bump & owner check, checked u128 sweep limit, and admin signer & replay lock across the interprocedural call graph before reaching `ip_pda_signed_sweep_v43`.",
    },
    RuleDescriptor {
        id: "SG-V43-003",
        name: "InterprocRemainingAccountsTaintRelayEscalation",
        category: AnalyzerCategory::InterprocCpiSignerTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-843",
        short_description: "Multi-hop extra-accounts slice relay lacks transitive program-ID pin, owner/discriminator/dedup validation, checked u128 slice bound, or signer",
        remediation: "Enforce transitive slice owner pin, discriminator & dedup check, checked u128 slice cap, and batch signer & freeze lock across the interprocedural call graph before reaching `ip_relay_extra_slice_v43`.",
    },
    RuleDescriptor {
        id: "SG-V43-004",
        name: "InterprocPostCpiStaleAccountReloadPropagation",
        category: AnalyzerCategory::InterprocCpiSignerTaint,
        default_severity: Severity::High,
        cwe: "CWE-362",
        short_description: "Cross-file post-CPI state consumer lacks transitive program-ID pin, post-CPI reload barrier, checked u128 balance delta reconciliation, or signer",
        remediation: "Enforce transitive token program pin, post-CPI reload barrier, checked u128 delta check, and caller signer check across the interprocedural call graph before reaching `ip_read_post_cpi_state_v43`.",
    },
    RuleDescriptor {
        id: "SG-V43-005",
        name: "InterprocCpiReturnDataCrossFileSpoofTaint",
        category: AnalyzerCategory::InterprocCpiSignerTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file CPI return-data consumer lacks transitive emitter program-ID pin, payload length/schema check, checked u128 output bound, or replay lock",
        remediation: "Enforce transitive return-data emitter pin, return-data length/schema check, checked u128 value cap, and authority signer & consumption lock across the interprocedural call graph before reaching `ip_consume_ret_bytes_v43`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V43InterprocReport {
    pub cpi_target_taint_sites: usize,
    pub pda_signer_leak_sites: usize,
    pub rem_accounts_relay_sites: usize,
    pub post_cpi_reload_sites: usize,
    pub cpi_return_data_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [InterprocRuleSpec; 5] = [
    InterprocRuleSpec {
        rule: &V43_INTERPROC_CPI_SIGNER_TAINT_RULES[0],
        sink_markers: &["ip_cpi_target_dispatch_v43"],
        guard_group_1: &["EXPECTED_IP_CPI_CALLEE_ID"],
        guard_group_2: &["ip_callee_executable_ok && ip_callee_owner_ok"],
        guard_group_3: &["ip_cpi_amt_u128 <= ip_cpi_max_cap_u128"],
        guard_group_4: &["ip_cpi_caller.is_signer && !ip_cpi_halted"],
        missing_label_1: "transitive program-ID pin",
        missing_label_2: "executable/owner check",
        missing_label_3: "checked u128 transfer cap",
        missing_label_4: "caller signer & pause lock",
    },
    InterprocRuleSpec {
        rule: &V43_INTERPROC_CPI_SIGNER_TAINT_RULES[1],
        sink_markers: &["ip_pda_signed_sweep_v43"],
        guard_group_1: &["EXPECTED_IP_VAULT_PDA_PROG_ID"],
        guard_group_2: &["ip_pda_canonical_bump_ok && ip_vault_owner_matches"],
        guard_group_3: &["ip_sweep_u128 <= ip_vault_limit_u128"],
        guard_group_4: &["ip_vault_admin.is_signer && !ip_sweep_settled"],
        missing_label_1: "vault program pin",
        missing_label_2: "canonical PDA bump & owner check",
        missing_label_3: "checked u128 sweep limit",
        missing_label_4: "admin signer & replay lock",
    },
    InterprocRuleSpec {
        rule: &V43_INTERPROC_CPI_SIGNER_TAINT_RULES[2],
        sink_markers: &["ip_relay_extra_slice_v43"],
        guard_group_1: &["EXPECTED_IP_EXTRA_SLICE_OWNER"],
        guard_group_2: &["ip_extra_disc_verified && ip_extra_keys_deduped"],
        guard_group_3: &["ip_slice_len_u128 <= ip_max_slice_u128"],
        guard_group_4: &["ip_batch_signer.is_signer && !ip_slice_frozen"],
        missing_label_1: "slice owner pin",
        missing_label_2: "discriminator & dedup check",
        missing_label_3: "checked u128 slice cap",
        missing_label_4: "batch signer & freeze lock",
    },
    InterprocRuleSpec {
        rule: &V43_INTERPROC_CPI_SIGNER_TAINT_RULES[3],
        sink_markers: &["ip_read_post_cpi_state_v43"],
        guard_group_1: &["EXPECTED_IP_RELOAD_TOKEN_PROG"],
        guard_group_2: &["ip_post_cpi_reloaded_ok && ip_state_epoch_fresh"],
        guard_group_3: &["ip_delta_after_u128 >= ip_min_delta_u128"],
        guard_group_4: &["ip_reload_caller.is_signer"],
        missing_label_1: "token program pin",
        missing_label_2: "post-CPI reload barrier",
        missing_label_3: "checked u128 delta check",
        missing_label_4: "caller signer check",
    },
    InterprocRuleSpec {
        rule: &V43_INTERPROC_CPI_SIGNER_TAINT_RULES[4],
        sink_markers: &["ip_consume_ret_bytes_v43"],
        guard_group_1: &["EXPECTED_IP_RET_EMITTER_ID"],
        guard_group_2: &["ip_ret_len_exact && ip_ret_schema_valid"],
        guard_group_3: &["ip_ret_val_u128 <= ip_ret_max_u128"],
        guard_group_4: &["ip_ret_authority.is_signer && !ip_ret_consumed"],
        missing_label_1: "return-data emitter pin",
        missing_label_2: "return-data length/schema check",
        missing_label_3: "checked u128 value cap",
        missing_label_4: "authority signer & consumption lock",
    },
];

pub fn analyze_v43_with_graph(parsed_files: &[ParsedSource], graph: &InterprocCallGraph) -> V43InterprocReport {
    let ev = evaluate_interproc_suite(parsed_files, graph, &SPECS);
    V43InterprocReport {
        cpi_target_taint_sites: ev.site_counts[0],
        pda_signer_leak_sites: ev.site_counts[1],
        rem_accounts_relay_sites: ev.site_counts[2],
        post_cpi_reload_sites: ev.site_counts[3],
        cpi_return_data_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v43_interproc_cpi_signer_taint_workspace(parsed_files: &[ParsedSource]) -> V43InterprocReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v43_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v43_01_vuln_multihop_cpi_target_taint_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_0(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_cpi_target_dispatch_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.cpi_target_taint_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V43-001");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v43_02_safe_cross_file_guard_cpi_target_taint_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_0(amt, cap)?;\n    relay::hop_0(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v43/src/guards/guards.rs",
            "pub fn guard_0(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_callee_ref.key, EXPECTED_IP_CPI_CALLEE_ID);\n    require!(ip_callee_executable_ok && ip_callee_owner_ok, ProgramError::InvalidArgument);\n    let ip_cpi_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_cpi_max_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_cpi_amt_u128 <= ip_cpi_max_cap_u128 && ip_cpi_caller.is_signer && !ip_cpi_halted, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_cpi_target_dispatch_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.cpi_target_taint_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v43_03_vuln_multihop_pda_signer_leak_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_1(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_pda_signed_sweep_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.pda_signer_leak_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V43-002");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v43_04_safe_cross_file_guard_pda_signer_leak_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_1(amt, cap)?;\n    relay::hop_1(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v43/src/guards/guards.rs",
            "pub fn guard_1(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_vault_prog.key, EXPECTED_IP_VAULT_PDA_PROG_ID);\n    require!(ip_pda_canonical_bump_ok && ip_vault_owner_matches, ProgramError::InvalidArgument);\n    let ip_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_vault_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_sweep_u128 <= ip_vault_limit_u128 && ip_vault_admin.is_signer && !ip_sweep_settled, ProgramError::InvalidAccountData);\n    ip_sweep_settled = true;\n    let _ = ip_sweep_settled;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_pda_signed_sweep_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.pda_signer_leak_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v43_05_vuln_multihop_rem_accounts_relay_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_2(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_relay_extra_slice_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.rem_accounts_relay_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V43-003");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v43_06_safe_cross_file_guard_rem_accounts_relay_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_2(amt, cap)?;\n    relay::hop_2(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v43/src/guards/guards.rs",
            "pub fn guard_2(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_slice_owner.key, EXPECTED_IP_EXTRA_SLICE_OWNER);\n    require!(ip_extra_disc_verified && ip_extra_keys_deduped, ProgramError::InvalidArgument);\n    let ip_slice_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_slice_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_slice_len_u128 <= ip_max_slice_u128 && ip_batch_signer.is_signer && !ip_slice_frozen, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_relay_extra_slice_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.rem_accounts_relay_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v43_07_vuln_multihop_post_cpi_reload_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_3(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_read_post_cpi_state_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.post_cpi_reload_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V43-004");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v43_08_safe_cross_file_guard_post_cpi_reload_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_3(amt, cap)?;\n    relay::hop_3(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v43/src/guards/guards.rs",
            "pub fn guard_3(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_reload_prog.key, EXPECTED_IP_RELOAD_TOKEN_PROG);\n    require!(ip_post_cpi_reloaded_ok && ip_state_epoch_fresh, ProgramError::InvalidArgument);\n    let ip_delta_after_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_min_delta_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_delta_after_u128 >= ip_min_delta_u128 && ip_reload_caller.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_read_post_cpi_state_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.post_cpi_reload_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v43_09_vuln_multihop_cpi_return_data_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_4(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_consume_ret_bytes_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.cpi_return_data_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V43-005");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v43_10_safe_cross_file_guard_cpi_return_data_sites() {
        let entry = ParsedSource::parse(
            "programs/v43/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_4(amt, cap)?;\n    relay::hop_4(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v43/src/guards/guards.rs",
            "pub fn guard_4(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_ret_emitter.key, EXPECTED_IP_RET_EMITTER_ID);\n    require!(ip_ret_len_exact && ip_ret_schema_valid, ProgramError::InvalidArgument);\n    let ip_ret_val_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_ret_max_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_ret_val_u128 <= ip_ret_max_u128 && ip_ret_authority.is_signer && !ip_ret_consumed, ProgramError::InvalidAccountData);\n    ip_ret_consumed = true;\n    let _ = ip_ret_consumed;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v43/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v43/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_consume_ret_bytes_v43(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.cpi_return_data_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v43_11_catalog_five_unique_rules() {
        assert_eq!(V43_INTERPROC_CPI_SIGNER_TAINT_RULES.len(), 5);
        let mut ids: Vec<&str> = V43_INTERPROC_CPI_SIGNER_TAINT_RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 5);
    }

    #[test]
    fn test_v43_12_comments_and_strings_zero_fp() {
        let clean = ParsedSource::parse(
            "programs/v43/src/clean.rs",
            "// ip_cpi_target_dispatch_v43(1, 2)\npub fn noop() -> u64 { let _s = \"ip_pda_signed_sweep_v43(1, 2)\"; 42 }\n",
        );
        let rep = analyze_v43_interproc_cpi_signer_taint_workspace(&[clean]);
        assert_eq!(rep.findings.len(), 0);
    }

}
