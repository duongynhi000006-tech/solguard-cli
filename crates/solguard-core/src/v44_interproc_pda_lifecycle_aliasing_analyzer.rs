// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v5.0.0 -- Suite 44: Cross-Instruction PDA Derivation, Lifecycle Revival & Account Aliasing (SG-V44-001..SG-V44-005).
//!
//! Powered by `v50_interproc_callgraph_taint_engine::InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::{
    evaluate_interproc_suite, InterprocCallGraph, InterprocRuleSpec,
};

pub const V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V44-001",
        name: "CrossIxPdaSeedDomainCollisionGraph",
        category: AnalyzerCategory::InterprocPdaLifecycleAliasing,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file PDA derivation lacks transitive program-ID pin, fixed domain-tag & canonical bump guard, checked u128 seed-length bound, or signer",
        remediation: "Enforce transitive PDA owner program pin, domain-tag & canonical bump check, checked u128 seed-length cap, and creator signer check across the interprocedural call graph before reaching `ip_derive_domain_pda_v44`.",
    },
    RuleDescriptor {
        id: "SG-V44-002",
        name: "CrossIxAccountCloseRevivalTombstoneMismatch",
        category: AnalyzerCategory::InterprocPdaLifecycleAliasing,
        default_severity: Severity::Critical,
        cwe: "CWE-672",
        short_description: "Cross-file account-closure helper lacks transitive recipient pin, tombstone zero-wipe & system-assign guard, checked u128 sweep balance, or replay lock",
        remediation: "Enforce transitive close recipient pin, tombstone wipe & system reassign, checked u128 balance match, and close authority & single-close lock across the interprocedural call graph before reaching `ip_close_vault_tombstone_v44`.",
    },
    RuleDescriptor {
        id: "SG-V44-003",
        name: "CrossIxDuplicateWritableAccountAliasingTaint",
        category: AnalyzerCategory::InterprocPdaLifecycleAliasing,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Cross-file mutable pair debit/credit helper lacks transitive program pin, strict src != dst key inequality, checked u128 conservation, or signer",
        remediation: "Enforce transitive ledger program pin, src != dst anti-aliasing check, checked u128 debit/credit conservation, and ledger owner signer across the interprocedural call graph before reaching `ip_transfer_pair_ledger_v44`.",
    },
    RuleDescriptor {
        id: "SG-V44-004",
        name: "CrossIxReallocResizeRentAndZeroInitTaint",
        category: AnalyzerCategory::InterprocPdaLifecycleAliasing,
        default_severity: Severity::High,
        cwe: "CWE-131",
        short_description: "Cross-file account resize helper lacks transitive owner pin, zero-init & max-size guard, checked u128 rent-exemption top-up, or payer signer",
        remediation: "Enforce transitive resize owner pin, zero-init & max-size cap, checked u128 rent-exemption floor, and payer signer check across the interprocedural call graph before reaching `ip_resize_state_buf_v44`.",
    },
    RuleDescriptor {
        id: "SG-V44-005",
        name: "CrossIxInitIfNeededAuthorityTakeoverTaint",
        category: AnalyzerCategory::InterprocPdaLifecycleAliasing,
        default_severity: Severity::Critical,
        cwe: "CWE-285",
        short_description: "Cross-file lazy-init helper lacks transitive authority pin, single-initialization version guard, checked u128 schema size, or creator signer lock",
        remediation: "Enforce transitive init authority pin, schema version & unoccupied disc check, checked u128 space bound, and creator signer & single-init lock across the interprocedural call graph before reaching `ip_lazy_init_vault_v44`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V44InterprocReport {
    pub pda_seed_domain_sites: usize,
    pub close_revival_sites: usize,
    pub duplicate_alias_sites: usize,
    pub realloc_resize_sites: usize,
    pub lazy_init_takeover_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [InterprocRuleSpec; 5] = [
    InterprocRuleSpec {
        rule: &V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES[0],
        sink_markers: &["ip_derive_domain_pda_v44"],
        guard_group_1: &["EXPECTED_IP_PDA_OWNER_PROG"],
        guard_group_2: &["ip_pda_domain_tag_ok && ip_pda_bump_canonical"],
        guard_group_3: &["ip_seed_len_u128 <= ip_max_seed_u128"],
        guard_group_4: &["ip_pda_creator.is_signer"],
        missing_label_1: "PDA owner program pin",
        missing_label_2: "domain-tag & canonical bump check",
        missing_label_3: "checked u128 seed-length cap",
        missing_label_4: "creator signer check",
    },
    InterprocRuleSpec {
        rule: &V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES[1],
        sink_markers: &["ip_close_vault_tombstone_v44"],
        guard_group_1: &["EXPECTED_IP_CLOSE_RECIPIENT"],
        guard_group_2: &["ip_tombstone_wiped && ip_owner_reassigned_sys"],
        guard_group_3: &["ip_close_sweep_u128 == ip_expected_bal_u128"],
        guard_group_4: &["ip_close_auth.is_signer && !ip_account_closed"],
        missing_label_1: "close recipient pin",
        missing_label_2: "tombstone wipe & system reassign",
        missing_label_3: "checked u128 balance match",
        missing_label_4: "close authority & single-close lock",
    },
    InterprocRuleSpec {
        rule: &V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES[2],
        sink_markers: &["ip_transfer_pair_ledger_v44"],
        guard_group_1: &["EXPECTED_IP_LEDGER_PROG_ID"],
        guard_group_2: &["ip_src_dst_distinct && ip_both_owners_match"],
        guard_group_3: &["ip_debit_u128 == ip_credit_u128"],
        guard_group_4: &["ip_ledger_owner.is_signer"],
        missing_label_1: "ledger program pin",
        missing_label_2: "src != dst anti-aliasing check",
        missing_label_3: "checked u128 debit/credit conservation",
        missing_label_4: "ledger owner signer",
    },
    InterprocRuleSpec {
        rule: &V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES[3],
        sink_markers: &["ip_resize_state_buf_v44"],
        guard_group_1: &["EXPECTED_IP_RESIZE_OWNER_ID"],
        guard_group_2: &["ip_resize_zero_init_ok && ip_resize_within_cap"],
        guard_group_3: &["ip_rent_after_u128 >= ip_rent_min_u128"],
        guard_group_4: &["ip_resize_payer.is_signer"],
        missing_label_1: "resize owner pin",
        missing_label_2: "zero-init & max-size cap",
        missing_label_3: "checked u128 rent-exemption floor",
        missing_label_4: "payer signer check",
    },
    InterprocRuleSpec {
        rule: &V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES[4],
        sink_markers: &["ip_lazy_init_vault_v44"],
        guard_group_1: &["EXPECTED_IP_INIT_AUTHORITY"],
        guard_group_2: &["ip_schema_ver_exact && ip_disc_unoccupied"],
        guard_group_3: &["ip_init_space_u128 >= ip_min_space_u128"],
        guard_group_4: &["ip_init_creator.is_signer && !ip_vault_initialized"],
        missing_label_1: "init authority pin",
        missing_label_2: "schema version & unoccupied disc check",
        missing_label_3: "checked u128 space bound",
        missing_label_4: "creator signer & single-init lock",
    },
];

pub fn analyze_v44_with_graph(parsed_files: &[ParsedSource], graph: &InterprocCallGraph) -> V44InterprocReport {
    let ev = evaluate_interproc_suite(parsed_files, graph, &SPECS);
    V44InterprocReport {
        pda_seed_domain_sites: ev.site_counts[0],
        close_revival_sites: ev.site_counts[1],
        duplicate_alias_sites: ev.site_counts[2],
        realloc_resize_sites: ev.site_counts[3],
        lazy_init_takeover_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v44_interproc_pda_lifecycle_aliasing_workspace(parsed_files: &[ParsedSource]) -> V44InterprocReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v44_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v44_01_vuln_multihop_pda_seed_domain_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_0(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_derive_domain_pda_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, relay, sink]);
        assert_eq!(rep.pda_seed_domain_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V44-001");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v44_02_safe_cross_file_guard_pda_seed_domain_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_0(amt, cap)?;\n    relay::hop_0(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v44/src/guards/guards.rs",
            "pub fn guard_0(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_pda_prog.key, EXPECTED_IP_PDA_OWNER_PROG);\n    require!(ip_pda_domain_tag_ok && ip_pda_bump_canonical, ProgramError::InvalidArgument);\n    let ip_seed_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_seed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_seed_len_u128 <= ip_max_seed_u128 && ip_pda_creator.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_derive_domain_pda_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.pda_seed_domain_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v44_03_vuln_multihop_close_revival_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_1(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_close_vault_tombstone_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, relay, sink]);
        assert_eq!(rep.close_revival_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V44-002");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v44_04_safe_cross_file_guard_close_revival_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_1(amt, cap)?;\n    relay::hop_1(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v44/src/guards/guards.rs",
            "pub fn guard_1(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_close_dest.key, EXPECTED_IP_CLOSE_RECIPIENT);\n    require!(ip_tombstone_wiped && ip_owner_reassigned_sys, ProgramError::InvalidArgument);\n    let ip_close_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_expected_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_close_sweep_u128 == ip_expected_bal_u128 && ip_close_auth.is_signer && !ip_account_closed, ProgramError::InvalidAccountData);\n    ip_account_closed = true;\n    let _ = ip_account_closed;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_close_vault_tombstone_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.close_revival_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v44_05_vuln_multihop_duplicate_alias_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_2(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_transfer_pair_ledger_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, relay, sink]);
        assert_eq!(rep.duplicate_alias_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V44-003");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v44_06_safe_cross_file_guard_duplicate_alias_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_2(amt, cap)?;\n    relay::hop_2(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v44/src/guards/guards.rs",
            "pub fn guard_2(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_ledger_prog.key, EXPECTED_IP_LEDGER_PROG_ID);\n    require!(ip_src_dst_distinct && ip_both_owners_match, ProgramError::InvalidArgument);\n    let ip_debit_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_credit_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_debit_u128 == ip_credit_u128 && ip_ledger_owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_transfer_pair_ledger_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.duplicate_alias_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v44_07_vuln_multihop_realloc_resize_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_3(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_resize_state_buf_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, relay, sink]);
        assert_eq!(rep.realloc_resize_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V44-004");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v44_08_safe_cross_file_guard_realloc_resize_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_3(amt, cap)?;\n    relay::hop_3(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v44/src/guards/guards.rs",
            "pub fn guard_3(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_resize_owner.key, EXPECTED_IP_RESIZE_OWNER_ID);\n    require!(ip_resize_zero_init_ok && ip_resize_within_cap, ProgramError::InvalidArgument);\n    let ip_rent_after_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_rent_min_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_rent_after_u128 >= ip_rent_min_u128 && ip_resize_payer.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_resize_state_buf_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.realloc_resize_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v44_09_vuln_multihop_lazy_init_takeover_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_4(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_lazy_init_vault_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, relay, sink]);
        assert_eq!(rep.lazy_init_takeover_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V44-005");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v44_10_safe_cross_file_guard_lazy_init_takeover_sites() {
        let entry = ParsedSource::parse(
            "programs/v44/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_4(amt, cap)?;\n    relay::hop_4(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v44/src/guards/guards.rs",
            "pub fn guard_4(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_init_auth.key, EXPECTED_IP_INIT_AUTHORITY);\n    require!(ip_schema_ver_exact && ip_disc_unoccupied, ProgramError::InvalidArgument);\n    let ip_init_space_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_min_space_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_init_space_u128 >= ip_min_space_u128 && ip_init_creator.is_signer && !ip_vault_initialized, ProgramError::InvalidAccountData);\n    ip_vault_initialized = true;\n    let _ = ip_vault_initialized;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v44/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v44/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_lazy_init_vault_v44(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.lazy_init_takeover_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v44_11_catalog_five_unique_rules() {
        assert_eq!(V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES.len(), 5);
        let mut ids: Vec<&str> = V44_INTERPROC_PDA_LIFECYCLE_ALIASING_RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 5);
    }

    #[test]
    fn test_v44_12_comments_and_strings_zero_fp() {
        let clean = ParsedSource::parse(
            "programs/v44/src/clean.rs",
            "// ip_derive_domain_pda_v44(1, 2)\npub fn noop() -> u64 { let _s = \"ip_close_vault_tombstone_v44(1, 2)\"; 42 }\n",
        );
        let rep = analyze_v44_interproc_pda_lifecycle_aliasing_workspace(&[clean]);
        assert_eq!(rep.findings.len(), 0);
    }

}
