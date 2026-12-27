// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v5.0.0 -- Suite 47: Interprocedural Governance, Bridge/VAA, ZK-Nullifier & SVM Runtime Taint (SG-V47-001..SG-V47-005).
//!
//! Powered by `v50_interproc_callgraph_taint_engine::InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::{
    evaluate_interproc_suite, InterprocCallGraph, InterprocRuleSpec,
};

pub const V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V47-001",
        name: "InterprocGovernanceFlashVoteQuorumAndTimelockTaint",
        category: AnalyzerCategory::InterprocGovBridgeZkSvmTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Cross-file DAO execution helper lacks transitive realm-program pin, snapshot-slot & timelock ETA check, checked u128 quorum weight, or single-exec lock",
        remediation: "Enforce transitive governance realm pin, snapshot & timelock ETA check, checked u128 quorum weight, and executor signer & single-exec lock across the interprocedural call graph before reaching `ip_gov_exec_proposal_v47`.",
    },
    RuleDescriptor {
        id: "SG-V47-002",
        name: "InterprocBridgeVaaEmitterAndNonceReplayTaint",
        category: AnalyzerCategory::InterprocGovBridgeZkSvmTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file bridge settlement helper lacks transitive bridge-program pin, emitter/chain domain check, checked u128 rate-limit cap, or VAA replay bit",
        remediation: "Enforce transitive bridge program pin, emitter & source chain pin, checked u128 rate-limit cap, and relayer signer & replay lock across the interprocedural call graph before reaching `ip_xchain_settle_msg_v47`.",
    },
    RuleDescriptor {
        id: "SG-V47-003",
        name: "InterprocZkCompressionNullifierAndProofTaint",
        category: AnalyzerCategory::InterprocGovBridgeZkSvmTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-347",
        short_description: "Cross-file ZK state-transition helper lacks transitive verifier-program pin, Groth16 validity-proof check, checked u128 root-window bound, or nullifier lock",
        remediation: "Enforce transitive ZK verifier program pin, Groth16 proof & tree pin, checked u128 root-window cap, and prover signer & nullifier lock across the interprocedural call graph before reaching `ip_zk_settle_state_v47`.",
    },
    RuleDescriptor {
        id: "SG-V47-004",
        name: "InterprocBlinksNonceOrderAndPaymasterCapTaint",
        category: AnalyzerCategory::InterprocGovBridgeZkSvmTaint,
        default_severity: Severity::High,
        cwe: "CWE-294",
        short_description: "Cross-file Blinks paymaster relayer lacks transitive sponsor-program pin, index-0 nonce order & domain check, checked u128 fee ceiling, or replay lock",
        remediation: "Enforce transitive sponsor program pin, ix0 nonce order & domain check, checked u128 fee ceiling, and sponsor signer & replay lock across the interprocedural call graph before reaching `ip_blink_sponsor_exec_v47`.",
    },
    RuleDescriptor {
        id: "SG-V47-005",
        name: "InterprocAgaveV2AlutAndUpgradeAuthorityTaint",
        category: AnalyzerCategory::InterprocGovBridgeZkSvmTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Cross-file SVM Agave v2 ALUT/upgrade helper lacks transitive loader-program pin, frozen authority & timelock check, checked u128 size cap, or multisig signer",
        remediation: "Enforce transitive SVM loader program pin, ALUT freeze & timelock check, checked u128 binary/data cap, and multisig signer check across the interprocedural call graph before reaching `ip_svm_alut_upgrade_v47`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V47InterprocReport {
    pub gov_timelock_sites: usize,
    pub bridge_vaa_sites: usize,
    pub zk_nullifier_sites: usize,
    pub blinks_paymaster_sites: usize,
    pub agave_alut_upgrade_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [InterprocRuleSpec; 5] = [
    InterprocRuleSpec {
        rule: &V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES[0],
        sink_markers: &["ip_gov_exec_proposal_v47"],
        guard_group_1: &["EXPECTED_IP_GOV_REALM_PROG"],
        guard_group_2: &["ip_snapshot_locked && ip_timelock_eta_passed"],
        guard_group_3: &["ip_votes_for_u128 >= ip_quorum_min_u128"],
        guard_group_4: &["ip_gov_executor.is_signer && !ip_prop_executed"],
        missing_label_1: "governance realm pin",
        missing_label_2: "snapshot & timelock ETA check",
        missing_label_3: "checked u128 quorum weight",
        missing_label_4: "executor signer & single-exec lock",
    },
    InterprocRuleSpec {
        rule: &V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES[1],
        sink_markers: &["ip_xchain_settle_msg_v47"],
        guard_group_1: &["EXPECTED_IP_BRIDGE_PROG_ID"],
        guard_group_2: &["ip_emitter_pinned && ip_src_chain_exact"],
        guard_group_3: &["ip_bridge_amt_u128 <= ip_rate_cap_u128"],
        guard_group_4: &["ip_relayer_signer.is_signer && !ip_vaa_replayed"],
        missing_label_1: "bridge program pin",
        missing_label_2: "emitter & source chain pin",
        missing_label_3: "checked u128 rate-limit cap",
        missing_label_4: "relayer signer & replay lock",
    },
    InterprocRuleSpec {
        rule: &V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES[2],
        sink_markers: &["ip_zk_settle_state_v47"],
        guard_group_1: &["EXPECTED_IP_ZK_VERIFIER_ID"],
        guard_group_2: &["ip_groth16_ok && ip_addr_tree_pinned"],
        guard_group_3: &["ip_root_seq_u128 <= ip_max_root_u128"],
        guard_group_4: &["ip_zk_prover.is_signer && !ip_nullifier_used"],
        missing_label_1: "ZK verifier program pin",
        missing_label_2: "Groth16 proof & tree pin",
        missing_label_3: "checked u128 root-window cap",
        missing_label_4: "prover signer & nullifier lock",
    },
    InterprocRuleSpec {
        rule: &V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES[3],
        sink_markers: &["ip_blink_sponsor_exec_v47"],
        guard_group_1: &["EXPECTED_IP_SPONSOR_PROG_ID"],
        guard_group_2: &["ip_ix0_nonce_ok && ip_blink_domain_ok"],
        guard_group_3: &["ip_sponsor_fee_u128 <= ip_max_fee_u128"],
        guard_group_4: &["ip_sponsor_signer.is_signer && !ip_blink_replayed"],
        missing_label_1: "sponsor program pin",
        missing_label_2: "ix0 nonce order & domain check",
        missing_label_3: "checked u128 fee ceiling",
        missing_label_4: "sponsor signer & replay lock",
    },
    InterprocRuleSpec {
        rule: &V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES[4],
        sink_markers: &["ip_svm_alut_upgrade_v47"],
        guard_group_1: &["EXPECTED_IP_SVM_LOADER_ID"],
        guard_group_2: &["ip_alut_frozen_ok && ip_upgrade_timelock_ok"],
        guard_group_3: &["ip_svm_bytes_u128 <= ip_svm_max_bytes_u128"],
        guard_group_4: &["ip_svm_multisig.is_signer"],
        missing_label_1: "SVM loader program pin",
        missing_label_2: "ALUT freeze & timelock check",
        missing_label_3: "checked u128 binary/data cap",
        missing_label_4: "multisig signer check",
    },
];

pub fn analyze_v47_with_graph(parsed_files: &[ParsedSource], graph: &InterprocCallGraph) -> V47InterprocReport {
    let ev = evaluate_interproc_suite(parsed_files, graph, &SPECS);
    V47InterprocReport {
        gov_timelock_sites: ev.site_counts[0],
        bridge_vaa_sites: ev.site_counts[1],
        zk_nullifier_sites: ev.site_counts[2],
        blinks_paymaster_sites: ev.site_counts[3],
        agave_alut_upgrade_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(parsed_files: &[ParsedSource]) -> V47InterprocReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v47_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v47_01_vuln_multihop_gov_timelock_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_0(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_gov_exec_proposal_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.gov_timelock_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V47-001");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v47_02_safe_cross_file_guard_gov_timelock_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_0(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_0(amt, cap)?;\n    relay::hop_0(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v47/src/guards/guards.rs",
            "pub fn guard_0(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_gov_prog.key, EXPECTED_IP_GOV_REALM_PROG);\n    require!(ip_snapshot_locked && ip_timelock_eta_passed, ProgramError::InvalidArgument);\n    let ip_votes_for_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_quorum_min_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_votes_for_u128 >= ip_quorum_min_u128 && ip_gov_executor.is_signer && !ip_prop_executed, ProgramError::InvalidAccountData);\n    ip_prop_executed = true;\n    let _ = ip_prop_executed;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_0(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_0(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_0(amt: u64, cap: u64) -> Result<()> {\n    ip_gov_exec_proposal_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.gov_timelock_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v47_03_vuln_multihop_bridge_vaa_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_1(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_xchain_settle_msg_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.bridge_vaa_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V47-002");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v47_04_safe_cross_file_guard_bridge_vaa_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_1(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_1(amt, cap)?;\n    relay::hop_1(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v47/src/guards/guards.rs",
            "pub fn guard_1(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_bridge_prog.key, EXPECTED_IP_BRIDGE_PROG_ID);\n    require!(ip_emitter_pinned && ip_src_chain_exact, ProgramError::InvalidArgument);\n    let ip_bridge_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_rate_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_bridge_amt_u128 <= ip_rate_cap_u128 && ip_relayer_signer.is_signer && !ip_vaa_replayed, ProgramError::InvalidAccountData);\n    ip_vaa_replayed = true;\n    let _ = ip_vaa_replayed;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_1(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_1(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_1(amt: u64, cap: u64) -> Result<()> {\n    ip_xchain_settle_msg_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.bridge_vaa_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v47_05_vuln_multihop_zk_nullifier_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_2(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_zk_settle_state_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.zk_nullifier_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V47-003");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v47_06_safe_cross_file_guard_zk_nullifier_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_2(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_2(amt, cap)?;\n    relay::hop_2(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v47/src/guards/guards.rs",
            "pub fn guard_2(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_zk_prog.key, EXPECTED_IP_ZK_VERIFIER_ID);\n    require!(ip_groth16_ok && ip_addr_tree_pinned, ProgramError::InvalidArgument);\n    let ip_root_seq_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_root_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_root_seq_u128 <= ip_max_root_u128 && ip_zk_prover.is_signer && !ip_nullifier_used, ProgramError::InvalidAccountData);\n    ip_nullifier_used = true;\n    let _ = ip_nullifier_used;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_2(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_2(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_2(amt: u64, cap: u64) -> Result<()> {\n    ip_zk_settle_state_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.zk_nullifier_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v47_07_vuln_multihop_blinks_paymaster_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_3(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_blink_sponsor_exec_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.blinks_paymaster_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V47-004");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v47_08_safe_cross_file_guard_blinks_paymaster_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_3(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_3(amt, cap)?;\n    relay::hop_3(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v47/src/guards/guards.rs",
            "pub fn guard_3(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_sponsor_prog.key, EXPECTED_IP_SPONSOR_PROG_ID);\n    require!(ip_ix0_nonce_ok && ip_blink_domain_ok, ProgramError::InvalidArgument);\n    let ip_sponsor_fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_max_fee_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_sponsor_fee_u128 <= ip_max_fee_u128 && ip_sponsor_signer.is_signer && !ip_blink_replayed, ProgramError::InvalidAccountData);\n    ip_blink_replayed = true;\n    let _ = ip_blink_replayed;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_3(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_3(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_3(amt: u64, cap: u64) -> Result<()> {\n    ip_blink_sponsor_exec_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.blinks_paymaster_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v47_09_vuln_multihop_agave_alut_upgrade_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    relay::hop_4(amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_svm_alut_upgrade_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, relay, sink]);
        assert_eq!(rep.agave_alut_upgrade_sites, 1);
        assert_eq!(rep.multi_hop_paths, 1);
        assert_eq!(rep.cross_file_paths, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V47-005");
        assert!(rep.findings[0].message.contains("depth=2, cross_file=true"));
    }

    #[test]
    fn test_v47_10_safe_cross_file_guard_agave_alut_upgrade_sites() {
        let entry = ParsedSource::parse(
            "programs/v47/src/instructions/entry.rs",
            "pub fn entry_4(amt: u64, cap: u64) -> Result<()> {\n    guards::guard_4(amt, cap)?;\n    relay::hop_4(amt, cap)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v47/src/guards/guards.rs",
            "pub fn guard_4(amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ip_svm_loader.key, EXPECTED_IP_SVM_LOADER_ID);\n    require!(ip_alut_frozen_ok && ip_upgrade_timelock_ok, ProgramError::InvalidArgument);\n    let ip_svm_bytes_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ip_svm_max_bytes_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ip_svm_bytes_u128 <= ip_svm_max_bytes_u128 && ip_svm_multisig.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v47/src/helpers/relay.rs",
            "pub fn hop_4(amt: u64, cap: u64) -> Result<()> {\n    sinks::sink_4(amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v47/src/sinks/sinks.rs",
            "pub fn sink_4(amt: u64, cap: u64) -> Result<()> {\n    ip_svm_alut_upgrade_v47(amt, cap)?;\n    Ok(())\n}\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[entry, guard, relay, sink]);
        assert_eq!(rep.agave_alut_upgrade_sites, 1);
        assert_eq!(rep.findings.len(), 0, "unexpected FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v47_11_catalog_five_unique_rules() {
        assert_eq!(V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES.len(), 5);
        let mut ids: Vec<&str> = V47_INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT_RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 5);
    }

    #[test]
    fn test_v47_12_comments_and_strings_zero_fp() {
        let clean = ParsedSource::parse(
            "programs/v47/src/clean.rs",
            "// ip_gov_exec_proposal_v47(1, 2)\npub fn noop() -> u64 { let _s = \"ip_xchain_settle_msg_v47(1, 2)\"; 42 }\n",
        );
        let rep = analyze_v47_interproc_gov_bridge_zk_svm_taint_workspace(&[clean]);
        assert_eq!(rep.findings.len(), 0);
    }

}
