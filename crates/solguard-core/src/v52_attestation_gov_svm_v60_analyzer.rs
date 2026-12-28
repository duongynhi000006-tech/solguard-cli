// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v6.0.0 -- Suite 52: On-Chain Attestation, Governance, ZK & SVM Loader-v4 Invariants (SG-V52-001..SG-V52-005).
//!
//! Powered by `v60_symbolic_invariant_engine::evaluate_v60_symbolic_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v60_symbolic_invariant_engine::{evaluate_v60_symbolic_suite, V60SymbolicRuleSpec};

pub const V52_ATTESTATION_GOV_SVM_V60_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V52-001",
        name: "V60SolguardAttestPdaSeedAndRevocationBypass",
        category: AnalyzerCategory::AttestationGovSvmV60,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file `solguard-attest` consumer lacks transitive registry program-ID pin, canonical PDA seed & unrevoked clean-gate check, checked `rule_count` bound, or verifier signer",
        remediation: "Pin `solguard_attest` registry program ID, verify PDA seeds + `!record.is_revoked() && record.clean_critical_gate_passed()`, enforce checked `rule_count >= min_rule_count`, and require verifier `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V52-002",
        name: "V60CpiReturnDataEmitterAndPayloadSpoof",
        category: AnalyzerCategory::AttestationGovSvmV60,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file `get_return_data` / `sol_get_return_data` consumer lacks transitive emitter program-ID pin, payload length/schema check, checked decoded bound, or signer guard",
        remediation: "Verify the `(program_id, data)` emitter matches the expected callee program ID, validate exact payload length/schema with checked `u128` bounds, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V52-003",
        name: "V60GovernanceFlashVoteQuorumTimelockBypass",
        category: AnalyzerCategory::AttestationGovSvmV60,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Cross-file DAO governance execution lacks transitive governance program pin, snapshot-vote & timelock delay check, checked quorum-bps math, or executor signer",
        remediation: "Pin governance program & realm accounts, enforce snapshot-slot lockup + `timelock`/`hold_up_time` maturity and checked `u128` quorum threshold, and require executor `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V52-004",
        name: "V60ZkCompressionNullifierRootWindowDoubleSpend",
        category: AnalyzerCategory::AttestationGovSvmV60,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file ZK Compression spend lacks transitive compression program pin, Groth16 proof + root-window & nullifier-unspent check, checked lamport conservation, or owner signer",
        remediation: "Pin `light_system_program`, verify Groth16 proof + Merkle `root_index` window & unspent `nullifier`, enforce checked `u128` lamport conservation, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V52-005",
        name: "V60BpfLoaderV4UpgradeAuthorityTimelockBypass",
        category: AnalyzerCategory::AttestationGovSvmV60,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file BPF Loader v3/v4 upgrade wrapper lacks transitive loader program pin, buffer-authority & timelock/multisig check, checked bytecode/rent bound, or upgrade-authority signer",
        remediation: "Pin `bpf_loader_upgradeable::ID` / `bpf_loader_v4::ID`, verify `buffer_authority` + multisig cooldown with checked bytecode/rent bounds, and require upgrade-authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V52AttestGovSvmReport {
    pub attest_pda_consume_sites: usize,
    pub cpi_retdata_parse_sites: usize,
    pub gov_timelock_exec_sites: usize,
    pub zk_nullifier_spend_sites: usize,
    pub bpf_v4_upgrade_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V60SymbolicRuleSpec; 5] = [
    V60SymbolicRuleSpec {
        rule: &V52_ATTESTATION_GOV_SVM_V60_RULES[0],
        sink_markers: &[
            "SolguardAttestation",
            "ATTESTATION_MAGIC",
            "verify_attestation_account",
            "consume_solguard_attestation",
        ],
        sink_context_markers: &["attestation", "SolguardAttestation", "SGATTEST", "is_revoked", "clean_critical_gate", "rule_count", "program_hash"],
        skip_path_substrings: &["crates/solguard-attest/", "solguard-attest/src/"],
        authority_pin_guards: &[
            "require_keys_eq!",
            "owner ==",
            "registry_program",
            "ATTEST_PROGRAM_ID",
            "Program<",
            "Account<",
            "program_id ==",
        ],
        protocol_invariant_guards: &[
            "is_revoked",
            "clean_critical_gate_passed",
            "find_program_address",
            "seeds =",
            "ATTESTATION_MAGIC",
            "require!",
        ],
        checked_u128_guards: &["rule_count", "min_rule_count", "critical_count", "slot", "u128", "u16", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "verifier", "auditor", "revoked"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "solguard-attest registry program pin",
        missing_invariant_label: "canonical PDA & clean-unrevoked gate check",
        missing_u128_label: "checked u128 min_rule_count bound",
        missing_signer_label: "verifier signer & staleness lock",
    },
    V60SymbolicRuleSpec {
        rule: &V52_ATTESTATION_GOV_SVM_V60_RULES[1],
        sink_markers: &["get_return_data(", "sol_get_return_data", "parse_cpi_return_data("],
        sink_context_markers: &["return_data", "program_id", "cpi", "invoke", "data"],
        skip_path_substrings: &["token-2022/program/", "token-2022/interface/"],
        authority_pin_guards: &[
            "program_id ==",
            "returned_program_id ==",
            "emitter ==",
            "require_keys_eq!",
            "!= expected",
            "!= crate::ID",
            "spl_token",
            "token_2022::ID",
        ],
        protocol_invariant_guards: &[
            ".len() ==",
            ".len() >=",
            "try_from_slice",
            "from_le_bytes",
            "try_into()",
            "discriminator",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["amount", "value", "len", "cap", "limit", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "authority", "owner", "consumed"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "return-data emitter program pin",
        missing_invariant_label: "exact length & schema discriminator check",
        missing_u128_label: "checked u128 decoded return cap",
        missing_signer_label: "authority signer & single-use lock",
    },
    V60SymbolicRuleSpec {
        rule: &V52_ATTESTATION_GOV_SVM_V60_RULES[2],
        sink_markers: &[
            "execute_proposal",
            "execute_governance_transaction",
            "ProposalState",
            "timelock_execute",
        ],
        sink_context_markers: &["proposal", "quorum", "timelock", "hold_up_time", "governance", "vote", "executed"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "Program<",
            "Account<",
            "require_keys_eq!",
            "governance",
            "realm",
            "owner ==",
            "has_one",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "timelock",
            "hold_up_time",
            "voting_completed_at",
            "snapshot_slot",
            "lockup",
            "quorum",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["quorum", "votes", "weight", "bps", "delay", "timelock", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "executed", "authority", "executor", "voter"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "governance program pin",
        missing_invariant_label: "snapshot-vote lock & timelock maturity check",
        missing_u128_label: "checked u128 quorum-bps threshold",
        missing_signer_label: "executor signer & replay lock",
    },
    V60SymbolicRuleSpec {
        rule: &V52_ATTESTATION_GOV_SVM_V60_RULES[3],
        sink_markers: &[
            "verify_compressed_proof",
            "spend_compressed_account",
            "groth16_verify",
            "light_system_program",
        ],
        sink_context_markers: &["nullifier", "merkle_root", "root_index", "groth16", "compressed", "state_tree", "zk"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "light_system_program::ID",
            "Program<",
            "require_keys_eq!",
            "owner ==",
            "compression_program",
            "Account<",
        ],
        protocol_invariant_guards: &[
            "nullifier_unspent",
            "root_index",
            "merkle_root",
            "verify_proof",
            "root_history",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["lamports", "in_sum", "out_sum", "amount", "balance", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "owner", "spent"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "ZK compression program pin",
        missing_invariant_label: "Groth16 proof, root-window & unspent-nullifier check",
        missing_u128_label: "checked u128 lamport conservation",
        missing_signer_label: "owner signer & nullifier replay lock",
    },
    V60SymbolicRuleSpec {
        rule: &V52_ATTESTATION_GOV_SVM_V60_RULES[4],
        sink_markers: &[
            "bpf_loader_upgradeable::upgrade",
            "bpf_loader_upgradeable::set_upgrade_authority",
            "bpf_loader_v4::",
            "UpgradeableLoaderState",
            "set_upgrade_authority",
            "deploy_program_v4",
        ],
        sink_context_markers: &["upgrade", "buffer", "loader", "programdata", "authority", "elf", "bytecode"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "bpf_loader_upgradeable::ID",
            "bpf_loader_upgradeable::id()",
            "bpf_loader_v4::ID",
            "Program<",
            "require_keys_eq!",
            "address =",
        ],
        protocol_invariant_guards: &[
            "buffer_authority",
            "programdata",
            "timelock",
            "cooldown",
            "multisig",
            "threshold",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["len", "size", "rent", "cooldown", "elapsed", "threshold", "u128", "u64", "usize"],
        signer_replay_guards: &["Signer<", "is_signer", "upgrade_authority", "authority", "admin", "frozen"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "BPF Loader v3/v4 program pin",
        missing_invariant_label: "buffer-authority & multisig cooldown check",
        missing_u128_label: "checked u128 bytecode-size bound",
        missing_signer_label: "upgrade-authority signer & freeze lock",
    },
];

pub fn analyze_v52_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V52AttestGovSvmReport {
    let ev = evaluate_v60_symbolic_suite(parsed_files, graph, &SPECS);
    V52AttestGovSvmReport {
        attest_pda_consume_sites: ev.site_counts[0],
        cpi_retdata_parse_sites: ev.site_counts[1],
        gov_timelock_exec_sites: ev.site_counts[2],
        zk_nullifier_spend_sites: ev.site_counts[3],
        bpf_v4_upgrade_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_verified_paths: ev.provenance_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v52_attest_gov_svm_workspace(parsed_files: &[ParsedSource]) -> V52AttestGovSvmReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v52_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_pair(idx: usize, sink_body: &str, guard_body: &str, expected_rule: &str) {
        let entry_v = ParsedSource::parse(
            "programs/svm/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, lim)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/svm/src/helpers/relay.rs",
            &format!("pub fn hop_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, lim)\n}}\n", idx, idx),
        );
        let sink = ParsedSource::parse(
            "programs/svm/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_body),
        );
        let rep_v = analyze_v52_attest_gov_svm_workspace(&[entry_v, relay.clone(), sink.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch: {:?}", rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/svm/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, lim)?;\n    relay::hop_{}(acct, amt, lim)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/svm/src/guards/guards.rs",
            &format!("pub fn guard_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v52_attest_gov_svm_workspace(&[entry_s, guard, relay, sink]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP: {:?}", rep_s.findings);
        assert_eq!(rep_s.provenance_verified_paths, 1);
    }

    #[test]
    fn test_v52_01_attest_pda_consume() {
        run_pair(
            0,
            "    let _h = program_hash;\n    consume_solguard_attestation(acct, amt, lim)?;",
            "    require_keys_eq!(*acct.owner, ATTEST_PROGRAM_ID);\n    require!(!rec.is_revoked() && rec.clean_critical_gate_passed(), ProgramError::InvalidArgument);\n    let rule_count = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rule_count >= u128::from(lim) && verifier.is_signer, ProgramError::InvalidAccountData);",
            "SG-V52-001",
        );
    }

    #[test]
    fn test_v52_02_cpi_retdata_spoof() {
        run_pair(
            1,
            "    let _rd = get_return_data().ok_or(ProgramError::InvalidAccountData)?;",
            "    require_keys_eq!(returned_program_id, expected_emitter);\n    require!(data.len() == 32, ProgramError::InvalidArgument);\n    let value = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(value <= u128::from(lim) && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V52-002",
        );
    }

    #[test]
    fn test_v52_03_gov_timelock_exec() {
        run_pair(
            2,
            "    let _p = proposal_id;\n    execute_proposal(acct, amt, lim)?;",
            "    require_keys_eq!(*acct.owner, crate::ID);\n    require!(now >= voting_completed_at && snapshot_slot > 0, ProgramError::InvalidArgument);\n    let quorum_bps = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(quorum_bps >= u128::from(lim) && executor.is_signer, ProgramError::InvalidAccountData);",
            "SG-V52-003",
        );
    }

    #[test]
    fn test_v52_04_zk_nullifier_spend() {
        run_pair(
            3,
            "    let _n = nullifier_hash;\n    spend_compressed_account(acct, amt, lim)?;",
            "    require_keys_eq!(*comp_prog.key, light_system_program::ID);\n    require!(nullifier_unspent && root_index < 256, ProgramError::InvalidArgument);\n    let out_sum = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(out_sum == u128::from(lim) && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V52-004",
        );
    }

    #[test]
    fn test_v52_05_bpf_v4_upgrade() {
        run_pair(
            4,
            "    let _b = buffer_key;\n    deploy_program_v4(acct, amt, lim)?;",
            "    require_keys_eq!(*loader.key, bpf_loader_v4::ID);\n    require!(buffer_authority == admin.key() && cooldown_ok, ProgramError::InvalidArgument);\n    let elf_size = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(elf_size <= u128::from(lim) && upgrade_authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V52-005",
        );
    }
}
