// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v7.0.0 -- Suite 57: SVM Runtime, Agave ComputeBudget, Sysvar Introspection, Cross-Chain VAA & Multisig/Precompile Invariants (SG-V57-001..SG-V57-005).
//!
//! Powered by `v70_ast_hazard_provenance_engine::evaluate_v70_ast_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v70_ast_hazard_provenance_engine::{
    evaluate_v70_ast_suite, AstHazardKind, V70AstRuleSpec,
};

pub const V57_SVM_RUNTIME_VAA_MULTISIG_V70_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V57-001",
        name: "V70AgaveComputeBudgetAndPriorityFeeGriefing",
        category: AnalyzerCategory::SvmRuntimeVaaMultisigV70,
        default_severity: Severity::High,
        cwe: "CWE-400",
        short_description: "Cross-file ComputeBudget / priority-fee builder (`set_compute_unit_price` / `set_compute_unit_limit` / `set_loaded_accounts_data_size_limit`) lacks `compute_budget::ID` pin, `MAX_COMPUTE_UNIT_PRICE`/`MAX_COMPUTE_UNIT_LIMIT` cap, checked `u128` fee-budget math, fee-payer signer, or contains float AST hazard",
        remediation: "Pin `compute_budget::ID`, enforce `cu_price <= MAX_COMPUTE_UNIT_PRICE` and `cu_limit <= MAX_COMPUTE_UNIT_LIMIT` with checked `u128` micro-lamport fee budget (zero `as f64`), and require fee-payer/relayer `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V57-002",
        name: "V70SysvarInstructionsDeprecatedUncheckedLoadSpoof",
        category: AnalyzerCategory::SvmRuntimeVaaMultisigV70,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file instruction-introspection path (`load_instruction_at` / `load_current_index` / `get_instruction_relative`) lacks `sysvar::instructions::ID` pin, `program_id` & `stack_height` verification, checked index bound, authority signer, or invokes deprecated unchecked `load_instruction_at(` / `load_current_index(` AST hazard",
        remediation: "Pin `sysvar::instructions::ID`, strictly replace deprecated `load_instruction_at` / `load_current_index` with `load_instruction_at_checked` / `load_current_index_checked`, verify `program_id` & `get_stack_height()`, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V57-003",
        name: "V70CrossChainBridgeVaaGuardianSetAndNonceReplay",
        category: AnalyzerCategory::SvmRuntimeVaaMultisigV70,
        default_severity: Severity::Critical,
        cwe: "CWE-294",
        short_description: "Cross-file cross-chain VAA/message handler (`verify_vaa` / `PostedVaaV1` / `receive_message`) lacks bridge core program pin, `emitter_chain` + `emitter_address` + guardian-quorum & single-use nonce replay check, checked `u128` rate-limit cap, relayer/recipient signer, or contains silent unwrap AST hazard",
        remediation: "Pin Wormhole/CCTP bridge program ID, verify `emitter_chain`, `emitter_address`, `guardian_set` quorum and single-use `used_nonces` PDA without `.unwrap_or_default()`, enforce checked `u128` inbound cap, and require authorized `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V57-004",
        name: "V70MultisigThresholdDuplicateMemberAndStaleBatchExec",
        category: AnalyzerCategory::SvmRuntimeVaaMultisigV70,
        default_severity: Severity::Critical,
        cwe: "CWE-287",
        short_description: "Cross-file multisig execution (`vault_transaction_execute` / `batch_execute_transaction` / `config_transaction_execute`) lacks multisig program pin, `threshold >= 1`, unique-member dedup & `transaction_index > stale_transaction_index` check, checked `u128` approval/spend cap, member signer, or contains silent unwrap AST hazard",
        remediation: "Pin Squads/multisig program ID, enforce `threshold >= 1`, unique member deduplication, `transaction_index > stale_transaction_index`, checked `u128` approval/spend bounds (no `.unwrap_or(0)`), and member `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V57-005",
        name: "V70Ed25519Secp256k1PrecompileIxOffsetAndDomainSpoof",
        category: AnalyzerCategory::SvmRuntimeVaaMultisigV70,
        default_severity: Severity::Critical,
        cwe: "CWE-347",
        short_description: "Cross-file signature-precompile verification (`Ed25519SignatureOffsets` / `Secp256k1SignatureOffsets` / `verify_ed25519_ix`) lacks precompile program-ID pin, `instruction_index == u16::MAX` & domain-separator + nonce check, checked offset/len bound, signer/replay lock, or contains unchecked narrowing cast AST hazard",
        remediation: "Pin `ed25519_program::ID` / `secp256k1_program::ID` / `secp256r1_program::ID`, enforce `instruction_index == u16::MAX`, explicit domain separator + single-use nonce with checked `u128` offset/len math (no unchecked `as u16`), and require signer/replay lock.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V57SvmRuntimeVaaMultisigReport {
    pub compute_budget_fee_sites: usize,
    pub sysvar_unchecked_load_sites: usize,
    pub bridge_vaa_nonce_sites: usize,
    pub multisig_stale_batch_sites: usize,
    pub precompile_sig_offset_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_5bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V70AstRuleSpec; 5] = [
    V70AstRuleSpec {
        rule: &V57_SVM_RUNTIME_VAA_MULTISIG_V70_RULES[0],
        sink_markers: &[
            "ComputeBudgetInstruction::set_compute_unit_price(",
            "ComputeBudgetInstruction::set_compute_unit_limit(",
            "set_compute_unit_price(",
            "set_loaded_accounts_data_size_limit(",
        ],
        sink_context_markers: &["compute_unit", "ComputeBudget", "priority_fee", "micro_lamports", "loaded_accounts"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "compute_budget::ID",
            "ComputeBudget",
            "require_keys_eq!",
            "Program<",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "MAX_COMPUTE_UNIT_PRICE",
            "MAX_COMPUTE_UNIT_LIMIT",
            "max_priority_fee",
            "cu_limit <=",
            "require!",
        ],
        checked_u128_guards: &["micro_lamports", "priority_fee", "cu_limit", "budget", "fee", "cap", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "fee_payer", "relayer", "authority", "payer"],
        forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "compute_budget::ID program pin",
        missing_invariant_label: "MAX_COMPUTE_UNIT_PRICE & MAX_COMPUTE_UNIT_LIMIT cap",
        missing_u128_label: "checked u128 micro-lamport fee budget",
        missing_signer_label: "fee-payer/relayer signer lock",
    },
    V70AstRuleSpec {
        rule: &V57_SVM_RUNTIME_VAA_MULTISIG_V70_RULES[1],
        sink_markers: &[
            "load_instruction_at(",
            "load_current_index(",
            "load_current_index_checked(",
            "get_processed_sibling_instruction(",
        ],
        sink_context_markers: &["instructions", "sysvar", "ix_sysvar", "AccountInfo", "program_id"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
            "fixtures/v20_",
            "fixtures/v22_",
            "fixtures/v50_",
            "fixtures/v60_",
        ],
        authority_pin_guards: &[
            "sysvar::instructions::ID",
            "sysvar::instructions::id()",
            "ed25519_program::ID",
            "require_keys_eq!",
            "address =",
        ],
        protocol_invariant_guards: &[
            "load_instruction_at_checked",
            "load_current_index_checked",
            "get_stack_height",
            "TRANSACTION_LEVEL_STACK_HEIGHT",
            "program_id ==",
            "require!",
        ],
        checked_u128_guards: &["index", "offset", "len", "amount", "cap", "u128", "u64", "usize"],
        signer_replay_guards: &["Signer<", "is_signer", "trusted_signers", "authority", "borrower", "payer"],
        forbidden_ast_hazards: &[AstHazardKind::DeprecatedUncheckedSysvarLoad],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "sysvar::instructions::ID pin",
        missing_invariant_label: "checked sysvar load, program_id & stack_height check",
        missing_u128_label: "checked u128 instruction-index bound",
        missing_signer_label: "authority signer lock",
    },
    V70AstRuleSpec {
        rule: &V57_SVM_RUNTIME_VAA_MULTISIG_V70_RULES[2],
        sink_markers: &[
            "verify_vaa(",
            "PostedVaaV1",
            "receive_bridge_message(",
            "consume_wormhole_vaa(",
        ],
        sink_context_markers: &["vaa", "emitter_chain", "emitter_address", "guardian", "bridge", "nonce", "AccountInfo"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "wormhole::ID",
            "bridge_program",
            "Program<",
            "require_keys_eq!",
            "owner ==",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "emitter_chain",
            "emitter_address",
            "guardian_set",
            "used_nonces",
            "nonce_unspent",
            "require!",
        ],
        checked_u128_guards: &["rate_limit", "inbound", "amount", "sequence", "cap", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "relayer", "recipient", "authority", "consumed"],
        forbidden_ast_hazards: &[AstHazardKind::SilentUnwrapOrFallback],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "bridge core program pin",
        missing_invariant_label: "emitter_chain, emitter_address, guardian quorum & used_nonces lock",
        missing_u128_label: "checked u128 inbound rate-limit cap",
        missing_signer_label: "relayer/recipient signer & replay lock",
    },
    V70AstRuleSpec {
        rule: &V57_SVM_RUNTIME_VAA_MULTISIG_V70_RULES[3],
        sink_markers: &[
            "vault_transaction_execute(",
            "batch_execute_transaction(",
            "config_transaction_execute(",
            "multisig_execute_batch(",
        ],
        sink_context_markers: &["multisig", "threshold", "stale_transaction_index", "member", "batch", "AccountInfo"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "squads_multisig::ID",
            "multisig_program",
            "Program<",
            "require_keys_eq!",
            "owner ==",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "stale_transaction_index",
            "threshold >= 1",
            "members_unique",
            "approved_count >=",
            "require!",
        ],
        checked_u128_guards: &["threshold", "approved", "spend", "amount", "cap", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "member", "executor", "authority"],
        forbidden_ast_hazards: &[AstHazardKind::SilentUnwrapOrFallback],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "multisig/vault program pin",
        missing_invariant_label: "threshold>=1, unique-member dedup & stale_transaction_index check",
        missing_u128_label: "checked u128 approval/spend cap",
        missing_signer_label: "member signer & execution lock",
    },
    V70AstRuleSpec {
        rule: &V57_SVM_RUNTIME_VAA_MULTISIG_V70_RULES[4],
        sink_markers: &[
            "Ed25519SignatureOffsets",
            "Secp256k1SignatureOffsets",
            "Secp256r1SignatureOffsets",
            "verify_ed25519_ix(",
            "verify_secp256k1_ix(",
            "verify_secp256r1_ix(",
        ],
        sink_context_markers: &["ed25519", "secp256k1", "secp256r1", "SignatureOffsets", "instruction_index", "precompile"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "ed25519_program::ID",
            "ED25519_ID",
            "secp256k1_program::ID",
            "secp256r1_program::ID",
            "require_keys_eq!",
            "Program<",
        ],
        protocol_invariant_guards: &[
            "u16::MAX",
            "instruction_index == u16::MAX",
            "public_key_offset",
            "message_data_offset",
            "slice_eq",
            "domain_separator",
            "low_s",
            "nonce_unspent",
            "require!",
        ],
        checked_u128_guards: &["offset", "msg_len", "sig_len", "nonce", "cap", "u128", "u64", "usize"],
        signer_replay_guards: &["Signer<", "is_signer", "trusted_signers", "nonce_consumed", "authority", "verifier"],
        forbidden_ast_hazards: &[AstHazardKind::UncheckedNarrowingCast],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: false,
        missing_authority_label: "ed25519/secp256k1/secp256r1 precompile program-ID pin",
        missing_invariant_label: "instruction_index==u16::MAX, domain-separator & nonce check",
        missing_u128_label: "checked u128 signature-offset & message-len bound",
        missing_signer_label: "verifier signer & single-use nonce lock",
    },
];

pub fn analyze_v57_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V57SvmRuntimeVaaMultisigReport {
    let ev = evaluate_v70_ast_suite(parsed_files, graph, &SPECS);
    V57SvmRuntimeVaaMultisigReport {
        compute_budget_fee_sites: ev.site_counts[0],
        sysvar_unchecked_load_sites: ev.site_counts[1],
        bridge_vaa_nonce_sites: ev.site_counts[2],
        multisig_stale_batch_sites: ev.site_counts[3],
        precompile_sig_offset_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_5bit_verified_paths: ev.provenance_5bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v57_svm_runtime_vaa_multisig_workspace(
    parsed_files: &[ParsedSource],
) -> V57SvmRuntimeVaaMultisigReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v57_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v57_triple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v57/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/v57/src/helpers/relay.rs",
            &format!("pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n", idx, idx),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v57/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_clean_body),
        );
        let rep_v = analyze_v57_svm_runtime_vaa_multisig_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v57/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/v57/src/guards/guards.rs",
            &format!("pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v57_svm_runtime_vaa_multisig_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_5bit_verified_paths, 1);

        let sink_hz = ParsedSource::parse(
            "programs/v57/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_hazard_body),
        );
        let rep_hz = analyze_v57_svm_runtime_vaa_multisig_workspace(&[entry_s, guard, relay, sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "AST hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert!(rep_hz.findings[0].message.contains(expected_hazard_label));
    }

    #[test]
    fn test_v57_01_compute_budget_and_float_hazard() {
        assert_v57_triple(
            1,
            "    let _ix = ComputeBudgetInstruction::set_compute_unit_price(amt);\n    let _ = (acct, cap);",
            "    let _est = (amt as f64) * 1.25;\n    let _ix = ComputeBudgetInstruction::set_compute_unit_price(amt);\n    let _ = (acct, cap);",
            "    require_keys_eq!(*cb_prog.key, compute_budget::ID);\n    require!(amt <= MAX_COMPUTE_UNIT_PRICE && cu_limit <= MAX_COMPUTE_UNIT_LIMIT, ProgramError::InvalidArgument);\n    let budget_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(budget_u128 <= cap_u128 && fee_payer.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V57-001",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v57_02_sysvar_relative_and_deprecated_unchecked_load_hazard() {
        assert_v57_triple(
            2,
            "    let _idx = load_current_index_checked(acct)?;\n    let _ = (amt, cap);",
            "    let _ix = load_instruction_at(0, acct)?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*acct.key, sysvar::instructions::ID);\n    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT && ix.program_id == crate::ID, ProgramError::InvalidArgument);\n    let index_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(index_u128 <= cap_u128 && authority.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V57-002",
            "ast_hazard:deprecated_unchecked_sysvar_load",
        );
    }

    #[test]
    fn test_v57_03_bridge_vaa_and_unwrap_hazard() {
        assert_v57_triple(
            3,
            "    verify_vaa(acct, amt, cap)?;",
            "    let _em = parse_emitter(acct).unwrap_or_default();\n    verify_vaa(acct, amt, cap)?;",
            "    require_keys_eq!(*bridge_prog.key, wormhole::ID);\n    require!(emitter_chain == 2 && emitter_address == expected_em && guardian_set_ok && used_nonces_unspent, ProgramError::InvalidArgument);\n    let inbound_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rate_limit_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(inbound_u128 <= rate_limit_u128 && relayer.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V57-003",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v57_04_multisig_stale_batch_and_unwrap_hazard() {
        assert_v57_triple(
            4,
            "    vault_transaction_execute(acct, amt, cap)?;",
            "    let _cnt = approvals(acct).unwrap_or(0);\n    vault_transaction_execute(acct, amt, cap)?;",
            "    require_keys_eq!(*msig_prog.key, squads_multisig::ID);\n    require!(threshold >= 1 && members_unique && tx_idx > stale_transaction_index, ProgramError::InvalidArgument);\n    let spend_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(spend_u128 <= cap_u128 && member.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V57-004",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v57_05_ed25519_precompile_and_narrowing_cast_hazard() {
        assert_v57_triple(
            5,
            "    verify_ed25519_ix(acct, amt, cap)?;",
            "    let _off = amt as u16;\n    verify_ed25519_ix(acct, amt, cap)?;",
            "    require_keys_eq!(*precompile_prog.key, ed25519_program::ID);\n    require!(instruction_index == u16::MAX && domain_separator_ok && nonce_unspent, ProgramError::InvalidArgument);\n    let offset_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(offset_u128 <= cap_u128 && verifier.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V57-005",
            "ast_hazard:unchecked_narrowing_as_cast",
        );
    }
}
