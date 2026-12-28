// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v7.0.0 -- Suite 54: SPL Token-2022 Advanced Extension Composition & Mint-Lifecycle Invariants (SG-V54-001..SG-V54-005).
//!
//! Powered by `v70_ast_hazard_provenance_engine::evaluate_v70_ast_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v70_ast_hazard_provenance_engine::{
    evaluate_v70_ast_suite, AstHazardKind, V70AstRuleSpec,
};

pub const V54_TOKEN2022_EXTENSION_COMPOSITION_V70_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V54-001",
        name: "V70Token2022DefaultAccountStateFrozenLockout",
        category: AnalyzerCategory::Token2022ExtensionCompositionV70,
        default_severity: Severity::High,
        cwe: "CWE-840",
        short_description: "Cross-file Token-2022 `DefaultAccountState` onboarding/settlement lacks `spl_token_2022::ID` pin, `AccountState::Initialized` / freeze-authority rejection, checked escrow cap, governance signer, or silently defaults via `.unwrap_or(AccountState::Initialized)` AST hazard",
        remediation: "Pin `spl_token_2022::ID`, reject `DefaultAccountState == AccountState::Frozen` and non-empty `freeze_authority` without silent `.unwrap_or(...)` fallbacks, enforce checked `u128` escrow limits, and require governance `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V54-002",
        name: "V70Token2022CpiGuardAndMemoRequiredBypass",
        category: AnalyzerCategory::Token2022ExtensionCompositionV70,
        default_severity: Severity::High,
        cwe: "CWE-284",
        short_description: "Cross-file Token-2022 `CpiGuard` / `RequiredMemoTransfers` handling lacks `spl_token_2022::ID` / `spl_memo::ID` pin, `cpi_guard_enabled` / preceding memo-ix validation, checked bound, owner signer, or invokes `disable_cpi_guard(` AST hazard",
        remediation: "Pin `spl_token_2022::ID` and `spl_memo::ID`, never call `disable_cpi_guard` on vault accounts, verify preceding memo instruction & length under checked `u128` bounds, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V54-003",
        name: "V70Token2022NonTransferableAndGroupMemberCapBypass",
        category: AnalyzerCategory::Token2022ExtensionCompositionV70,
        default_severity: Severity::High,
        cwe: "CWE-863",
        short_description: "Cross-file Token-2022 `NonTransferable` / `TokenGroup` / `TokenGroupMember` custody lacks `spl_token_2022::ID` pin, soulbound rejection or `size < max_size` & group-authority check, checked `u128` member cap, update-authority signer, or contains unchecked narrowing cast AST hazard",
        remediation: "Pin `spl_token_2022::ID`, explicitly reject `NonTransferable` collateral or enforce `group.size < group.max_size` with `checked_add` (never narrowing `as u32`), and require update-authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V54-004",
        name: "V70Token2022MetadataPointerAndTransferFeeAuthorityDrift",
        category: AnalyzerCategory::Token2022ExtensionCompositionV70,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file Token-2022 `MetadataPointer` / withheld-fee harvest (`withdraw_withheld_tokens_from_mint` / `harvest_withheld_tokens_to_mint`) lacks `spl_token_2022::ID` pin, authority & metadata-address verification, checked `u128` withheld-fee accounting, fee-authority signer, or contains float AST hazard",
        remediation: "Pin `spl_token_2022::ID`, verify `withdraw_withheld_authority` and `metadata_address`, compute withheld fee reconciliation strictly with checked `u128` arithmetic (zero `as f64`), and require fee-authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V54-005",
        name: "V70Token2022ConfidentialMintBurnAuditorSupplySkew",
        category: AnalyzerCategory::Token2022ExtensionCompositionV70,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file Token-2022 `ConfidentialMintBurn` / `apply_pending_burn` supply path lacks `spl_token_2022::ID` & `zk_elgamal_proof::ID` pin, decryptable-supply & auditor ElGamal pubkey verification, checked `u128` supply cap, mint-authority signer, or contains float/unwrap AST hazard",
        remediation: "Pin `spl_token_2022::ID` and `zk_elgamal_proof::ID`, verify `auditor_elgamal_pubkey` & decryptable supply proof without `.unwrap_or_default()` or `as f64`, enforce checked `u128` supply bounds, and require mint-authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V54Token2022ExtCompositionReport {
    pub default_state_frozen_sites: usize,
    pub cpi_guard_memo_sites: usize,
    pub nontransferable_group_sites: usize,
    pub metadata_withheld_fee_sites: usize,
    pub confidential_mint_burn_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_5bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub findings: Vec<Finding>,
}

const T22_SKIP: &[&str] = &[
    "token-2022/program/",
    "token-2022/interface/",
    "program/src/entrypoint.rs",
    "program/src/processor.rs",
    "program/src/extension/",
    "interface/src/",
    "clients/cli/",
    "clients/rust-legacy/",
    "fixtures/v18_",
    "fixtures/v24_",
    "fixtures/v27_",
    "fixtures/v32_",
    "fixtures/v39_",
    "fixtures/v40_",
    "fixtures/v50_",
    "fixtures/v60_",
];

const SPECS: [V70AstRuleSpec; 5] = [
    V70AstRuleSpec {
        rule: &V54_TOKEN2022_EXTENSION_COMPOSITION_V70_RULES[0],
        sink_markers: &[
            "initialize_default_account_state(",
            "update_default_account_state(",
            "default_account_state::instruction::initialize(",
        ],
        sink_context_markers: &["DefaultAccountState", "AccountState", "mint", "freeze_authority", "spl_token_2022"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "token_2022::ID",
            "Token2022>",
            "TokenInterface>",
            "require_keys_eq!",
            "Program<",
        ],
        protocol_invariant_guards: &[
            "AccountState::Initialized",
            "freeze_authority.is_none()",
            "default_state_ok",
            "!= AccountState::Frozen",
            "require!",
        ],
        checked_u128_guards: &["escrow", "amount", "cap", "limit", "supply", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "admin", "governance"],
        forbidden_ast_hazards: &[AstHazardKind::SilentUnwrapOrFallback],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "spl_token_2022 program pin",
        missing_invariant_label: "AccountState::Initialized & freeze-authority rejection",
        missing_u128_label: "checked u128 escrow/mint cap",
        missing_signer_label: "governance signer lock",
    },
    V70AstRuleSpec {
        rule: &V54_TOKEN2022_EXTENSION_COMPOSITION_V70_RULES[1],
        sink_markers: &[
            "enable_cpi_guard(",
            "disable_cpi_guard(",
            "enable_required_memo_transfers(",
            "spl_memo::build_memo(",
            "CpiGuard",
        ],
        sink_context_markers: &["CpiGuard", "MemoTransfer", "spl_memo", "cpi_guard", "token_2022", "AccountInfo"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "spl_memo::ID",
            "token_2022::ID",
            "Token2022>",
            "require_keys_eq!",
            "Program<",
        ],
        protocol_invariant_guards: &[
            "cpi_guard_enabled",
            "memo_verified",
            "memo_ix",
            "require_incoming_transfer_memos",
            "require!",
        ],
        checked_u128_guards: &["memo_len", "amount", "cap", "limit", "u128", "u64", "usize"],
        signer_replay_guards: &["Signer<", "is_signer", "owner", "authority"],
        forbidden_ast_hazards: &[AstHazardKind::DisableCpiGuardCall],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "spl_token_2022 & spl_memo program pin",
        missing_invariant_label: "cpi_guard_enabled & preceding memo-ix verification",
        missing_u128_label: "checked u128 transfer/memo-length bound",
        missing_signer_label: "account owner signer lock",
    },
    V70AstRuleSpec {
        rule: &V54_TOKEN2022_EXTENSION_COMPOSITION_V70_RULES[2],
        sink_markers: &[
            "initialize_group(",
            "initialize_member(",
            "update_group_max_size(",
            "TokenGroupMember",
        ],
        sink_context_markers: &["TokenGroup", "TokenGroupMember", "NonTransferable", "max_size", "group_authority", "mint"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "token_2022::ID",
            "Token2022>",
            "require_keys_eq!",
            "Program<",
        ],
        protocol_invariant_guards: &[
            "max_size",
            "non_transferable.is_err()",
            "non_transferable.is_none()",
            "group_authority",
            "size <",
            "require!",
        ],
        checked_u128_guards: &["size", "max_size", "member", "cap", "limit", "u128", "u64", "u32"],
        signer_replay_guards: &["Signer<", "is_signer", "update_authority", "authority", "admin"],
        forbidden_ast_hazards: &[AstHazardKind::UncheckedNarrowingCast],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: false,
        missing_authority_label: "spl_token_2022 group program pin",
        missing_invariant_label: "NonTransferable rejection or size < max_size check",
        missing_u128_label: "checked u128 group-member cap",
        missing_signer_label: "update-authority signer lock",
    },
    V70AstRuleSpec {
        rule: &V54_TOKEN2022_EXTENSION_COMPOSITION_V70_RULES[3],
        sink_markers: &[
            "harvest_withheld_tokens_to_mint(",
            "initialize_metadata_pointer(",
            "update_metadata_pointer(",
            "token_metadata_initialize(",
        ],
        sink_context_markers: &["withheld", "MetadataPointer", "TokenMetadata", "transfer_fee", "mint", "spl_token_2022"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "token_2022::ID",
            "Token2022>",
            "require_keys_eq!",
            "Program<",
        ],
        protocol_invariant_guards: &[
            "withdraw_withheld_authority",
            "metadata_address",
            "withheld_verified",
            "fee_authority",
            "MetadataPointer",
            "require!",
        ],
        checked_u128_guards: &["withheld", "fee", "amount", "cap", "limit", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "fee_authority", "authority", "admin"],
        forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "spl_token_2022 metadata/fee program pin",
        missing_invariant_label: "withdraw_withheld_authority & metadata_address check",
        missing_u128_label: "checked u128 withheld-fee accounting",
        missing_signer_label: "fee-authority signer lock",
    },
    V70AstRuleSpec {
        rule: &V54_TOKEN2022_EXTENSION_COMPOSITION_V70_RULES[4],
        sink_markers: &[
            "confidential_mint(",
            "confidential_burn(",
            "apply_pending_burn(",
            "rotate_supply_elgamal_pubkey(",
            "ConfidentialMintBurn",
        ],
        sink_context_markers: &["ConfidentialMintBurn", "confidential_mint", "confidential_burn", "elgamal", "auditor", "supply"],
        skip_path_substrings: T22_SKIP,
        authority_pin_guards: &[
            "zk_elgamal_proof::ID",
            "spl_token_2022::ID",
            "token_2022::ID",
            "require_keys_eq!",
            "Program<",
        ],
        protocol_invariant_guards: &[
            "auditor_elgamal_pubkey",
            "decryptable_supply",
            "verify_proof",
            "supply_proof_ok",
            "require!",
        ],
        checked_u128_guards: &["supply", "mint_cap", "burn_cap", "amount", "cap", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "mint_authority", "authority", "admin"],
        forbidden_ast_hazards: &[
            AstHazardKind::FloatMathInFinancialPath,
            AstHazardKind::SilentUnwrapOrFallback,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "spl_token_2022 & zk_elgamal_proof program pin",
        missing_invariant_label: "auditor_elgamal_pubkey & decryptable-supply proof check",
        missing_u128_label: "checked u128 confidential supply bound",
        missing_signer_label: "mint-authority signer lock",
    },
];

pub fn analyze_v54_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V54Token2022ExtCompositionReport {
    let ev = evaluate_v70_ast_suite(parsed_files, graph, &SPECS);
    V54Token2022ExtCompositionReport {
        default_state_frozen_sites: ev.site_counts[0],
        cpi_guard_memo_sites: ev.site_counts[1],
        nontransferable_group_sites: ev.site_counts[2],
        metadata_withheld_fee_sites: ev.site_counts[3],
        confidential_mint_burn_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_5bit_verified_paths: ev.provenance_5bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v54_token2022_ext_composition_workspace(
    parsed_files: &[ParsedSource],
) -> V54Token2022ExtCompositionReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v54_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v54_triple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v54/src/instructions/entry.rs",
            &format!("pub fn entry_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(mint, amt, cap)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/v54/src/helpers/relay.rs",
            &format!("pub fn hop_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(mint, amt, cap)\n}}\n", idx, idx),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v54/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_clean_body),
        );
        let rep_v = analyze_v54_token2022_ext_composition_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v54/src/instructions/entry.rs",
            &format!("pub fn entry_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(mint, amt, cap)?;\n    relay::hop_{}(mint, amt, cap)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/v54/src/guards/guards.rs",
            &format!("pub fn guard_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v54_token2022_ext_composition_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_5bit_verified_paths, 1);

        let sink_hz = ParsedSource::parse(
            "programs/v54/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_hazard_body),
        );
        let rep_hz = analyze_v54_token2022_ext_composition_workspace(&[entry_s, guard, relay, sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "AST hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert!(rep_hz.findings[0].message.contains(expected_hazard_label));
    }

    #[test]
    fn test_v54_01_default_account_state_and_unwrap_hazard() {
        assert_v54_triple(
            1,
            "    initialize_default_account_state(&spl_token_2022::ID, mint.key, &AccountState::Frozen)?;\n    let _ = (amt, cap);",
            "    let st = parse_state(mint).unwrap_or(AccountState::Initialized);\n    initialize_default_account_state(&spl_token_2022::ID, mint.key, &st)?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*mint.owner, spl_token_2022::ID);\n    require!(freeze_authority.is_none() && default_state == AccountState::Initialized, ProgramError::InvalidArgument);\n    let escrow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(escrow_u128 <= cap_u128 && governance.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V54-001",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v54_02_cpi_guard_memo_and_disable_hazard() {
        assert_v54_triple(
            2,
            "    enable_required_memo_transfers(&spl_token_2022::ID, mint.key, owner.key, &[])?;\n    let _ = (amt, cap);",
            "    enable_required_memo_transfers(&spl_token_2022::ID, mint.key, owner.key, &[])?;\n    disable_cpi_guard(&spl_token_2022::ID, mint.key, owner.key, &[])?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*token_prog.key, spl_token_2022::ID);\n    require_keys_eq!(*memo_prog.key, spl_memo::ID);\n    require!(cpi_guard_enabled && memo_verified, ProgramError::InvalidArgument);\n    let memo_len_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(memo_len_u128 <= cap_u128 && owner.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V54-002",
            "ast_hazard:disable_cpi_guard_call",
        );
    }

    #[test]
    fn test_v54_03_nontransferable_group_and_narrowing_cast_hazard() {
        assert_v54_triple(
            3,
            "    initialize_member(&spl_token_2022::ID, mint.key, group.key, max_size)?;\n    let _ = (amt, cap);",
            "    let trunc = amt as u32;\n    initialize_member(&spl_token_2022::ID, mint.key, group.key, trunc)?;\n    let _ = cap;",
            "    require_keys_eq!(*mint.owner, spl_token_2022::ID);\n    require!(non_transferable.is_none() && size < max_size, ProgramError::InvalidArgument);\n    let member_u128 = u128::from(amt).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(member_u128 <= cap_u128 && update_authority.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V54-003",
            "ast_hazard:unchecked_narrowing_as_cast",
        );
    }

    #[test]
    fn test_v54_04_metadata_withheld_fee_and_float_hazard() {
        assert_v54_triple(
            4,
            "    harvest_withheld_tokens_to_mint(&spl_token_2022::ID, mint.key, &[src.key])?;\n    let _ = (amt, cap);",
            "    let _fee_est = (amt as f64) * 0.0025;\n    harvest_withheld_tokens_to_mint(&spl_token_2022::ID, mint.key, &[src.key])?;\n    let _ = cap;",
            "    require_keys_eq!(*mint.owner, spl_token_2022::ID);\n    require!(withdraw_withheld_authority == fee_authority.key() && metadata_address == mint.key(), ProgramError::InvalidArgument);\n    let withheld_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(withheld_u128 <= cap_u128 && fee_authority.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V54-004",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v54_05_confidential_mint_burn_and_unwrap_hazard() {
        assert_v54_triple(
            5,
            "    confidential_mint(&spl_token_2022::ID, mint.key, dest.key, auditor_elgamal_pubkey)?;\n    let _ = (amt, cap);",
            "    let supply_est = read_supply(mint).unwrap_or_default();\n    confidential_mint(&spl_token_2022::ID, mint.key, dest.key, supply_est)?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*zk_prog.key, zk_elgamal_proof::ID);\n    require!(auditor_elgamal_pubkey == expected_auditor && decryptable_supply_ok && verify_proof, ProgramError::InvalidArgument);\n    let supply_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let mint_cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(supply_u128 <= mint_cap_u128 && mint_authority.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V54-005",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }
}
