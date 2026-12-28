// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v6.0.0 -- Suite 49: Token-2022 Deep Extensions & Hook Invariants (SG-V49-001..SG-V49-005).
//!
//! Powered by `v60_symbolic_invariant_engine::evaluate_v60_symbolic_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v60_symbolic_invariant_engine::{evaluate_v60_symbolic_suite, V60SymbolicRuleSpec};

pub const V49_TOKEN2022_DEEP_EXTENSIONS_V60_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V49-001",
        name: "V60Token2022TransferHookExtraMetaReentrancy",
        category: AnalyzerCategory::Token2022DeepExtensionsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-841",
        short_description: "Cross-file Token-2022 TransferHook / ExtraAccountMetaList dispatch lacks transitive hook program pin, CEI/reentrancy or balance-delta check, checked balance math, or authority signer",
        remediation: "Pin `spl_token_2022::ID` and hook program ID, enforce CEI reentrancy lock + post-hook balance reconciliation with checked `u128` arithmetic, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V49-002",
        name: "V60Token2022TransferFeeWithheldNetDeltaSkew",
        category: AnalyzerCategory::Token2022DeepExtensionsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file Token-2022 TransferFee handling lacks transitive Token-2022 program pin, withheld-fee epoch-cap / net-delta check, checked fee math, or depositor signer",
        remediation: "Pin `spl_token_2022::ID` / `Interface<'info, TokenInterface>`, reconcile `TransferFeeConfig` via `calculate_epoch_fee` or post-minus-pre balance reload using checked `u128` arithmetic, and enforce `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V49-003",
        name: "V60Token2022PermDelegateMintCloseVaultDrain",
        category: AnalyzerCategory::Token2022DeepExtensionsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file Token-2022 collateral mint inspection lacks transitive Token-2022 program pin, PermanentDelegate/MintCloseAuthority rejection, checked cap math, or governance signer",
        remediation: "Verify Token-2022 mint owner, explicitly reject `PermanentDelegate` and `MintCloseAuthority` extensions (`is_none()` / `Err(...)`), apply checked `u128` caps, and require governance `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V49-004",
        name: "V60Token2022ConfidentialPendingAvailZeroProof",
        category: AnalyzerCategory::Token2022DeepExtensionsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file Token-2022 ConfidentialTransfer path lacks transitive ZK ElGamal proof-program pin, pending-apply / decryptable-zero check, checked commitment cap, or owner signer",
        remediation: "Pin `zk_elgamal_proof` / `spl_token_2022::ID`, verify `apply_pending_balance` + decryptable-zero proof state, apply checked `u128` commitment bounds, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V49-005",
        name: "V60Token2022ScaledUiInterestMultiplierSkew",
        category: AnalyzerCategory::Token2022DeepExtensionsV60,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Cross-file Token-2022 ScaledUiAmount/InterestBearingConfig pricing lacks transitive Token-2022 program pin, raw-unit / multiplier epoch clamp, checked conversion math, or authority signer",
        remediation: "Pin Token-2022 mint program, normalize to raw base units with multiplier epoch/rate validation via checked `u128` arithmetic, and verify authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V49Token2022DeepReport {
    pub hook_extrameta_sites: usize,
    pub transfer_fee_net_delta_sites: usize,
    pub perm_delegate_onboard_sites: usize,
    pub confidential_apply_sites: usize,
    pub scaled_ui_multiplier_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V60SymbolicRuleSpec; 5] = [
    V60SymbolicRuleSpec {
        rule: &V49_TOKEN2022_DEEP_EXTENSIONS_V60_RULES[0],
        sink_markers: &[
            "ExtraAccountMetaList",
            "invoke_transfer_checked",
            "add_extra_account_metas",
            "execute_transfer_hook",
        ],
        sink_context_markers: &["spl_token_2022", "token_2022", "transfer_hook", "TransferHook", "extra_account_metas", "remaining_accounts"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "token-2022/confidential/",
            "clients/cli/",
            "clients/rust-legacy/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
            "confidential/",
        ],
        authority_pin_guards: &[
            "token_2022::ID",
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
            "hook_program",
            "get_program_id",
        ],
        protocol_invariant_guards: &[
            "is_writable",
            "reentrancy",
            "locked",
            "balance_after",
            "balance_before",
            "reload(",
            "remaining_accounts",
            "validate!",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["amount", "balance", "delta", "fee", "post", "pre", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "authority", "owner", "CpiContext"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "TransferHook / Token-2022 program-ID pin",
        missing_invariant_label: "CEI & ExtraAccountMeta write-lock isolation",
        missing_u128_label: "checked u128 post-hook balance conservation",
        missing_signer_label: "hook authority signer & reentrancy lock",
    },
    V60SymbolicRuleSpec {
        rule: &V49_TOKEN2022_DEEP_EXTENSIONS_V60_RULES[1],
        sink_markers: &[
            "TransferFeeConfig",
            "calculate_epoch_fee",
            "calculate_inverse_fee",
            "transfer_checked_with_fee",
            "withheld_amount",
        ],
        sink_context_markers: &["spl_token_2022", "token_2022", "TransferFee", "transfer_fee", "epoch", "mint"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "token-2022/confidential/",
            "clients/cli/",
            "clients/rust-legacy/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
            "confidential/",
        ],
        authority_pin_guards: &[
            "token_2022::ID",
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "InterfaceAccount<",
            "StateWithExtensions",
            "PodStateWithExtensions",
            "require_keys_eq!",
            "next_program_token_or_token_2022",
            "verify_address(",
            "load_token_program_account",
        ],
        protocol_invariant_guards: &[
            "maximum_fee",
            "transfer_fee_basis_points",
            "post_balance",
            "balance_after",
            "reload(",
            "TransferFeeExcludedAmount",
            "TransferFeeIncludedAmount",
            "epoch",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["amount", "fee", "net", "delta", "maximum_fee", "u128", "u64"],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "signer_seeds",
            "authority",
            "owner",
            "payer",
            "Clock",
            "next_signer(",
            "pino_verify_position_authority",
        ],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &["UnsupportedTokenExtension", "get_epoch_transfer_fee("],
        missing_authority_label: "Token-2022 program pin",
        missing_invariant_label: "withheld-fee epoch-cap & net-delta check",
        missing_u128_label: "checked u128 net-received share bound",
        missing_signer_label: "depositor signer & pause lock",
    },
    V60SymbolicRuleSpec {
        rule: &V49_TOKEN2022_DEEP_EXTENSIONS_V60_RULES[2],
        sink_markers: &[
            "PermanentDelegate",
            "MintCloseAuthority",
            "get_permanent_delegate",
            "get_mint_close_authority",
        ],
        sink_context_markers: &["spl_token_2022", "token_2022", "StateWithExtensions", "PodStateWithExtensions", "ExtensionType", "mint"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "token-2022/confidential/",
            "clients/cli/",
            "clients/rust-legacy/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
            "confidential/",
        ],
        authority_pin_guards: &[
            "token_2022::ID",
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "InterfaceAccount<",
            "require_keys_eq!",
            "owner ==",
        ],
        protocol_invariant_guards: &[
            "is_none()",
            "is_err()",
            "Option::None",
            "None =>",
            "Err(",
            "UnsupportedTokenMint",
            "UnsupportedExtension",
            "delegate.is_some()",
            "close_authority.is_some()",
            "require!",
            "validate!",
        ],
        checked_u128_guards: &["amount", "cap", "limit", "supply", "decimals", "extension", "u128", "u64", "usize"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "admin", "governance", "owner", "payer"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &["get_extension::<PermanentDelegate>().is_err()"],
        missing_authority_label: "Token-2022 collateral mint program pin",
        missing_invariant_label: "PermanentDelegate & MintCloseAuthority rejection",
        missing_u128_label: "checked u128 collateral cap",
        missing_signer_label: "governance signer & blacklist check",
    },
    V60SymbolicRuleSpec {
        rule: &V49_TOKEN2022_DEEP_EXTENSIONS_V60_RULES[3],
        sink_markers: &[
            "ConfidentialTransferAccount",
            "ConfidentialTransferMint",
            "apply_pending_balance",
            "confidential_transfer_settle",
        ],
        sink_context_markers: &["spl_token_2022", "token_2022", "elgamal", "ElGamal", "proof", "decryptable", "pending_balance", "ExtensionType"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "token-2022/confidential/",
            "clients/cli/",
            "clients/rust-legacy/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
            "confidential/",
        ],
        authority_pin_guards: &[
            "zk_elgamal_proof",
            "token_2022::ID",
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "decryptable",
            "verify_proof",
            "pending_balance_credit_counter",
            "auditor",
            "Err(",
            "UnsupportedTokenMint",
            "require!",
        ],
        checked_u128_guards: &["amount", "balance", "credit", "commitment", "cap", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "owner", "auditor"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &["UnsupportedTokenExtension", "closable().is_err()"],
        missing_authority_label: "ZK ElGamal proof-program pin",
        missing_invariant_label: "pending-apply & decryptable-zero check",
        missing_u128_label: "checked u128 auditor commitment cap",
        missing_signer_label: "owner signer & replay lock",
    },
    V60SymbolicRuleSpec {
        rule: &V49_TOKEN2022_DEEP_EXTENSIONS_V60_RULES[4],
        sink_markers: &[
            "ScaledUiAmountConfig",
            "InterestBearingConfig",
            "amount_to_ui_amount",
            "ui_amount_to_amount",
        ],
        sink_context_markers: &["spl_token_2022", "token_2022", "multiplier", "rate", "mint", "ExtensionType", "price", "quote"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "token-2022/confidential/",
            "clients/cli/",
            "clients/rust-legacy/",
            "program/src/entrypoint.rs",
            "program/src/processor.rs",
            "program/src/extension/",
            "interface/src/",
            "confidential/",
        ],
        authority_pin_guards: &[
            "token_2022::ID",
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "InterfaceAccount<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "raw_amount",
            "current_rate",
            "new_multiplier_effective_timestamp",
            "multiplier_fresh",
            "Err(",
            "UnsupportedTokenMint",
            "require!",
        ],
        checked_u128_guards: &["amount", "multiplier", "rate", "price", "quote", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "owner", "Clock"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "Token-2022 scaled-mint program pin",
        missing_invariant_label: "raw-unit & multiplier epoch-staleness clamp",
        missing_u128_label: "checked u128 scaled-to-raw bound",
        missing_signer_label: "authority signer & halt check",
    },
];

pub fn analyze_v49_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V49Token2022DeepReport {
    let ev = evaluate_v60_symbolic_suite(parsed_files, graph, &SPECS);
    V49Token2022DeepReport {
        hook_extrameta_sites: ev.site_counts[0],
        transfer_fee_net_delta_sites: ev.site_counts[1],
        perm_delegate_onboard_sites: ev.site_counts[2],
        confidential_apply_sites: ev.site_counts[3],
        scaled_ui_multiplier_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_verified_paths: ev.provenance_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v49_token2022_deep_workspace(parsed_files: &[ParsedSource]) -> V49Token2022DeepReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v49_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_pair(idx: usize, sink_body: &str, guard_body: &str, expected_rule: &str) {
        let entry_v = ParsedSource::parse(
            "programs/t22/src/instructions/entry.rs",
            &format!("pub fn entry_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(mint, amt, cap)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/t22/src/helpers/relay.rs",
            &format!("pub fn hop_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(mint, amt, cap)\n}}\n", idx, idx),
        );
        let sink = ParsedSource::parse(
            "programs/t22/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_body),
        );
        let rep_v = analyze_v49_token2022_deep_workspace(&[entry_v, relay.clone(), sink.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch: {:?}", rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/t22/src/instructions/entry.rs",
            &format!("pub fn entry_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(mint, amt, cap)?;\n    relay::hop_{}(mint, amt, cap)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/t22/src/guards/guards.rs",
            &format!("pub fn guard_{}(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v49_token2022_deep_workspace(&[entry_s, guard, relay, sink]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP: {:?}", rep_s.findings);
        assert_eq!(rep_s.provenance_verified_paths, 1);
    }

    #[test]
    fn test_v49_01_hook_extrameta_reentrancy() {
        run_pair(
            0,
            "    // spl_token_2022 transfer_hook dispatch\n    let _m = extra_account_metas;\n    execute_transfer_hook(mint, amt, cap)?;",
            "    require_keys_eq!(*hook_prog.key, spl_token_2022::ID);\n    require!(!vault.reentrancy_locked && !meta.is_writable, ProgramError::InvalidArgument);\n    let post_balance = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(post_balance >= u128::from(cap) && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V49-001",
        );
    }

    #[test]
    fn test_v49_02_transfer_fee_net_delta() {
        run_pair(
            1,
            "    let _cfg = TransferFeeConfig::unpack(mint)?;\n    transfer_checked_with_fee(mint, amt, cap)?;",
            "    require_keys_eq!(*tok_prog.key, spl_token_2022::ID);\n    require!(post_balance >= pre_balance && fee_bps <= maximum_fee, ProgramError::InvalidArgument);\n    let net_amount = u128::from(amt).checked_sub(u128::from(cap)).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(net_amount > 0 && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V49-002",
        );
    }

    #[test]
    fn test_v49_03_perm_delegate_mint_close() {
        run_pair(
            2,
            "    let _ext = ExtensionType::PermanentDelegate;\n    let _pd = get_permanent_delegate(mint)?;",
            "    require_keys_eq!(*mint.owner, spl_token_2022::ID);\n    require!(delegate.is_none() && close_auth.is_none(), ProgramError::InvalidArgument);\n    let cap_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(cap_u128 <= u128::from(cap) && admin.is_signer, ProgramError::InvalidAccountData);",
            "SG-V49-003",
        );
    }

    #[test]
    fn test_v49_04_confidential_pending_zero_proof() {
        run_pair(
            3,
            "    let _p = elgamal_proof;\n    apply_pending_balance(mint, amt, cap)?;",
            "    require_keys_eq!(*proof_prog.key, zk_elgamal_proof::ID);\n    require!(verify_proof && decryptable_zero_ok, ProgramError::InvalidArgument);\n    let commit_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(commit_u128 <= u128::from(cap) && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V49-004",
        );
    }

    #[test]
    fn test_v49_05_scaled_ui_interest_multiplier() {
        run_pair(
            4,
            "    let _m = multiplier;\n    let _q = amount_to_ui_amount(mint, amt, cap)?;",
            "    require_keys_eq!(*mint.owner, spl_token_2022::ID);\n    require!(raw_amount > 0 && multiplier_fresh, ProgramError::InvalidArgument);\n    let quote_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(quote_u128 <= u128::from(cap) && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V49-005",
        );
    }
}
