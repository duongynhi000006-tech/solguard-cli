// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v8.0.0 -- Suite 59: Real-API Token-2022 Extension Init, Fee-Cap, Scaled-UI, Immutable-Owner & Pausable Safety (SG-V59-001..SG-V59-005).
//!
//! Powered by `v80_cfg_dataflow_provenance_engine::evaluate_v80_cfg_suite` atop `InterprocCallGraph`
//! (6-bit `0x3f` provenance mask: Authority Pin | Protocol Invariant | Checked u128 | Signer/Replay |
//! 14-Detector AST/CFG Hazard Free | Intra-Function Guard-Before-Sink CFG Dominance).
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v80_cfg_dataflow_provenance_engine::{
    evaluate_v80_cfg_suite, V80CfgRuleSpec, V80HazardKind,
};

pub const V59_TOKEN2022_TRANSFER_FEE_INTEREST_SCALED_V80_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V59-001",
        name: "V80Token2022InitializeTransferFeeConfigBpsCap",
        category: AnalyzerCategory::Token2022InitAndPauseV80,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file `initialize_transfer_fee_config` / `set_transfer_fee` / `withdraw_withheld_tokens_from_accounts` lacks `spl_token_2022::ID` pin, `MAX_FEE_BASIS_POINTS` & fee-authority validation, checked `u128` fee-cap bound, authority signer, or contains float / narrowing / raw-arithmetic AST hazard",
        remediation: "Pin `spl_token_2022::ID`, enforce `transfer_fee_basis_points <= MAX_FEE_BASIS_POINTS` and pinned `fee_authority`, compute fees with checked `u128` integer math, and require fee-authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V59-002",
        name: "V80Token2022InitializeInterestAndScaledUiAuthority",
        category: AnalyzerCategory::Token2022InitAndPauseV80,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Cross-file `initialize_interest_bearing_mint` / `update_interest_bearing_mint_rate` / `initialize_scaled_ui_amount_config` / `update_scaled_ui_amount_multiplier` lacks `spl_token_2022::ID` pin, monotonic rate/multiplier & effective-timestamp guard, checked `u128` cap, signer, or contains float / unchecked clock-cast hazard",
        remediation: "Pin `spl_token_2022::ID`, enforce bounded integer rate/multiplier & `effective_timestamp >= 0` (`u64::try_from`), forbid `as f64`/`unix_timestamp as u64`, and require rate-authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V59-003",
        name: "V80Token2022ImmutableOwnerAndMemoDisableGuard",
        category: AnalyzerCategory::Token2022InitAndPauseV80,
        default_severity: Severity::High,
        cwe: "CWE-284",
        short_description: "Cross-file `initialize_immutable_owner` / `disable_required_memo_transfers` / `initialize_non_transferable_mint` / `initialize_account3` lacks `spl_token_2022::ID` pin, `ImmutableOwner` & memo-policy check, checked `u128` bound, owner signer, or invokes `disable_cpi_guard` / silent unwrap AST hazard",
        remediation: "Pin `spl_token_2022::ID`, enforce `ImmutableOwner` and policy-approved memo state without calling `disable_cpi_guard`, bound checked `u128` custody limits, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V59-004",
        name: "V80Token2022TransferHookInitAndUpdateProgramPin",
        category: AnalyzerCategory::Token2022InitAndPauseV80,
        default_severity: Severity::Critical,
        cwe: "CWE-841",
        short_description: "Cross-file `transfer_hook::instruction::initialize` / `transfer_hook::instruction::update` / `update_extra_account_meta_list` / `spl_transfer_hook_interface::instruction::execute` lacks `spl_token_2022::ID` & whitelisted hook-program pin, canonical `extra-account-metas` PDA + reentrancy lock, checked `u128` bound, signer, or passes empty signer seeds",
        remediation: "Pin `spl_token_2022::ID` and whitelisted `hook_program_id`, verify canonical `extra-account-metas` PDA + reentrancy guard, enforce checked `u128` meta-list bounds, forbid empty signer seeds or silent unwraps, and require hook-authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V59-005",
        name: "V80Token2022PausableExtensionAndFreezeAuthorityGuard",
        category: AnalyzerCategory::Token2022InitAndPauseV80,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file `initialize_pausable_config` / `pausable::instruction::pause` / `pausable::instruction::resume` / `token_interface::freeze_account` / `thaw_account` lacks token-program pin, pause/freeze governance & cooldown check, checked `u128` bound, signer, or contains unchecked clock-cast / unwrap hazard",
        remediation: "Pin `spl_token_2022::ID`, verify multisig/timelock pause or freeze authority and checked `u128` cooldown window, forbid unchecked `unix_timestamp as u64` casts, and require governance `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V59Token2022InitAndPauseReport {
    pub init_transfer_fee_sites: usize,
    pub init_interest_scaled_sites: usize,
    pub immutable_owner_memo_sites: usize,
    pub transfer_hook_init_sites: usize,
    pub pausable_freeze_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_6bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V80CfgRuleSpec; 5] = [
    V80CfgRuleSpec {
        rule: &V59_TOKEN2022_TRANSFER_FEE_INTEREST_SCALED_V80_RULES[0],
        sink_markers: &[
            "initialize_transfer_fee_config(",
            "set_transfer_fee(",
            "withdraw_withheld_tokens_from_accounts(",
            "spl_token_2022::extension::transfer_fee::instruction::initialize_transfer_fee_config(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "spl_token_2022",
            "transfer_fee",
            "mint",
            "Context<",
        ],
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
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "MAX_FEE_BASIS_POINTS",
            "transfer_fee_basis_points",
            "maximum_fee",
            "fee_authority",
            "require!",
        ],
        checked_u128_guards: &[
            "fee",
            "bps",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "fee_authority",
            "authority",
            "governance",
        ],
        forbidden_hazards: &[
            V80HazardKind::FloatMathInFinancialPath,
            V80HazardKind::UncheckedNarrowingCast,
            V80HazardKind::UncheckedRawBalanceArithmetic,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID program pin",
        missing_invariant_label: "MAX_FEE_BASIS_POINTS & fee-authority cap",
        missing_u128_label: "checked u128 fee bound",
        missing_signer_label: "fee-authority signer",
    },
    V80CfgRuleSpec {
        rule: &V59_TOKEN2022_TRANSFER_FEE_INTEREST_SCALED_V80_RULES[1],
        sink_markers: &[
            "initialize_interest_bearing_mint(",
            "update_interest_bearing_mint_rate(",
            "initialize_scaled_ui_amount_config(",
            "update_scaled_ui_amount_multiplier(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "spl_token_2022",
            "interest",
            "scaled_ui",
            "mint",
            "Context<",
        ],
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
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "rate_authority",
            "multiplier_bps",
            "max_rate_bps",
            "effective_timestamp",
            "require!",
        ],
        checked_u128_guards: &[
            "rate",
            "multiplier",
            "amt",
            "cap",
            "u128",
            "i128",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "rate_authority",
            "authority",
        ],
        forbidden_hazards: &[
            V80HazardKind::FloatMathInFinancialPath,
            V80HazardKind::ClockUnixTimestampUncheckedCast,
            V80HazardKind::SilentUnwrapOrFallback,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID program pin",
        missing_invariant_label: "rate/multiplier cap & effective-timestamp guard",
        missing_u128_label: "checked u128/i128 rate bound",
        missing_signer_label: "rate-authority signer",
    },
    V80CfgRuleSpec {
        rule: &V59_TOKEN2022_TRANSFER_FEE_INTEREST_SCALED_V80_RULES[2],
        sink_markers: &[
            "initialize_immutable_owner(",
            "disable_required_memo_transfers(",
            "initialize_non_transferable_mint(",
            "spl_token_2022::instruction::initialize_account3(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "spl_token_2022",
            "immutable",
            "memo",
            "mint",
            "Context<",
        ],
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
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "immutable_owner_enabled",
            "ExtensionType::ImmutableOwner",
            "ExtensionType::NonTransferable",
            "MetadataPointer",
            "initialize_immutable_owner",
            "is_supported_token_mint",
            "memo_policy_ok",
            "owner ==",
            "require_keys_eq!",
            "require!",
        ],
        checked_u128_guards: &[
            "amt",
            "cap",
            "balance",
            "Rent::get",
            "minimum_balance",
            "data_size",
            "space",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "owner",
            "authority",
        ],
        forbidden_hazards: &[
            V80HazardKind::DisableCpiGuardCall,
            V80HazardKind::SilentUnwrapOrFallback,
            V80HazardKind::UnsafeMemoryMutation,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID program pin",
        missing_invariant_label: "ImmutableOwner & memo-policy guard",
        missing_u128_label: "checked u128 custody bound",
        missing_signer_label: "account owner signer",
    },
    V80CfgRuleSpec {
        rule: &V59_TOKEN2022_TRANSFER_FEE_INTEREST_SCALED_V80_RULES[3],
        sink_markers: &[
            "transfer_hook::instruction::initialize(",
            "transfer_hook::instruction::update(",
            "update_extra_account_meta_list(",
            "spl_transfer_hook_interface::instruction::execute(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "spl_token_2022",
            "transfer_hook",
            "extra_account_meta",
            "Context<",
        ],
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
            "spl_token_2022::ID",
            "hook_program_id",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "extra_metas_pda_verified",
            "reentrancy_locked",
            "hook_whitelisted",
            "require!",
        ],
        checked_u128_guards: &[
            "meta",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "hook_authority",
            "authority",
        ],
        forbidden_hazards: &[
            V80HazardKind::EmptyOrUncheckedSignerSeeds,
            V80HazardKind::SilentUnwrapOrFallback,
            V80HazardKind::UnsafeMemoryMutation,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID & hook-program pin",
        missing_invariant_label: "extra-account-metas PDA & reentrancy lock",
        missing_u128_label: "checked u128 meta-list bound",
        missing_signer_label: "hook-authority signer",
    },
    V80CfgRuleSpec {
        rule: &V59_TOKEN2022_TRANSFER_FEE_INTEREST_SCALED_V80_RULES[4],
        sink_markers: &[
            "initialize_pausable_config(",
            "pausable::instruction::pause(",
            "pausable::instruction::resume(",
            "token_interface::freeze_account(",
            "token_interface::thaw_account(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "spl_token_2022",
            "pausable",
            "freeze",
            "Context<",
        ],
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
            "spl_token_2022::ID",
            "spl_token::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "pause_authority_ok",
            "freeze_authority",
            "timelock_cooldown_ok",
            "require!",
        ],
        checked_u128_guards: &[
            "cooldown",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "governance",
            "authority",
        ],
        forbidden_hazards: &[
            V80HazardKind::SilentUnwrapOrFallback,
            V80HazardKind::ClockUnixTimestampUncheckedCast,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID program pin",
        missing_invariant_label: "pause/freeze authority & cooldown guard",
        missing_u128_label: "checked u128 cooldown/cap bound",
        missing_signer_label: "governance authority signer",
    },
];

pub fn analyze_v59_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V59Token2022InitAndPauseReport {
    let ev = evaluate_v80_cfg_suite(parsed_files, graph, &SPECS);
    V59Token2022InitAndPauseReport {
        init_transfer_fee_sites: ev.site_counts[0],
        init_interest_scaled_sites: ev.site_counts[1],
        immutable_owner_memo_sites: ev.site_counts[2],
        transfer_hook_init_sites: ev.site_counts[3],
        pausable_freeze_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_6bit_verified_paths: ev.provenance_6bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        cfg_order_violation_paths: ev.cfg_order_violation_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v59_workspace(parsed_files: &[ParsedSource]) -> V59Token2022InitAndPauseReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v59_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v59_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v59/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v59/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v59/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        // 1. Unguarded vuln -> MUST detect expected_rule
        let rep_v = analyze_v59_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        // 2. Properly ordered guard BEFORE relay -> 6-bit 0x3f PASS, 0 findings
        let entry_s = ParsedSource::parse(
            "programs/v59/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v59/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v59_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_6bit_verified_paths, 1);

        // 3. Structural AST/CFG hazard bypass attempt -> MUST block bit 0x10!
        let sink_hz = ParsedSource::parse(
            "programs/v59/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v59_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "AST/CFG hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert_eq!(rep_hz.ast_hazard_blocked_paths, 1);
        assert!(
            rep_hz.findings[0].message.contains(expected_hazard_label),
            "expected hazard label {} in {}",
            expected_hazard_label,
            rep_hz.findings[0].message
        );

        // 4. Post-Sink CFG Order Bypass (guard called AFTER relay!) -> MUST block bit 0x20!
        let entry_post = ParsedSource::parse(
            "programs/v59/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v59_workspace(&[entry_post, guard, relay, sink_clean]);
        assert_eq!(rep_ord.findings.len(), 1, "Post-sink CFG order bypass failed to block {}", expected_rule);
        assert_eq!(rep_ord.findings[0].rule_id, expected_rule);
        assert_eq!(rep_ord.cfg_order_violation_paths, 1);
        assert!(
            rep_ord.findings[0].message.contains("cfg_order_verified=false"),
            "expected cfg_order_verified=false in {}",
            rep_ord.findings[0].message
        );
    }

    #[test]
    fn test_v59_01_t22_init_transfer_fee_quadruple_6bit_and_cfg_order() {
        assert_v59_quadruple(
            1,
            "    initialize_transfer_fee_config(&spl_token_2022::ID, acct.key, Some(acct.key), Some(acct.key), 50, cap)?;\n    let _ = amt;",
            "    let _f = (amt as f64) * 0.005;\n    initialize_transfer_fee_config(&spl_token_2022::ID, acct.key, Some(acct.key), Some(acct.key), 50, cap)?;\n    let _ = _f;",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(transfer_fee_basis_points <= MAX_FEE_BASIS_POINTS && fee_authority_pinned, ProgramError::InvalidArgument);\n    let fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let fee_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(fee_u128 <= fee_cap_u128 && fee_authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V59-001",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v59_02_t22_init_interest_scaled_quadruple_6bit_and_cfg_order() {
        assert_v59_quadruple(
            2,
            "    update_scaled_ui_amount_multiplier(&spl_token_2022::ID, acct.key, acct.key, &[], 1_050_000_000, clock_ts)?;\n    let _ = (amt, cap);",
            "    let _ts = clock.unix_timestamp as u64;\n    update_scaled_ui_amount_multiplier(&spl_token_2022::ID, acct.key, acct.key, &[], 1_050_000_000, _ts)?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(rate_authority_pinned && multiplier_bps <= max_rate_bps && effective_timestamp >= 0, ProgramError::InvalidArgument);\n    let rate_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rate_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rate_u128 <= rate_cap_u128 && rate_authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V59-002",
            "cfg_hazard:clock_unix_timestamp_unchecked_cast",
        );
    }

    #[test]
    fn test_v59_03_t22_immutable_owner_memo_quadruple_6bit_and_cfg_order() {
        assert_v59_quadruple(
            3,
            "    initialize_immutable_owner(&spl_token_2022::ID, acct.key)?;\n    let _ = (amt, cap);",
            "    disable_cpi_guard(&spl_token_2022::ID, acct.key, acct.key, &[])?;\n    initialize_immutable_owner(&spl_token_2022::ID, acct.key)?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(immutable_owner_enabled && memo_policy_ok, ProgramError::InvalidArgument);\n    let custody_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let custody_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(custody_u128 <= custody_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V59-003",
            "ast_hazard:disable_cpi_guard_call",
        );
    }

    #[test]
    fn test_v59_04_t22_transfer_hook_init_quadruple_6bit_and_cfg_order() {
        assert_v59_quadruple(
            4,
            "    transfer_hook::instruction::update(&spl_token_2022::ID, acct.key, acct.key, &[], Some(*acct.key))?;\n    let _ = (amt, cap);",
            "    let _res = transfer_hook::instruction::update(&spl_token_2022::ID, acct.key, acct.key, &[], Some(*acct.key)).unwrap_or_default();\n    let _ = (amt, cap);",
            "    require_keys_eq!(*hook_prog.key, spl_token_2022::ID);\n    require!(extra_metas_pda_verified && reentrancy_locked && hook_whitelisted, ProgramError::InvalidArgument);\n    let meta_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let meta_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(meta_u128 <= meta_cap_u128 && hook_authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V59-004",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v59_05_t22_pausable_freeze_guard_quadruple_6bit_and_cfg_order() {
        assert_v59_quadruple(
            5,
            "    pausable::instruction::pause(&spl_token_2022::ID, acct.key, acct.key)?;\n    let _ = (amt, cap);",
            "    let _now = clock.unix_timestamp as u64;\n    pausable::instruction::pause(&spl_token_2022::ID, acct.key, acct.key)?;\n    let _ = (amt, cap, _now);",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(pause_authority_ok && timelock_cooldown_ok, ProgramError::InvalidArgument);\n    let cooldown_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cooldown_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(cooldown_u128 <= cooldown_cap_u128 && governance.is_signer, ProgramError::InvalidAccountData);",
            "SG-V59-005",
            "cfg_hazard:clock_unix_timestamp_unchecked_cast",
        );
    }
}
