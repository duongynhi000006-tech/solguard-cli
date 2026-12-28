// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v9.0.0 -- Suite 63: Token-2022 Transfer-Hook Reentrancy, Permanent-Delegate Drain,
//! Confidential-Transfer ZK/Auditor & Withheld-Fee / Default-Frozen Exploits (`SG-V63-001..SG-V63-005`).
//!
//! Powered by `v90_sbf_reentrancy_invariant_engine::evaluate_v90_sbf_suite` atop `InterprocCallGraph`
//! (7-bit `0x7f` provenance mask: Authority Pin | Protocol Invariant | Checked u128 | Signer/Replay |
//! 18-Detector AST/CFG/CEI/Lifecycle Hazard Free | Guard-Before-Sink CFG Dominance | Cross-Fn CEI & Lifecycle Order).
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v90_sbf_reentrancy_invariant_engine::{
    evaluate_v90_sbf_suite, V90HazardKind, V90SbfRuleSpec,
};

pub const V63_TOKEN2022_HOOK_PERM_DELEGATE_CT_V90_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V63-001",
        name: "V90Token2022TransferHookExecuteReentrancyAndFallback",
        category: AnalyzerCategory::Token2022HookPermDelegateCtV90,
        default_severity: Severity::Critical,
        cwe: "CWE-841",
        short_description: "Cross-file `spl_transfer_hook_interface::onchain::invoke_execute` / `spl_token_2022::onchain::invoke_transfer_checked` transfer-hook CPI lacks 7-bit provenance (hook-program allowlist, ExtraAccountMetaList PDA check, checked `u128` cap, authority signer, pre-CPI CEI state commit / reentrancy lock, or contains post-CPI state mutation / stale read hazard)",
        remediation: "Allowlist the Token-2022 transfer-hook program ID, verify `ExtraAccountMetaList` PDA seeds, commit state mutations before invoking the hook CPI (or enforce a reentrancy mutex), check `u128` transfer caps, and call `.reload()?` before reading post-CPI balances.",
    },
    RuleDescriptor {
        id: "SG-V63-002",
        name: "V90Token2022PermanentDelegateVaultDrainGuard",
        category: AnalyzerCategory::Token2022HookPermDelegateCtV90,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file Token-2022 `PermanentDelegate` extension handling (`initialize_permanent_delegate` / `validate_permanent_delegate_mint` / `enforce_t22_perm_delegate_policy`) lacks `spl_token_2022::ID` pin, permanent-delegate rejection or governance allowlist check, checked `u128` custody cap, authority signer, or contains silent unwrap / unsafe memory hazard",
        remediation: "Pin `spl_token_2022::ID`, inspect `StateWithExtensions::<Mint>::get_extension::<PermanentDelegate>()` on vault onboarding to reject unauthorized permanent delegates (`delegate == OptionalNonZeroPubkey::default()`), enforce checked `u128` vault limits, and require governance `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V63-003",
        name: "V90Token2022ConfidentialTransferElGamalAndAuditorBypass",
        category: AnalyzerCategory::Token2022HookPermDelegateCtV90,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file Token-2022 `confidential_transfer::instruction` (`withdraw` / `apply_pending_balance` / `configure_account` / `deposit`) lacks `spl_token_2022::ID` pin, ZK proof-context & auditor ElGamal policy verification, checked `u128` pending/decryptable bound, owner signer, or contains narrowing cast / silent unwrap hazard",
        remediation: "Pin `spl_token_2022::ID`, verify ZK ElGamal proof context account and mint auditor pubkey policy, enforce checked `u128` confidential balance/credit bounds, forbid unchecked narrowing casts or `.unwrap_or_default()`, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V63-004",
        name: "V90Token2022TransferFeeWithheldHarvestDrain",
        category: AnalyzerCategory::Token2022HookPermDelegateCtV90,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Cross-file Token-2022 `transfer_fee::instruction::withdraw_withheld_tokens_from_accounts` / `harvest_withheld_tokens_to_mint` lacks `spl_token_2022::ID` pin, withdraw-withheld authority & mint-epoch parity check, checked `u128` withheld cap, fee-authority signer, or contains raw balance arithmetic / float hazard",
        remediation: "Pin `spl_token_2022::ID`, verify mint & withdraw-withheld authority match treasury config before harvesting/withdrawing withheld fees, compute fee shares with checked `u128` math (no float or raw `+=`/`-=`), and require fee-authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V63-005",
        name: "V90Token2022DefaultAccountStateFrozenAndCloseAuthorityLock",
        category: AnalyzerCategory::Token2022HookPermDelegateCtV90,
        default_severity: Severity::High,
        cwe: "CWE-754",
        short_description: "Cross-file Token-2022 `default_account_state::instruction` / `initialize_mint_close_authority` lacks `spl_token_2022::ID` pin, `AccountState::Initialized` & close/freeze authority lock policy, checked `u128` mint-supply cap, governance signer, or contains silent unwrap / `disable_cpi_guard` hazard",
        remediation: "Pin `spl_token_2022::ID`, enforce `AccountState::Initialized` (or explicit allowlisted thaw authority) and verify `mint_close_authority` is `None` or timelocked governance on pool mints, keep CPI Guard enabled, and require governance `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V63Token2022HookPermDelegateCtReport {
    pub transfer_hook_execute_sites: usize,
    pub permanent_delegate_guard_sites: usize,
    pub confidential_transfer_zk_sites: usize,
    pub transfer_fee_withheld_sites: usize,
    pub default_state_close_auth_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_7bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub cei_lifecycle_violation_paths: usize,
    pub findings: Vec<Finding>,
}

const T22_SKIP_PATHS: &[&str] = &[
    "token-2022/program/",
    "token-2022/interface/",
    "program/src/processor.rs",
    "program/src/entrypoint.rs",
    "program/src/extension/",
    "interface/src/",
    "clients/cli/",
    "clients/rust-legacy/",
];

const SPECS: [V90SbfRuleSpec; 5] = [
    V90SbfRuleSpec {
        rule: &V63_TOKEN2022_HOOK_PERM_DELEGATE_CT_V90_RULES[0],
        sink_markers: &[
            "spl_transfer_hook_interface::onchain::invoke_execute(",
            "spl_transfer_hook_interface::onchain::add_extra_accounts_for_execute_cpi(",
            "onchain::invoke_execute(",
            "spl_token_2022::onchain::invoke_transfer_checked(",
            "invoke_t22_transfer_hook_checked(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "CpiContext", "hook", "mint"],
        skip_path_substrings: T22_SKIP_PATHS,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "spl_transfer_hook_interface::ID",
            "Interface<",
            "InterfaceAccount<",
            "Program<",
            "Account<",
            "require_keys_eq!",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "hook_program_allowlisted",
            "extra_metas_pda_verified",
            "get_transfer_hook_program_id",
            "transfer_hook_accounts",
            "reentrancy_locked",
            "reentrancy_guard",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["amount", "amt", "cap", "hook_amt", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "owner", "whirlpool"],
        forbidden_hazards: &[
            V90HazardKind::StateMutationAfterExternalCpi,
            V90HazardKind::PostCpiStaleStateRead,
        ],
        enforce_cei_reentrancy_order: true,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["token::token_program", "extra_metas_pda_verified"],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022 / transfer-hook program pin",
        missing_invariant_label: "hook allowlist, ExtraAccountMetaList PDA & reentrancy lock",
        missing_u128_label: "checked u128 hook transfer bound",
        missing_signer_label: "transfer authority signer",
    },
    V90SbfRuleSpec {
        rule: &V63_TOKEN2022_HOOK_PERM_DELEGATE_CT_V90_RULES[1],
        sink_markers: &[
            "spl_token_2022::instruction::initialize_permanent_delegate(",
            "token_2022::initialize_permanent_delegate(",
            "validate_permanent_delegate_mint(",
            "enforce_t22_perm_delegate_policy(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "mint", "PermanentDelegate", "vault"],
        skip_path_substrings: T22_SKIP_PATHS,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "permanent_delegate_rejected",
            "delegate_allowlisted",
            "OptionalNonZeroPubkey::default",
            "permanent_delegate.delegate",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["amount", "amt", "cap", "custody", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "governance", "admin"],
        forbidden_hazards: &[
            V90HazardKind::SilentUnwrapOrFallback,
            V90HazardKind::UnsafeMemoryMutation,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID pin",
        missing_invariant_label: "PermanentDelegate rejection or governance allowlist",
        missing_u128_label: "checked u128 vault custody cap",
        missing_signer_label: "governance authority signer",
    },
    V90SbfRuleSpec {
        rule: &V63_TOKEN2022_HOOK_PERM_DELEGATE_CT_V90_RULES[2],
        sink_markers: &[
            "confidential_transfer::instruction::withdraw(",
            "confidential_transfer::instruction::apply_pending_balance(",
            "confidential_transfer::instruction::configure_account(",
            "confidential_transfer::instruction::deposit(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "confidential", "proof", "mint"],
        skip_path_substrings: T22_SKIP_PATHS,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "zk_elgamal_proof_program::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "proof_context_verified",
            "auditor_elgamal_pinned",
            "pending_balance_credit_counter",
            "verify_proof_context",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["amount", "amt", "cap", "decryptable", "credit", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "owner", "authority"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedNarrowingCast,
            V90HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022 / ZK proof program pin",
        missing_invariant_label: "ZK proof-context & auditor ElGamal policy guard",
        missing_u128_label: "checked u128 confidential transfer bound",
        missing_signer_label: "account owner signer",
    },
    V90SbfRuleSpec {
        rule: &V63_TOKEN2022_HOOK_PERM_DELEGATE_CT_V90_RULES[3],
        sink_markers: &[
            "transfer_fee::instruction::withdraw_withheld_tokens_from_accounts(",
            "transfer_fee::instruction::withdraw_withheld_tokens_from_mint(",
            "transfer_fee::instruction::harvest_withheld_tokens_to_mint(",
            "settle_withheld_transfer_fees(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "withheld", "fee", "mint"],
        skip_path_substrings: T22_SKIP_PATHS,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "withdraw_withheld_authority_pinned",
            "mint_epoch_verified",
            "fee_treasury_matched",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["amount", "amt", "cap", "withheld", "fee", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "fee_authority", "authority"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedRawBalanceArithmetic,
            V90HazardKind::FloatMathInFinancialPath,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID pin",
        missing_invariant_label: "withdraw-withheld authority & mint-epoch guard",
        missing_u128_label: "checked u128 withheld-fee bound",
        missing_signer_label: "fee-authority signer",
    },
    V90SbfRuleSpec {
        rule: &V63_TOKEN2022_HOOK_PERM_DELEGATE_CT_V90_RULES[4],
        sink_markers: &[
            "default_account_state::instruction::initialize_default_account_state(",
            "default_account_state::instruction::update_default_account_state(",
            "spl_token_2022::instruction::initialize_mint_close_authority(",
            "enforce_t22_default_state_close_policy(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "mint", "AccountState", "close_authority"],
        skip_path_substrings: T22_SKIP_PATHS,
        authority_pin_guards: &[
            "spl_token_2022::ID",
            "Token2022",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "default_state_initialized_ok",
            "close_authority_governance_locked",
            "ExtensionType::MintCloseAuthority",
            "try_calculate_account_len",
            "AccountState::Initialized",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["amount", "amt", "cap", "supply", "space", "lamports", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "governance", "authority", "admin"],
        forbidden_hazards: &[
            V90HazardKind::SilentUnwrapOrFallback,
            V90HazardKind::DisableCpiGuardCall,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "spl_token_2022::ID pin",
        missing_invariant_label: "AccountState::Initialized & close-authority governance lock",
        missing_u128_label: "checked u128 mint supply bound",
        missing_signer_label: "governance authority signer",
    },
];

pub fn analyze_v63_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V63Token2022HookPermDelegateCtReport {
    let ev = evaluate_v90_sbf_suite(parsed_files, graph, &SPECS);
    V63Token2022HookPermDelegateCtReport {
        transfer_hook_execute_sites: ev.site_counts[0],
        permanent_delegate_guard_sites: ev.site_counts[1],
        confidential_transfer_zk_sites: ev.site_counts[2],
        transfer_fee_withheld_sites: ev.site_counts[3],
        default_state_close_auth_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_7bit_verified_paths: ev.provenance_7bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        cfg_order_violation_paths: ev.cfg_order_violation_paths,
        cei_lifecycle_violation_paths: ev.cei_lifecycle_violation_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v63_workspace(parsed_files: &[ParsedSource]) -> V63Token2022HookPermDelegateCtReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v63_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v63_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v63/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v63/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v63/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        let rep_v = analyze_v63_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v63/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v63/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v63_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_7bit_verified_paths, 1);

        let sink_hz = ParsedSource::parse(
            "programs/v63/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v63_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert_eq!(rep_hz.ast_hazard_blocked_paths, 1);
        assert!(
            rep_hz.findings[0].message.contains(expected_hazard_label),
            "expected {} in {}",
            expected_hazard_label,
            rep_hz.findings[0].message
        );

        let entry_post = ParsedSource::parse(
            "programs/v63/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v63_workspace(&[entry_post, guard, relay, sink_clean]);
        assert_eq!(rep_ord.findings.len(), 1, "CFG order bypass failed to block {}", expected_rule);
        assert_eq!(rep_ord.findings[0].rule_id, expected_rule);
        assert_eq!(rep_ord.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v63_01_t22_transfer_hook_execute_quadruple_7bit_and_cei() {
        assert_v63_quadruple(
            1,
            "    spl_transfer_hook_interface::onchain::invoke_execute(hook_prog, source, mint, dest, acct, &[extra], amt)?;\n    let _ = cap;",
            "    spl_transfer_hook_interface::onchain::invoke_execute(hook_prog, source, mint, dest, acct, &[extra], amt)?;\n    vault.balance -= amt;\n    let _ = cap;",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(hook_program_allowlisted && extra_metas_pda_verified && reentrancy_locked, ProgramError::InvalidArgument);\n    let hook_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let hook_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(hook_u128 <= hook_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V63-001",
            "cei_hazard:state_mutation_after_external_cpi",
        );
    }

    #[test]
    fn test_v63_02_t22_permanent_delegate_vault_drain_quadruple() {
        assert_v63_quadruple(
            2,
            "    validate_permanent_delegate_mint(mint, acct, amt)?;\n    let _ = cap;",
            "    let _pd = validate_permanent_delegate_mint(mint, acct, amt).unwrap_or_default();\n    let _ = (cap, _pd);",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(permanent_delegate_rejected, ProgramError::InvalidArgument);\n    let custody_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let custody_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(custody_u128 <= custody_cap_u128 && governance.is_signer, ProgramError::InvalidAccountData);",
            "SG-V63-002",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v63_03_t22_confidential_transfer_zk_auditor_quadruple() {
        assert_v63_quadruple(
            3,
            "    let _ix = confidential_transfer::instruction::withdraw(t22_prog.key, acct.key, mint.key, amt, 6, new_bal, owner.key, &[], proof_offset)?;\n    let _ = cap;",
            "    let _trunc = amt as u16;\n    let _ix = confidential_transfer::instruction::withdraw(t22_prog.key, acct.key, mint.key, amt, 6, new_bal, owner.key, &[], proof_offset)?;\n    let _ = (cap, _trunc);",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(proof_context_verified && auditor_elgamal_pinned, ProgramError::InvalidArgument);\n    let ct_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ct_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ct_u128 <= ct_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V63-003",
            "ast_hazard:unchecked_narrowing_as_cast",
        );
    }

    #[test]
    fn test_v63_04_t22_transfer_fee_withheld_harvest_quadruple() {
        assert_v63_quadruple(
            4,
            "    let _ix = transfer_fee::instruction::withdraw_withheld_tokens_from_accounts(t22_prog.key, mint.key, dest.key, acct.key, &[], &[src.key])?;\n    let _ = (amt, cap);",
            "    let mut fee_total = amt;\n    fee_total += cap;\n    let _ix = transfer_fee::instruction::withdraw_withheld_tokens_from_accounts(t22_prog.key, mint.key, dest.key, acct.key, &[], &[src.key])?;\n    let _ = fee_total;",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(withdraw_withheld_authority_pinned && mint_epoch_verified, ProgramError::InvalidArgument);\n    let withheld_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let withheld_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(withheld_u128 <= withheld_cap_u128 && fee_authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V63-004",
            "cfg_hazard:unchecked_raw_balance_arithmetic",
        );
    }

    #[test]
    fn test_v63_05_t22_default_state_frozen_close_authority_quadruple() {
        assert_v63_quadruple(
            5,
            "    let _ix = default_account_state::instruction::initialize_default_account_state(t22_prog.key, acct.key, &AccountState::Initialized)?;\n    let _ = (amt, cap);",
            "    let _ix = default_account_state::instruction::initialize_default_account_state(t22_prog.key, acct.key, &AccountState::Initialized).unwrap_or_default();\n    let _ = (amt, cap);",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(default_state_initialized_ok && close_authority_governance_locked, ProgramError::InvalidArgument);\n    let supply_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let supply_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(supply_u128 <= supply_cap_u128 && governance.is_signer, ProgramError::InvalidAccountData);",
            "SG-V63-005",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }
}
