// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v8.0.0 -- Suite 58: Real-API Anchor CPI, Post-CPI Reload, Close/Revoke & Token-Interface Authority Safety (SG-V58-001..SG-V58-005).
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

pub const V58_CPI_GUARD_RELOAD_AND_CEI_V80_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V58-001",
        name: "V80Token2022TransferCheckedPostCpiReload",
        category: AnalyzerCategory::CpiGuardReloadAndCeiV80,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Cross-file `token_2022::transfer_checked` / `anchor_spl::token::transfer_checked` CPI lacks 6-bit CFG/AST provenance (token program pin, post-CPI `.reload()`/balance-delta check, checked `u128` amount bound, authority signer, guard-before-sink order, or contains post-CPI stale state read / float hazard)",
        remediation: "Pin `spl_token_2022::ID` / `spl_token::ID` before CPI, call `account.reload()?` or measure `after - before` balance delta, enforce checked `u128` transfer bounds, require authority `Signer<'info>`, and forbid post-CPI stale reads or float math.",
    },
    RuleDescriptor {
        id: "SG-V58-002",
        name: "V80CpiSignerSeedsCrossProgramDispatch",
        category: AnalyzerCategory::CpiGuardReloadAndCeiV80,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file `solana_program::program::invoke_signed` / `anchor_lang::context::CpiContext::new_with_signer` PDA dispatch lacks program-ID pin, canonical bump & pool/vault seed-domain isolation, checked `u128` outflow cap, authority signer, guard-before-sink order, or passes empty signer seeds `&[]`",
        remediation: "Pin target CPI program ID before dispatch, bind distinct pool/vault pubkey + canonical bump in PDA signer seeds (never `&[]`/`&[&[]]`), enforce checked `u128` outflow bounds, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V58-003",
        name: "V80TokenInterfaceCloseAccountAndRevokeDrain",
        category: AnalyzerCategory::CpiGuardReloadAndCeiV80,
        default_severity: Severity::Critical,
        cwe: "CWE-672",
        short_description: "Cross-file `anchor_spl::token::close_account` / `token_interface::set_authority` / `token_interface::revoke` lacks token-program pin, zero-balance & destination/new-authority verification, checked `u128` dust/rent bound, owner signer, or contains silent unwrap/unsafe AST hazard",
        remediation: "Pin `spl_token::ID` / `spl_token_2022::ID`, verify `amount == 0` and exact rent destination / authority rotation target before closing or revoking, enforce checked `u128` rent bounds, forbid `.unwrap_or_default()`, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V58-004",
        name: "V80AnchorEmitCpiAndReturnDataDomainSafety",
        category: AnalyzerCategory::CpiGuardReloadAndCeiV80,
        default_severity: Severity::High,
        cwe: "CWE-200",
        short_description: "Cross-file `emit_cpi!` / `sol_set_return_data` event or CPI return-data emission lacks self-program/event-authority pin, payload-length & discriminator tag verification, checked `u128` payload bound, authority signer, or contains silent unwrap / narrowing cast AST hazard",
        remediation: "Pin `crate::ID` and `__event_authority` PDA, bound return payload <= `MAX_RETURN_DATA` (1024 B) with explicit discriminator tag, enforce checked `u128` byte bounds, forbid narrowing casts or silent unwraps, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V58-005",
        name: "V80TokenInterfaceBurnAndSyncNativeSupply",
        category: AnalyzerCategory::CpiGuardReloadAndCeiV80,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file `token_interface::burn` / `token_interface::sync_native` / `token_2022::mint_to` supply mutation lacks mint/token-program pin, non-zero supply & lamport-parity check, checked `u128` supply cap, authority signer, or contains unchecked raw balance arithmetic / float AST hazard",
        remediation: "Pin `spl_token_2022::ID` / `spl_token::ID`, verify `amount > 0` and native WSOL lamport parity before `sync_native`/`burn`/`mint_to`, use checked `u128` supply math (never raw `+=`/`-=` or float casts), and require mint/burn authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V58CpiGuardReloadReport {
    pub transfer_checked_reload_sites: usize,
    pub cpi_signer_seeds_sites: usize,
    pub close_account_revoke_sites: usize,
    pub emit_cpi_return_data_sites: usize,
    pub burn_sync_native_sites: usize,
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
        rule: &V58_CPI_GUARD_RELOAD_AND_CEI_V80_RULES[0],
        sink_markers: &[
            "token_2022::transfer_checked(",
            "spl_token_2022::instruction::transfer_checked(",
            "anchor_spl::token::transfer_checked(",
            "anchor_spl::token::transfer(",
            "transfer_checked_post_reload(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "Context<",
            "CpiContext",
            "token",
            "vault",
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
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "reload(",
            "after_balance",
            "balance_delta",
            "post_cpi_reloaded",
            "require!",
            "check_",
        ],
        checked_u128_guards: &[
            "amount",
            "amt",
            "cap",
            "balance",
            "delta",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "owner",
            "payer",
        ],
        forbidden_hazards: &[
            V80HazardKind::PostCpiStaleStateRead,
            V80HazardKind::FloatMathInFinancialPath,
            V80HazardKind::UncheckedRawBalanceArithmetic,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[
            "#[account(mut",
            "token::token_program",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "token program pin",
        missing_invariant_label: "post-CPI reload or balance-delta guard",
        missing_u128_label: "checked u128 transfer bound",
        missing_signer_label: "transfer authority signer",
    },
    V80CfgRuleSpec {
        rule: &V58_CPI_GUARD_RELOAD_AND_CEI_V80_RULES[1],
        sink_markers: &[
            "anchor_lang::context::CpiContext::new_with_signer(",
            "invoke_signed_with_seeds(",
            "cpi::transfer_checked_with_signer(",
            "solana_program::program::invoke_signed(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "CpiContext",
            "signer_seeds",
            "invoke_signed",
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
            "spl_token::ID",
            "spl_token_2022::ID",
            "system_program::ID",
            "Program<",
            "Interface<",
            "require_keys_eq!",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "canonical_bump",
            "signer_seeds",
            "seeds =",
            ".seeds()",
            "whirlpool.seeds",
            "seeds_with_bump",
            "authority: &Signer",
            "vault_seed_domain",
            "bump",
            "require!",
        ],
        checked_u128_guards: &[
            "amount",
            "amt",
            "cap",
            "outflow",
            "lamports",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "admin",
            "owner",
        ],
        forbidden_hazards: &[
            V80HazardKind::EmptyOrUncheckedSignerSeeds,
            V80HazardKind::UnsafeMemoryMutation,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[
            "seeds =",
            "bump =",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "CPI target program pin",
        missing_invariant_label: "canonical bump & seed-domain isolation",
        missing_u128_label: "checked u128 outflow bound",
        missing_signer_label: "dispatch authority signer",
    },
    V80CfgRuleSpec {
        rule: &V58_CPI_GUARD_RELOAD_AND_CEI_V80_RULES[2],
        sink_markers: &[
            "anchor_spl::token::close_account(",
            "token_2022::close_account(",
            "token_interface::set_authority(",
            "anchor_spl::token::set_authority(",
            "token_interface::revoke(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "Context<",
            "CpiContext",
            "token",
            "authority",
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
            "spl_token::ID",
            "spl_token_2022::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "amount == 0",
            "destination",
            "new_authority",
            "close_ok",
            "zero_balance",
            "require!",
        ],
        checked_u128_guards: &[
            "rent",
            "dust",
            "amt",
            "cap",
            "lamports",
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
            V80HazardKind::SilentUnwrapOrFallback,
            V80HazardKind::UnsafeMemoryMutation,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[
            "close =",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "token program pin",
        missing_invariant_label: "zero-balance & rent-destination guard",
        missing_u128_label: "checked u128 dust/rent bound",
        missing_signer_label: "account owner signer",
    },
    V80CfgRuleSpec {
        rule: &V58_CPI_GUARD_RELOAD_AND_CEI_V80_RULES[3],
        sink_markers: &[
            "emit_cpi!(",
            "anchor_lang::emit_cpi!(",
            "sol_set_return_data(",
            "program::set_return_data(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "Context<",
            "event_cpi",
            "return_data",
            "MAX_RETURN_DATA",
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
            "crate::ID",
            "__event_authority",
            "Program<",
            "require_keys_eq!",
            "event_authority",
        ],
        protocol_invariant_guards: &[
            "MAX_RETURN_DATA",
            "discriminator",
            "payload_len",
            "domain_tag",
            "require!",
        ],
        checked_u128_guards: &[
            "len",
            "bytes",
            "amt",
            "cap",
            "payload",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "admin",
            "payer",
        ],
        forbidden_hazards: &[
            V80HazardKind::SilentUnwrapOrFallback,
            V80HazardKind::UncheckedNarrowingCast,
            V80HazardKind::UnsafeMemoryMutation,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[
            "#[event_cpi]",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "event-authority & self-program pin",
        missing_invariant_label: "MAX_RETURN_DATA & discriminator guard",
        missing_u128_label: "checked u128 payload-size bound",
        missing_signer_label: "emitter authority signer",
    },
    V80CfgRuleSpec {
        rule: &V58_CPI_GUARD_RELOAD_AND_CEI_V80_RULES[4],
        sink_markers: &[
            "token_interface::burn(",
            "token_interface::sync_native(",
            "anchor_spl::token::burn(",
            "anchor_spl::token::sync_native(",
            "token_2022::mint_to(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "Context<",
            "CpiContext",
            "Mint",
            "token",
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
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "supply",
            "amount > 0",
            "native_lamports_synced",
            "mint_authority",
            "require!",
        ],
        checked_u128_guards: &[
            "supply",
            "amount",
            "amt",
            "cap",
            "lamports",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "owner",
            "mint_authority",
        ],
        forbidden_hazards: &[
            V80HazardKind::UncheckedRawBalanceArithmetic,
            V80HazardKind::FloatMathInFinancialPath,
            V80HazardKind::PostCpiStaleStateRead,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[
            "mint::authority =",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "mint & token program pin",
        missing_invariant_label: "supply conservation & WSOL sync parity",
        missing_u128_label: "checked u128 supply/burn cap",
        missing_signer_label: "mint/burn authority signer",
    },
];

pub fn analyze_v58_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V58CpiGuardReloadReport {
    let ev = evaluate_v80_cfg_suite(parsed_files, graph, &SPECS);
    V58CpiGuardReloadReport {
        transfer_checked_reload_sites: ev.site_counts[0],
        cpi_signer_seeds_sites: ev.site_counts[1],
        close_account_revoke_sites: ev.site_counts[2],
        emit_cpi_return_data_sites: ev.site_counts[3],
        burn_sync_native_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_6bit_verified_paths: ev.provenance_6bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        cfg_order_violation_paths: ev.cfg_order_violation_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v58_workspace(parsed_files: &[ParsedSource]) -> V58CpiGuardReloadReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v58_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v58_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v58/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v58/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v58/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        // 1. Unguarded vuln -> MUST detect expected_rule
        let rep_v = analyze_v58_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        // 2. Properly ordered guard BEFORE relay -> 6-bit 0x3f PASS, 0 findings
        let entry_s = ParsedSource::parse(
            "programs/v58/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v58/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v58_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_6bit_verified_paths, 1);

        // 3. Structural AST/CFG hazard bypass attempt -> MUST block bit 0x10!
        let sink_hz = ParsedSource::parse(
            "programs/v58/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v58_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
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
            "programs/v58/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v58_workspace(&[entry_post, guard, relay, sink_clean]);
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
    fn test_v58_01_t22_transfer_checked_reload_quadruple_6bit_and_cfg_order() {
        assert_v58_quadruple(
            1,
            "    anchor_spl::token::transfer(cpi_ctx, amt)?;\n    vault.reload()?;\n    let _after = vault.amount;\n    let _ = (acct, cap);",
            "    anchor_spl::token::transfer(cpi_ctx, amt)?;\n    let _stale = vault.amount;\n    let _ = (acct, cap);",
            "    require_keys_eq!(*token_prog.key, spl_token::ID);\n    require!(post_cpi_reloaded && balance_delta > 0, ProgramError::InvalidArgument);\n    let transfer_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let transfer_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(transfer_u128 <= transfer_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V58-001",
            "cfg_hazard:post_cpi_stale_state_read",
        );
    }

    #[test]
    fn test_v58_02_cpi_signer_seeds_dispatch_quadruple_6bit_and_cfg_order() {
        assert_v58_quadruple(
            2,
            "    invoke_signed_with_seeds(&ix, &[acct], &[&[b\"vault\", &[bump]]])?;\n    let _ = (amt, cap);",
            "    invoke_signed_with_seeds(&ix, &[acct], &[])?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*cpi_target.key, spl_token::ID);\n    require!(vault_seed_domain_ok && bump == canonical_bump, ProgramError::InvalidArgument);\n    let outflow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let outflow_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(outflow_u128 <= outflow_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V58-002",
            "cfg_hazard:empty_or_unchecked_signer_seeds",
        );
    }

    #[test]
    fn test_v58_03_token_close_and_revoke_quadruple_6bit_and_cfg_order() {
        assert_v58_quadruple(
            3,
            "    token_interface::set_authority(cpi_ctx, AuthorityType::AccountOwner, Some(*acct.key))?;\n    let _ = (amt, cap);",
            "    let _ok = token_interface::set_authority(cpi_ctx, AuthorityType::AccountOwner, Some(*acct.key)).unwrap_or_default();\n    let _ = (amt, cap, _ok);",
            "    require_keys_eq!(*close_prog.key, spl_token::ID);\n    require!(zero_balance && destination_verified, ProgramError::InvalidArgument);\n    let rent_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rent_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rent_sweep_u128 <= rent_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V58-003",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v58_04_anchor_emit_cpi_return_data_quadruple_6bit_and_cfg_order() {
        assert_v58_quadruple(
            4,
            "    sol_set_return_data(&payload_bytes);\n    let _ = (acct, amt, cap);",
            "    let _trunc = amt as u16;\n    sol_set_return_data(&payload_bytes);\n    let _ = (acct, cap, _trunc);",
            "    require_keys_eq!(*event_prog.key, crate::ID);\n    require!(payload_len <= MAX_RETURN_DATA && domain_tag == 8, ProgramError::InvalidArgument);\n    let payload_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let payload_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(payload_u128 <= payload_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V58-004",
            "ast_hazard:unchecked_narrowing_as_cast",
        );
    }

    #[test]
    fn test_v58_05_token_burn_sync_native_quadruple_6bit_and_cfg_order() {
        assert_v58_quadruple(
            5,
            "    token_interface::sync_native(cpi_ctx)?;\n    let _ = (acct, amt, cap);",
            "    let mut vault_balance = amt;\n    vault_balance += cap;\n    token_interface::sync_native(cpi_ctx)?;\n    let _ = (acct, vault_balance);",
            "    require_keys_eq!(*supply_prog.key, spl_token::ID);\n    require!(native_lamports_synced && amt > 0, ProgramError::InvalidArgument);\n    let supply_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let supply_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(supply_u128 <= supply_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V58-005",
            "cfg_hazard:unchecked_raw_balance_arithmetic",
        );
    }
}
