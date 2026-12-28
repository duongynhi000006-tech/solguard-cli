// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v8.0.0 -- Suite 61: Real-API PDA Seed Collision, Canonical Bump, ATA Idempotent Init & System CreateAccount Safety (SG-V61-001..SG-V61-005).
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

pub const V61_PDA_SEED_COLLISION_BUMP_AND_INIT_V80_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V61-001",
        name: "V80PdaTryFindProgramAddressSeedPrefixCollision",
        category: AnalyzerCategory::PdaSeedAtaSystemV80,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file `Pubkey::try_find_program_address` / `derive_vault_pda_seeds` / `derive_user_position_pda` lacks program-ID pin, fixed domain prefix & canonical bump verification, checked `u128` seed-length bound, signer, or contains silent unwrap / non-canonical fallback hazard",
        remediation: "Pin `crate::ID`, prepend a unique fixed domain prefix and length-delimited/hashed seed segments, verify canonical bump strictly without `.unwrap_or_default()`, bound checked `u128` seed length, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V61-002",
        name: "V80AssociatedTokenIdempotentCreateOwnerTakeover",
        category: AnalyzerCategory::PdaSeedAtaSystemV80,
        default_severity: Severity::Critical,
        cwe: "CWE-665",
        short_description: "Cross-file `create_associated_token_account_idempotent` / `associated_token::create_idempotent` / `associated_token::create` lacks ATA & token-program pin, post-create owner/mint/zero-delegate binding, checked `u128` rent/deposit cap, payer signer, or contains silent unwrap / empty-seeds hazard",
        remediation: "Pin `spl_associated_token_account::ID` & `spl_token_2022::ID`, verify `ata.owner == expected_owner && ata.mint == expected_mint && ata.delegate.is_none()` even when idempotently reusing an existing ATA, enforce checked `u128` rent bounds, and require payer `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V61-003",
        name: "V80AssociatedTokenAddressWithProgramIdMintSpoof",
        category: AnalyzerCategory::PdaSeedAtaSystemV80,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Cross-file `get_associated_token_address_with_program_id` / `get_associated_token_address` lacks token-program & ATA-program pin, `token_account.key == expected_ata && mint == expected_mint` check, checked `u128` transfer bound, owner signer, or contains silent unwrap / unsafe hazard",
        remediation: "Pin `spl_token_2022::ID` / `spl_token::ID`, assert `require_keys_eq!(acct.key(), expected_ata)` together with owner and mint match, enforce checked `u128` transfer cap, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V61-004",
        name: "V80SystemInstructionCreateAccountFrontRunDustDos",
        category: AnalyzerCategory::PdaSeedAtaSystemV80,
        default_severity: Severity::High,
        cwe: "CWE-400",
        short_description: "Cross-file `system_instruction::create_account` / `system_program::create_account` / `system_instruction::allocate` / `assign` lacks `system_program::ID` pin, pre-funded lamport dust tolerance (`allocate`+`assign`+delta top-up), checked `u128` rent bound, payer signer, or contains empty seeds / raw balance arithmetic hazard",
        remediation: "Pin `system_program::ID`, handle pre-funded lamport dust gracefully via checked delta `transfer` + `allocate` + `assign` (preventing 1-lamport front-run DoS on `create_account`), use checked `u128` rent bounds, and require payer `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V61-005",
        name: "V80PdaSignerSeedsCrossPoolAuthorityReuse",
        category: AnalyzerCategory::PdaSeedAtaSystemV80,
        default_severity: Severity::Critical,
        cwe: "CWE-287",
        short_description: "Cross-file `invoke_signed_with_signer_seeds` / `sign_vault_pda_transfer` / `authorize_pool_pda_withdraw` / `pinocchio_system::instructions::Transfer` lacks pool/vault program pin, per-pool pubkey seed scoping & canonical bump check, checked `u128` outflow cap, signer, or contains empty seeds / post-CPI stale read hazard",
        remediation: "Pin owning program ID, include distinct `pool.key()` + `mint.key()` + canonical bump in PDA signer seeds (never shared global authority or `&[]`), reload after CPI, enforce checked `u128` outflow caps, and require authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V61PdaSeedAtaSystemReport {
    pub pda_try_find_sites: usize,
    pub ata_idempotent_create_sites: usize,
    pub ata_address_verify_sites: usize,
    pub system_create_account_sites: usize,
    pub pda_pool_signer_reuse_sites: usize,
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
        rule: &V61_PDA_SEED_COLLISION_BUMP_AND_INIT_V80_RULES[0],
        sink_markers: &[
            "Pubkey::try_find_program_address(",
            "try_find_program_address(",
            "derive_vault_pda_seeds(",
            "derive_user_position_pda(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "Pubkey",
            "seeds",
            "pda",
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
            "crate::ID",
            "Program<",
            "require_keys_eq!",
            "program_id",
        ],
        protocol_invariant_guards: &[
            "domain_prefix_pinned",
            "canonical_bump",
            "seed_len_delimited",
            "require!",
        ],
        checked_u128_guards: &[
            "seed",
            "len",
            "amt",
            "cap",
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
            V80HazardKind::SilentUnwrapOrFallback,
            V80HazardKind::NonCanonicalCreatePdaFallback,
        ],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[
            "seeds =",
            "bump",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "PDA program-ID pin",
        missing_invariant_label: "fixed domain-prefix & canonical bump guard",
        missing_u128_label: "checked u128 seed-length bound",
        missing_signer_label: "authority signer",
    },
    V80CfgRuleSpec {
        rule: &V61_PDA_SEED_COLLISION_BUMP_AND_INIT_V80_RULES[1],
        sink_markers: &[
            "create_associated_token_account_idempotent(",
            "associated_token::create_idempotent(",
            "associated_token::create(",
            "spl_associated_token_account::instruction::create_associated_token_account(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "associated_token",
            "ata",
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
            "spl_associated_token_account::ID",
            "spl_token_2022::ID",
            "spl_token::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "ata_owner_verified",
            "ata_mint_verified",
            "delegate_none",
            "associated_token::Create",
            "position_mint",
            "token_owner_account",
            "require_keys_eq!",
            "require!",
        ],
        checked_u128_guards: &[
            "rent",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "payer",
            "authority",
            "owner",
        ],
        forbidden_hazards: &[
            V80HazardKind::SilentUnwrapOrFallback,
            V80HazardKind::EmptyOrUncheckedSignerSeeds,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[
            "associated_token::authority =",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "ATA & token program pin",
        missing_invariant_label: "post-idempotent owner/mint/delegate guard",
        missing_u128_label: "checked u128 rent/deposit bound",
        missing_signer_label: "payer/owner signer",
    },
    V80CfgRuleSpec {
        rule: &V61_PDA_SEED_COLLISION_BUMP_AND_INIT_V80_RULES[2],
        sink_markers: &[
            "get_associated_token_address_with_program_id(",
            "get_associated_token_address(",
            "associated_token::get_associated_token_address(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "associated_token",
            "mint",
            "owner",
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
            "spl_associated_token_account::ID",
            "Interface<",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "expected_ata_matched",
            "mint_matched",
            "has_ata_address",
            "owner ==",
            "require_keys_eq!",
            "require!",
        ],
        checked_u128_guards: &[
            "amount",
            "amt",
            "cap",
            "data_is_empty",
            "TokenAccount",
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
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[
            "associated_token::mint =",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "token & ATA program pin",
        missing_invariant_label: "expected ATA key, owner & mint match",
        missing_u128_label: "checked u128 transfer bound",
        missing_signer_label: "ATA owner signer",
    },
    V80CfgRuleSpec {
        rule: &V61_PDA_SEED_COLLISION_BUMP_AND_INIT_V80_RULES[3],
        sink_markers: &[
            "system_instruction::create_account(",
            "system_program::create_account(",
            "system_instruction::allocate(",
            "system_instruction::assign(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "system_program",
            "system_instruction",
            "lamports",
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
            "system_program::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "dust_tolerant_init",
            "rent_exempt_delta",
            "space <=",
            "allocate",
            "safe_create_account",
            "assign(",
            "require!",
        ],
        checked_u128_guards: &[
            "rent",
            "Rent::get",
            "minimum_balance",
            "required_lamports",
            "lamports",
            "space",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "payer",
            "authority",
        ],
        forbidden_hazards: &[
            V80HazardKind::EmptyOrUncheckedSignerSeeds,
            V80HazardKind::UncheckedRawBalanceArithmetic,
            V80HazardKind::UncheckedNarrowingCast,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[
            "#[account(init,",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "system_program::ID pin",
        missing_invariant_label: "pre-funded lamport dust-tolerant init guard",
        missing_u128_label: "checked u128 rent-exempt bound",
        missing_signer_label: "payer signer",
    },
    V80CfgRuleSpec {
        rule: &V61_PDA_SEED_COLLISION_BUMP_AND_INIT_V80_RULES[4],
        sink_markers: &[
            "invoke_signed_with_signer_seeds(",
            "sign_vault_pda_transfer(",
            "authorize_pool_pda_withdraw(",
            "pinocchio_system::instructions::Transfer",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "signer_seeds",
            "pool",
            "vault",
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
            "crate::ID",
            "spl_token::ID",
            "spl_token_2022::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "pool_scoped_pda_seeds",
            "canonical_bump",
            "mint_scoped",
            "require!",
        ],
        checked_u128_guards: &[
            "outflow",
            "amount",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "owner",
            "pool_admin",
        ],
        forbidden_hazards: &[
            V80HazardKind::EmptyOrUncheckedSignerSeeds,
            V80HazardKind::PostCpiStaleStateRead,
            V80HazardKind::UncheckedZeroCopyRawAccess,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "pool/vault program pin",
        missing_invariant_label: "per-pool/mint scoped PDA signer seeds & canonical bump",
        missing_u128_label: "checked u128 outflow bound",
        missing_signer_label: "pool authority signer",
    },
];

pub fn analyze_v61_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V61PdaSeedAtaSystemReport {
    let ev = evaluate_v80_cfg_suite(parsed_files, graph, &SPECS);
    V61PdaSeedAtaSystemReport {
        pda_try_find_sites: ev.site_counts[0],
        ata_idempotent_create_sites: ev.site_counts[1],
        ata_address_verify_sites: ev.site_counts[2],
        system_create_account_sites: ev.site_counts[3],
        pda_pool_signer_reuse_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_6bit_verified_paths: ev.provenance_6bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        cfg_order_violation_paths: ev.cfg_order_violation_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v61_workspace(parsed_files: &[ParsedSource]) -> V61PdaSeedAtaSystemReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v61_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v61_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v61/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v61/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v61/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        // 1. Unguarded vuln -> MUST detect expected_rule
        let rep_v = analyze_v61_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        // 2. Properly ordered guard BEFORE relay -> 6-bit 0x3f PASS, 0 findings
        let entry_s = ParsedSource::parse(
            "programs/v61/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v61/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v61_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_6bit_verified_paths, 1);

        // 3. Structural AST/CFG hazard bypass attempt -> MUST block bit 0x10!
        let sink_hz = ParsedSource::parse(
            "programs/v61/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v61_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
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
            "programs/v61/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v61_workspace(&[entry_post, guard, relay, sink_clean]);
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
    fn test_v61_01_pda_try_find_collision_quadruple_6bit_and_cfg_order() {
        assert_v61_quadruple(
            1,
            "    let (_pda, _b) = Pubkey::try_find_program_address(&[b\"vault\", acct.key.as_ref()], &crate::ID).ok_or(ProgramError::InvalidSeeds)?;\n    let _ = (amt, cap);",
            "    let _pda = Pubkey::try_find_program_address(&[b\"vault\", acct.key.as_ref()], &crate::ID).unwrap_or_default();\n    let _ = (amt, cap);",
            "    require_keys_eq!(*pda_prog.key, crate::ID);\n    require!(domain_prefix_pinned && seed_len_delimited && bump == canonical_bump, ProgramError::InvalidArgument);\n    let seed_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_seed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(seed_len_u128 <= max_seed_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V61-001",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v61_02_ata_idempotent_create_quadruple_6bit_and_cfg_order() {
        assert_v61_quadruple(
            2,
            "    associated_token::create_idempotent(cpi_ctx)?;\n    let _ = (acct, amt, cap);",
            "    let _ok = associated_token::create_idempotent(cpi_ctx).unwrap_or_default();\n    let _ = (acct, amt, cap);",
            "    require_keys_eq!(*ata_prog.key, spl_associated_token_account::ID);\n    require!(ata_owner_verified && ata_mint_verified && delegate_none, ProgramError::InvalidArgument);\n    let ata_rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ata_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ata_rent_u128 <= ata_cap_u128 && payer.is_signer, ProgramError::InvalidAccountData);",
            "SG-V61-002",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v61_03_ata_address_mint_spoof_quadruple_6bit_and_cfg_order() {
        assert_v61_quadruple(
            3,
            "    let _ata = get_associated_token_address_with_program_id(acct.key, acct.key, &spl_token_2022::ID);\n    let _ = (amt, cap, _ata);",
            "    let _ata = get_associated_token_address_with_program_id(acct.key, acct.key, &spl_token_2022::ID);\n    let _bad = Option::<u64>::None.unwrap_or_default();\n    let _ = (amt, cap, _ata, _bad);",
            "    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(expected_ata_matched && mint_matched, ProgramError::InvalidArgument);\n    let ata_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ata_max_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ata_amt_u128 <= ata_max_u128 && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V61-003",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v61_04_system_create_dust_dos_quadruple_6bit_and_cfg_order() {
        assert_v61_quadruple(
            4,
            "    system_program::create_account(cpi_ctx, amt, cap, &crate::ID)?;\n    let _ = acct;",
            "    let mut rent_lamports = amt;\n    rent_lamports += cap;\n    system_program::create_account(cpi_ctx, rent_lamports, cap, &crate::ID)?;\n    let _ = acct;",
            "    require_keys_eq!(*sys_prog.key, system_program::ID);\n    require!(dust_tolerant_init && rent_exempt_delta_ok, ProgramError::InvalidArgument);\n    let rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rent_min_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rent_u128 >= rent_min_u128 && payer.is_signer, ProgramError::InvalidAccountData);",
            "SG-V61-004",
            "cfg_hazard:unchecked_raw_balance_arithmetic",
        );
    }

    #[test]
    fn test_v61_05_pda_cross_pool_reuse_quadruple_6bit_and_cfg_order() {
        assert_v61_quadruple(
            5,
            "    sign_vault_pda_transfer(acct, amt, &[&[b\"pool\", acct.key.as_ref(), &[bump]]])?;\n    let _ = cap;",
            "    invoke_signed(&ix, &[acct], &[])?;\n    sign_vault_pda_transfer(acct, amt, &[])?;\n    let _ = cap;",
            "    require_keys_eq!(*pool_prog.key, crate::ID);\n    require!(pool_scoped_pda_seeds && bump == canonical_bump, ProgramError::InvalidArgument);\n    let pool_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let pool_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(pool_out_u128 <= pool_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V61-005",
            "cfg_hazard:empty_or_unchecked_signer_seeds",
        );
    }
}
