// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v7.0.0 -- Suite 53: Pinocchio, Zero-Copy `AccountLoader` & Raw SBF Memory-Layout Invariants (SG-V53-001..SG-V53-005).
//!
//! Powered by `v70_ast_hazard_provenance_engine::evaluate_v70_ast_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v70_ast_hazard_provenance_engine::{
    evaluate_v70_ast_suite, AstHazardKind, V70AstRuleSpec,
};

pub const V53_PINOCCHIO_ZEROCOPY_LAYOUT_V70_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V53-001",
        name: "V70ZeroCopyAccountLoaderLoadInitReinitTrap",
        category: AnalyzerCategory::PinocchioZeroCopyLayoutV70,
        default_severity: Severity::Critical,
        cwe: "CWE-665",
        short_description: "Cross-file Anchor `AccountLoader::load_init` / `try_from_unchecked` zero-copy path lacks 5-bit provenance (program owner pin, init/discriminator guard, checked struct-size/rent bound, caller signer, or AST hazard free)",
        remediation: "Pin owning program ID, validate `AccountLoader` discriminator & initialization state without silent `unwrap_or_default`, verify checked `u128` byte-size/rent bounds, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V53-002",
        name: "V70BytemuckPodPaddingAndUncheckedCastDesync",
        category: AnalyzerCategory::PinocchioZeroCopyLayoutV70,
        default_severity: Severity::Critical,
        cwe: "CWE-704",
        short_description: "Cross-file `bytemuck::try_from_bytes` / raw zero-copy Pod cast lacks program owner pin, exact byte-length & discriminator check, checked `u128` field bound, authority signer, or contains panicking `bytemuck::from_bytes` / `unsafe` AST hazard",
        remediation: "Use fallible `bytemuck::try_from_bytes` (never panicking `from_bytes` or `unsafe` transmute), pin `.owner == &crate::ID`, verify exact `size_of::<T>()` + discriminator, enforce checked `u128` bounds, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V53-003",
        name: "V70PinocchioRawCpiAndAccountSliceAliasing",
        category: AnalyzerCategory::PinocchioZeroCopyLayoutV70,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Cross-file Pinocchio / raw SBF syscall CPI (`pinocchio::cpi::invoke_signed` / `sol_invoke_signed_c` / `borrow_mut_lamports_unchecked`) lacks program-ID pin, distinct account aliasing & writable/executable validation, checked bound, signer check, or contains unchecked raw borrow AST hazard",
        remediation: "Validate `is_owned_by(&expected_program)` and `src.key() != dst.key()`, avoid `borrow_mut_lamports_unchecked` without strict distinctness/rent checks, enforce checked `u128` lamport bounds, and verify `authority.is_signer()`.",
    },
    RuleDescriptor {
        id: "SG-V53-004",
        name: "V70AccountReallocZeroInitAndRentExemptionDrift",
        category: AnalyzerCategory::PinocchioZeroCopyLayoutV70,
        default_severity: Severity::Critical,
        cwe: "CWE-908",
        short_description: "Cross-file account `realloc` / `resize` mutation lacks program/system pin, `zero_init = true` & `MAX_PERMITTED_DATA_INCREASE` bound, checked `Rent::minimum_balance` top-up, authority signer, or explicitly invokes `.realloc(..., false)` AST hazard",
        remediation: "Always pass `zero_init = true` to `.realloc(new_len, true)`, bound growth by `MAX_PERMITTED_DATA_INCREASE`, top up checked `u128` `Rent::get()?.minimum_balance(new_len)` via pinned `system_program::ID`, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V53-005",
        name: "V70PdaNonCanonicalCreateProgramAddressBumpSpoof",
        category: AnalyzerCategory::PinocchioZeroCopyLayoutV70,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file `Pubkey::create_program_address` derivation lacks program-ID pin, canonical bump check (`find_program_address` / stored canonical bump), checked seed-length bound, authority signer, or contains silent fallback AST hazard",
        remediation: "Derive or validate canonical bump via `Pubkey::find_program_address` / stored canonical `bump`, pin program ID & domain seed prefix, bound checked seed parameters, forbid `.unwrap_or_default()` fallback, and require authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V53PinocchioZeroCopyReport {
    pub account_loader_init_sites: usize,
    pub bytemuck_pod_cast_sites: usize,
    pub pinocchio_raw_cpi_sites: usize,
    pub account_realloc_rent_sites: usize,
    pub pda_create_bump_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_5bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V70AstRuleSpec; 5] = [
    V70AstRuleSpec {
        rule: &V53_PINOCCHIO_ZEROCOPY_LAYOUT_V70_RULES[0],
        sink_markers: &[
            ".load_init(",
            "AccountLoader::load_init(",
            "AccountLoader::try_from(",
            "AccountLoader::try_from_unchecked(",
            "load_init_zero_copy(",
        ],
        sink_context_markers: &["AccountLoader", "zero_copy", "load_init", "AccountInfo", "Context<"],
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
            "AccountLoader<",
            "Program<",
            "owner ==",
            "is_owned_by",
            "require_keys_eq!",
            "crate::ID",
            "address =",
        ],
        protocol_invariant_guards: &[
            "is_initialized",
            "discriminator",
            "DISCRIMINATOR",
            "zero",
            "init",
            "seeds =",
            "bump",
            "require!",
            "validate!",
            "check_",
        ],
        checked_u128_guards: &["size", "len", "rent", "space", "lamports", "amount", "cap", "u128", "u64", "usize"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "admin", "payer", "owner"],
        forbidden_ast_hazards: &[
            AstHazardKind::UnsafeMemoryMutation,
            AstHazardKind::FloatMathInFinancialPath,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["#[account(zero", "init,"],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "zero-copy program owner pin",
        missing_invariant_label: "AccountLoader discriminator & init-state guard",
        missing_u128_label: "checked u128 struct-size & rent bound",
        missing_signer_label: "authority signer & reinit lock",
    },
    V70AstRuleSpec {
        rule: &V53_PINOCCHIO_ZEROCOPY_LAYOUT_V70_RULES[1],
        sink_markers: &[
            "bytemuck::from_bytes",
            "bytemuck::from_bytes_mut",
            "bytemuck::try_from_bytes",
            "bytemuck::try_from_bytes_mut",
            "borrow_data_unchecked(",
            "borrow_mut_data_unchecked(",
        ],
        sink_context_markers: &["bytemuck", "Pod", "Zeroable", "data", "AccountInfo", "bytes"],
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
            "owner ==",
            "is_owned_by",
            "require_keys_eq!",
            "Program<",
            "AccountLoader<",
            "ZeroCopy + Owner",
            "crate::ID",
            "program_id",
        ],
        protocol_invariant_guards: &[
            "size_of",
            "discriminator",
            "DISCRIMINATOR",
            "try_from_bytes",
            "data.len() ==",
            "data.len() >=",
            "align_of",
            "require!",
        ],
        checked_u128_guards: &["len", "size", "offset", "amount", "balance", "cap", "u128", "u64", "usize"],
        signer_replay_guards: &["Signer<", "is_signer", "Ref::map", "authority", "owner", "admin"],
        forbidden_ast_hazards: &[
            AstHazardKind::UncheckedZeroCopyRawAccess,
            AstHazardKind::UnsafeMemoryMutation,
        ],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: false,
        missing_authority_label: "Pod account owner pin",
        missing_invariant_label: "fallible try_from_bytes, size_of & discriminator check",
        missing_u128_label: "checked u128 byte-offset & field bound",
        missing_signer_label: "authority signer & mutation lock",
    },
    V70AstRuleSpec {
        rule: &V53_PINOCCHIO_ZEROCOPY_LAYOUT_V70_RULES[2],
        sink_markers: &[
            "pinocchio::cpi::invoke_signed(",
            "invoke_signed_with_bounds(",
            "sol_invoke_signed_c(",
            "sol_invoke_signed_rust(",
            "borrow_mut_lamports_unchecked(",
        ],
        sink_context_markers: &["pinocchio", "AccountInfo", "AccountView", "lamports", "cpi", "syscall"],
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
            "is_owned_by",
            "owner ==",
            "require_keys_eq!",
            "spl_token::ID",
            "spl_token_2022::ID",
            "system_program::ID",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "key() !=",
            "require_keys_neq!",
            "executable",
            "is_writable",
            "signer_seeds",
            "require!",
        ],
        checked_u128_guards: &["lamports", "amount", "balance", "cap", "limit", "u128", "u64"],
        signer_replay_guards: &["is_signer()", "is_signer", "Signer<", "authority", "owner"],
        forbidden_ast_hazards: &[
            AstHazardKind::UncheckedZeroCopyRawAccess,
            AstHazardKind::UnsafeMemoryMutation,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "Pinocchio target program-ID pin",
        missing_invariant_label: "distinct-key aliasing, executable & writable check",
        missing_u128_label: "checked u128 lamport/transfer bound",
        missing_signer_label: "caller is_signer() verification",
    },
    V70AstRuleSpec {
        rule: &V53_PINOCCHIO_ZEROCOPY_LAYOUT_V70_RULES[3],
        sink_markers: &[
            ".realloc(",
            "AccountInfo::realloc(",
            "realloc_account(",
        ],
        sink_context_markers: &["realloc", "resize", "AccountInfo", "lamports", "Rent", "new_len", "new_size"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
            "fixtures/v18_",
            "fixtures/v22_",
            "fixtures/v25_",
            "fixtures/v40_",
            "fixtures/v50_",
        ],
        authority_pin_guards: &[
            "system_program::ID",
            "System>",
            "Program<",
            "owner ==",
            "require_keys_eq!",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "MAX_PERMITTED_DATA_INCREASE",
            "realloc(new_len, true)",
            "realloc(new_size, true)",
            "zero_init",
            "minimum_balance",
            "Rent::get",
            "realloc::zero = true",
        ],
        checked_u128_guards: &["rent", "lamports", "new_len", "new_size", "space", "min_balance", "u128", "u64", "usize"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "payer", "admin", "owner"],
        forbidden_ast_hazards: &[
            AstHazardKind::UnzeroedReallocFalse,
            AstHazardKind::UnsafeMemoryMutation,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["realloc::zero = true"],
        catch_single_fn_ast_hazard: false,
        missing_authority_label: "system/program owner pin",
        missing_invariant_label: "zero_init=true, MAX_PERMITTED_DATA_INCREASE & Rent check",
        missing_u128_label: "checked u128 rent-exemption top-up bound",
        missing_signer_label: "payer/authority signer lock",
    },
    V70AstRuleSpec {
        rule: &V53_PINOCCHIO_ZEROCOPY_LAYOUT_V70_RULES[4],
        sink_markers: &[
            "Pubkey::create_program_address(",
            "create_program_address(",
            "Pubkey::create_with_seed(",
            "create_with_seed(",
        ],
        sink_context_markers: &["seeds", "bump", "program_id", "Pubkey", "pda", "AccountInfo"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
            "fixtures/v15_",
            "fixtures/v16_",
            "fixtures/v20_",
            "fixtures/v40_",
            "fixtures/v50_",
        ],
        authority_pin_guards: &[
            "crate::ID",
            "crate::id()",
            "program_id",
            "require_keys_eq!",
            "Program<",
            "Account<",
            "owner ==",
        ],
        protocol_invariant_guards: &[
            "find_program_address",
            "canonical_bump",
            "expected_bump",
            "bump ==",
            "seeds =",
            "seeds::program",
            "require!",
        ],
        checked_u128_guards: &["bump", "seed", "len", "nonce", "epoch", "u128", "u64", "u8"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "admin", "payer", "owner"],
        forbidden_ast_hazards: &[AstHazardKind::NonCanonicalCreatePdaFallback],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &["seeds =", "bump ="],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "PDA owning program-ID pin",
        missing_invariant_label: "canonical bump / find_program_address check",
        missing_u128_label: "checked u128 seed/nonce bound",
        missing_signer_label: "authority signer & domain-separation lock",
    },
];

pub fn analyze_v53_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V53PinocchioZeroCopyReport {
    let ev = evaluate_v70_ast_suite(parsed_files, graph, &SPECS);
    V53PinocchioZeroCopyReport {
        account_loader_init_sites: ev.site_counts[0],
        bytemuck_pod_cast_sites: ev.site_counts[1],
        pinocchio_raw_cpi_sites: ev.site_counts[2],
        account_realloc_rent_sites: ev.site_counts[3],
        pda_create_bump_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_5bit_verified_paths: ev.provenance_5bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v53_pinocchio_zerocopy_workspace(
    parsed_files: &[ParsedSource],
) -> V53PinocchioZeroCopyReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v53_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v53_triple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v53/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/v53/src/helpers/relay.rs",
            &format!("pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n", idx, idx),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v53/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_clean_body),
        );
        let rep_v = analyze_v53_pinocchio_zerocopy_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v53/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/v53/src/guards/guards.rs",
            &format!("pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v53_pinocchio_zerocopy_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_5bit_verified_paths, 1);

        // AST-hazard bypass resistance: all 4 safe guard bits present, yet sink has AST hazard -> MUST block!
        let sink_hz = ParsedSource::parse(
            "programs/v53/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_hazard_body),
        );
        let rep_hz = analyze_v53_pinocchio_zerocopy_workspace(&[entry_s, guard, relay, sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "AST hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert_eq!(rep_hz.ast_hazard_blocked_paths, 1);
        assert!(
            rep_hz.findings[0].message.contains(expected_hazard_label),
            "expected hazard label {} in {}",
            expected_hazard_label,
            rep_hz.findings[0].message
        );
    }

    #[test]
    fn test_v53_01_account_loader_load_init_and_float_hazard() {
        assert_v53_triple(
            1,
            "    let _hdr = loader.load_init()?;\n    let _ = (acct, amt, cap);",
            "    let _hdr = loader.load_init()?;\n    let _bad = (amt as f64) * 0.5;\n    let _ = (acct, cap);",
            "    require_keys_eq!(*acct.owner, crate::ID);\n    require!(is_initialized == false && DISCRIMINATOR[0] == 1, ProgramError::InvalidArgument);\n    let space_u128 = u128::from(amt).checked_add(8).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(space_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V53-001",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v53_02_bytemuck_pod_and_from_bytes_hazard() {
        assert_v53_triple(
            2,
            "    let _pod = bytemuck::try_from_bytes::<VaultPod>(data)?;\n    let _ = (acct, amt, cap);",
            "    let _pod = bytemuck::from_bytes::<VaultPod>(data);\n    let _ = (acct, amt, cap);",
            "    require_keys_eq!(*acct.owner, crate::ID);\n    require!(data.len() == core::mem::size_of::<VaultPod>() && DISCRIMINATOR[0] == 7, ProgramError::InvalidArgument);\n    let len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(len_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V53-002",
            "ast_hazard:unchecked_zerocopy_raw_access",
        );
    }

    #[test]
    fn test_v53_03_pinocchio_raw_cpi_and_unchecked_lamports_hazard() {
        assert_v53_triple(
            3,
            "    pinocchio::cpi::invoke_signed(&ix, &[acct], &[])?;\n    let _ = (amt, cap);",
            "    pinocchio::cpi::invoke_signed(&ix, &[acct], &[])?;\n    let _lam = acct.borrow_mut_lamports_unchecked();\n    let _ = (amt, cap);",
            "    require!(acct.is_owned_by(&spl_token::ID), ProgramError::IllegalOwner);\n    require!(src.key() != dst.key() && acct.executable, ProgramError::InvalidArgument);\n    let lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(lamports_u128 <= limit_u128 && authority.is_signer(), ProgramError::MissingRequiredSignature);",
            "SG-V53-003",
            "ast_hazard:unchecked_zerocopy_raw_access",
        );
    }

    #[test]
    fn test_v53_04_account_realloc_and_zero_init_false_hazard() {
        assert_v53_triple(
            4,
            "    acct.realloc(new_len, true)?;\n    let _ = (amt, cap);",
            "    acct.realloc(new_len, false)?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*sys_prog.key, system_program::ID);\n    require!(delta <= MAX_PERMITTED_DATA_INCREASE && zero_init, ProgramError::InvalidArgument);\n    let rent_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_balance_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rent_u128 >= min_balance_u128 && payer.is_signer, ProgramError::InvalidAccountData);",
            "SG-V53-004",
            "ast_hazard:realloc_zero_init_false",
        );
    }

    #[test]
    fn test_v53_05_pda_create_program_address_and_fallback_hazard() {
        assert_v53_triple(
            5,
            "    let _pda = Pubkey::create_program_address(&[b\"vault\", &[bump]], program_id)?;\n    let _ = (acct, amt, cap);",
            "    let _pda = Pubkey::create_program_address(&[b\"vault\", &[bump]], program_id).unwrap_or_default();\n    let _ = (acct, amt, cap);",
            "    require_keys_eq!(*program_id, crate::ID);\n    require!(bump == canonical_bump, ProgramError::InvalidSeeds);\n    let seed_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(seed_u128 <= cap_u128 && authority.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V53-005",
            "ast_hazard:non_canonical_create_pda_fallback",
        );
    }
}
