// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v9.0.0 -- Suite 67: CPI Reentrancy CEI Ordering, Cross-Program Arbitrary Target
//! Privilege Leak, CPI Return-Data Origin Spoof, Post-CPI Lamport Conservation & V9.0 `SGATTEST` Gate (`SG-V67-001..SG-V67-005`).
//!
//! Powered by `v90_sbf_reentrancy_invariant_engine::evaluate_v90_sbf_suite` atop `InterprocCallGraph`
//! with Bit 6 (`0x40`) Cross-Function CEI Reentrancy Ordering Enforcement.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v90_sbf_reentrancy_invariant_engine::{
    evaluate_v90_sbf_suite, V90HazardKind, V90SbfRuleSpec,
};

pub const V67_CPI_REENTRANCY_CEI_CROSS_PROGRAM_V90_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V67-001",
        name: "V90CpiReentrancyLockAndPreCallStateCommit",
        category: AnalyzerCategory::CpiReentrancyCeiCrossProgramV90,
        default_severity: Severity::Critical,
        cwe: "CWE-841",
        short_description: "Cross-file external callback CPI (`invoke_signed_cpi_callback` / `execute_external_adapter_cpi` / `dispatch_cpi_with_callback`) lacks target-program allowlist, pre-CPI state commit / persistent `reentrancy_guard` lock, checked `u128` outflow cap, authority signer, or mutates financial state after external CPI",
        remediation: "Allowlist the external adapter/callback program ID, commit all vault balance/debt updates strictly BEFORE invoking the CPI (Checks-Effects-Interactions) and hold a persistent `reentrancy_guard` lock across the call, enforce checked `u128` outflow bounds, and require signer.",
    },
    RuleDescriptor {
        id: "SG-V67-002",
        name: "V90CrossProgramArbitraryTargetCpiPrivilegeLeak",
        category: AnalyzerCategory::CpiReentrancyCeiCrossProgramV90,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Cross-file low-level CPI dispatch (`invoke_unchecked_cpi_forward` / `forward_cross_program_cpi` / `dispatch_raw_cpi_metas`) lacks target program-ID allowlist, `AccountMeta` signer/writable privilege scrubbing & canonical PDA seeds, checked `u128` value bound, authority signer, or passes empty signer seeds `&[]` / unsafe mutation",
        remediation: "Pin target CPI program ID via `require_keys_eq!`, scrub unexpected `is_signer`/`is_writable` flags on forwarded `AccountMeta`s, bind pool-scoped canonical PDA signer seeds (never `&[]`), enforce checked `u128` value caps, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V67-003",
        name: "V90CpiReturnDataOriginProgramAndSliceBounds",
        category: AnalyzerCategory::CpiReentrancyCeiCrossProgramV90,
        default_severity: Severity::High,
        cwe: "CWE-345",
        short_description: "Cross-file CPI return-data consumption (`parse_cpi_return_data_checked` / `read_external_cpi_return_data` / `pinocchio::cpi::get_return_data`) lacks expected origin-program ID match (`origin_program_id == expected_program`), exact byte-slice bounds check, checked `u128` decoded value bound, authority signer, or contains narrowing cast / silent unwrap hazard",
        remediation: "Verify `let (origin_id, data) = get_return_data().ok_or(...)?; require_keys_eq!(origin_id, expected_program);`, validate exact payload length before decoding into checked `u128` (forbidding narrowing casts or `.unwrap_or_default()`), and require authority signer.",
    },
    RuleDescriptor {
        id: "SG-V67-004",
        name: "V90PostCpiAccountReloadAndLamportConservation",
        category: AnalyzerCategory::CpiReentrancyCeiCrossProgramV90,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Cross-file post-CPI settlement (`cpi_external_settlement_and_credit` / `invoke_swap_and_credit_vault` / `settle_post_cpi_vault_balance`) lacks target program pin, post-CPI `.reload()?` & `post_balance - pre_balance >= min_expected` conservation check, checked `u128` credit cap, authority signer, or contains stale post-CPI read / CEI mutation / raw arithmetic hazard",
        remediation: "Pin settlement program ID, call `vault.reload()?` immediately after external CPI, compute actual received delta via `post_balance.checked_sub(pre_balance)` against `min_expected` in checked `u128` before crediting user shares, and require authority signer.",
    },
    RuleDescriptor {
        id: "SG-V67-005",
        name: "V90SolguardAttestV90PdaGateAndRevocationCheck",
        category: AnalyzerCategory::CpiReentrancyCeiCrossProgramV90,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file V9.0 `SGATTEST` attestation gate (`verify_v90_attestation_gate` / `enforce_v90_sgattest_pda` / `require_v90_clean_attestation`) lacks `solguard_attest::ID` pin, `clean_critical_gate_passed()` & `!is_revoked()` & `rule_count >= 327` & canonical PDA seed verification, checked `u128` slot freshness, authority signer, or contains silent unwrap / narrowing cast hazard",
        remediation: "Pin `solguard_attest::ID`, assert `rec.clean_critical_gate_passed()`, `!rec.is_revoked()`, `rec.rule_count >= 327`, exact `compute_pda_seed_hash`, and checked `u128` slot freshness with authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V67CpiReentrancyCeiCrossProgramReport {
    pub cpi_reentrancy_cei_sites: usize,
    pub cross_program_priv_leak_sites: usize,
    pub cpi_return_data_origin_sites: usize,
    pub post_cpi_lamport_conserve_sites: usize,
    pub sgattest_v90_pda_gate_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_7bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub cei_lifecycle_violation_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V90SbfRuleSpec; 5] = [
    V90SbfRuleSpec {
        rule: &V67_CPI_REENTRANCY_CEI_CROSS_PROGRAM_V90_RULES[0],
        sink_markers: &[
            "invoke_signed_cpi_callback(",
            "execute_external_adapter_cpi(",
            "dispatch_cpi_with_callback(",
            "invoke_composable_hook_cpi(",
            "send_from_program_vault_with_signature_seeds(",
            "deposit_reserve_liquidity_transfer(",
            "borrow_obligation_liquidity_transfer(",
            "repay_obligation_liquidity_transfer(",
            "withdraw_obligation_collateral_transfer(",
            "redeem_reserve_collateral_transfer(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "CpiContext", "callback", "adapter", "token_program", "liquidity"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "crate::ID",
            "Program<",
            "Interface<",
            "AccountLoader<",
            "Account<",
            "token_program",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "adapter_allowlisted",
            "reentrancy_guard",
            "reentrancy_locked",
            "cei_committed_before_cpi",
            "validate_mint_fee",
            "get_signer_seeds",
            "authority_signer_seeds",
            "validate!",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["outflow", "amount", "amt", "cap", "liquidity", "u128", "u64"],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "user_authority",
            "owner",
            "signer_seeds",
            "signature_seeds",
        ],
        forbidden_hazards: &[
            V90HazardKind::StateMutationAfterExternalCpi,
            V90HazardKind::PostCpiStaleStateRead,
        ],
        enforce_cei_reentrancy_order: true,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "adapter/callback program allowlist pin",
        missing_invariant_label: "pre-CPI state commit & persistent reentrancy lock",
        missing_u128_label: "checked u128 outflow cap",
        missing_signer_label: "authority signer",
    },
    V90SbfRuleSpec {
        rule: &V67_CPI_REENTRANCY_CEI_CROSS_PROGRAM_V90_RULES[1],
        sink_markers: &[
            "invoke_unchecked_cpi_forward(",
            "forward_cross_program_cpi(",
            "dispatch_raw_cpi_metas(",
            "pinocchio_forward_cpi_metas(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "cpi", "metas", "signer_seeds"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "spl_token::ID",
            "spl_token_2022::ID",
            "crate::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "target_program_allowlisted",
            "account_metas_scrubbed",
            "canonical_bump",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["value", "amt", "cap", "outflow", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "admin"],
        forbidden_hazards: &[
            V90HazardKind::EmptyOrUncheckedSignerSeeds,
            V90HazardKind::UnsafeMemoryMutation,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "target CPI program allowlist pin",
        missing_invariant_label: "AccountMeta privilege scrubbing & canonical PDA seeds",
        missing_u128_label: "checked u128 CPI value cap",
        missing_signer_label: "authority signer",
    },
    V90SbfRuleSpec {
        rule: &V67_CPI_REENTRANCY_CEI_CROSS_PROGRAM_V90_RULES[2],
        sink_markers: &[
            "parse_cpi_return_data_checked(",
            "read_external_cpi_return_data(",
            "pinocchio::cpi::get_return_data(",
            "decode_cpi_return_payload(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "return_data", "payload", "cpi"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "origin_program_matched",
            "return_slice_len_verified",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["payload", "amt", "cap", "len", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "owner"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedNarrowingCast,
            V90HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "return-data origin program pin",
        missing_invariant_label: "origin_program_id match & exact slice length check",
        missing_u128_label: "checked u128 decoded payload bound",
        missing_signer_label: "authority signer",
    },
    V90SbfRuleSpec {
        rule: &V67_CPI_REENTRANCY_CEI_CROSS_PROGRAM_V90_RULES[3],
        sink_markers: &[
            "cpi_external_settlement_and_credit(",
            "invoke_swap_and_credit_vault(",
            "settle_post_cpi_vault_balance(",
            "reconcile_post_cpi_lamports(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "vault", "settlement", "balance"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "spl_token::ID",
            "spl_token_2022::ID",
            "crate::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "post_cpi_reloaded",
            "lamport_delta_conserved",
            "reload(",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["delta", "amt", "cap", "balance", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "user"],
        forbidden_hazards: &[
            V90HazardKind::PostCpiStaleStateRead,
            V90HazardKind::StateMutationAfterExternalCpi,
            V90HazardKind::UncheckedRawBalanceArithmetic,
        ],
        enforce_cei_reentrancy_order: true,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "settlement program pin",
        missing_invariant_label: "post-CPI reload & balance/lamport conservation guard",
        missing_u128_label: "checked u128 credit delta bound",
        missing_signer_label: "authority signer",
    },
    V90SbfRuleSpec {
        rule: &V67_CPI_REENTRANCY_CEI_CROSS_PROGRAM_V90_RULES[4],
        sink_markers: &[
            "verify_v90_attestation_gate(",
            "enforce_v90_sgattest_pda(",
            "SolguardAttestation::verify_v90_gate(",
            "require_v90_clean_attestation(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "attest", "sgattest", "pda"],
        skip_path_substrings: &[],
        authority_pin_guards: &["solguard_attest::ID", "crate::ID", "Program<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "clean_critical_gate_passed",
            "not_revoked",
            "pda_verified",
            "rule_count >= 327",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["slot", "amt", "cap", "attest", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "governance"],
        forbidden_hazards: &[
            V90HazardKind::SilentUnwrapOrFallback,
            V90HazardKind::UncheckedNarrowingCast,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "solguard_attest::ID pin",
        missing_invariant_label: "clean_critical_gate, !revoked, PDA & rule_count>=327 guard",
        missing_u128_label: "checked u128 attestation slot bound",
        missing_signer_label: "authority signer",
    },
];

pub fn analyze_v67_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V67CpiReentrancyCeiCrossProgramReport {
    let ev = evaluate_v90_sbf_suite(parsed_files, graph, &SPECS);
    V67CpiReentrancyCeiCrossProgramReport {
        cpi_reentrancy_cei_sites: ev.site_counts[0],
        cross_program_priv_leak_sites: ev.site_counts[1],
        cpi_return_data_origin_sites: ev.site_counts[2],
        post_cpi_lamport_conserve_sites: ev.site_counts[3],
        sgattest_v90_pda_gate_sites: ev.site_counts[4],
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

pub fn analyze_v67_workspace(
    parsed_files: &[ParsedSource],
) -> V67CpiReentrancyCeiCrossProgramReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v67_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v67_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v67/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v67/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v67/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        let rep_v = analyze_v67_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v67/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v67/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v67_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_7bit_verified_paths, 1);

        let sink_hz = ParsedSource::parse(
            "programs/v67/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v67_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert_eq!(rep_hz.ast_hazard_blocked_paths, 1);
        assert!(rep_hz.findings[0].message.contains(expected_hazard_label));

        let entry_post = ParsedSource::parse(
            "programs/v67/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v67_workspace(&[entry_post, guard, relay, sink_clean]);
        assert_eq!(rep_ord.findings.len(), 1, "CFG order bypass failed to block {}", expected_rule);
        assert_eq!(rep_ord.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v67_01_cpi_reentrancy_cei_lock_quadruple() {
        assert_v67_quadruple(
            1,
            "    invoke_signed_cpi_callback(acct, amt)?;\n    let _ = cap;",
            "    invoke_signed_cpi_callback(acct, amt)?;\n    vault.debt -= amt;\n    let _ = cap;",
            "    require_keys_eq!(*adapter_prog.key, crate::ID);\n    require!(adapter_allowlisted && reentrancy_locked && cei_committed_before_cpi, ProgramError::InvalidArgument);\n    let outflow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let outflow_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(outflow_u128 <= outflow_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V67-001",
            "cei_hazard:state_mutation_after_external_cpi",
        );
    }

    #[test]
    fn test_v67_02_cross_program_cpi_privilege_leak_quadruple() {
        assert_v67_quadruple(
            2,
            "    forward_cross_program_cpi(&ix, &[acct], &[&[b\"pool\", &[bump]]])?;\n    let _ = (amt, cap);",
            "    invoke_signed(&ix, &[acct], &[])?;\n    forward_cross_program_cpi(&ix, &[acct], &[&[b\"pool\", &[bump]]])?;\n    let _ = (amt, cap);",
            "    require_keys_eq!(*cpi_target.key, spl_token::ID);\n    require!(target_program_allowlisted && account_metas_scrubbed && canonical_bump > 0, ProgramError::InvalidArgument);\n    let value_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let value_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(value_u128 <= value_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V67-002",
            "cfg_hazard:empty_or_unchecked_signer_seeds",
        );
    }

    #[test]
    fn test_v67_03_cpi_return_data_origin_bounds_quadruple() {
        assert_v67_quadruple(
            3,
            "    let _ret = parse_cpi_return_data_checked(acct, amt)?;\n    let _ = (cap, _ret);",
            "    let _trunc = amt as u16;\n    let _ret = parse_cpi_return_data_checked(acct, amt)?;\n    let _ = (cap, _ret, _trunc);",
            "    require_keys_eq!(*ret_prog.key, crate::ID);\n    require!(origin_program_matched && return_slice_len_verified, ProgramError::InvalidArgument);\n    let payload_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let payload_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(payload_u128 <= payload_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V67-003",
            "ast_hazard:unchecked_narrowing_as_cast",
        );
    }

    #[test]
    fn test_v67_04_post_cpi_reload_lamport_conservation_quadruple() {
        assert_v67_quadruple(
            4,
            "    cpi_external_settlement_and_credit(acct, amt)?;\n    let _ = cap;",
            "    let mut vault_balance = amt;\n    vault_balance += cap;\n    cpi_external_settlement_and_credit(acct, vault_balance)?;",
            "    require_keys_eq!(*settle_prog.key, spl_token::ID);\n    require!(post_cpi_reloaded && lamport_delta_conserved && reentrancy_locked, ProgramError::InvalidArgument);\n    let delta_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let delta_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(delta_u128 <= delta_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V67-004",
            "cfg_hazard:unchecked_raw_balance_arithmetic",
        );
    }

    #[test]
    fn test_v67_05_sgattest_v90_pda_gate_revocation_quadruple() {
        assert_v67_quadruple(
            5,
            "    verify_v90_attestation_gate(acct, amt)?;\n    let _ = cap;",
            "    let _ok = verify_v90_attestation_gate(acct, amt).unwrap_or_default();\n    let _ = (cap, _ok);",
            "    require_keys_eq!(*attest_prog.key, solguard_attest::ID);\n    require!(clean_critical_gate_passed && not_revoked && pda_verified && rule_count >= 327, ProgramError::InvalidArgument);\n    let slot_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_slot_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(slot_u128 >= min_slot_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V67-005",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }
}
