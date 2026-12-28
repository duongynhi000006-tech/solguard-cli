// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v7.0.0 -- Suite 55: Lending Reserve Accrual, LST Stake-Pool & Vault Share Conservation Invariants (SG-V55-001..SG-V55-005).
//!
//! Powered by `v70_ast_hazard_provenance_engine::evaluate_v70_ast_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v70_ast_hazard_provenance_engine::{
    evaluate_v70_ast_suite, AstHazardKind, V70AstRuleSpec,
};

pub const V55_LENDING_LST_VAULT_CONSERVATION_V70_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V55-001",
        name: "V70LendingReserveStaleInterestAccrualBeforeBorrow",
        category: AnalyzerCategory::LendingLstVaultConservationV70,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Cross-file lending reserve borrow/accrual (`borrow_obligation_liquidity` / `accrue_interest` / `refresh_reserve`) lacks lending-program pin, `!last_update.is_stale` fresh-slot check, checked `u128`/`Fraction` interest math, borrower/obligation lock, or uses float `as f64` AST hazard",
        remediation: "Pin lending market & reserve owner, verify `!reserve.last_update.is_stale(clock.slot)` after `accrue_interest`, use checked `u128`/`Fraction` math (never `as f64`), and require borrower `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V55-002",
        name: "V70LendingLiquidationHealthFactorAndBadDebtSocialization",
        category: AnalyzerCategory::LendingLstVaultConservationV70,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file lending liquidation (`liquidate_obligation` / `calculate_liquidation` / `socialize_loss`) lacks market/reserve pin, unhealthy-borrow & close-factor/liquidation-bonus cap check, checked `u128`/`Fraction` collateral seize math, liquidator signer, or contains float AST hazard",
        remediation: "Pin lending market & reserve accounts, verify `borrowed_value > unhealthy_borrow_value` and `liquidation_bonus <= max_liquidation_bonus`, use checked `u128`/`Fraction` math (zero `as f64`), and require liquidator `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V55-003",
        name: "V70LstStakePoolExchangeRateAndEpochUpdateDrift",
        category: AnalyzerCategory::LendingLstVaultConservationV70,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file LST stake-pool pricing (`calc_msol_from_lamports` / `calc_lamports_from_msol_amount` / `update_stake_pool_balance`) lacks stake-pool owner pin, current-epoch freshness & monotonic exchange-rate check, checked `u128` rounding math, authority/user signer, or uses float AST hazard",
        remediation: "Pin stake-pool state owner, enforce `last_update_epoch == clock.epoch` and non-decreasing SOL/LST exchange rate, compute shares strictly in checked `u128` integer math (never `as f64`), and require user/authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V55-004",
        name: "V70VaultWithdrawRoundingAndDonationRatioDrift",
        category: AnalyzerCategory::LendingLstVaultConservationV70,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file reserve/vault redemption (`deposit_reserve_liquidity` / `redeem_reserve_collateral` / `burn_vault_shares`) lacks vault/reserve program pin, rounding-against-user & non-zero output check, checked `u128`/`Fraction` ratio math, owner signer, or contains float/unwrap(0) AST hazard",
        remediation: "Pin reserve/vault owner & mint, enforce floor-on-mint / ceil-on-burn rounding with `amount_out > 0`, forbid `as f64` or `.unwrap_or(0)`, compute shares in checked `u128`/`Fraction`, and require owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V55-005",
        name: "V70MarginCrossCollateralWeightAndIsolationTierBypass",
        category: AnalyzerCategory::LendingLstVaultConservationV70,
        default_severity: Severity::Critical,
        cwe: "CWE-840",
        short_description: "Cross-file E-Mode / isolated-tier collateral admission (`elevation_group` / `check_obligation_collateral_deposit_reserve` / `isolated_tier`) lacks market/bank pin, isolated-tier single-borrow & deposit/borrow-limit check, checked `u128` weighted-LTV math, owner signer, or contains silent unwrap AST hazard",
        remediation: "Pin lending market & bank owner, enforce `elevation_group` / `isolated_tier` single-borrow isolation and `deposit_limit`/`borrow_limit` caps without `.unwrap_or_default()`, use checked `u128` weighted LTV math, and require owner `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V55LendingLstVaultReport {
    pub lending_stale_accrual_sites: usize,
    pub lending_liquidation_health_sites: usize,
    pub lst_exchange_rate_sites: usize,
    pub vault_withdraw_rounding_sites: usize,
    pub margin_isolation_tier_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_5bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V70AstRuleSpec; 5] = [
    V70AstRuleSpec {
        rule: &V55_LENDING_LST_VAULT_CONSERVATION_V70_RULES[0],
        sink_markers: &[
            "borrow_obligation_liquidity(",
            "accrue_interest(",
            "refresh_reserve(",
            "refresh_obligation(",
        ],
        sink_context_markers: &["reserve", "obligation", "lending", "interest", "borrow", "last_update"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "libs/klend-interface/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "AccountLoader<",
            "Account<",
            "Program<",
            "lending_market",
            "require_keys_eq!",
            "owner ==",
            "has_one",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "is_stale",
            "last_update",
            "slots_elapsed",
            "clock",
            "Clock",
            "borrow_limit",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["interest", "liquidity", "borrow", "rate", "slot", "amount", "cap", "Fraction", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "owner", "borrower", "authority", "obligation", "lending_market"],
        forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "lending market/reserve program pin",
        missing_invariant_label: "fresh !last_update.is_stale & reserve-accrual check",
        missing_u128_label: "checked u128/Fraction interest accrual math",
        missing_signer_label: "borrower signer & obligation lock",
    },
    V70AstRuleSpec {
        rule: &V55_LENDING_LST_VAULT_CONSERVATION_V70_RULES[1],
        sink_markers: &[
            "liquidate_obligation(",
            "calculate_liquidation(",
            "socialize_loss(",
            "liquidate_and_redeem(",
        ],
        sink_context_markers: &["liquidation", "obligation", "unhealthy", "collateral", "debt", "bonus", "bad_debt"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "libs/klend-interface/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "AccountLoader<",
            "Account<",
            "Program<",
            "lending_market",
            "require_keys_eq!",
            "owner ==",
            "has_one",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "unhealthy_borrow_value",
            "allowed_borrow_value",
            "max_liquidation_bonus",
            "close_factor",
            "is_liquidatable",
            "bad_debt",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["bonus", "collateral", "debt", "seize", "value", "amount", "cap", "Fraction", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "liquidator", "authority", "owner", "obligation"],
        forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "lending liquidation market pin",
        missing_invariant_label: "unhealthy-borrow & max_liquidation_bonus/close-factor check",
        missing_u128_label: "checked u128/Fraction collateral seize math",
        missing_signer_label: "liquidator signer & health lock",
    },
    V70AstRuleSpec {
        rule: &V55_LENDING_LST_VAULT_CONSERVATION_V70_RULES[2],
        sink_markers: &[
            "calc_lamports_from_msol_amount(",
            "update_stake_pool_balance(",
            "calc_pool_tokens_for_deposit(",
            "compute_lst_exchange_rate(",
        ],
        sink_context_markers: &["msol", "lamports", "stake_pool", "epoch", "lst", "State", "AccountInfo"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "libs/klend-interface/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "Account<",
            "Program<",
            "state",
            "stake_pool",
            "require_keys_eq!",
            "owner ==",
            "has_one",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "last_update_epoch",
            "epoch",
            "msol_supply",
            "total_virtual_staked_lamports",
            "proportional",
            "exchange_rate",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["lamports", "msol", "supply", "shares", "amount", "cap", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "owner", "user", "state"],
        forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "stake-pool state program pin",
        missing_invariant_label: "current-epoch freshness & monotonic exchange-rate check",
        missing_u128_label: "checked u128 LST share/lamport math",
        missing_signer_label: "depositor/authority signer lock",
    },
    V70AstRuleSpec {
        rule: &V55_LENDING_LST_VAULT_CONSERVATION_V70_RULES[3],
        sink_markers: &[
            "deposit_reserve_liquidity(",
            "redeem_reserve_collateral(",
            "liquidity_to_collateral(",
            "burn_vault_shares(",
        ],
        sink_context_markers: &["collateral", "liquidity", "shares", "vault", "reserve", "exchange_rate"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "libs/klend-interface/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "AccountLoader<",
            "Account<",
            "Program<",
            "require_keys_eq!",
            "owner ==",
            "spl_token",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "div_ceil",
            "floor",
            "ceil",
            "> 0",
            "min_out",
            "exchange_rate",
            "total_supply",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["shares", "liquidity", "collateral", "amount", "ratio", "cap", "Fraction", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "owner", "depositor", "authority", "reserve"],
        forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "vault/reserve program pin",
        missing_invariant_label: "rounding-against-user & non-zero output check",
        missing_u128_label: "checked u128/Fraction share-ratio math",
        missing_signer_label: "owner/depositor signer lock",
    },
    V70AstRuleSpec {
        rule: &V55_LENDING_LST_VAULT_CONSERVATION_V70_RULES[4],
        sink_markers: &[
            "check_obligation_collateral_deposit_reserve(",
            "request_elevation_group(",
            "validate_isolated_asset_tier(",
            "set_elevation_group(",
        ],
        sink_context_markers: &["elevation_group", "isolated_tier", "asset_tier", "deposit_limit", "borrow_limit", "obligation"],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "libs/klend-interface/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "AccountLoader<",
            "Account<",
            "Program<",
            "lending_market",
            "require_keys_eq!",
            "owner ==",
            "has_one",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "elevation_group",
            "isolated_tier",
            "deposit_limit",
            "borrow_limit",
            "max_ltv",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["ltv", "limit", "weight", "collateral", "borrow", "cap", "Fraction", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "owner", "authority", "obligation", "lending_market"],
        forbidden_ast_hazards: &[
            AstHazardKind::FloatMathInFinancialPath,
            AstHazardKind::SilentUnwrapOrFallback,
        ],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "margin/market program pin",
        missing_invariant_label: "elevation_group / isolated_tier & deposit/borrow-limit check",
        missing_u128_label: "checked u128 weighted-LTV bound",
        missing_signer_label: "obligation owner signer lock",
    },
];

pub fn analyze_v55_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V55LendingLstVaultReport {
    let ev = evaluate_v70_ast_suite(parsed_files, graph, &SPECS);
    V55LendingLstVaultReport {
        lending_stale_accrual_sites: ev.site_counts[0],
        lending_liquidation_health_sites: ev.site_counts[1],
        lst_exchange_rate_sites: ev.site_counts[2],
        vault_withdraw_rounding_sites: ev.site_counts[3],
        margin_isolation_tier_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_5bit_verified_paths: ev.provenance_5bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v55_lending_lst_vault_workspace(
    parsed_files: &[ParsedSource],
) -> V55LendingLstVaultReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v55_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v55_triple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v55/src/instructions/entry.rs",
            &format!("pub fn entry_{}(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(reserve, amt, cap)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/v55/src/helpers/relay.rs",
            &format!("pub fn hop_{}(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(reserve, amt, cap)\n}}\n", idx, idx),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v55/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_clean_body),
        );
        let rep_v = analyze_v55_lending_lst_vault_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v55/src/instructions/entry.rs",
            &format!("pub fn entry_{}(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(reserve, amt, cap)?;\n    relay::hop_{}(reserve, amt, cap)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/v55/src/guards/guards.rs",
            &format!("pub fn guard_{}(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v55_lending_lst_vault_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_5bit_verified_paths, 1);

        let sink_hz = ParsedSource::parse(
            "programs/v55/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_hazard_body),
        );
        let rep_hz = analyze_v55_lending_lst_vault_workspace(&[entry_s, guard, relay, sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "AST hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert!(rep_hz.findings[0].message.contains(expected_hazard_label));
    }

    #[test]
    fn test_v55_01_lending_stale_accrual_and_float_hazard() {
        assert_v55_triple(
            1,
            "    borrow_obligation_liquidity(reserve, amt, cap)?;",
            "    let _apr = (amt as f64) * 0.08;\n    borrow_obligation_liquidity(reserve, amt, cap)?;",
            "    require_keys_eq!(*reserve.owner, crate::ID);\n    require!(!last_update.is_stale && slots_elapsed == 0, ProgramError::InvalidArgument);\n    let borrow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(borrow_u128 <= cap_u128 && borrower.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V55-001",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v55_02_lending_liquidation_and_float_hazard() {
        assert_v55_triple(
            2,
            "    liquidate_obligation(reserve, amt, cap)?;",
            "    let _hf = (amt as f64) / (cap as f64);\n    liquidate_obligation(reserve, amt, cap)?;",
            "    require_keys_eq!(*reserve.owner, crate::ID);\n    require!(debt_value > unhealthy_borrow_value && bonus <= max_liquidation_bonus, ProgramError::InvalidArgument);\n    let seize_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(seize_u128 <= cap_u128 && liquidator.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V55-002",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v55_03_lst_exchange_rate_and_float_hazard() {
        assert_v55_triple(
            3,
            "    let _lam = calc_lamports_from_msol_amount(reserve, amt)?;\n    let _ = cap;",
            "    let _rate = (amt as f64) / 1.05;\n    let _lam = calc_lamports_from_msol_amount(reserve, amt)?;\n    let _ = cap;",
            "    require_keys_eq!(*reserve.owner, crate::ID);\n    require!(last_update_epoch == current_epoch && msol_supply > 0, ProgramError::InvalidArgument);\n    let lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(lamports_u128 <= cap_u128 && user.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V55-003",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v55_04_vault_withdraw_rounding_and_float_hazard() {
        assert_v55_triple(
            4,
            "    redeem_reserve_collateral(reserve, amt, cap)?;",
            "    let _shares = (amt as f64) * 0.999;\n    redeem_reserve_collateral(reserve, amt, cap)?;",
            "    require_keys_eq!(*reserve.owner, crate::ID);\n    require!(shares_out > 0 && floor_rounded, ProgramError::InvalidArgument);\n    let shares_u128 = u128::from(amt).checked_div(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(shares_u128 <= cap_u128 && owner.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V55-004",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v55_05_margin_isolation_tier_and_unwrap_hazard() {
        assert_v55_triple(
            5,
            "    request_elevation_group(reserve, amt, cap)?;",
            "    let _eg = parse_group(reserve).unwrap_or_default();\n    request_elevation_group(reserve, amt, cap)?;",
            "    require_keys_eq!(*reserve.owner, crate::ID);\n    require!(elevation_group == 0 && isolated_tier == false && borrow_limit > 0, ProgramError::InvalidArgument);\n    let ltv_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ltv_u128 <= cap_u128 && owner.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V55-005",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }
}
