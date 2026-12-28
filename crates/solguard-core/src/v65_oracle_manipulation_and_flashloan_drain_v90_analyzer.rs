// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v9.0.0 -- Suite 65: Oracle Spot-vs-TWAP Manipulation, Flash-Loan Sysvar Repay
//! Stack-Height, Negative-Exponent Oracle Scaling, Vault Donation Shock & Cross-Protocol Liquidation (`SG-V65-001..SG-V65-005`).
//!
//! Powered by `v90_sbf_reentrancy_invariant_engine::evaluate_v90_sbf_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v90_sbf_reentrancy_invariant_engine::{
    evaluate_v90_sbf_suite, V90HazardKind, V90SbfRuleSpec,
};

pub const V65_ORACLE_FLASHLOAN_DRAIN_V90_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V65-001",
        name: "V90OracleSpotVsTwapDeviationCircuitBreaker",
        category: AnalyzerCategory::OracleFlashLoanDrainV90,
        default_severity: Severity::Critical,
        cwe: "CWE-20",
        short_description: "Cross-file spot/AMM collateral pricing (`compute_spot_collateral_price` / `derive_amm_spot_oracle_price` / `evaluate_spot_vs_twap_price`) lacks oracle program pin, spot-vs-TWAP/EMA deviation circuit-breaker (`<= max_deviation_bps`), checked `u128` price scaling, authority lock, or contains unchecked oracle price / float hazard",
        remediation: "Pin external oracle program ID, cross-check spot pool price against TWAP/EMA within `max_deviation_bps` (rejecting single-slot flash-loan skew), use checked `u128` scaling (no `f64` or unchecked price reads), and enforce authority lock.",
    },
    RuleDescriptor {
        id: "SG-V65-002",
        name: "V90FlashLoanSysvarInstructionRepayStackHeight",
        category: AnalyzerCategory::OracleFlashLoanDrainV90,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file flash-loan borrow (`execute_flash_loan_borrow` / `introspect_flash_repay_ix` / `borrow_flash_liquidity_checked`) lacks `sysvar::instructions::ID` pin, checked repay-instruction discriminator/program/account/stack_height==0 match, checked `u128` fee-repay bound, borrower signer, pre-CPI CEI lock, or uses deprecated unchecked sysvar load",
        remediation: "Pin `sysvar::instructions::ID`, use `load_current_index_checked` & `load_instruction_at_checked` to match repay `program_id == crate::ID`, discriminator, reserve pubkey, and `stack_height == 0` (forbidding CPI-nested flash recursion), commit flash-loan active lock before CPI, and verify checked `u128` principal + fee.",
    },
    RuleDescriptor {
        id: "SG-V65-003",
        name: "V90OracleNegativeExponentAndZeroPriceGuard",
        category: AnalyzerCategory::OracleFlashLoanDrainV90,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file oracle feed consumption (`pyth_price_feed_unchecked` / `scale_oracle_negative_expo` / `consume_pyth_v2_price_update`) lacks oracle program pin, strict `price > 0` / `conf_ratio_ok` / `expo.abs() <= MAX_EXPO` / `publish_time` staleness checks, checked `u128` scaling, authority lock, or contains `UncheckedOraclePriceResult` / float hazard",
        remediation: "Pin Pyth/Switchboard receiver program ID, enforce `price > 0`, `conf * max_conf_ratio <= price`, `publish_time` staleness ceiling, and bounded negative exponent (`expo.abs() <= MAX_EXPO`) using checked `u128` power-of-10 math.",
    },
    RuleDescriptor {
        id: "SG-V65-004",
        name: "V90FlashLoanVaultExchangeRateDonationShock",
        category: AnalyzerCategory::OracleFlashLoanDrainV90,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file vault share mint/redeem (`redeem_vault_shares_at_exchange_rate` / `mint_collateral_at_reserve_rate` / `compute_vault_share_exchange_rate`) lacks vault program pin, tracked virtual-balance vs donation-shock check & non-zero `min_assets_out > 0` floor, checked `u128` exchange-rate math, user signer, or contains zero-slippage / float / raw arithmetic hazard",
        remediation: "Pin vault program ID, track internal accounted assets (preventing single-tx token donation exchange-rate inflation), enforce `min_assets_out > 0` / `min_shares_out > 0` with protocol-favorable checked `u128` rounding, and require user `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V65-005",
        name: "V90CrossProtocolLiquidationOracleAndBadDebtCap",
        category: AnalyzerCategory::OracleFlashLoanDrainV90,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file liquidation (`liquidate_obligation_collateral` / `seize_collateral_with_liquidation_bonus` / `socialize_protocol_bad_debt`) lacks lending program pin, dual-oracle freshness + `close_factor_bps` + `liquidation_bonus_bps` ceiling + post-liq health check, checked `u128` seize bound, liquidator signer, or contains unchecked oracle / float / raw arithmetic hazard",
        remediation: "Pin lending program ID, verify both debt and collateral oracle prices are fresh & confidence-bounded, cap liquidation via `close_factor_bps` and `liquidation_bonus_bps` in checked `u128`, verify post-liquidation health-factor improvement, and require liquidator `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V65OracleFlashLoanDrainReport {
    pub spot_vs_twap_oracle_sites: usize,
    pub flashloan_repay_stack_sites: usize,
    pub oracle_neg_expo_zero_sites: usize,
    pub vault_donation_shock_sites: usize,
    pub liquidation_bad_debt_sites: usize,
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
        rule: &V65_ORACLE_FLASHLOAN_DRAIN_V90_RULES[0],
        sink_markers: &[
            "compute_spot_collateral_price(",
            "derive_amm_spot_oracle_price(",
            "evaluate_spot_vs_twap_price(",
            "price_collateral_from_pool_reserves(",
            "get_oracle_price(",
            "get_price_data_and_validity(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "oracle", "twap", "price", "OracleMap"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "pyth_solana_receiver::ID",
            "EXTERNAL_ORACLE_PROGRAM_IDS",
            "OracleMap",
            "OracleGuardRails",
            "crate::ID",
            "Program<",
            "Account<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "twap_deviation_within_bps",
            "max_deviation_bps",
            "ema_cross_checked",
            "oracle_validity",
            "OracleGuardRails",
            "last_oracle_price_twap",
            "validate!",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["price", "amt", "cap", "twap", "slot", "u128", "i64", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "crank", "OracleMap", "state"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedOraclePriceResult,
            V90HazardKind::FloatMathInFinancialPath,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "oracle receiver program pin",
        missing_invariant_label: "spot-vs-TWAP/EMA deviation circuit-breaker",
        missing_u128_label: "checked u128 oracle price scaling",
        missing_signer_label: "oracle/protocol authority lock",
    },
    V90SbfRuleSpec {
        rule: &V65_ORACLE_FLASHLOAN_DRAIN_V90_RULES[1],
        sink_markers: &[
            "execute_flash_loan_borrow(",
            "introspect_flash_repay_ix(",
            "borrow_flash_liquidity_checked(",
            "flash_loan_borrow_cpi(",
            "flash_borrow_checks_internal(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "flash", "instructions", "reserve", "instruction_loader"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "sysvar::instructions::ID",
            "crate::ID",
            "ctx.program_id",
            "sysvar_info",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "repay_ix_matched",
            "stack_height_zero_verified",
            "load_instruction_at_checked",
            "is_flash_forbidden_cpi_call",
            "DISCRIMINATOR",
            "reentrancy_locked",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["repay", "amt", "cap", "fee", "liquidity_amount", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "borrower", "authority", "ctx.accounts"],
        forbidden_hazards: &[
            V90HazardKind::DeprecatedUncheckedSysvarLoad,
            V90HazardKind::StateMutationAfterExternalCpi,
        ],
        enforce_cei_reentrancy_order: true,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "sysvar::instructions::ID & program pin",
        missing_invariant_label: "checked repay-ix match, stack_height==0 & reentrancy lock",
        missing_u128_label: "checked u128 flash principal+fee bound",
        missing_signer_label: "borrower signer",
    },
    V90SbfRuleSpec {
        rule: &V65_ORACLE_FLASHLOAN_DRAIN_V90_RULES[2],
        sink_markers: &[
            "pyth_price_feed_unchecked(",
            "scale_oracle_negative_expo(",
            "consume_pyth_v2_price_update(",
            "extract_oracle_price_expo(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "price", "oracle", "expo"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "pyth_solana_receiver::ID",
            "crate::ID",
            "Program<",
            "Account<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "price_positive_and_fresh",
            "conf_ratio_within_limit",
            "expo_bounds_verified",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["price", "amt", "cap", "expo", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "payer"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedOraclePriceResult,
            V90HazardKind::UncheckedNarrowingCast,
            V90HazardKind::FloatMathInFinancialPath,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "oracle program pin",
        missing_invariant_label: "price>0, conf-ratio, publish_time & bounded negative expo",
        missing_u128_label: "checked u128 exponent scaling",
        missing_signer_label: "authority signer",
    },
    V90SbfRuleSpec {
        rule: &V65_ORACLE_FLASHLOAN_DRAIN_V90_RULES[3],
        sink_markers: &[
            "redeem_vault_shares_at_exchange_rate(",
            "mint_collateral_at_reserve_rate(",
            "compute_vault_share_exchange_rate(",
            "deposit_reserve_mint_ctoken(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "vault", "shares", "reserve"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "virtual_assets_accounted",
            "donation_shock_bounded",
            "min_assets_out > 0",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["assets", "shares", "amt", "cap", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "user", "owner", "authority"],
        forbidden_hazards: &[
            V90HazardKind::ZeroSlippageFloorLiteral,
            V90HazardKind::FloatMathInFinancialPath,
            V90HazardKind::UncheckedRawBalanceArithmetic,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "vault program pin",
        missing_invariant_label: "internal virtual-assets accounting & non-zero slippage floor",
        missing_u128_label: "checked u128 exchange-rate math",
        missing_signer_label: "vault user signer",
    },
    V90SbfRuleSpec {
        rule: &V65_ORACLE_FLASHLOAN_DRAIN_V90_RULES[4],
        sink_markers: &[
            "liquidate_obligation_collateral(",
            "seize_collateral_with_liquidation_bonus(",
            "compute_liquidation_seize_amount(",
            "socialize_protocol_bad_debt(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "obligation", "collateral", "liquidation"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "dual_oracle_fresh",
            "close_factor_bps_ok",
            "liquidation_bonus_capped",
            "health_factor_improved",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["seize", "amt", "cap", "collateral", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "liquidator", "authority"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedOraclePriceResult,
            V90HazardKind::FloatMathInFinancialPath,
            V90HazardKind::UncheckedRawBalanceArithmetic,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "lending program pin",
        missing_invariant_label: "dual-oracle freshness, close-factor & bonus ceiling",
        missing_u128_label: "checked u128 collateral-seize math",
        missing_signer_label: "liquidator signer",
    },
];

pub fn analyze_v65_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V65OracleFlashLoanDrainReport {
    let ev = evaluate_v90_sbf_suite(parsed_files, graph, &SPECS);
    V65OracleFlashLoanDrainReport {
        spot_vs_twap_oracle_sites: ev.site_counts[0],
        flashloan_repay_stack_sites: ev.site_counts[1],
        oracle_neg_expo_zero_sites: ev.site_counts[2],
        vault_donation_shock_sites: ev.site_counts[3],
        liquidation_bad_debt_sites: ev.site_counts[4],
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

pub fn analyze_v65_workspace(parsed_files: &[ParsedSource]) -> V65OracleFlashLoanDrainReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v65_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v65_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v65/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v65/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v65/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        let rep_v = analyze_v65_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v65/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v65/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v65_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_7bit_verified_paths, 1);

        let sink_hz = ParsedSource::parse(
            "programs/v65/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v65_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert_eq!(rep_hz.ast_hazard_blocked_paths, 1);
        assert!(rep_hz.findings[0].message.contains(expected_hazard_label));

        let entry_post = ParsedSource::parse(
            "programs/v65/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v65_workspace(&[entry_post, guard, relay, sink_clean]);
        assert_eq!(rep_ord.findings.len(), 1, "CFG order bypass failed to block {}", expected_rule);
        assert_eq!(rep_ord.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v65_01_oracle_spot_vs_twap_circuit_breaker_quadruple() {
        assert_v65_quadruple(
            1,
            "    let _px = compute_spot_collateral_price(acct, amt, cap)?;\n    let _ = _px;",
            "    let _raw = price_update.get_price_unchecked(&feed_id)?;\n    let _px = compute_spot_collateral_price(acct, amt, cap)?;\n    let _ = (_raw, _px);",
            "    require_keys_eq!(*oracle_prog.key, pyth_solana_receiver::ID);\n    require!(twap_deviation_within_bps && ema_cross_checked, ProgramError::InvalidArgument);\n    let px_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let px_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(px_u128 <= px_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V65-001",
            "oracle_hazard:unchecked_oracle_price_result",
        );
    }

    #[test]
    fn test_v65_02_flashloan_sysvar_repay_stack_height_quadruple() {
        assert_v65_quadruple(
            2,
            "    execute_flash_loan_borrow(acct, amt)?;\n    let _ = cap;",
            "    let _cur = sysvar::instructions::load_current_index(&acct.data.borrow());\n    execute_flash_loan_borrow(acct, amt)?;\n    let _ = (cap, _cur);",
            "    require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID);\n    require!(repay_ix_matched && stack_height_zero_verified && reentrancy_locked, ProgramError::InvalidArgument);\n    let repay_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let repay_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(repay_u128 <= repay_cap_u128 && borrower.is_signer, ProgramError::InvalidAccountData);",
            "SG-V65-002",
            "ast_hazard:deprecated_unchecked_sysvar_load",
        );
    }

    #[test]
    fn test_v65_03_oracle_negative_expo_zero_price_quadruple() {
        assert_v65_quadruple(
            3,
            "    let _scaled = scale_oracle_negative_expo(acct, amt, -8)?;\n    let _ = (cap, _scaled);",
            "    let _raw = pyth_price_feed_unchecked(acct)?;\n    let _scaled = scale_oracle_negative_expo(acct, amt, -8)?;\n    let _ = (cap, _raw, _scaled);",
            "    require_keys_eq!(*oracle_prog.key, pyth_solana_receiver::ID);\n    require!(price_positive_and_fresh && conf_ratio_within_limit && expo_bounds_verified, ProgramError::InvalidArgument);\n    let price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let price_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(price_u128 <= price_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V65-003",
            "oracle_hazard:unchecked_oracle_price_result",
        );
    }

    #[test]
    fn test_v65_04_vault_exchange_rate_donation_shock_quadruple() {
        assert_v65_quadruple(
            4,
            "    let _out = redeem_vault_shares_at_exchange_rate(acct, amt, cap)?;\n    let _ = _out;",
            "    let min_amount_out = 0;\n    let _out = redeem_vault_shares_at_exchange_rate(acct, amt, min_amount_out)?;\n    let _ = (cap, _out);",
            "    require_keys_eq!(*vault_prog.key, crate::ID);\n    require!(virtual_assets_accounted && donation_shock_bounded && min_assets_out > 0, ProgramError::InvalidArgument);\n    let assets_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let assets_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(assets_u128 <= assets_cap_u128 && user.is_signer, ProgramError::InvalidAccountData);",
            "SG-V65-004",
            "ast_hazard:zero_min_amount_out_literal",
        );
    }

    #[test]
    fn test_v65_05_liquidation_oracle_bad_debt_cap_quadruple() {
        assert_v65_quadruple(
            5,
            "    let _seized = liquidate_obligation_collateral(acct, amt, cap)?;\n    let _ = _seized;",
            "    let mut collateral_seized = amt;\n    collateral_seized += cap;\n    let _seized = liquidate_obligation_collateral(acct, collateral_seized, cap)?;\n    let _ = _seized;",
            "    require_keys_eq!(*lending_prog.key, crate::ID);\n    require!(dual_oracle_fresh && close_factor_bps_ok && liquidation_bonus_capped && health_factor_improved, ProgramError::InvalidArgument);\n    let seize_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let seize_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(seize_u128 <= seize_cap_u128 && liquidator.is_signer, ProgramError::InvalidAccountData);",
            "SG-V65-005",
            "cfg_hazard:unchecked_raw_balance_arithmetic",
        );
    }
}
