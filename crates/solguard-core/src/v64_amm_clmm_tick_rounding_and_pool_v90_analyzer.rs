// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v9.0.0 -- Suite 64: AMM / CLMM Tick-Array Crossing, Sqrt-Price Rounding Direction,
//! Constant-Product K-Invariant, Q64.64 Fee-Growth & First-Depositor LP Share Inflation (`SG-V64-001..SG-V64-005`).
//!
//! Powered by `v90_sbf_reentrancy_invariant_engine::evaluate_v90_sbf_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v90_sbf_reentrancy_invariant_engine::{
    evaluate_v90_sbf_suite, V90HazardKind, V90SbfRuleSpec,
};

pub const V64_AMM_CLMM_TICK_ROUNDING_POOL_V90_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V64-001",
        name: "V90ClmmTickArrayCrossingAndBitmapDesync",
        category: AnalyzerCategory::AmmClmmTickRoundingPoolV90,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file CLMM tick-array crossing (`next_initialized_tick_array_start_index` / `update_tick_array_crossing` / `cross_clmm_tick_array`) lacks pool program pin, tick-spacing & `[MIN_TICK, MAX_TICK]` bitmap parity guard, checked `u128` liquidity delta, authority/payer signer, or contains narrowing cast / silent unwrap hazard",
        remediation: "Pin pool program ID, validate `tick_index % tick_spacing == 0` and `[MIN_TICK_INDEX, MAX_TICK_INDEX]` bitmap consistency across consecutive tick arrays, compute liquidity deltas in checked `u128`, and require signer.",
    },
    RuleDescriptor {
        id: "SG-V64-002",
        name: "V90ClmmSqrtPriceX64RoundingDirectionDrain",
        category: AnalyzerCategory::AmmClmmTickRoundingPoolV90,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file CLMM Q64.64 sqrt-price delta calculation (`compute_clmm_sqrt_price_step` / `clmm_amount_delta_a_checked` / `clmm_amount_delta_b_checked`) lacks pool program pin, protocol-favorable rounding (`round_up` on input / `floor` on output), checked `u128` Q64.64 math, authority signer, or contains float / unchecked raw arithmetic hazard",
        remediation: "Pin pool program ID, enforce directional rounding (`round_up = true` for tokens paid in, `round_up = false` for tokens paid out) using widened checked `u128`/`U256` math (never `f64` or raw `+=`/`-=`), and require signer.",
    },
    RuleDescriptor {
        id: "SG-V64-003",
        name: "V90AmmConstantProductKInvariantPostFeeDrift",
        category: AnalyzerCategory::AmmClmmTickRoundingPoolV90,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file CPMM swap (`compute_constant_product_swap` / `swap_exact_in_cpmm` / `execute_amm_k_swap`) lacks AMM program pin, post-fee `k_after >= k_before` invariant & non-zero `min_amount_out > 0` slippage floor, checked `u128` widened product, user signer, or contains zero-slippage literal / float hazard",
        remediation: "Pin AMM program ID, verify `u128::from(x_after).checked_mul(u128::from(y_after)) >= k_before` after fee deduction, forbid `min_amount_out == 0` literals or `f64` math, and require user `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V64-004",
        name: "V90ClmmFeeGrowthQ6464PositionCollectUnderflow",
        category: AnalyzerCategory::AmmClmmTickRoundingPoolV90,
        default_severity: Severity::High,
        cwe: "CWE-191",
        short_description: "Cross-file CLMM position fee-growth collection (`collect_clmm_position_fees` / `compute_position_fee_growth_delta` / `harvest_position_fees_and_rewards`) lacks pool program pin, wrapping-safe Q64.64 fee-growth delta & position-NFT ownership check, checked `u128` `tokens_owed` cap, owner signer, or contains raw balance arithmetic / narrowing cast hazard",
        remediation: "Pin pool program ID, compute Q64.64 fee-growth inside deltas with explicit modular wrapping subtraction (`wrapping_sub`), verify position NFT ownership & signer, and bound `tokens_owed` in checked `u128`.",
    },
    RuleDescriptor {
        id: "SG-V64-005",
        name: "V90AmmFirstDepositorLpShareInflationAndDeadShares",
        category: AnalyzerCategory::AmmClmmTickRoundingPoolV90,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file AMM initial liquidity mint (`mint_initial_lp_shares` / `initialize_pool_liquidity_shares` / `compute_first_depositor_lp_mint`) lacks pool program pin, `MINIMUM_LIQUIDITY` dead-share burn & `shares_out > 0` floor, checked `u128` geometric-mean bound, depositor signer, or contains float / zero-slippage literal hazard",
        remediation: "Pin AMM program ID, permanently lock `MINIMUM_LIQUIDITY` dead LP shares (or enforce virtual reserve offsets) on first deposit, require `shares_out >= min_lp_out && min_lp_out > 0` in checked `u128` math, and require depositor `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V64AmmClmmTickRoundingPoolReport {
    pub clmm_tick_crossing_sites: usize,
    pub clmm_sqrt_price_rounding_sites: usize,
    pub amm_k_invariant_swap_sites: usize,
    pub clmm_fee_growth_collect_sites: usize,
    pub amm_first_depositor_lp_sites: usize,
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
        rule: &V64_AMM_CLMM_TICK_ROUNDING_POOL_V90_RULES[0],
        sink_markers: &[
            "next_initialized_tick_array_start_index(",
            "next_initialized_tick_index(",
            "get_tick_array(",
            "update_tick_array_crossing(",
            "cross_clmm_tick_array(",
            "advance_clmm_tick_bitmap(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "tick", "tick_array", "TickArray", "whirlpool", "pool"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "AccountLoader<", "Whirlpool", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "tick_spacing_aligned",
            "tick_bitmap_verified",
            "tick_spacing",
            "MIN_TICK_INDEX",
            "MAX_TICK_INDEX",
            "TickArray",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["liquidity", "amt", "cap", "tick", "index", "u128", "u64", "i32"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "user", "payer", "whirlpool"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedNarrowingCast,
            V90HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "CLMM pool program pin",
        missing_invariant_label: "tick-spacing & MIN/MAX tick bitmap parity guard",
        missing_u128_label: "checked u128 liquidity delta bound",
        missing_signer_label: "swap/position authority signer",
    },
    V90SbfRuleSpec {
        rule: &V64_AMM_CLMM_TICK_ROUNDING_POOL_V90_RULES[1],
        sink_markers: &[
            "compute_clmm_sqrt_price_step(",
            "clmm_amount_delta_a_checked(",
            "clmm_amount_delta_b_checked(",
            "try_get_amount_delta_a(",
            "try_get_amount_delta_b(",
            "get_next_sqrt_price_from_a_round_up(",
            "get_next_sqrt_price_from_b_round_down(",
            "sqrt_price_x64_delta_step(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "sqrt_price", "tick", "pool", "liquidity", "round_up"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "Whirlpool", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "round_up_protocol_favor",
            "round_up",
            "AmountDeltaU64",
            "div_round_up_if",
            "sqrt_price_bounds_ok",
            "MIN_SQRT_PRICE",
            "MAX_SQRT_PRICE",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["sqrt_price", "liquidity", "amt", "cap", "delta", "u128", "U256"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "user", "whirlpool"],
        forbidden_hazards: &[
            V90HazardKind::FloatMathInFinancialPath,
            V90HazardKind::ZeroSlippageFloorLiteral,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "CLMM pool program pin",
        missing_invariant_label: "protocol-favorable Q64.64 rounding & sqrt-price bounds",
        missing_u128_label: "checked u128/U256 Q64.64 math",
        missing_signer_label: "trader authority signer",
    },
    V90SbfRuleSpec {
        rule: &V64_AMM_CLMM_TICK_ROUNDING_POOL_V90_RULES[2],
        sink_markers: &[
            "compute_constant_product_swap(",
            "swap_exact_in_cpmm(",
            "calculate_xyk_swap_output(",
            "execute_amm_k_swap(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "reserve", "swap", "pool"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "k_after >= k_before",
            "k_invariant_preserved",
            "min_amount_out > 0",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["k_after", "amt", "cap", "reserve", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "user", "authority"],
        forbidden_hazards: &[
            V90HazardKind::ZeroSlippageFloorLiteral,
            V90HazardKind::FloatMathInFinancialPath,
            V90HazardKind::UncheckedRawBalanceArithmetic,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "AMM program pin",
        missing_invariant_label: "post-fee k_after >= k_before & non-zero slippage guard",
        missing_u128_label: "checked u128 constant-product bound",
        missing_signer_label: "swap user signer",
    },
    V90SbfRuleSpec {
        rule: &V64_AMM_CLMM_TICK_ROUNDING_POOL_V90_RULES[3],
        sink_markers: &[
            "collect_clmm_position_fees(",
            "compute_position_fee_growth_delta(",
            "harvest_position_fees_and_rewards(",
            "settle_clmm_fee_growth_inside(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "fee_growth", "position", "pool"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "fee_growth_wrapped_ok",
            "position_nft_verified",
            "wrapping_sub",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["fee_owed", "amt", "cap", "fee_growth", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "position_owner", "owner", "authority"],
        forbidden_hazards: &[
            V90HazardKind::UncheckedRawBalanceArithmetic,
            V90HazardKind::UncheckedNarrowingCast,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "CLMM pool program pin",
        missing_invariant_label: "wrapping-safe Q64.64 fee-growth delta & position-NFT guard",
        missing_u128_label: "checked u128 fee-owed cap",
        missing_signer_label: "position owner signer",
    },
    V90SbfRuleSpec {
        rule: &V64_AMM_CLMM_TICK_ROUNDING_POOL_V90_RULES[4],
        sink_markers: &[
            "mint_initial_lp_shares(",
            "initialize_pool_liquidity_shares(",
            "compute_first_depositor_lp_mint(",
            "deposit_pool_mint_lp(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "lp", "shares", "pool"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "MINIMUM_LIQUIDITY",
            "dead_shares_locked",
            "shares_out > 0",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["shares", "amt", "cap", "liquidity", "u128"],
        signer_replay_guards: &["Signer<", "is_signer", "depositor", "payer", "authority"],
        forbidden_hazards: &[
            V90HazardKind::FloatMathInFinancialPath,
            V90HazardKind::ZeroSlippageFloorLiteral,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "AMM pool program pin",
        missing_invariant_label: "MINIMUM_LIQUIDITY dead-share lock & shares_out > 0 floor",
        missing_u128_label: "checked u128 LP share bound",
        missing_signer_label: "depositor signer",
    },
];

pub fn analyze_v64_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V64AmmClmmTickRoundingPoolReport {
    let ev = evaluate_v90_sbf_suite(parsed_files, graph, &SPECS);
    V64AmmClmmTickRoundingPoolReport {
        clmm_tick_crossing_sites: ev.site_counts[0],
        clmm_sqrt_price_rounding_sites: ev.site_counts[1],
        amm_k_invariant_swap_sites: ev.site_counts[2],
        clmm_fee_growth_collect_sites: ev.site_counts[3],
        amm_first_depositor_lp_sites: ev.site_counts[4],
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

pub fn analyze_v64_workspace(parsed_files: &[ParsedSource]) -> V64AmmClmmTickRoundingPoolReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v64_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v64_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v64/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v64/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v64/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        let rep_v = analyze_v64_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v64/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v64/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v64_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_7bit_verified_paths, 1);

        let sink_hz = ParsedSource::parse(
            "programs/v64/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v64_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert_eq!(rep_hz.ast_hazard_blocked_paths, 1);
        assert!(rep_hz.findings[0].message.contains(expected_hazard_label));

        let entry_post = ParsedSource::parse(
            "programs/v64/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v64_workspace(&[entry_post, guard, relay, sink_clean]);
        assert_eq!(rep_ord.findings.len(), 1, "CFG order bypass failed to block {}", expected_rule);
        assert_eq!(rep_ord.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v64_01_clmm_tick_array_crossing_quadruple() {
        assert_v64_quadruple(
            1,
            "    let _next = cross_clmm_tick_array(acct, tick_curr, spacing)?;\n    let _ = (amt, cap);",
            "    let _trunc = amt as i16;\n    let _next = cross_clmm_tick_array(acct, tick_curr, spacing)?;\n    let _ = (cap, _trunc);",
            "    require_keys_eq!(*pool_prog.key, crate::ID);\n    require!(tick_spacing_aligned && tick_bitmap_verified, ProgramError::InvalidArgument);\n    let liq_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let liq_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(liq_u128 <= liq_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V64-001",
            "ast_hazard:unchecked_narrowing_as_cast",
        );
    }

    #[test]
    fn test_v64_02_clmm_sqrt_price_rounding_quadruple() {
        assert_v64_quadruple(
            2,
            "    let _step = compute_clmm_sqrt_price_step(acct, sqrt_price_x64, amt, true)?;\n    let _ = cap;",
            "    let _approx = (amt as f64) / 1.0;\n    let _step = compute_clmm_sqrt_price_step(acct, sqrt_price_x64, amt, true)?;\n    let _ = (cap, _approx);",
            "    require_keys_eq!(*pool_prog.key, crate::ID);\n    require!(round_up_protocol_favor && sqrt_price_bounds_ok, ProgramError::InvalidArgument);\n    let delta_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let delta_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(delta_u128 <= delta_cap_u128 && user.is_signer, ProgramError::InvalidAccountData);",
            "SG-V64-002",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v64_03_amm_constant_product_k_invariant_quadruple() {
        assert_v64_quadruple(
            3,
            "    let _out = swap_exact_in_cpmm(acct, amt, cap)?;\n    let _ = _out;",
            "    let min_amount_out = 0;\n    let _out = swap_exact_in_cpmm(acct, amt, min_amount_out)?;\n    let _ = (cap, _out);",
            "    require_keys_eq!(*amm_prog.key, crate::ID);\n    require!(k_invariant_preserved && min_amount_out > 0, ProgramError::InvalidArgument);\n    let k_after = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let k_before = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(k_after >= k_before && user.is_signer, ProgramError::InvalidAccountData);",
            "SG-V64-003",
            "ast_hazard:zero_min_amount_out_literal",
        );
    }

    #[test]
    fn test_v64_04_clmm_fee_growth_q6464_collect_quadruple() {
        assert_v64_quadruple(
            4,
            "    let _fees = collect_clmm_position_fees(acct, fee_growth_inside, amt)?;\n    let _ = (cap, _fees);",
            "    let mut fee_owed = amt;\n    fee_owed -= cap;\n    let _fees = collect_clmm_position_fees(acct, fee_growth_inside, fee_owed)?;\n    let _ = _fees;",
            "    require_keys_eq!(*pool_prog.key, crate::ID);\n    require!(fee_growth_wrapped_ok && position_nft_verified, ProgramError::InvalidArgument);\n    let fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let fee_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(fee_u128 <= fee_cap_u128 && position_owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V64-004",
            "cfg_hazard:unchecked_raw_balance_arithmetic",
        );
    }

    #[test]
    fn test_v64_05_amm_first_depositor_lp_inflation_quadruple() {
        assert_v64_quadruple(
            5,
            "    let _lp = mint_initial_lp_shares(acct, amt, cap)?;\n    let _ = _lp;",
            "    let _ratio = (amt as f64) * 1.0;\n    let _lp = mint_initial_lp_shares(acct, amt, cap)?;\n    let _ = (_lp, _ratio);",
            "    require_keys_eq!(*pool_prog.key, crate::ID);\n    require!(dead_shares_locked && shares_out > 0, ProgramError::InvalidArgument);\n    let shares_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let shares_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(shares_u128 <= shares_cap_u128 && depositor.is_signer, ProgramError::InvalidAccountData);",
            "SG-V64-005",
            "ast_hazard:float_math_as_f64_f32",
        );
    }
}
