// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v7.0.0 -- Suite 56: Perp Orderbook, CLMM Tick-Array/Oracle-TWAP & Cross-DEX Routing Invariants (SG-V56-001..SG-V56-005).
//!
//! Powered by `v70_ast_hazard_provenance_engine::evaluate_v70_ast_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v70_ast_hazard_provenance_engine::{
    evaluate_v70_ast_suite, AstHazardKind, V70AstRuleSpec,
};

pub const V56_PERP_CLMM_TWAP_ROUTING_V70_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V56-001",
        name: "V70PerpAmmOracleDivergenceAndMarkTwapSkew",
        category: AnalyzerCategory::PerpClmmTwapRoutingV70,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file perp AMM/order fill (`calculate_oracle_twap` / `update_amm_mark_std` / `fill_perp_order`) lacks clearinghouse/market pin, oracle-validity & mark-vs-oracle divergence check, checked `u128`/`i128` price math, signer/status lock, or uses float `as f64` AST hazard",
        remediation: "Pin perp clearinghouse/market state, verify `is_oracle_valid` & mark-vs-oracle TWAP divergence band, compute mark/fill prices strictly in checked `i128`/`u128` (zero `as f64`), and require authority/order signer.",
    },
    RuleDescriptor {
        id: "SG-V56-002",
        name: "V70PerpSettlePnlAndUnsettledFundingDrain",
        category: AnalyzerCategory::PerpClmmTwapRoutingV70,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file perp PnL/funding settlement (`settle_pnl` / `settle_funding_payment` / `settle_expired_market`) lacks market/state pin, cumulative-funding sync & `pnl_pool` solvency check, checked `i128`/`u128` PnL math, authority/status lock, or contains float AST hazard",
        remediation: "Pin perp market/state owner, settle cumulative funding before PnL transfer and enforce `pnl_pool` solvency via checked `i128`/`u128` arithmetic (zero `as f64`), under authorized signer/market-status lock.",
    },
    RuleDescriptor {
        id: "SG-V56-003",
        name: "V70ClmmTickArrayStartIndexAndSequenceSpoof",
        category: AnalyzerCategory::PerpClmmTwapRoutingV70,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file CLMM `TickArraySequence` / `check_is_valid_start_tick` / `next_initialized_tick` traversal lacks pool/whirlpool owner pin, `start_tick_index` alignment & pool-key match, checked `u128`/`i32` tick math, signer/invariant lock, or contains float/unwrap AST hazard",
        remediation: "Pin CLMM pool/whirlpool owner, verify `check_is_valid_start_tick` and `tick_array.whirlpool == pool.key()` without silent `.unwrap_or_default()`, use checked integer math, and require authority signer.",
    },
    RuleDescriptor {
        id: "SG-V56-004",
        name: "V70ClmmRewardEmissionsVaultSolvencyAndVaultDrain",
        category: AnalyzerCategory::PerpClmmTwapRoutingV70,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Cross-file CLMM reward emission/collection (`collect_reward` / `update_emission_parameters` / `next_whirlpool_reward_infos`) lacks pool/reward-vault pin, `emissions_per_second_x64` runway solvency & monotonic timestamp check, checked `u128` Q64.64 math, authority signer, or contains float AST hazard",
        remediation: "Pin pool & reward-vault accounts, verify reward-vault runway >= `emissions_per_second_x64 * delta_t` and monotonic `timestamp`, use checked `u128` Q64.64 math (zero `as f64`), and require reward-authority/position signer.",
    },
    RuleDescriptor {
        id: "SG-V56-005",
        name: "V70CrossDexMultiHopSlippageAndIntermediateVaultLeak",
        category: AnalyzerCategory::PerpClmmTwapRoutingV70,
        default_severity: Severity::Critical,
        cwe: "CWE-840",
        short_description: "Cross-file multi-hop DEX router (`shared_accounts_route` / `exact_out_route` / `two_hop_swap_v2` / `route_swap`) lacks router/DEX program-ID pin, `amount_out >= min_amount_out` & intermediate-mint continuity check, checked `u128` output conservation, user signer, or contains `min_amount_out == 0` / float AST hazard",
        remediation: "Pin whitelisted DEX/router program IDs, enforce `min_amount_out > 0` and intermediate-mint continuity (forbid `min_amount_out == 0` literals and `as f64`), verify checked `u128` output bounds, and require user `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V56PerpClmmTwapRoutingReport {
    pub perp_oracle_twap_sites: usize,
    pub perp_settle_pnl_sites: usize,
    pub clmm_tick_sequence_sites: usize,
    pub clmm_reward_emission_sites: usize,
    pub cross_dex_route_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_5bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V70AstRuleSpec; 5] = [
    V70AstRuleSpec {
        rule: &V56_PERP_CLMM_TWAP_ROUTING_V70_RULES[0],
        sink_markers: &[
            "calculate_oracle_twap(",
            "update_amm_mark_std(",
            "fill_perp_order(",
            "validate_oracle_for_perp_market(",
        ],
        sink_context_markers: &["oracle", "perp", "amm", "twap", "mark", "market"],
        skip_path_substrings: &["token-2022/program/", "token-2022/interface/"],
        authority_pin_guards: &[
            "AccountLoader<",
            "Account<",
            "Program<",
            "market",
            "require_keys_eq!",
            "owner ==",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "OracleValidity",
            "is_oracle_valid",
            "oracle_guard_rails",
            "divergence",
            "twap",
            "validate!",
            "require!",
        ],
        checked_u128_guards: &["price", "twap", "mark", "std", "amount", "cap", "u128", "i128", "u64", "i64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "state", "market", "status"],
        forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "perp clearinghouse/market pin",
        missing_invariant_label: "oracle-validity & mark-vs-oracle TWAP divergence check",
        missing_u128_label: "checked u128/i128 TWAP price math",
        missing_signer_label: "authority signer & market-status lock",
    },
    V70AstRuleSpec {
        rule: &V56_PERP_CLMM_TWAP_ROUTING_V70_RULES[1],
        sink_markers: &[
            "settle_pnl(",
            "settle_funding_payment(",
            "settle_expired_market(",
            "update_spot_cumulative_interest(",
        ],
        sink_context_markers: &["pnl", "funding", "market", "user", "spot", "perp"],
        skip_path_substrings: &["token-2022/program/", "token-2022/interface/"],
        authority_pin_guards: &[
            "AccountLoader<",
            "Account<",
            "Program<",
            "market",
            "require_keys_eq!",
            "owner ==",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "pnl_pool",
            "cumulative_funding",
            "settle_funding",
            "status",
            "validate!",
            "require!",
            "check_",
        ],
        checked_u128_guards: &["pnl", "funding", "balance", "amount", "cap", "u128", "i128", "u64", "i64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "keeper", "user", "state"],
        forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "perp settlement market/state pin",
        missing_invariant_label: "cumulative-funding sync & pnl_pool solvency check",
        missing_u128_label: "checked i128/u128 PnL settlement math",
        missing_signer_label: "authority/keeper signer & status lock",
    },
    V70AstRuleSpec {
        rule: &V56_PERP_CLMM_TWAP_ROUTING_V70_RULES[2],
        sink_markers: &[
            "TickArraySequence::new(",
            "check_is_valid_start_tick(",
            "next_initialized_tick(",
            "get_start_tick_index(",
        ],
        sink_context_markers: &["tick_array", "tick_spacing", "whirlpool", "TickArray", "pool", "start_tick"],
        skip_path_substrings: &["token-2022/program/", "token-2022/interface/"],
        authority_pin_guards: &[
            "AccountLoader<",
            "Account<",
            "Program<",
            "whirlpool",
            "pool",
            "require_keys_eq!",
            "owner ==",
            "has_one",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "check_is_valid_start_tick",
            "tick_spacing",
            "TICK_ARRAY_SIZE",
            "start_tick_index",
            "MIN_TICK_INDEX",
            "MAX_TICK_INDEX",
            "require!",
        ],
        checked_u128_guards: &["tick", "liquidity", "spacing", "index", "amount", "cap", "u128", "i32", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "owner", "whirlpool", "position"],
        forbidden_ast_hazards: &[
            AstHazardKind::FloatMathInFinancialPath,
            AstHazardKind::SilentUnwrapOrFallback,
        ],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "CLMM whirlpool/pool owner pin",
        missing_invariant_label: "start_tick_index alignment & pool-key match",
        missing_u128_label: "checked integer tick-index & liquidity math",
        missing_signer_label: "trader/owner signer lock",
    },
    V70AstRuleSpec {
        rule: &V56_PERP_CLMM_TWAP_ROUTING_V70_RULES[3],
        sink_markers: &[
            "cpi::collect_reward(",
            "update_emission_parameters(",
            "next_whirlpool_reward_infos(",
            "set_reward_emissions(",
        ],
        sink_context_markers: &["reward", "emission", "emissions_per_second_x64", "whirlpool", "position", "vault"],
        skip_path_substrings: &["token-2022/program/", "token-2022/interface/"],
        authority_pin_guards: &[
            "Account<",
            "Program<",
            "InterfaceAccount<",
            "whirlpool",
            "reward_vault",
            "require_keys_eq!",
            "owner ==",
            "has_one",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "emissions_per_second_x64",
            "reward_vault",
            "timestamp",
            "runway",
            "reward_growth_global",
            "require!",
        ],
        checked_u128_guards: &["emission", "reward", "vault", "balance", "amount", "cap", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "reward_authority", "authority", "owner", "position"],
        forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "CLMM pool & reward-vault program pin",
        missing_invariant_label: "emissions runway solvency & monotonic timestamp check",
        missing_u128_label: "checked u128 Q64.64 reward accrual math",
        missing_signer_label: "reward-authority / position signer lock",
    },
    V70AstRuleSpec {
        rule: &V56_PERP_CLMM_TWAP_ROUTING_V70_RULES[4],
        sink_markers: &[
            "shared_accounts_route(",
            "exact_out_route(",
            "two_hop_swap_v2(",
            "route_swap(",
        ],
        sink_context_markers: &["route", "swap", "min_amount_out", "quoted_out_amount", "amm", "vault", "AccountInfo"],
        skip_path_substrings: &["token-2022/program/", "token-2022/interface/"],
        authority_pin_guards: &[
            "Program<",
            "Interface<",
            "require_keys_eq!",
            "router",
            "whitelisted_dex",
            "owner ==",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "min_amount_out > 0",
            "quoted_out_amount > 0",
            "intermediate_mint",
            "amount_out >=",
            "other_amount_threshold",
            "require!",
        ],
        checked_u128_guards: &["amount_out", "min_amount_out", "fee", "in_amount", "cap", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "user", "authority", "owner"],
        forbidden_ast_hazards: &[
            AstHazardKind::ZeroSlippageFloorLiteral,
            AstHazardKind::FloatMathInFinancialPath,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_ast_hazard: true,
        missing_authority_label: "whitelisted DEX/router program-ID pin",
        missing_invariant_label: "non-zero min_amount_out & intermediate-mint continuity check",
        missing_u128_label: "checked u128 multi-hop output conservation",
        missing_signer_label: "user signer lock",
    },
];

pub fn analyze_v56_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V56PerpClmmTwapRoutingReport {
    let ev = evaluate_v70_ast_suite(parsed_files, graph, &SPECS);
    V56PerpClmmTwapRoutingReport {
        perp_oracle_twap_sites: ev.site_counts[0],
        perp_settle_pnl_sites: ev.site_counts[1],
        clmm_tick_sequence_sites: ev.site_counts[2],
        clmm_reward_emission_sites: ev.site_counts[3],
        cross_dex_route_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_5bit_verified_paths: ev.provenance_5bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v56_perp_clmm_twap_routing_workspace(
    parsed_files: &[ParsedSource],
) -> V56PerpClmmTwapRoutingReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v56_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v56_triple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v56/src/instructions/entry.rs",
            &format!("pub fn entry_{}(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(market, amt, cap)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/v56/src/helpers/relay.rs",
            &format!("pub fn hop_{}(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(market, amt, cap)\n}}\n", idx, idx),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v56/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_clean_body),
        );
        let rep_v = analyze_v56_perp_clmm_twap_routing_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/v56/src/instructions/entry.rs",
            &format!("pub fn entry_{}(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(market, amt, cap)?;\n    relay::hop_{}(market, amt, cap)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/v56/src/guards/guards.rs",
            &format!("pub fn guard_{}(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v56_perp_clmm_twap_routing_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_5bit_verified_paths, 1);

        let sink_hz = ParsedSource::parse(
            "programs/v56/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_hazard_body),
        );
        let rep_hz = analyze_v56_perp_clmm_twap_routing_workspace(&[entry_s, guard, relay, sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "AST hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert!(rep_hz.findings[0].message.contains(expected_hazard_label));
    }

    #[test]
    fn test_v56_01_perp_oracle_twap_and_float_hazard() {
        assert_v56_triple(
            1,
            "    fill_perp_order(market, amt, cap)?;",
            "    let _skew = (amt as f64) * 1.02;\n    fill_perp_order(market, amt, cap)?;",
            "    require_keys_eq!(*market.owner, crate::ID);\n    require!(is_oracle_valid && divergence <= max_twap_bps, ProgramError::InvalidArgument);\n    let price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(price_u128 <= cap_u128 && authority.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V56-001",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v56_02_perp_settle_pnl_and_float_hazard() {
        assert_v56_triple(
            2,
            "    settle_pnl(market, amt, cap)?;",
            "    let _net = (amt as f64) - (cap as f64);\n    settle_pnl(market, amt, cap)?;",
            "    require_keys_eq!(*market.owner, crate::ID);\n    require!(cumulative_funding_synced && pnl_pool_solvent, ProgramError::InvalidArgument);\n    let pnl_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(pnl_u128 <= cap_u128 && keeper.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V56-002",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v56_03_clmm_tick_sequence_and_unwrap_hazard() {
        assert_v56_triple(
            3,
            "    let _seq = TickArraySequence::new(market, amt, cap)?;",
            "    let _idx = parse_start_tick(market).unwrap_or_default();\n    let _seq = TickArraySequence::new(market, amt, cap)?;",
            "    require_keys_eq!(*market.owner, crate::ID);\n    require!(check_is_valid_start_tick && tick_spacing > 0, ProgramError::InvalidArgument);\n    let tick_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(tick_u128 <= cap_u128 && owner.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V56-003",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }

    #[test]
    fn test_v56_04_clmm_reward_emission_and_float_hazard() {
        assert_v56_triple(
            4,
            "    update_emission_parameters(market, amt, cap)?;",
            "    let _runway = (amt as f64) / 86400.0;\n    update_emission_parameters(market, amt, cap)?;",
            "    require_keys_eq!(*market.owner, crate::ID);\n    require!(emissions_per_second_x64 <= reward_vault_runway && timestamp_monotonic, ProgramError::InvalidArgument);\n    let emission_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(emission_u128 <= cap_u128 && reward_authority.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V56-004",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v56_05_cross_dex_route_and_zero_slippage_hazard() {
        assert_v56_triple(
            5,
            "    shared_accounts_route(market, amt, cap)?;",
            "    let min_amount_out = 0;\n    shared_accounts_route(market, amt, min_amount_out)?;\n    let _ = cap;",
            "    require_keys_eq!(*router.key, crate::ID);\n    require!(min_amount_out > 0 && intermediate_mint_ok, ProgramError::InvalidArgument);\n    let amount_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(amount_out_u128 >= cap_u128 && user.is_signer, ProgramError::MissingRequiredSignature);",
            "SG-V56-005",
            "ast_hazard:zero_min_amount_out_literal",
        );
    }
}
