// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v6.0.0 -- Suite 50: CLMM Tick-Liquidity & AMM Invariant Exploits (SG-V50-001..SG-V50-005).
//!
//! Powered by `v60_symbolic_invariant_engine::evaluate_v60_symbolic_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v60_symbolic_invariant_engine::{evaluate_v60_symbolic_suite, V60SymbolicRuleSpec};

pub const V50_CLMM_TICK_AMM_INVARIANTS_V60_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V50-001",
        name: "V60ClmmSqrtPriceTickCrossingSkipOverflow",
        category: AnalyzerCategory::ClmmTickAmmInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-190",
        short_description: "Cross-file CLMM sqrt_price_x64 tick-crossing step lacks transitive CLMM pool pin, tick-spacing & sqrt-price bounds check, checked u128 math, or trader signer",
        remediation: "Enforce transitive CLMM pool account/program pin, `MIN_SQRT_PRICE`..`MAX_SQRT_PRICE` & `tick_spacing`/`TickArray` validation, checked `u128`/`U256` swap math, and `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V50-002",
        name: "V60ClmmQ64FeeGrowthInsideUnderflowDrain",
        category: AnalyzerCategory::ClmmTickAmmInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-191",
        short_description: "Cross-file CLMM Q64.64 `fee_growth_inside` harvest lacks transitive position-mint pin, tick-order & wrapping-checkpoint invariant, checked fee math, or position signer",
        remediation: "Verify position/pool ownership, enforce `tick_lower < tick_upper` with `wrapping_sub`/`checked_sub` fee-growth checkpoint delta, apply checked `u128` caps, and require position-owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V50-003",
        name: "V60ClmmZeroLiquidityDeltaFeeHarvestGrief",
        category: AnalyzerCategory::ClmmTickAmmInvariantsV60,
        default_severity: Severity::High,
        cwe: "CWE-840",
        short_description: "Cross-file CLMM liquidity-delta modification lacks transitive pool-authority pin, non-zero liquidity-delta & active-position guard, checked reward math, or owner signer",
        remediation: "Pin CLMM pool/position accounts, reject `liquidity_delta == 0`, bound reward updates with checked `u128` arithmetic, and require position-owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V50-004",
        name: "V60AmmMultiHopConstantProductRoundingTheft",
        category: AnalyzerCategory::ClmmTickAmmInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file multi-hop AMM swap settlement lacks transitive pool-router pin, `min_amount_out` / rounding-direction invariant, checked u128 swap math, or user signer",
        remediation: "Pin router/pool accounts, enforce `min_amount_out` / `other_amount_threshold` and protocol-favorable `div_ceil`/floor rounding with checked `u128` math, and require user `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V50-005",
        name: "V60VaultFirstDepositorDeadSharesInflation",
        category: AnalyzerCategory::ClmmTickAmmInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file LP/vault share minting lacks transitive vault-mint pin, dead-shares / virtual-offset / initial-supply invariant, checked u128 share math, or depositor signer",
        remediation: "Pin vault/mint authority, enforce `MINIMUM_LIQUIDITY` dead-shares burn or virtual share offset with checked `u128` share math, and require depositor `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V50ClmmAmmReport {
    pub clmm_tick_cross_sites: usize,
    pub clmm_fee_growth_sites: usize,
    pub clmm_zero_liq_poke_sites: usize,
    pub amm_multihop_k_sites: usize,
    pub vault_dead_shares_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V60SymbolicRuleSpec; 5] = [
    V60SymbolicRuleSpec {
        rule: &V50_CLMM_TICK_AMM_INVARIANTS_V60_RULES[0],
        sink_markers: &[
            "compute_swap_step",
            "get_next_sqrt_price",
            "next_sqrt_price",
            "cross_tick",
            "sqrt_price_x64",
        ],
        sink_context_markers: &["tick_current_index", "tick_spacing", "tick_array", "TickArray", "sqrt_price_limit", "sqrt_price", "whirlpool"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "Account<",
            "AccountLoader<",
            "Program<",
            "Interface<",
            "has_one",
            "require_keys_eq!",
            "owner ==",
            "whirlpool",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "MIN_SQRT_PRICE",
            "MAX_SQRT_PRICE",
            "MIN_TICK_INDEX",
            "MAX_TICK_INDEX",
            "tick_spacing",
            "is_initialized",
            "check_ticks",
            "sqrt_price_limit",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["sqrt_price", "liquidity", "amount", "delta", "tick", "u128", "U256"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "token_authority", "authority", "owner", "paused"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "CLMM pool program-ID pin",
        missing_invariant_label: "tick-spacing & sqrt-price/TickArray invariant",
        missing_u128_label: "checked u128 sqrt_price_x64 bound",
        missing_signer_label: "trader signer & pause lock",
    },
    V60SymbolicRuleSpec {
        rule: &V50_CLMM_TICK_AMM_INVARIANTS_V60_RULES[1],
        sink_markers: &[
            "fee_growth_inside",
            "next_fee_growth_inside",
            "calculate_fees_owed",
        ],
        sink_context_markers: &["fee_growth_global", "tick_lower", "tick_upper", "position", "liquidity", "wrapping_sub", "Q64"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "Account<",
            "Program<",
            "Interface<",
            "has_one",
            "require_keys_eq!",
            "position_mint",
            "whirlpool",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "wrapping_sub",
            "checked_sub",
            "tick_lower_index",
            "tick_upper_index",
            "fee_growth_checkpoint",
            "tick_lower < tick_upper",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["fee_growth", "fee_owed", "liquidity", "delta", "u128", "U256"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "position_authority", "authority", "owner", "PositionUpdate", "UpdateFeesAndRewards"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "position-mint program pin",
        missing_invariant_label: "tick-order & wrapping fee-checkpoint invariant",
        missing_u128_label: "checked u128 fee-owed reserve cap",
        missing_signer_label: "position-owner signer & lock",
    },
    V60SymbolicRuleSpec {
        rule: &V50_CLMM_TICK_AMM_INVARIANTS_V60_RULES[2],
        sink_markers: &[
            "modify_position_liquidity",
            "next_position_modify_liquidity",
            "update_position_rewards",
            "poke_position_liquidity",
        ],
        sink_context_markers: &["liquidity_delta", "liquidity_amount", "position", "reward_infos", "tick_lower", "tick_upper"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "Account<",
            "Program<",
            "Interface<",
            "has_one",
            "require_keys_eq!",
            "whirlpool",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "liquidity_delta == 0",
            "liquidity_delta != 0",
            "liquidity_amount == 0",
            "LiquidityZero",
            "ZeroLiquidity",
            "is_position_empty",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["liquidity", "reward", "fee", "amount", "delta", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "position_authority", "authority", "owner", "PositionUpdate", "UpdateFeesAndRewards"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "CLMM pool-authority pin",
        missing_invariant_label: "non-zero liquidity delta & active-position check",
        missing_u128_label: "checked u128 reward-accumulator cap",
        missing_signer_label: "owner signer & throttle lock",
    },
    V60SymbolicRuleSpec {
        rule: &V50_CLMM_TICK_AMM_INVARIANTS_V60_RULES[3],
        sink_markers: &[
            "swap_exact_in",
            "swap_exact_out",
            "constant_product_swap",
            "two_hop_swap",
            "multi_hop_swap",
        ],
        sink_context_markers: &["amount_out", "min_amount_out", "other_amount_threshold", "reserve_in", "reserve_out", "amount_in", "slippage"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "Account<",
            "Program<",
            "Interface<",
            "has_one",
            "require_keys_eq!",
            "whirlpool",
            "router",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "min_amount_out",
            "other_amount_threshold",
            "amount_threshold",
            "slippage",
            "k_after",
            "div_ceil",
            "round_up",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["amount_out", "amount_in", "reserve", "threshold", "u128", "U256"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "token_authority", "authority", "owner", "user"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "AMM router-pool whitelist pin",
        missing_invariant_label: "k_after>=k_before & min_amount_out/rounding check",
        missing_u128_label: "checked u128 min_amount_out bound",
        missing_signer_label: "user signer & halt lock",
    },
    V60SymbolicRuleSpec {
        rule: &V50_CLMM_TICK_AMM_INVARIANTS_V60_RULES[4],
        sink_markers: &[
            "shares_to_mint",
            "calc_msol_from_lamports",
            "collateral_to_liquidity",
            "liquidity_to_collateral",
            "mint_vault_shares",
        ],
        sink_context_markers: &["total_shares", "total_assets", "total_liquidity", "msol_supply", "collateral_supply", "mint_to", "shares"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "Account<",
            "Program<",
            "Interface<",
            "has_one",
            "require_keys_eq!",
            "mint",
            "state",
            "reserve",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "MINIMUM_LIQUIDITY",
            "DEAD_SHARES",
            "VIRTUAL_",
            "min_shares",
            "total_shares == 0",
            "supply == 0",
            "msol_supply == 0",
            "proportional",
            "initial_exchange_rate",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["shares", "supply", "assets", "liquidity", "lamports", "collateral", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "authority", "owner", "depositor", "user", "paused"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "vault-mint authority pin",
        missing_invariant_label: "dead-shares burn & virtual-offset guard",
        missing_u128_label: "checked u128 min_shares_out bound",
        missing_signer_label: "depositor signer & pause lock",
    },
];

pub fn analyze_v50_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V50ClmmAmmReport {
    let ev = evaluate_v60_symbolic_suite(parsed_files, graph, &SPECS);
    V50ClmmAmmReport {
        clmm_tick_cross_sites: ev.site_counts[0],
        clmm_fee_growth_sites: ev.site_counts[1],
        clmm_zero_liq_poke_sites: ev.site_counts[2],
        amm_multihop_k_sites: ev.site_counts[3],
        vault_dead_shares_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_verified_paths: ev.provenance_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v50_clmm_amm_workspace(parsed_files: &[ParsedSource]) -> V50ClmmAmmReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v50_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_pair(idx: usize, sink_body: &str, guard_body: &str, expected_rule: &str) {
        let entry_v = ParsedSource::parse(
            "programs/clmm/src/instructions/entry.rs",
            &format!("pub fn entry_{}(pool: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n    relay::hop_{}(pool, amt, lim)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/clmm/src/helpers/relay.rs",
            &format!("pub fn hop_{}(pool: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n    sinks::sink_{}(pool, amt, lim)\n}}\n", idx, idx),
        );
        let sink = ParsedSource::parse(
            "programs/clmm/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(pool: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_body),
        );
        let rep_v = analyze_v50_clmm_amm_workspace(&[entry_v, relay.clone(), sink.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch: {:?}", rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/clmm/src/instructions/entry.rs",
            &format!("pub fn entry_{}(pool: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n    guards::guard_{}(pool, amt, lim)?;\n    relay::hop_{}(pool, amt, lim)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/clmm/src/guards/guards.rs",
            &format!("pub fn guard_{}(pool: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v50_clmm_amm_workspace(&[entry_s, guard, relay, sink]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP: {:?}", rep_s.findings);
        assert_eq!(rep_s.provenance_verified_paths, 1);
    }

    #[test]
    fn test_v50_01_clmm_tick_crossing() {
        run_pair(
            0,
            "    let _ta = tick_array;\n    let _next = compute_swap_step(pool, amt, lim)?;",
            "    require_keys_eq!(*pool.owner, crate::ID);\n    require!(tick_spacing > 0 && sqrt_price >= MIN_SQRT_PRICE && sqrt_price <= MAX_SQRT_PRICE, ProgramError::InvalidArgument);\n    let next_sqrt = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(next_sqrt <= u128::from(lim) && trader.is_signer, ProgramError::InvalidAccountData);",
            "SG-V50-001",
        );
    }

    #[test]
    fn test_v50_02_clmm_fee_growth_underflow() {
        run_pair(
            1,
            "    let _fg = fee_growth_global;\n    let _owed = fee_growth_inside(pool, amt, lim)?;",
            "    require_keys_eq!(*pos.owner, crate::ID);\n    require!(tick_lower < tick_upper, ProgramError::InvalidArgument);\n    let fee_owed = u128::from(amt).wrapping_sub(u128::from(lim));\n    require!(fee_owed <= vault_reserve && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V50-002",
        );
    }

    #[test]
    fn test_v50_03_clmm_zero_liq_poke() {
        run_pair(
            2,
            "    let _ld = liquidity_delta;\n    modify_position_liquidity(pool, amt, lim)?;",
            "    require_keys_eq!(*pool.owner, crate::ID);\n    require!(liquidity_delta != 0, ProgramError::InvalidArgument);\n    let reward_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(reward_u128 <= u128::from(lim) && owner.is_signer, ProgramError::InvalidAccountData);",
            "SG-V50-003",
        );
    }

    #[test]
    fn test_v50_04_amm_multihop_k_rounding() {
        run_pair(
            3,
            "    let _r = reserve_in;\n    swap_exact_in(pool, amt, lim)?;",
            "    require_keys_eq!(*router.key, crate::ID);\n    require!(k_after >= k_before && amount_out >= min_amount_out, ProgramError::InvalidArgument);\n    let out_u128 = u128::from(amt).checked_div(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(out_u128 >= u128::from(lim) && user.is_signer, ProgramError::InvalidAccountData);",
            "SG-V50-004",
        );
    }

    #[test]
    fn test_v50_05_vault_dead_shares_inflation() {
        run_pair(
            4,
            "    let _ts = total_shares;\n    mint_vault_shares(pool, amt, lim)?;",
            "    require_keys_eq!(*mint.owner, crate::ID);\n    require!(dead_shares >= MINIMUM_LIQUIDITY, ProgramError::InvalidArgument);\n    let shares_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(shares_u128 >= u128::from(lim) && depositor.is_signer, ProgramError::InvalidAccountData);",
            "SG-V50-005",
        );
    }
}
