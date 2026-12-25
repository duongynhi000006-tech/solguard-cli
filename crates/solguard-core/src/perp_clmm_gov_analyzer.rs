// SPDX-License-Identifier: Apache-2.0
//! Analyzer 9: Perpetual Funding Skew, Zero-Slippage Swap/Rebalance, CLMM Tick/SqrtPrice
//! Bounds & Governance Timelock Bypass Verifier (`SG-PRG-001..004`).
//!
//! Detects:
//! - `SG-PRG-001`: Unbounded perpetual funding rate accrual without per-interval clamp/cap.
//! - `SG-PRG-002`: Zero-slippage (`min_amount_out = 0`) or unguarded AMM/CLMM swap CPI.
//! - `SG-PRG-003`: Unchecked CLMM `sqrt_price_x64` / `tick_lower`..`tick_upper` bounds & spacing.
//! - `SG-PRG-004`: Direct privileged governance/authority/fee mutation bypassing timelock or 2-step handoff.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, contains_ident, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_PRG_PERP_FUNDING_UNBOUNDED: RuleDescriptor = RuleDescriptor {
    id: "SG-PRG-001",
    name: "PerpFundingRateUnboundedSkew",
    category: AnalyzerCategory::PerpClmmGovernance,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Perpetual funding rate accrual computes mark/index skew without a per-interval clamp (`MAX_FUNDING_RATE` / `.clamp(`), allowing single-slot mark manipulation to drain vault margin.",
    remediation: "Clamp funding rate per interval with `funding_rate.clamp(-MAX_FUNDING_RATE_BPS, MAX_FUNDING_RATE_BPS)` and enforce elapsed-slot bounds against TWAP mark/index prices.",
};

pub const RULE_PRG_SWAP_ZERO_SLIPPAGE: RuleDescriptor = RuleDescriptor {
    id: "SG-PRG-002",
    name: "SwapZeroSlippageGuard",
    category: AnalyzerCategory::PerpClmmGovernance,
    default_severity: Severity::High,
    cwe: "CWE-840",
    short_description: "Swap or vault rebalance passes hardcoded zero `min_amount_out` (or omits slippage/price-limit verification), exposing executions to 100% Jito sandwich extraction.",
    remediation: "Compute a strict oracle-anchored `min_amount_out > 0` (`require!(min_amount_out > 0)`) and pass a non-zero slippage bound plus post-swap balance assertion.",
};

pub const RULE_PRG_CLMM_TICK_SQRT_UNCHECKED: RuleDescriptor = RuleDescriptor {
    id: "SG-PRG-003",
    name: "ClmmTickSqrtPriceUnchecked",
    category: AnalyzerCategory::PerpClmmGovernance,
    default_severity: Severity::High,
    cwe: "CWE-20",
    short_description: "CLMM position or swap handler consumes `sqrt_price_x64` or tick bounds without verifying `MIN_TICK..=MAX_TICK`, `tick_lower < tick_upper`, `tick_spacing`, or `MIN_SQRT_PRICE..=MAX_SQRT_PRICE`.",
    remediation: "Validate `tick_lower < tick_upper`, `tick_lower >= MIN_TICK`, `tick_upper <= MAX_TICK`, divisibility by `tick_spacing`, and `sqrt_price_x64` inside `[MIN_SQRT_PRICE, MAX_SQRT_PRICE]`.",
};

pub const RULE_PRG_GOV_TIMELOCK_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-PRG-004",
    name: "GovernanceTimelockBypass",
    category: AnalyzerCategory::PerpClmmGovernance,
    default_severity: Severity::Critical,
    cwe: "CWE-862",
    short_description: "Privileged authority, treasury, or protocol fee mutation takes effect immediately without a timelock delay (`execute_after`/`eta`), multisig quorum, or two-step `pending_authority` handoff.",
    remediation: "Gate fee, treasury, and authority changes behind an on-chain timelock (`clock.unix_timestamp >= proposal.execute_after`) or two-step `propose_authority` -> `accept_authority` with multisig threshold.",
};

pub const PERP_CLMM_GOV_RULES: &[RuleDescriptor] = &[
    RULE_PRG_PERP_FUNDING_UNBOUNDED,
    RULE_PRG_SWAP_ZERO_SLIPPAGE,
    RULE_PRG_CLMM_TICK_SQRT_UNCHECKED,
    RULE_PRG_GOV_TIMELOCK_BYPASS,
];

fn is_funding_fn(fn_lower: &str) -> bool {
    fn_lower.contains("funding")
}

fn has_funding_calc(body: &str) -> bool {
    let markers = [
        "funding_rate",
        "funding_delta",
        "cum_funding",
        "cumulative_funding",
        "funding_payment",
    ];
    let skew_markers = [
        "mark_price",
        "index_price",
        "mark_twap",
        "index_twap",
        "oi_skew",
        "long_oi",
        "premium",
    ];
    markers.iter().any(|m| body.contains(m)) && skew_markers.iter().any(|s| body.contains(s))
}

fn has_funding_clamp_guard(body: &str) -> bool {
    let guards = [
        "MAX_FUNDING",
        "FUNDING_CAP",
        "FUNDING_CLAMP",
        "max_funding_rate",
        "max_funding_bps",
        "funding_cap",
        ".clamp(",
        "clamp_funding",
    ];
    guards.iter().any(|g| body.contains(g))
}

fn is_swap_or_rebalance_fn(fn_lower: &str) -> bool {
    (fn_lower.contains("swap")
        || fn_lower.contains("rebalance")
        || fn_lower.contains("execute_trade"))
        && !fn_lower.contains("preview_")
}

fn has_hardcoded_zero_slippage(body: &str) -> bool {
    let patterns = [
        "min_amount_out: 0",
        "min_amount_out = 0",
        "min_out: 0",
        "min_out = 0",
        "minimum_amount_out: 0",
        "minimum_amount_out = 0",
        "amount_out_minimum: 0",
        "amount_out_minimum = 0",
        "other_amount_threshold: 0",
        "other_amount_threshold = 0",
    ];
    patterns.iter().any(|p| body.contains(p))
}

fn has_swap_cpi_call(body: &str) -> bool {
    let calls = [
        "swap_v2(",
        "whirlpool::cpi::swap",
        "raydium::cpi::swap",
        "clmm::cpi::swap",
        "amm_swap(",
        "clmm_swap(",
        "execute_swap(",
        "cpi::swap(",
    ];
    calls.iter().any(|c| body.contains(c))
}

fn has_valid_slippage_guard(body: &str) -> bool {
    if has_hardcoded_zero_slippage(body) {
        return false;
    }
    let guards = [
        "min_amount_out",
        "min_out",
        "minimum_amount_out",
        "amount_out_minimum",
        "other_amount_threshold",
        "max_slippage_bps",
        "slippage_bps",
    ];
    let has_param = guards.iter().any(|g| contains_ident(body, g));
    let has_nonzero_check = body.contains("> 0")
        || body.contains(">= min_amount_out")
        || body.contains(">= min_out")
        || body.contains(">= minimum_amount_out")
        || body.contains("require_gte!")
        || body.contains("require_gt!")
        || body.contains("SlippageExceeded")
        || body.contains("slippage_bps");
    has_param && has_nonzero_check
}

fn is_clmm_tick_fn(fn_lower: &str) -> bool {
    fn_lower.contains("clmm")
        || fn_lower.contains("tick")
        || fn_lower.contains("concentrated")
        || fn_lower.contains("open_position")
        || fn_lower.contains("liquidity_range")
}

fn uses_clmm_tick_or_sqrt(body: &str) -> bool {
    let markers = [
        "sqrt_price_x64",
        "sqrt_price_limit_x64",
        "tick_lower",
        "tick_upper",
        "tick_current",
    ];
    markers.iter().any(|m| body.contains(m))
}

fn has_clmm_bounds_guard(body: &str) -> bool {
    let tick_guards = [
        "MIN_TICK",
        "MAX_TICK",
        "tick_spacing",
        "check_tick",
        "validate_tick",
        "tick_lower < tick_upper",
        "tick_lower >= tick_upper",
    ];
    let sqrt_guards = [
        "MIN_SQRT_PRICE",
        "MAX_SQRT_PRICE",
        "check_sqrt_price",
        "validate_sqrt_price",
    ];
    let needs_tick = body.contains("tick_lower") || body.contains("tick_upper");
    let needs_sqrt = body.contains("sqrt_price_x64") || body.contains("sqrt_price_limit_x64");
    let tick_ok = !needs_tick || tick_guards.iter().any(|g| body.contains(g));
    let sqrt_ok = !needs_sqrt || sqrt_guards.iter().any(|g| body.contains(g));
    tick_ok && sqrt_ok && (tick_guards.iter().any(|g| body.contains(g)) || sqrt_guards.iter().any(|g| body.contains(g)))
}

fn is_privileged_governance_fn(fn_lower: &str) -> bool {
    let names = [
        "set_protocol_fee",
        "update_protocol_fee",
        "transfer_authority",
        "set_authority",
        "set_admin",
        "update_authority",
        "update_governance",
        "upgrade_treasury",
        "set_treasury",
        "emergency_withdraw_treasury",
    ];
    names.iter().any(|n| fn_lower.contains(n))
}

fn mutates_privileged_state(body: &str) -> bool {
    let muts = [
        ".fee_bps =",
        ".protocol_fee_bps =",
        ".authority =",
        ".admin =",
        ".treasury =",
        ".governance =",
        "withdraw_treasury",
    ];
    muts.iter().any(|m| body.contains(m))
}

fn has_timelock_or_two_step_guard(body: &str) -> bool {
    let guards = [
        "timelock",
        "TIMELOCK",
        "execute_after",
        "proposal_eta",
        "delay_slots",
        "pending_authority",
        "pending_admin",
        "accept_authority",
        "multisig_threshold",
        "quorum",
        "two_step",
    ];
    guards.iter().any(|g| body.contains(g))
}

fn analyze_function(parsed: &ParsedSource, func: &ParsedFunction, out: &mut Vec<Finding>) {
    let fn_lower = func.name.to_ascii_lowercase();
    let body = &func.body_clean;
    let line = func.line;
    let snippet = parsed
        .raw_lines
        .get(line.saturating_sub(1))
        .cloned()
        .unwrap_or_default();

    // Rule SG-PRG-001: Unbounded perpetual funding rate skew
    if is_funding_fn(&fn_lower) && has_funding_calc(body) && !has_funding_clamp_guard(body) {
        out.push(build_finding(
            &RULE_PRG_PERP_FUNDING_UNBOUNDED,
            &parsed.file_uri,
            line,
            1,
            &func.name,
            format!(
                "Function `{}` accrues perpetual funding from mark/index skew without a per-interval clamp (`MAX_FUNDING_RATE` / `.clamp(`).",
                func.name
            ),
            snippet.clone(),
        ));
    }

    // Rule SG-PRG-002: Hardcoded zero-slippage or unguarded swap/rebalance CPI
    if is_swap_or_rebalance_fn(&fn_lower)
        && (has_hardcoded_zero_slippage(body)
            || (has_swap_cpi_call(body) && !has_valid_slippage_guard(body)))
    {
        out.push(build_finding(
            &RULE_PRG_SWAP_ZERO_SLIPPAGE,
            &parsed.file_uri,
            line,
            1,
            &func.name,
            format!(
                "Function `{}` executes a swap/rebalance with zero or missing slippage protection (`min_amount_out`), exposing funds to sandwich MEV.",
                func.name
            ),
            snippet.clone(),
        ));
    }

    // Rule SG-PRG-003: Unchecked CLMM tick or sqrt_price_x64 bounds
    if is_clmm_tick_fn(&fn_lower) && uses_clmm_tick_or_sqrt(body) && !has_clmm_bounds_guard(body) {
        out.push(build_finding(
            &RULE_PRG_CLMM_TICK_SQRT_UNCHECKED,
            &parsed.file_uri,
            line,
            1,
            &func.name,
            format!(
                "Function `{}` uses CLMM `sqrt_price_x64`/tick indices without validating `MIN_TICK..=MAX_TICK`, `tick_spacing`, or `MIN_SQRT_PRICE..=MAX_SQRT_PRICE`.",
                func.name
            ),
            snippet.clone(),
        ));
    }

    // Rule SG-PRG-004: Direct governance/authority/fee mutation without timelock or 2-step handoff
    if is_privileged_governance_fn(&fn_lower)
        && mutates_privileged_state(body)
        && !has_timelock_or_two_step_guard(body)
    {
        out.push(build_finding(
            &RULE_PRG_GOV_TIMELOCK_BYPASS,
            &parsed.file_uri,
            line,
            1,
            &func.name,
            format!(
                "Privileged governance function `{}` mutates authority/fee/treasury state immediately without timelock (`execute_after`) or two-step `pending_authority` handoff.",
                func.name
            ),
            snippet,
        ));
    }
}

pub fn analyze_perp_clmm_and_governance(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    for func in &parsed.functions {
        analyze_function(parsed, func, &mut findings);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prg_01_detects_unbounded_perp_funding_skew() {
        let src = "\
pub fn settle_funding(market: &mut PerpMarket, mark_price: i128, index_price: i128, dt: i128) -> Result<()> {
    let funding_rate = (mark_price - index_price) * dt / index_price;
    market.cum_funding += funding_rate;
    Ok(())
}
";
        let p = ParsedSource::parse("perp_bad.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-001");
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn test_prg_02_clean_clamped_perp_funding_zero_fp() {
        let src = "\
pub fn settle_funding(market: &mut PerpMarket, mark_price: i128, index_price: i128, dt: i128) -> Result<()> {
    let raw = (mark_price - index_price) * dt / index_price;
    let funding_rate = raw.clamp(-MAX_FUNDING_RATE_BPS, MAX_FUNDING_RATE_BPS);
    market.cum_funding += funding_rate;
    Ok(())
}
";
        let p = ParsedSource::parse("perp_good.rs", src);
        assert!(analyze_perp_clmm_and_governance(&p).is_empty());
    }

    #[test]
    fn test_prg_03_detects_funding_delta_with_oi_skew_unclamped() {
        let src = "\
pub fn accrue_funding_delta(market: &mut PerpMarket, oi_skew: i128) -> i128 {
    let funding_delta = oi_skew * 100 / market.open_interest;
    market.cumulative_funding += funding_delta;
    funding_delta
}
";
        let p = ParsedSource::parse("perp_oi.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-001");
    }

    #[test]
    fn test_prg_04_clean_funding_with_funding_cap_zero_fp() {
        let src = "\
pub fn update_funding_rate(market: &mut PerpMarket, mark_twap: i128, index_twap: i128) -> i128 {
    let raw = (mark_twap - index_twap) * 10_000 / index_twap;
    let funding_rate = raw.min(FUNDING_CAP).max(-FUNDING_CAP);
    market.funding_rate = funding_rate;
    funding_rate
}
";
        let p = ParsedSource::parse("perp_cap.rs", src);
        assert!(analyze_perp_clmm_and_governance(&p).is_empty());
    }

    #[test]
    fn test_prg_05_detects_hardcoded_zero_min_amount_out_swap() {
        let src = "\
pub fn rebalance_vault_swap(ctx: Context<RebalanceCtx>, amount_in: u64) -> Result<()> {
    let params = SwapParams { amount_in, min_amount_out: 0 };
    whirlpool::cpi::swap(ctx.accounts.cpi_ctx(), params)?;
    Ok(())
}
";
        let p = ParsedSource::parse("swap_zero.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-002");
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn test_prg_06_detects_swap_cpi_missing_slippage_guard() {
        let src = "\
pub fn execute_trade_route(ctx: Context<TradeCtx>, amount_in: u64) -> Result<()> {
    raydium::cpi::swap(ctx.accounts.cpi_ctx(), amount_in)?;
    Ok(())
}
";
        let p = ParsedSource::parse("swap_noslip.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-002");
    }

    #[test]
    fn test_prg_07_clean_swap_with_nonzero_min_amount_out_zero_fp() {
        let src = "\
pub fn rebalance_vault_swap(ctx: Context<RebalanceCtx>, amount_in: u64, min_amount_out: u64) -> Result<()> {
    require!(min_amount_out > 0, ErrorCode::ZeroSlippage);
    let out = whirlpool::cpi::swap(ctx.accounts.cpi_ctx(), amount_in, min_amount_out)?;
    require_gte!(out, min_amount_out, ErrorCode::SlippageExceeded);
    Ok(())
}
";
        let p = ParsedSource::parse("swap_safe.rs", src);
        assert!(analyze_perp_clmm_and_governance(&p).is_empty());
    }

    #[test]
    fn test_prg_08_detects_amount_out_minimum_zero_assignment() {
        let src = "\
pub fn swap_exact_in(amount_in: u64) -> u64 {
    let amount_out_minimum = 0;
    amm_swap(amount_in, amount_out_minimum)
}
";
        let p = ParsedSource::parse("swap_assign.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-002");
    }

    #[test]
    fn test_prg_09_detects_unchecked_clmm_tick_bounds() {
        let src = "\
pub fn open_position_clmm(pool: &mut ClmmPool, tick_lower: i32, tick_upper: i32, liq: u128) -> Result<()> {
    pool.active_tick_lower = tick_lower;
    pool.active_tick_upper = tick_upper;
    pool.liquidity += liq;
    Ok(())
}
";
        let p = ParsedSource::parse("clmm_bad.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-003");
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn test_prg_10_detects_unchecked_clmm_sqrt_price_x64() {
        let src = "\
pub fn clmm_init_pool(pool: &mut ClmmPool, sqrt_price_x64: u128) -> Result<()> {
    pool.sqrt_price_x64 = sqrt_price_x64;
    Ok(())
}
";
        let p = ParsedSource::parse("clmm_sqrt.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-003");
    }

    #[test]
    fn test_prg_11_clean_clmm_tick_and_sqrt_price_validated_zero_fp() {
        let src = "\
pub fn open_position_clmm(pool: &mut ClmmPool, tick_lower: i32, tick_upper: i32, sqrt_price_x64: u128) -> Result<()> {
    require!(tick_lower < tick_upper && tick_lower >= MIN_TICK && tick_upper <= MAX_TICK, Err::BadTick);
    require!(tick_lower % pool.tick_spacing == 0 && tick_upper % pool.tick_spacing == 0, Err::BadSpacing);
    require!(sqrt_price_x64 >= MIN_SQRT_PRICE && sqrt_price_x64 <= MAX_SQRT_PRICE, Err::BadSqrt);
    pool.sqrt_price_x64 = sqrt_price_x64;
    Ok(())
}
";
        let p = ParsedSource::parse("clmm_good.rs", src);
        assert!(analyze_perp_clmm_and_governance(&p).is_empty());
    }

    #[test]
    fn test_prg_12_detects_partial_clmm_check_missing_sqrt_price_guard() {
        let src = "\
pub fn clmm_update_range(pool: &mut ClmmPool, tick_lower: i32, tick_upper: i32, sqrt_price_x64: u128) -> Result<()> {
    require!(tick_lower < tick_upper && tick_lower >= MIN_TICK && tick_upper <= MAX_TICK, Err::BadTick);
    pool.sqrt_price_x64 = sqrt_price_x64;
    Ok(())
}
";
        let p = ParsedSource::parse("clmm_partial.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-003");
    }

    #[test]
    fn test_prg_13_detects_instant_protocol_fee_mutation_no_timelock() {
        let src = "\
pub fn set_protocol_fee(ctx: Context<AdminCfg>, new_fee_bps: u16) -> Result<()> {
    ctx.accounts.config.protocol_fee_bps = new_fee_bps;
    Ok(())
}
";
        let p = ParsedSource::parse("gov_fee_bad.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-004");
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn test_prg_14_detects_instant_authority_transfer_no_two_step() {
        let src = "\
pub fn transfer_authority(ctx: Context<AdminCfg>, new_auth: Pubkey) -> Result<()> {
    ctx.accounts.config.authority = new_auth;
    Ok(())
}
";
        let p = ParsedSource::parse("gov_auth_bad.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-PRG-004");
    }

    #[test]
    fn test_prg_15_clean_timelocked_protocol_fee_zero_fp() {
        let src = "\
pub fn set_protocol_fee(ctx: Context<AdminCfg>, now_ts: i64) -> Result<()> {
    require!(now_ts >= ctx.accounts.proposal.execute_after, ErrorCode::TimelockActive);
    ctx.accounts.config.protocol_fee_bps = ctx.accounts.proposal.new_fee_bps;
    Ok(())
}
";
        let p = ParsedSource::parse("gov_fee_good.rs", src);
        assert!(analyze_perp_clmm_and_governance(&p).is_empty());
    }

    #[test]
    fn test_prg_16_clean_two_step_pending_authority_zero_fp() {
        let src = "\
pub fn transfer_authority(ctx: Context<AdminCfg>, new_auth: Pubkey) -> Result<()> {
    ctx.accounts.config.pending_authority = new_auth;
    Ok(())
}
";
        let p = ParsedSource::parse("gov_auth_good.rs", src);
        assert!(analyze_perp_clmm_and_governance(&p).is_empty());
    }

    #[test]
    fn test_prg_17_comments_and_strings_do_not_trigger_false_positives() {
        let src = "\
pub fn set_protocol_fee_doc() -> &'static str {
    // ctx.accounts.config.protocol_fee_bps = 9999;
    \"min_amount_out: 0; funding_rate = mark_price - index_price; sqrt_price_x64\"
}
";
        let p = ParsedSource::parse("doc_only.rs", src);
        assert!(analyze_perp_clmm_and_governance(&p).is_empty());
    }

    #[test]
    fn test_prg_18_all_four_rules_detected_in_combined_perp_clmm_gov_file() {
        let src = "\
pub fn settle_funding(m: &mut PerpMarket, mark_price: i128, index_price: i128) -> Result<()> {
    let funding_rate = (mark_price - index_price) * 100 / index_price;
    m.cum_funding += funding_rate;
    Ok(())
}
pub fn rebalance_swap(ctx: Context<S>, amt: u64) -> Result<()> {
    let p = SwapParams { amt, min_amount_out: 0 };
    whirlpool::cpi::swap(ctx.accounts.cpi(), p)?;
    Ok(())
}
pub fn open_position_clmm(p: &mut ClmmPool, tick_lower: i32, tick_upper: i32) -> Result<()> {
    p.lower = tick_lower;
    p.upper = tick_upper;
    Ok(())
}
pub fn set_protocol_fee(ctx: Context<A>, fee: u16) -> Result<()> {
    ctx.accounts.cfg.fee_bps = fee;
    Ok(())
}
";
        let p = ParsedSource::parse("combo_v9.rs", src);
        let f = analyze_perp_clmm_and_governance(&p);
        let ids: Vec<&str> = f.iter().map(|x| x.rule_id).collect();
        assert_eq!(ids, vec!["SG-PRG-001", "SG-PRG-002", "SG-PRG-003", "SG-PRG-004"]);
    }

    #[test]
    fn test_prg_19_preview_swap_is_read_only_and_not_flagged() {
        let src = "\
pub fn preview_swap(amount_in: u64) -> u64 {
    let min_out = 0;
    amount_in + min_out
}
";
        let p = ParsedSource::parse("preview.rs", src);
        assert!(analyze_perp_clmm_and_governance(&p).is_empty());
    }

    #[test]
    fn test_prg_20_rule_catalog_metadata_is_complete_and_unique() {
        assert_eq!(PERP_CLMM_GOV_RULES.len(), 4);
        let ids: Vec<&str> = PERP_CLMM_GOV_RULES.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec!["SG-PRG-001", "SG-PRG-002", "SG-PRG-003", "SG-PRG-004"]);
        for r in PERP_CLMM_GOV_RULES {
            assert_eq!(r.category, AnalyzerCategory::PerpClmmGovernance);
            assert!(!r.short_description.is_empty());
            assert!(!r.remediation.is_empty());
        }
    }
}
