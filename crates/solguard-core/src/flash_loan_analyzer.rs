// SPDX-License-Identifier: Apache-2.0
//! Analyzer 5: Flash-Loan & Instruction-Introspection Guard (`SG-FL-001..003`).
//!
//! Detects:
//! - `SG-FL-001`: Missing `sysvar::instructions` introspection or unchecked legacy loader in flash-loan handlers.
//! - `SG-FL-002`: Missing re-entrancy / in-flight borrow state lock across flash-loan CPI or callback boundaries.
//! - `SG-FL-003`: Same-transaction spot AMM reserve pricing in lending/collateral valuation without TWAP/oracle or introspection guard.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, contains_ident, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction,
    ParsedSource, RuleDescriptor, Severity,
};

pub const RULE_FL_MISSING_INTROSPECTION: RuleDescriptor = RuleDescriptor {
    id: "SG-FL-001",
    name: "FlashLoanMissingIntrospectionGuard",
    category: AnalyzerCategory::FlashLoanIntrospection,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Flash-loan borrow/mint handler lacks verified `sysvar::instructions` introspection (`load_instruction_at_checked` / `get_instruction_relative`) and repay program-id validation.",
    remediation: "Inspect subsequent instructions via `load_instruction_at_checked` or `get_instruction_relative`, verify the matching repay instruction targets `program_id` with exact repay discriminator, and reject nested CPI calls.",
};

pub const RULE_FL_MISSING_REENTRANCY_LOCK: RuleDescriptor = RuleDescriptor {
    id: "SG-FL-002",
    name: "FlashLoanMissingReentrancyLock",
    category: AnalyzerCategory::FlashLoanIntrospection,
    default_severity: Severity::Critical,
    cwe: "CWE-841",
    short_description: "Flash-loan handler dispatches external CPI or transfers liquidity without checking and setting an explicit in-flight re-entrancy lock flag.",
    remediation: "Maintain a persistent pool lock (e.g. `flash_loan_active` / `reentrancy_guard`), require it to be false on borrow, set it true before CPI, and clear it only after verified full repayment.",
};

pub const RULE_FL_SPOT_ORACLE_MANIPULATION: RuleDescriptor = RuleDescriptor {
    id: "SG-FL-003",
    name: "SameTxSpotReserveOracleManipulation",
    category: AnalyzerCategory::FlashLoanIntrospection,
    default_severity: Severity::High,
    cwe: "CWE-362",
    short_description: "Collateral/borrowing/liquidation valuation derives price directly from live AMM pool reserves without an external TWAP/oracle or flash-loan introspection guard.",
    remediation: "Price collateral using a staleness- and confidence-bounded Pyth/Switchboard oracle or multi-slot TWAP, or enforce `sysvar::instructions` anti-flash-loan isolation.",
};

pub const FLASH_LOAN_RULES: &[RuleDescriptor] = &[
    RULE_FL_MISSING_INTROSPECTION,
    RULE_FL_MISSING_REENTRANCY_LOCK,
    RULE_FL_SPOT_ORACLE_MANIPULATION,
];

fn is_flash_borrow_handler(fn_name_lower: &str) -> bool {
    fn_name_lower.contains("flash_borrow")
        || fn_name_lower.contains("flash_loan")
        || fn_name_lower.contains("flash_mint")
        || fn_name_lower.contains("flash_swap")
        || fn_name_lower.contains("borrow_flash")
}

fn has_checked_introspection(body: &str) -> bool {
    let has_checked_loader = contains_ident(body, "load_instruction_at_checked")
        || contains_ident(body, "get_instruction_relative")
        || contains_ident(body, "load_current_index_checked")
        || body.contains("sysvar::instructions")
        || contains_ident(body, "instructions_sysvar");
    let has_repay_binding = contains_ident(body, "program_id")
        || contains_ident(body, "repay_discriminator")
        || contains_ident(body, "check_repay_ix")
        || contains_ident(body, "verify_repay")
        || body.contains("REPAY_IX")
        || body.contains("repay");
    has_checked_loader && has_repay_binding
}

fn has_reentrancy_lock_guard(body: &str) -> bool {
    let lock_hints = [
        "flash_loan_active",
        "reentrancy_guard",
        "is_borrowed",
        "in_flight",
        "flash_lock",
        "active_loan",
        "borrow_locked",
        "lock_flag",
    ];
    lock_hints.iter().any(|h| body.contains(h))
}

fn has_external_cpi_or_transfer(body: &str) -> bool {
    contains_ident(body, "invoke")
        || contains_ident(body, "invoke_signed")
        || contains_ident(body, "transfer")
        || contains_ident(body, "transfer_checked")
        || body.contains("CpiContext::new")
}

fn is_valuation_or_lending_fn(fn_name_lower: &str) -> bool {
    fn_name_lower.contains("collateral")
        || fn_name_lower.contains("liquidat")
        || fn_name_lower.contains("health_factor")
        || fn_name_lower.contains("ltv")
        || fn_name_lower.contains("valuation")
        || fn_name_lower.contains("margin")
        || fn_name_lower.contains("borrow_limit")
        || fn_name_lower.contains("spot_price")
        || fn_name_lower.contains("price_lp")
        || fn_name_lower.contains("mint_debt")
}

fn uses_live_amm_reserves_for_pricing(body: &str) -> bool {
    let has_pair_reserves = (body.contains("reserve_a") && body.contains("reserve_b"))
        || (body.contains("reserve_x") && body.contains("reserve_y"))
        || (body.contains("vault_a.amount") && body.contains("vault_b.amount"))
        || (body.contains("pool_token_a.amount") && body.contains("pool_token_b.amount"))
        || (body.contains("coin_vault.amount") && body.contains("pc_vault.amount"))
        || (body.contains("base_vault.amount") && body.contains("quote_vault.amount"));
    let has_ratio_div = body.contains('/') || contains_ident(body, "checked_div");
    has_pair_reserves && has_ratio_div
}

fn has_safe_oracle_or_twap_guard(body: &str) -> bool {
    contains_ident(body, "PriceUpdateV2")
        || contains_ident(body, "PullFeedAccountData")
        || contains_ident(body, "get_price_no_older_than")
        || contains_ident(body, "twap_price")
        || contains_ident(body, "ema_price")
        || contains_ident(body, "oracle_price")
        || contains_ident(body, "load_instruction_at_checked")
        || contains_ident(body, "get_instruction_relative")
        || body.contains("twap")
}

fn analyze_function(parsed: &ParsedSource, func: &ParsedFunction, findings: &mut Vec<Finding>) {
    let fn_lower = func.name.to_ascii_lowercase();
    let body = &func.body_clean;

    // SG-FL-001: Flash-loan handler missing verified instruction introspection (or using deprecated unchecked loader)
    if is_flash_borrow_handler(&fn_lower) {
        let uses_unchecked_loader = contains_ident(body, "load_instruction_at");
        if uses_unchecked_loader || !has_checked_introspection(body) {
            let (line, col) = if let Some(off) = body.find("load_instruction_at") {
                line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off)
            } else {
                (func.line, 1)
            };
            let snippet = parsed.raw_lines.get(line.saturating_sub(1)).cloned().unwrap_or_default();
            findings.push(build_finding(
                &RULE_FL_MISSING_INTROSPECTION,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Flash-loan handler `{}` does not enforce checked `sysvar::instructions` introspection and repay program validation.",
                    func.name
                ),
                snippet,
            ));
        }

        // SG-FL-002: Flash-loan handler performing CPI/transfer without re-entrancy lock
        if has_external_cpi_or_transfer(body) && !has_reentrancy_lock_guard(body) {
            let line = func.line;
            let snippet = parsed.raw_lines.get(line.saturating_sub(1)).cloned().unwrap_or_default();
            findings.push(build_finding(
                &RULE_FL_MISSING_REENTRANCY_LOCK,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Flash-loan handler `{}` performs external transfer/CPI without checking and setting a persistent in-flight re-entrancy lock.",
                    func.name
                ),
                snippet,
            ));
        }
    }

    // SG-FL-003: Same-tx AMM spot reserve ratio used directly in lending/collateral valuation
    if is_valuation_or_lending_fn(&fn_lower)
        && uses_live_amm_reserves_for_pricing(body)
        && !has_safe_oracle_or_twap_guard(body)
    {
        let line = func.line;
        let snippet = parsed.raw_lines.get(line.saturating_sub(1)).cloned().unwrap_or_default();
        findings.push(build_finding(
            &RULE_FL_SPOT_ORACLE_MANIPULATION,
            &parsed.file_uri,
            line,
            1,
            &func.name,
            format!(
                "Valuation function `{}` prices assets directly from live AMM pool reserves without TWAP/oracle or flash-loan introspection isolation.",
                func.name
            ),
            snippet,
        ));
    }
}

pub fn analyze_flash_loan_introspection(parsed: &ParsedSource) -> Vec<Finding> {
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
    fn test_fl_01_detects_missing_introspection_in_flash_borrow() {
        let src = "\
pub fn flash_borrow_usdc(ctx: Context<FlashBorrow>, amount: u64) -> Result<()> {
    require!(!ctx.accounts.pool.flash_loan_active, ErrCode::Reentrancy);
    ctx.accounts.pool.flash_loan_active = true;
    transfer(cpi_ctx, amount)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("fl_no_ix.rs", src);
        let found = analyze_flash_loan_introspection(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-FL-001"]);
    }

    #[test]
    fn test_fl_02_detects_deprecated_unchecked_load_instruction_at() {
        let src = "\
pub fn flash_loan_execute(ctx: Context<FlashLoan>, amount: u64) -> Result<()> {
    require!(!ctx.accounts.pool.flash_loan_active, ErrCode::Reentrancy);
    ctx.accounts.pool.flash_loan_active = true;
    let ix = load_instruction_at(1, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, *ctx.program_id);
    transfer(cpi_ctx, amount)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("fl_unchecked.rs", src);
        let found = analyze_flash_loan_introspection(&parsed);
        assert!(found.iter().any(|f| f.rule_id == "SG-FL-001"));
    }

    #[test]
    fn test_fl_03_detects_missing_reentrancy_lock_with_cpi() {
        let src = "\
pub fn flash_borrow_tokens(ctx: Context<FlashBorrow>, amount: u64) -> Result<()> {
    let ix = load_instruction_at_checked(1, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, *ctx.program_id);
    verify_repay(&ix)?;
    transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("fl_no_lock.rs", src);
        let found = analyze_flash_loan_introspection(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-FL-002"]);
    }

    #[test]
    fn test_fl_04_detects_both_fl001_and_fl002_when_completely_unguarded() {
        let src = "\
pub fn flash_mint_vault(ctx: Context<FlashMint>, amount: u64) -> Result<()> {
    invoke_signed(&ix, accounts, &signers)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("fl_both.rs", src);
        let found = analyze_flash_loan_introspection(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"SG-FL-001"));
        assert!(ids.contains(&"SG-FL-002"));
    }

    #[test]
    fn test_fl_05_clean_flash_loan_with_introspection_and_lock_zero_fp() {
        let src = "\
pub fn flash_borrow_hardened(ctx: Context<FlashBorrow>, amount: u64) -> Result<()> {
    require!(!ctx.accounts.pool.flash_loan_active, ErrCode::Reentrancy);
    ctx.accounts.pool.flash_loan_active = true;
    let cur = load_current_index_checked(&ctx.accounts.instructions_sysvar)?;
    let repay_ix = load_instruction_at_checked((cur + 1) as usize, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    verify_repay(&repay_ix, amount)?;
    transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("fl_clean.rs", src);
        assert!(analyze_flash_loan_introspection(&parsed).is_empty());
    }

    #[test]
    fn test_fl_06_detects_spot_amm_reserve_collateral_valuation() {
        let src = "\
pub fn compute_collateral_valuation(ctx: Context<Lend>) -> Result<u64> {
    let spot = ctx.accounts.pool_token_b.amount
        .checked_mul(1_000_000).unwrap()
        .checked_div(ctx.accounts.pool_token_a.amount).unwrap();
    Ok(spot)
}
";
        let parsed = ParsedSource::parse("fl_spot.rs", src);
        let found = analyze_flash_loan_introspection(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-FL-003"]);
    }

    #[test]
    fn test_fl_07_detects_reserve_a_b_liquidation_spot_oracle() {
        let src = "\
pub fn check_liquidation_health(reserve_a: u128, reserve_b: u128, debt: u128) -> bool {
    let px = (reserve_b * 1_000_000_000) / reserve_a;
    px < debt
}
";
        let parsed = ParsedSource::parse("fl_liq.rs", src);
        let found = analyze_flash_loan_introspection(&parsed);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "SG-FL-003");
    }

    #[test]
    fn test_fl_08_clean_collateral_valuation_with_twap_zero_fp() {
        let src = "\
pub fn compute_collateral_valuation(reserve_a: u128, reserve_b: u128, twap_price: u128) -> u128 {
    let _spot_ref = (reserve_b * 1_000_000) / reserve_a;
    twap_price
}
";
        let parsed = ParsedSource::parse("fl_twap_clean.rs", src);
        assert!(analyze_flash_loan_introspection(&parsed).is_empty());
    }

    #[test]
    fn test_fl_09_clean_collateral_valuation_with_pyth_zero_fp() {
        let src = "\
pub fn compute_borrow_limit(price_update: &PriceUpdateV2, clock: &Clock, feed_id: &[u8; 32], reserve_a: u128, reserve_b: u128) -> Result<u128, u32> {
    let _ = reserve_a + reserve_b;
    let p = price_update.get_price_no_older_than(clock, 30, feed_id)?;
    Ok((p.price as u128) / 2)
}
";
        let parsed = ParsedSource::parse("fl_pyth_clean.rs", src);
        assert!(analyze_flash_loan_introspection(&parsed).is_empty());
    }

    #[test]
    fn test_fl_10_clean_amm_swap_math_not_flagged_as_lending_oracle() {
        let src = "\
pub fn pure_math_quote(reserve_a: u128, reserve_b: u128, amount_in: u128) -> u128 {
    amount_in * reserve_b / (reserve_a + amount_in)
}
";
        let parsed = ParsedSource::parse("fl_amm_quote.rs", src);
        assert!(analyze_flash_loan_introspection(&parsed).is_empty());
    }

    #[test]
    fn test_fl_11_comments_and_strings_never_trigger_fl_rules() {
        let src = "\
// flash_borrow without load_instruction_at_checked or flash_loan_active
pub fn helper_info() -> &'static str {
    \"flash_borrow reserve_a / reserve_b load_instruction_at\"
}
";
        let parsed = ParsedSource::parse("fl_comment.rs", src);
        assert!(analyze_flash_loan_introspection(&parsed).is_empty());
    }

    #[test]
    fn test_fl_12_get_instruction_relative_with_reentrancy_guard_clean() {
        let src = "\
pub fn flash_swap_safe(ctx: Context<FlashSwap>, amount: u64) -> Result<()> {
    require!(!ctx.accounts.pool.reentrancy_guard, ErrCode::Locked);
    ctx.accounts.pool.reentrancy_guard = true;
    let next_ix = get_instruction_relative(1, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(next_ix.program_id, *ctx.program_id);
    check_repay_ix(&next_ix)?;
    invoke_signed(&ix, accounts, &signers)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("fl_rel_clean.rs", src);
        assert!(analyze_flash_loan_introspection(&parsed).is_empty());
    }
}
