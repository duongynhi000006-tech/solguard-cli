// SPDX-License-Identifier: Apache-2.0
//! Analyzer 6: Vault Share-Inflation & Rounding-Direction Verifier (`SG-VLT-001..003`).
//!
//! Detects:
//! - `SG-VLT-001`: First-depositor vault share inflation (1:1 initial share mint without dead-shares or virtual offset).
//! - `SG-VLT-002`: Protocol-unfavorable rounding direction (floor on mint/withdraw charge or ceil on deposit/redeem payout).
//! - `SG-VLT-003`: Share-price / NAV accounting using raw live SPL token account `.amount` instead of tracked assets / virtual offset.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, contains_ident, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_VLT_FIRST_DEPOSITOR_INFLATION: RuleDescriptor = RuleDescriptor {
    id: "SG-VLT-001",
    name: "VaultFirstDepositorShareInflation",
    category: AnalyzerCategory::VaultShareRounding,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Vault initial deposit mints shares directly at `total_shares == 0` without burning `DEAD_SHARES`/`MINIMUM_LIQUIDITY` or applying ERC-4626 virtual shares/assets offsets.",
    remediation: "Apply fixed virtual offsets (`(deposit * (total_shares + VIRTUAL_SHARES)) / (total_assets + VIRTUAL_ASSETS)`) or lock `DEAD_SHARES` (`MINIMUM_LIQUIDITY`) on first deposit.",
};

pub const RULE_VLT_ROUNDING_DIRECTION: RuleDescriptor = RuleDescriptor {
    id: "SG-VLT-002",
    name: "VaultProtocolUnfavorableRounding",
    category: AnalyzerCategory::VaultShareRounding,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Vault share conversion rounds in favor of the caller instead of the vault (flooring required assets/burned shares on mint/withdraw, or ceiling user payouts on deposit/redeem).",
    remediation: "Always round in favor of the vault: use `div_ceil` (`checked_div_ceil`) when charging users (mint/withdraw) and floor (`checked_div`) when paying users (deposit/redeem).",
};

pub const RULE_VLT_RAW_BALANCE_DONATION: RuleDescriptor = RuleDescriptor {
    id: "SG-VLT-003",
    name: "VaultRawBalanceDonationInflation",
    category: AnalyzerCategory::VaultShareRounding,
    default_severity: Severity::High,
    cwe: "CWE-840",
    short_description: "Vault share conversion reads raw SPL token account `.amount` directly, exposing share exchange rate to unsolicited SPL token donation attacks.",
    remediation: "Track `total_managed_assets` (`tracked_assets`) explicitly in vault state, combine with virtual share offsets, and sweep unaccounted donations separately.",
};

pub const VAULT_ROUNDING_RULES: &[RuleDescriptor] = &[
    RULE_VLT_FIRST_DEPOSITOR_INFLATION,
    RULE_VLT_ROUNDING_DIRECTION,
    RULE_VLT_RAW_BALANCE_DONATION,
];

fn has_ceil_rounding(body: &str) -> bool {
    contains_ident(body, "div_ceil")
        || contains_ident(body, "checked_div_ceil")
        || contains_ident(body, "ceil_div")
        || contains_ident(body, "round_up")
        || body.contains("saturating_sub(1))")
        || body.contains("- 1) /")
}

fn has_floor_division(body: &str) -> bool {
    contains_ident(body, "checked_div") || body.contains('/')
}

fn has_inflation_defense(body: &str) -> bool {
    let guards = [
        "DEAD_SHARES",
        "MINIMUM_LIQUIDITY",
        "MIN_INITIAL_DEPOSIT",
        "VIRTUAL_SHARES",
        "VIRTUAL_ASSETS",
        "virtual_shares",
        "virtual_assets",
        "virtual_offset",
        "dead_shares",
        "burn_dead_shares",
        "lock_minimum",
    ];
    guards.iter().any(|g| body.contains(g))
}

fn has_tracked_asset_accounting(body: &str) -> bool {
    let tracked = [
        "tracked_assets",
        "total_managed_assets",
        "internal_balance",
        "accounted_assets",
        "VIRTUAL_SHARES",
        "VIRTUAL_ASSETS",
        "virtual_offset",
        "sweep_donation",
    ];
    tracked.iter().any(|t| body.contains(t))
}

fn uses_raw_vault_token_amount(body: &str) -> bool {
    let raw_fields = [
        "vault_token.amount",
        "vault_ata.amount",
        "pool_vault.amount",
        "reserve_ata.amount",
        "token_vault.amount",
        "asset_vault.amount",
    ];
    raw_fields.iter().any(|f| body.contains(f))
}

fn is_vault_deposit_or_mint_fn(fn_lower: &str) -> bool {
    fn_lower.contains("deposit")
        || fn_lower.contains("mint_shares")
        || fn_lower.contains("issue_shares")
        || fn_lower.contains("add_liquidity")
        || fn_lower.contains("stake_vault")
}

fn is_charge_rounding_fn(fn_lower: &str) -> bool {
    fn_lower.contains("preview_mint")
        || fn_lower.contains("preview_withdraw")
        || fn_lower.contains("assets_for_mint")
        || fn_lower.contains("shares_to_burn")
        || fn_lower.contains("withdraw_exact_assets")
        || fn_lower.contains("mint_exact_shares")
        || fn_lower.contains("compute_withdraw_shares")
}

fn is_payout_rounding_fn(fn_lower: &str) -> bool {
    fn_lower.contains("preview_deposit")
        || fn_lower.contains("preview_redeem")
        || fn_lower.contains("shares_to_mint")
        || fn_lower.contains("assets_to_payout")
        || fn_lower.contains("redeem_exact_shares")
}

fn is_share_pricing_fn(fn_lower: &str) -> bool {
    is_vault_deposit_or_mint_fn(fn_lower)
        || fn_lower.contains("redeem")
        || fn_lower.contains("withdraw")
        || fn_lower.contains("share_price")
        || fn_lower.contains("preview_")
        || fn_lower.contains("convert_to_")
}

fn analyze_function(parsed: &ParsedSource, func: &ParsedFunction, findings: &mut Vec<Finding>) {
    let fn_lower = func.name.to_ascii_lowercase();
    let body = &func.body_clean;

    // SG-VLT-001: First-depositor share inflation on zero-supply branch without dead-shares / virtual offset
    let checks_zero_shares = body.contains("total_shares == 0")
        || body.contains("total_supply == 0")
        || body.contains("lp_supply == 0")
        || body.contains("0 == total_shares");
    if is_vault_deposit_or_mint_fn(&fn_lower)
        && checks_zero_shares
        && !has_inflation_defense(body)
    {
        let line = func.line;
        let snippet = parsed.raw_lines.get(line.saturating_sub(1)).cloned().unwrap_or_default();
        findings.push(build_finding(
            &RULE_VLT_FIRST_DEPOSITOR_INFLATION,
            &parsed.file_uri,
            line,
            1,
            &func.name,
            format!(
                "Vault handler `{}` mints initial shares at zero supply without `DEAD_SHARES` burn or virtual shares/assets offset.",
                func.name
            ),
            snippet,
        ));
    }

    // SG-VLT-002: Protocol-unfavorable rounding direction
    let charge_floor_bug = is_charge_rounding_fn(&fn_lower)
        && has_floor_division(body)
        && !has_ceil_rounding(body);
    let payout_ceil_bug = is_payout_rounding_fn(&fn_lower) && has_ceil_rounding(body);
    if charge_floor_bug || payout_ceil_bug {
        let line = func.line;
        let snippet = parsed.raw_lines.get(line.saturating_sub(1)).cloned().unwrap_or_default();
        let reason = if charge_floor_bug {
            "uses floor division instead of ceiling (`div_ceil`) when computing user-charged assets/burned shares"
        } else {
            "uses ceiling division (`div_ceil`) instead of floor when computing user payout shares/assets"
        };
        findings.push(build_finding(
            &RULE_VLT_ROUNDING_DIRECTION,
            &parsed.file_uri,
            line,
            1,
            &func.name,
            format!("Vault function `{}` {}.", func.name, reason),
            snippet,
        ));
    }

    // SG-VLT-003: Share exchange-rate math referencing raw SPL token account `.amount`
    let has_share_math = (body.contains("total_shares")
        || body.contains("total_supply")
        || body.contains("lp_supply"))
        && (contains_ident(body, "checked_div")
            || contains_ident(body, "div_ceil")
            || body.contains('/'));
    if is_share_pricing_fn(&fn_lower)
        && uses_raw_vault_token_amount(body)
        && has_share_math
        && !has_tracked_asset_accounting(body)
    {
        let line = func.line;
        let snippet = parsed.raw_lines.get(line.saturating_sub(1)).cloned().unwrap_or_default();
        findings.push(build_finding(
            &RULE_VLT_RAW_BALANCE_DONATION,
            &parsed.file_uri,
            line,
            1,
            &func.name,
            format!(
                "Vault pricing function `{}` derives share rate directly from live SPL token account `.amount` without tracked asset ledger or virtual offset.",
                func.name
            ),
            snippet,
        ));
    }
}

pub fn analyze_vault_rounding(parsed: &ParsedSource) -> Vec<Finding> {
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
    fn test_vlt_01_detects_first_depositor_share_inflation() {
        let src = "\
pub fn deposit_vault(total_shares: u128, tracked_assets: u128, deposit_amount: u128) -> u128 {
    if total_shares == 0 {
        return deposit_amount;
    }
    deposit_amount.checked_mul(total_shares).unwrap().checked_div(tracked_assets).unwrap()
}
";
        let parsed = ParsedSource::parse("vlt_infl.rs", src);
        let found = analyze_vault_rounding(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-VLT-001"]);
    }

    #[test]
    fn test_vlt_02_clean_virtual_offset_deposit_zero_fp() {
        let src = "\
const VIRTUAL_SHARES: u128 = 1_000_000;
const VIRTUAL_ASSETS: u128 = 1_000_000;
pub fn deposit_vault(total_shares: u128, tracked_assets: u128, deposit_amount: u128) -> u128 {
    let num = deposit_amount.checked_mul(total_shares + VIRTUAL_SHARES).unwrap();
    let den = tracked_assets + VIRTUAL_ASSETS;
    num.checked_div(den).unwrap()
}
";
        let parsed = ParsedSource::parse("vlt_clean_vo.rs", src);
        assert!(analyze_vault_rounding(&parsed).is_empty());
    }

    #[test]
    fn test_vlt_03_clean_dead_shares_lock_zero_fp() {
        let src = "\
const DEAD_SHARES: u128 = 1_000;
pub fn deposit_vault(total_shares: u128, tracked_assets: u128, deposit_amount: u128) -> u128 {
    if total_shares == 0 {
        return deposit_amount.checked_sub(DEAD_SHARES).unwrap();
    }
    deposit_amount.checked_mul(total_shares).unwrap().checked_div(tracked_assets).unwrap()
}
";
        let parsed = ParsedSource::parse("vlt_clean_dead.rs", src);
        assert!(analyze_vault_rounding(&parsed).is_empty());
    }

    #[test]
    fn test_vlt_04_detects_floor_rounding_in_preview_withdraw() {
        let src = "\
pub fn preview_withdraw(assets: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    assets.checked_mul(total_shares).unwrap().checked_div(tracked_assets).unwrap()
}
";
        let parsed = ParsedSource::parse("vlt_floor_wd.rs", src);
        let found = analyze_vault_rounding(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-VLT-002"]);
    }

    #[test]
    fn test_vlt_05_detects_floor_rounding_in_preview_mint() {
        let src = "\
pub fn preview_mint(shares: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    (shares * tracked_assets) / total_shares
}
";
        let parsed = ParsedSource::parse("vlt_floor_mint.rs", src);
        let found = analyze_vault_rounding(&parsed);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "SG-VLT-002");
    }

    #[test]
    fn test_vlt_06_detects_ceil_rounding_in_preview_redeem_payout() {
        let src = "\
pub fn preview_redeem(shares: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    shares.checked_mul(tracked_assets).unwrap().div_ceil(total_shares)
}
";
        let parsed = ParsedSource::parse("vlt_ceil_redeem.rs", src);
        let found = analyze_vault_rounding(&parsed);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "SG-VLT-002");
    }

    #[test]
    fn test_vlt_07_clean_preview_withdraw_with_div_ceil_zero_fp() {
        let src = "\
pub fn preview_withdraw(assets: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    assets.checked_mul(total_shares).unwrap().div_ceil(tracked_assets)
}
";
        let parsed = ParsedSource::parse("vlt_clean_wd.rs", src);
        assert!(analyze_vault_rounding(&parsed).is_empty());
    }

    #[test]
    fn test_vlt_08_clean_preview_redeem_with_floor_div_zero_fp() {
        let src = "\
pub fn preview_redeem(shares: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    shares.checked_mul(tracked_assets).unwrap().checked_div(total_shares).unwrap()
}
";
        let parsed = ParsedSource::parse("vlt_clean_redeem.rs", src);
        assert!(analyze_vault_rounding(&parsed).is_empty());
    }

    #[test]
    fn test_vlt_09_detects_raw_vault_ata_amount_in_share_pricing() {
        let src = "\
pub fn convert_to_shares(ctx: Context<VaultCtx>, deposit: u128) -> u128 {
    let total_shares = ctx.accounts.vault.total_shares as u128;
    let live_bal = ctx.accounts.vault_ata.amount as u128;
    deposit.checked_mul(total_shares).unwrap().checked_div(live_bal).unwrap()
}
";
        let parsed = ParsedSource::parse("vlt_raw_bal.rs", src);
        let found = analyze_vault_rounding(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-VLT-003"]);
    }

    #[test]
    fn test_vlt_10_clean_tracked_assets_zero_fp_even_with_ata_check() {
        let src = "\
pub fn deposit_safe(ctx: Context<VaultCtx>, deposit: u128) -> u128 {
    let _live = ctx.accounts.vault_ata.amount;
    let total_shares = ctx.accounts.vault.total_shares as u128;
    let tracked_assets = ctx.accounts.vault.total_managed_assets as u128;
    deposit.checked_mul(total_shares + VIRTUAL_SHARES).unwrap().checked_div(tracked_assets + VIRTUAL_ASSETS).unwrap()
}
";
        let parsed = ParsedSource::parse("vlt_tracked_clean.rs", src);
        assert!(analyze_vault_rounding(&parsed).is_empty());
    }

    #[test]
    fn test_vlt_11_token_balance_delta_without_share_math_zero_fp() {
        let src = "\
pub fn deposit_safe_t22(ctx: Context<SafeT22Deposit>, amount: u64) -> Result<u64> {
    let pre_balance = ctx.accounts.vault_ata.amount;
    let post_balance = ctx.accounts.vault_ata.amount;
    Ok(post_balance.checked_sub(pre_balance).unwrap())
}
";
        let parsed = ParsedSource::parse("vlt_delta_clean.rs", src);
        assert!(analyze_vault_rounding(&parsed).is_empty());
    }

    #[test]
    fn test_vlt_12_comments_and_strings_never_trigger_vlt_rules() {
        let src = "\
// total_shares == 0 vault_ata.amount preview_withdraw checked_div
pub fn preview_withdraw_doc() -> &'static str {
    \"total_shares == 0 / vault_ata.amount\"
}
";
        let parsed = ParsedSource::parse("vlt_comment.rs", src);
        assert!(analyze_vault_rounding(&parsed).is_empty());
    }
}
