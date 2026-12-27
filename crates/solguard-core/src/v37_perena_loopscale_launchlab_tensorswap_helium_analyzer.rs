// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v3.7.0 -- Suite 37: Perena Numeraire StableSwap Seed-Pool Peg / Virtual Price &
//! Amplification Ramp, Loopscale Fixed-Rate Credit Orderbook Loan / Collateral Haircut &
//! Settlement, Raydium LaunchLab Bonding Curve Graduation / Vesting Cliff & CPSwap Migration,
//! Tensor Swap NFT AMM Pool Curve Delta / Creator Royalty & Escrow Settlement, and Helium SubDAO
//! DePIN veHNT Delegation / Data-Credit Burn Conservation & Epoch Utility Score (`SG-V37-001..005`).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const V37_PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V37-001",
        name: "PerenaNumeraireSeedPoolPegVirtualPriceAndRampBypass",
        category: AnalyzerCategory::PerenaLoopscaleLaunchLabTensorSwapHelium,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Perena Numeraire StableSwap seed-pool swap, liquidity, or amp-ramp handler lacks program-ID pin, amplification/peg-deviation bounds, checked u128 virtual-price monotonicity, or slippage/signer/pause guard",
        remediation: "Pin `EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID`, bound `numeraire_amp_factor` within `[MIN_NUMERAIRE_AMP_FACTOR, MAX_NUMERAIRE_AMP_FACTOR]` and `seed_pool_peg_dev_bps <= MAX_SEED_POOL_PEG_DEV_BPS`, verify checked `u128` `checked_mul` virtual-price monotonicity `virtual_price_after_u128 >= virtual_price_before_u128`, and enforce `numeraire_swap_out >= min_numeraire_swap_out && numeraire_lp_signer.is_signer && !seed_pool_paused`.",
    },
    RuleDescriptor {
        id: "SG-V37-002",
        name: "LoopscaleOrderbookLoanCollateralHaircutAndSettlementBypass",
        category: AnalyzerCategory::PerenaLoopscaleLaunchLabTensorSwapHelium,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Loopscale fixed-rate credit orderbook loan fill, repay, liquidation, or refinance handler omits program-ID pin, APR/haircut/maturity bounds, checked u128 collateralized debt ceiling, or single-settlement lock",
        remediation: "Pin `EXPECTED_LOOPSCALE_PROGRAM_ID`, validate `loopscale_apr_bps <= MAX_LOOPSCALE_APR_BPS && collateral_haircut_bps <= MAX_COLLATERAL_HAIRCUT_BPS && current_loan_ts <= loan_maturity_ts`, verify checked `u128` `checked_mul` debt bound `loan_principal_debt_u128 <= haircut_collateral_u128`, and require `loopscale_borrower_signer.is_signer && !loopscale_loan_settled` with `loopscale_loan_settled = true`.",
    },
    RuleDescriptor {
        id: "SG-V37-003",
        name: "RaydiumLaunchLabCurveGraduationVestingAndMigrationBypass",
        category: AnalyzerCategory::PerenaLoopscaleLaunchLabTensorSwapHelium,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Raydium LaunchLab bonding-curve trade, CPSwap graduation migration, vesting claim, or platform-fee handler omits program-ID pin, graduation/fee/cliff bounds, checked u128 constant-product curve invariant, or single-migration lock",
        remediation: "Pin `EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID`, verify `launchlab_quote_raised >= launchlab_migrate_threshold && launchlab_platform_fee_bps <= MAX_LAUNCHLAB_FEE_BPS && current_launchlab_ts >= launchlab_vesting_cliff_ts`, verify checked `u128` `checked_mul` `launchlab_k_after_u128 >= launchlab_k_before_u128 && launchlab_amount_out >= min_launchlab_amount_out`, and lock `!launchlab_curve_migrated` with `launchlab_curve_migrated = true` under signed `launchlab_migrator_signer`.",
    },
    RuleDescriptor {
        id: "SG-V37-004",
        name: "TensorSwapPoolCurveDeltaRoyaltyAndEscrowSettlementBypass",
        category: AnalyzerCategory::PerenaLoopscaleLaunchLabTensorSwapHelium,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Tensor Swap NFT AMM pool trade, price-curve delta step, creator-royalty payout, or margin-escrow handler omits program-ID pin, curve-delta/royalty bounds, checked u128 escrow settlement invariant, or single-fill signer lock",
        remediation: "Pin `EXPECTED_TENSOR_SWAP_PROGRAM_ID`, enforce `tensor_curve_delta_bps <= MAX_TENSOR_CURVE_DELTA_BPS && creator_royalty_bps >= min_creator_royalty_bps && tensor_maker_fee_bps <= MAX_TENSOR_MAKER_FEE_BPS`, verify checked `u128` `checked_mul` `tensor_escrow_paid_u128 >= tensor_total_price_u128`, and require `tensor_pool_owner.is_signer && !tensor_order_filled` with `tensor_order_filled = true`.",
    },
    RuleDescriptor {
        id: "SG-V37-005",
        name: "HeliumSubDaoVehntDelegationDcBurnAndEpochScoreBypass",
        category: AnalyzerCategory::PerenaLoopscaleLaunchLabTensorSwapHelium,
        default_severity: Severity::High,
        cwe: "CWE-285",
        short_description: "Helium SubDAO DePIN veHNT delegation, Data-Credit burn accounting, or epoch utility-score claim handler omits program-ID pin, lockup/DC-burn/epoch bounds, checked u128 conservation, or single-epoch settlement lock",
        remediation: "Pin `EXPECTED_HELIUM_SUBDAO_PROGRAM_ID`, validate `vehnt_lockup_end_ts > current_subdao_ts && dc_burn_amount > 0 && subdao_epoch_id == current_subdao_epoch`, compute checked `u128` `checked_mul`/`checked_add` conservation `subdao_dc_burned_u128 >= expected_dc_burn_u128 && vehnt_voting_power_u128 <= max_vehnt_voting_power_u128`, and lock `!subdao_epoch_claimed` with `subdao_epoch_claimed = true` under signed `subdao_delegator_signer`.",
    },
];

pub fn v37_rule_descriptors() -> &'static [RuleDescriptor] {
    V37_PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM_RULES
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V37SuiteReport {
    pub perena_numeraire_sites: usize,
    pub loopscale_loan_sites: usize,
    pub raydium_launchlab_sites: usize,
    pub tensor_swap_sites: usize,
    pub helium_subdao_sites: usize,
    pub findings: Vec<Finding>,
}

const PERENA_NUMERAIRE_MARKERS: &[&str] = &[
    "swap_perena_numeraire_seed_pool_v37",
    "add_perena_numeraire_liquidity_v37",
    "remove_perena_numeraire_imbalanced_v37",
    "ramp_perena_numeraire_amp_v37",
];

const LOOPSCALE_LOAN_MARKERS: &[&str] = &[
    "fill_loopscale_orderbook_loan_v37",
    "repay_loopscale_fixed_loan_v37",
    "liquidate_loopscale_loan_v37",
    "refinance_loopscale_credit_v37",
];

const RAYDIUM_LAUNCHLAB_MARKERS: &[&str] = &[
    "swap_raydium_launchlab_curve_v37",
    "migrate_launchlab_to_cpswap_v37",
    "claim_launchlab_vesting_v37",
    "collect_launchlab_platform_fee_v37",
];

const TENSOR_SWAP_MARKERS: &[&str] = &[
    "buy_tensor_swap_nft_pool_v37",
    "sell_tensor_swap_nft_pool_v37",
    "settle_tensor_swap_escrow_v37",
    "update_tensor_swap_curve_v37",
];

const HELIUM_SUBDAO_MARKERS: &[&str] = &[
    "delegate_helium_subdao_vehnt_v37",
    "burn_helium_subdao_dc_v37",
    "claim_helium_subdao_epoch_v37",
    "settle_helium_subdao_score_v37",
];

fn find_first_marker(body: &str, markers: &[&str]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for m in markers {
        if let Some(pos) = body.find(m) {
            best = Some(match best {
                Some(prev) => prev.min(pos),
                None => pos,
            });
        }
    }
    best
}

fn first_line_at(parsed: &ParsedSource, line_1idx: usize) -> String {
    parsed
        .raw_lines
        .get(line_1idx.saturating_sub(1))
        .cloned()
        .unwrap_or_default()
}

fn check_perena_numeraire_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, PERENA_NUMERAIRE_MARKERS)?;
    let b = &func.body_clean;

    let has_program_pin = b.contains("EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_amp_and_peg_bounds = b.contains("numeraire_amp_factor >= MIN_NUMERAIRE_AMP_FACTOR")
        && b.contains("numeraire_amp_factor <= MAX_NUMERAIRE_AMP_FACTOR")
        && b.contains("seed_pool_peg_dev_bps <= MAX_SEED_POOL_PEG_DEV_BPS");
    let has_checked_u128_vprice = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("virtual_price_after_u128 >= virtual_price_before_u128");
    let has_slippage_signer_pause = b.contains("numeraire_swap_out >= min_numeraire_swap_out")
        && b.contains("numeraire_lp_signer.is_signer")
        && b.contains("!seed_pool_paused");

    if has_program_pin && has_amp_and_peg_bounds && has_checked_u128_vprice && has_slippage_signer_pause {
        return None;
    }

    let mut missing = Vec::new();
    if !has_program_pin {
        missing.push("EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID pin");
    }
    if !has_amp_and_peg_bounds {
        missing.push("numeraire_amp_factor & seed_pool_peg_dev_bps bounds");
    }
    if !has_checked_u128_vprice {
        missing.push("checked u128 virtual_price_after_u128 >= virtual_price_before_u128 monotonicity");
    }
    if !has_slippage_signer_pause {
        missing.push("numeraire_swap_out slippage floor, signed numeraire_lp_signer & !seed_pool_paused guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V37_PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM_RULES[0],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` performs Perena Numeraire seed-pool operation without {}; attackers can manipulate StableSwap amplification or depeg virtual price to drain seed-pool reserves.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_loopscale_loan_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, LOOPSCALE_LOAN_MARKERS)?;
    let b = &func.body_clean;

    let has_program_pin = b.contains("EXPECTED_LOOPSCALE_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_rate_haircut_maturity = b.contains("loopscale_apr_bps <= MAX_LOOPSCALE_APR_BPS")
        && b.contains("collateral_haircut_bps <= MAX_COLLATERAL_HAIRCUT_BPS")
        && b.contains("current_loan_ts <= loan_maturity_ts");
    let has_checked_u128_debt = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("loan_principal_debt_u128 <= haircut_collateral_u128");
    let has_signer_settle_lock = b.contains("loopscale_borrower_signer.is_signer")
        && b.contains("!loopscale_loan_settled")
        && b.contains("loopscale_loan_settled = true");

    if has_program_pin && has_rate_haircut_maturity && has_checked_u128_debt && has_signer_settle_lock {
        return None;
    }

    let mut missing = Vec::new();
    if !has_program_pin {
        missing.push("EXPECTED_LOOPSCALE_PROGRAM_ID pin");
    }
    if !has_rate_haircut_maturity {
        missing.push("loopscale_apr_bps, collateral_haircut_bps & loan_maturity_ts bounds");
    }
    if !has_checked_u128_debt {
        missing.push("checked u128 loan_principal_debt_u128 <= haircut_collateral_u128 ceiling");
    }
    if !has_signer_settle_lock {
        missing.push("signed loopscale_borrower_signer & loopscale_loan_settled single-settlement lock");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V37_PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM_RULES[1],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` performs Loopscale fixed-rate credit orderbook loan operation without {}; attackers can bypass collateral haircuts or double-settle expired credit positions.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_raydium_launchlab_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, RAYDIUM_LAUNCHLAB_MARKERS)?;
    let b = &func.body_clean;

    let has_program_pin = b.contains("EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_grad_fee_cliff = b.contains("launchlab_quote_raised >= launchlab_migrate_threshold")
        && b.contains("launchlab_platform_fee_bps <= MAX_LAUNCHLAB_FEE_BPS")
        && b.contains("current_launchlab_ts >= launchlab_vesting_cliff_ts");
    let has_checked_u128_curve = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("launchlab_k_after_u128 >= launchlab_k_before_u128")
        && b.contains("launchlab_amount_out >= min_launchlab_amount_out");
    let has_signer_migrate_lock = b.contains("launchlab_migrator_signer.is_signer")
        && b.contains("!launchlab_curve_migrated")
        && b.contains("launchlab_curve_migrated = true");

    if has_program_pin && has_grad_fee_cliff && has_checked_u128_curve && has_signer_migrate_lock {
        return None;
    }

    let mut missing = Vec::new();
    if !has_program_pin {
        missing.push("EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID pin");
    }
    if !has_grad_fee_cliff {
        missing.push("launchlab_migrate_threshold, fee cap & vesting cliff bounds");
    }
    if !has_checked_u128_curve {
        missing.push("checked u128 launchlab_k_after_u128 >= launchlab_k_before_u128 & slippage floor");
    }
    if !has_signer_migrate_lock {
        missing.push("signed launchlab_migrator_signer & launchlab_curve_migrated single-migration lock");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V37_PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM_RULES[2],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` performs Raydium LaunchLab bonding-curve or CPSwap migration operation without {}; attackers can trigger premature migration, bypass creator vesting cliffs, or break virtual-reserve constant-product bounds.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_tensor_swap_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, TENSOR_SWAP_MARKERS)?;
    let b = &func.body_clean;

    let has_program_pin = b.contains("EXPECTED_TENSOR_SWAP_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_curve_royalty_fee = b.contains("tensor_curve_delta_bps <= MAX_TENSOR_CURVE_DELTA_BPS")
        && b.contains("creator_royalty_bps >= min_creator_royalty_bps")
        && b.contains("tensor_maker_fee_bps <= MAX_TENSOR_MAKER_FEE_BPS");
    let has_checked_u128_escrow = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("tensor_escrow_paid_u128 >= tensor_total_price_u128");
    let has_signer_order_lock = b.contains("tensor_pool_owner.is_signer")
        && b.contains("!tensor_order_filled")
        && b.contains("tensor_order_filled = true");

    if has_program_pin && has_curve_royalty_fee && has_checked_u128_escrow && has_signer_order_lock {
        return None;
    }

    let mut missing = Vec::new();
    if !has_program_pin {
        missing.push("EXPECTED_TENSOR_SWAP_PROGRAM_ID pin");
    }
    if !has_curve_royalty_fee {
        missing.push("tensor_curve_delta_bps, creator_royalty_bps & tensor_maker_fee_bps bounds");
    }
    if !has_checked_u128_escrow {
        missing.push("checked u128 tensor_escrow_paid_u128 >= tensor_total_price_u128 settlement invariant");
    }
    if !has_signer_order_lock {
        missing.push("signed tensor_pool_owner & tensor_order_filled single-fill lock");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V37_PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM_RULES[3],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` performs Tensor Swap NFT AMM pool or escrow settlement without {}; attackers can spoof curve deltas, evade creator royalties, or drain margin escrow across duplicate fills.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_helium_subdao_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, HELIUM_SUBDAO_MARKERS)?;
    let b = &func.body_clean;

    let has_program_pin = b.contains("EXPECTED_HELIUM_SUBDAO_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_lockup_dc_epoch = b.contains("vehnt_lockup_end_ts > current_subdao_ts")
        && b.contains("dc_burn_amount > 0")
        && b.contains("subdao_epoch_id == current_subdao_epoch");
    let has_checked_u128_conservation = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("checked_add")
        && b.contains("subdao_dc_burned_u128 >= expected_dc_burn_u128")
        && b.contains("vehnt_voting_power_u128 <= max_vehnt_voting_power_u128");
    let has_signer_epoch_lock = b.contains("subdao_delegator_signer.is_signer")
        && b.contains("!subdao_epoch_claimed")
        && b.contains("subdao_epoch_claimed = true");

    if has_program_pin && has_lockup_dc_epoch && has_checked_u128_conservation && has_signer_epoch_lock {
        return None;
    }

    let mut missing = Vec::new();
    if !has_program_pin {
        missing.push("EXPECTED_HELIUM_SUBDAO_PROGRAM_ID pin");
    }
    if !has_lockup_dc_epoch {
        missing.push("vehnt_lockup_end_ts, dc_burn_amount > 0 & subdao_epoch_id bounds");
    }
    if !has_checked_u128_conservation {
        missing.push("checked u128 DC-burn conservation & vehnt_voting_power_u128 ceiling");
    }
    if !has_signer_epoch_lock {
        missing.push("signed subdao_delegator_signer & subdao_epoch_claimed single-epoch lock");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V37_PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM_RULES[4],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` performs Helium SubDAO veHNT delegation, DC burn, or epoch utility-score settlement without {}; attackers can inflate subDAO epoch rewards or double-claim HNT treasury emissions.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

pub fn analyze_v37_perena_loopscale_launchlab_tensorswap_helium_workspace(
    files: &[ParsedSource],
) -> V37SuiteReport {
    let mut perena_numeraire_sites = 0usize;
    let mut loopscale_loan_sites = 0usize;
    let mut raydium_launchlab_sites = 0usize;
    let mut tensor_swap_sites = 0usize;
    let mut helium_subdao_sites = 0usize;
    let mut findings = Vec::new();

    for parsed in files {
        for func in &parsed.functions {
            if find_first_marker(&func.body_clean, PERENA_NUMERAIRE_MARKERS).is_some() {
                perena_numeraire_sites += 1;
                if let Some(f) = check_perena_numeraire_func(parsed, func) {
                    findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, LOOPSCALE_LOAN_MARKERS).is_some() {
                loopscale_loan_sites += 1;
                if let Some(f) = check_loopscale_loan_func(parsed, func) {
                    findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, RAYDIUM_LAUNCHLAB_MARKERS).is_some() {
                raydium_launchlab_sites += 1;
                if let Some(f) = check_raydium_launchlab_func(parsed, func) {
                    findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, TENSOR_SWAP_MARKERS).is_some() {
                tensor_swap_sites += 1;
                if let Some(f) = check_tensor_swap_func(parsed, func) {
                    findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, HELIUM_SUBDAO_MARKERS).is_some() {
                helium_subdao_sites += 1;
                if let Some(f) = check_helium_subdao_func(parsed, func) {
                    findings.push(f);
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(b.rule_id))
    });

    V37SuiteReport {
        perena_numeraire_sites,
        loopscale_loan_sites,
        raydium_launchlab_sites,
        tensor_swap_sites,
        helium_subdao_sites,
        findings,
    }
}

pub fn analyze_v37_perena_loopscale_launchlab_tensorswap_helium(
    parsed: &ParsedSource,
) -> Vec<Finding> {
    analyze_v37_perena_loopscale_launchlab_tensorswap_helium_workspace(
        std::slice::from_ref(parsed),
    )
    .findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v37_01_catches_vulnerable_perena_numeraire() {
        let src = r#"
pub fn run_perena_seed(amount_in: u64, min_out: u64) -> Result<u64> {
    swap_perena_numeraire_seed_pool_v37(amount_in, min_out)?;
    Ok(min_out)
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/perena.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V37-001");
    }

    #[test]
    fn test_v37_02_safe_perena_numeraire_zero_fp() {
        let src = r#"
pub fn run_perena_seed_safe(
    perena_numeraire_program: &AccountInfo,
    numeraire_lp_signer: &AccountInfo,
    numeraire_amp_factor: u64,
    seed_pool_peg_dev_bps: u64,
    virtual_price_before: u64,
    virtual_price_after: u64,
    amount_in: u64,
    numeraire_swap_out: u64,
    min_numeraire_swap_out: u64,
    seed_pool_paused: bool,
) -> Result<u64> {
    require_keys_eq!(*perena_numeraire_program.key, EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID);
    require!(numeraire_amp_factor >= MIN_NUMERAIRE_AMP_FACTOR && numeraire_amp_factor <= MAX_NUMERAIRE_AMP_FACTOR && seed_pool_peg_dev_bps <= MAX_SEED_POOL_PEG_DEV_BPS, ErrorCode::Amp);
    let virtual_price_before_u128 = u128::from(virtual_price_before).checked_mul(1_000_000).ok_or(ErrorCode::Overflow)?;
    let virtual_price_after_u128 = u128::from(virtual_price_after).checked_mul(1_000_000).ok_or(ErrorCode::Overflow)?;
    require!(virtual_price_after_u128 >= virtual_price_before_u128 && numeraire_swap_out >= min_numeraire_swap_out && numeraire_lp_signer.is_signer && !seed_pool_paused, ErrorCode::Peg);
    swap_perena_numeraire_seed_pool_v37(amount_in, min_numeraire_swap_out)?;
    Ok(numeraire_swap_out)
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/perena_safe.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v37_03_catches_vulnerable_loopscale_loan() {
        let src = r#"
pub fn run_loopscale(principal: u64, collateral: u64) -> Result<()> {
    fill_loopscale_orderbook_loan_v37(principal, collateral)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/loopscale.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V37-002");
    }

    #[test]
    fn test_v37_04_safe_loopscale_loan_zero_fp() {
        let src = r#"
pub fn run_loopscale_safe(
    loopscale_program: &AccountInfo,
    loopscale_borrower_signer: &AccountInfo,
    loopscale_apr_bps: u64,
    collateral_haircut_bps: u64,
    current_loan_ts: i64,
    loan_maturity_ts: i64,
    principal: u64,
    collateral_usd: u64,
    mut loopscale_loan_settled: bool,
) -> Result<()> {
    require_keys_eq!(*loopscale_program.key, EXPECTED_LOOPSCALE_PROGRAM_ID);
    require!(loopscale_apr_bps <= MAX_LOOPSCALE_APR_BPS && collateral_haircut_bps <= MAX_COLLATERAL_HAIRCUT_BPS && current_loan_ts <= loan_maturity_ts, ErrorCode::Term);
    let loan_principal_debt_u128 = u128::from(principal).checked_mul(10_000).ok_or(ErrorCode::Overflow)?;
    let haircut_collateral_u128 = u128::from(collateral_usd).checked_mul(u128::from(10_000u64.saturating_sub(collateral_haircut_bps))).ok_or(ErrorCode::Overflow)?;
    require!(loan_principal_debt_u128 <= haircut_collateral_u128 && loopscale_borrower_signer.is_signer && !loopscale_loan_settled, ErrorCode::Debt);
    loopscale_loan_settled = true;
    let _ = loopscale_loan_settled;
    fill_loopscale_orderbook_loan_v37(principal, collateral_usd)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/loopscale_safe.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v37_05_catches_vulnerable_raydium_launchlab() {
        let src = r#"
pub fn run_launchlab(quote_in: u64, min_out: u64) -> Result<u64> {
    migrate_launchlab_to_cpswap_v37(quote_in, min_out)?;
    Ok(min_out)
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/launchlab.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V37-003");
    }

    #[test]
    fn test_v37_06_safe_raydium_launchlab_zero_fp() {
        let src = r#"
pub fn run_launchlab_safe(
    raydium_launchlab_program: &AccountInfo,
    launchlab_migrator_signer: &AccountInfo,
    launchlab_quote_raised: u64,
    launchlab_migrate_threshold: u64,
    launchlab_platform_fee_bps: u64,
    current_launchlab_ts: i64,
    launchlab_vesting_cliff_ts: i64,
    base_res_before: u64,
    quote_res_before: u64,
    base_res_after: u64,
    quote_res_after: u64,
    launchlab_amount_out: u64,
    min_launchlab_amount_out: u64,
    mut launchlab_curve_migrated: bool,
) -> Result<u64> {
    require_keys_eq!(*raydium_launchlab_program.key, EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID);
    require!(launchlab_quote_raised >= launchlab_migrate_threshold && launchlab_platform_fee_bps <= MAX_LAUNCHLAB_FEE_BPS && current_launchlab_ts >= launchlab_vesting_cliff_ts, ErrorCode::Grad);
    let launchlab_k_before_u128 = u128::from(base_res_before).checked_mul(u128::from(quote_res_before)).ok_or(ErrorCode::Overflow)?;
    let launchlab_k_after_u128 = u128::from(base_res_after).checked_mul(u128::from(quote_res_after)).ok_or(ErrorCode::Overflow)?;
    require!(launchlab_k_after_u128 >= launchlab_k_before_u128 && launchlab_amount_out >= min_launchlab_amount_out && launchlab_migrator_signer.is_signer && !launchlab_curve_migrated, ErrorCode::Curve);
    launchlab_curve_migrated = true;
    let _ = launchlab_curve_migrated;
    migrate_launchlab_to_cpswap_v37(launchlab_quote_raised, min_launchlab_amount_out)?;
    Ok(launchlab_amount_out)
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/launchlab_safe.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v37_07_catches_vulnerable_tensor_swap() {
        let src = r#"
pub fn run_tensor_swap(max_price: u64) -> Result<()> {
    buy_tensor_swap_nft_pool_v37(max_price)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/tswap.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V37-004");
    }

    #[test]
    fn test_v37_08_safe_tensor_swap_zero_fp() {
        let src = r#"
pub fn run_tensor_swap_safe(
    tensor_swap_program: &AccountInfo,
    tensor_pool_owner: &AccountInfo,
    tensor_curve_delta_bps: u64,
    creator_royalty_bps: u64,
    min_creator_royalty_bps: u64,
    tensor_maker_fee_bps: u64,
    escrow_lamports: u64,
    spot_price_lamports: u64,
    nft_qty: u64,
    mut tensor_order_filled: bool,
) -> Result<()> {
    require_keys_eq!(*tensor_swap_program.key, EXPECTED_TENSOR_SWAP_PROGRAM_ID);
    require!(tensor_curve_delta_bps <= MAX_TENSOR_CURVE_DELTA_BPS && creator_royalty_bps >= min_creator_royalty_bps && tensor_maker_fee_bps <= MAX_TENSOR_MAKER_FEE_BPS, ErrorCode::Royalty);
    let tensor_escrow_paid_u128 = u128::from(escrow_lamports).checked_mul(10_000).ok_or(ErrorCode::Overflow)?;
    let tensor_total_price_u128 = u128::from(spot_price_lamports).checked_mul(u128::from(nft_qty)).ok_or(ErrorCode::Overflow)?;
    require!(tensor_escrow_paid_u128 >= tensor_total_price_u128 && tensor_pool_owner.is_signer && !tensor_order_filled, ErrorCode::Escrow);
    tensor_order_filled = true;
    let _ = tensor_order_filled;
    buy_tensor_swap_nft_pool_v37(spot_price_lamports)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/tswap_safe.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v37_09_catches_vulnerable_helium_subdao() {
        let src = r#"
pub fn run_helium_subdao(dc_burn: u64) -> Result<()> {
    claim_helium_subdao_epoch_v37(dc_burn)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/helium.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V37-005");
    }

    #[test]
    fn test_v37_10_safe_helium_subdao_zero_fp() {
        let src = r#"
pub fn run_helium_subdao_safe(
    helium_subdao_program: &AccountInfo,
    subdao_delegator_signer: &AccountInfo,
    vehnt_lockup_end_ts: i64,
    current_subdao_ts: i64,
    dc_burn_amount: u64,
    subdao_epoch_id: u64,
    current_subdao_epoch: u64,
    dc_prior: u64,
    expected_dc_burn_u128: u128,
    staked_hnt: u64,
    lockup_multiplier: u64,
    max_vehnt_voting_power_u128: u128,
    mut subdao_epoch_claimed: bool,
) -> Result<()> {
    require_keys_eq!(*helium_subdao_program.key, EXPECTED_HELIUM_SUBDAO_PROGRAM_ID);
    require!(vehnt_lockup_end_ts > current_subdao_ts && dc_burn_amount > 0 && subdao_epoch_id == current_subdao_epoch, ErrorCode::Epoch);
    let subdao_dc_burned_u128 = u128::from(dc_prior).checked_add(u128::from(dc_burn_amount)).ok_or(ErrorCode::Overflow)?;
    let vehnt_voting_power_u128 = u128::from(staked_hnt).checked_mul(u128::from(lockup_multiplier)).ok_or(ErrorCode::Overflow)?;
    require!(subdao_dc_burned_u128 >= expected_dc_burn_u128 && vehnt_voting_power_u128 <= max_vehnt_voting_power_u128 && subdao_delegator_signer.is_signer && !subdao_epoch_claimed, ErrorCode::Score);
    subdao_epoch_claimed = true;
    let _ = subdao_epoch_claimed;
    claim_helium_subdao_epoch_v37(dc_burn_amount)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/helium_safe.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v37_11_partial_guards_perena_and_loopscale_rejected() {
        let src = r#"
pub fn partial_perena(perena_numeraire_program: &AccountInfo, a: u64, b: u64) -> Result<u64> {
    require_keys_eq!(*perena_numeraire_program.key, EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID);
    swap_perena_numeraire_seed_pool_v37(a, b)?;
    Ok(b)
}
pub fn partial_loopscale(loopscale_program: &AccountInfo, a: u64, b: u64) -> Result<()> {
    require_keys_eq!(*loopscale_program.key, EXPECTED_LOOPSCALE_PROGRAM_ID);
    fill_loopscale_orderbook_loan_v37(a, b)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/partial_pl.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule_id, "SG-V37-001");
        assert_eq!(findings[1].rule_id, "SG-V37-002");
    }

    #[test]
    fn test_v37_12_partial_guards_launchlab_tensorswap_helium_rejected() {
        let src = r#"
pub fn partial_ll(raydium_launchlab_program: &AccountInfo, a: u64, b: u64) -> Result<u64> {
    require_keys_eq!(*raydium_launchlab_program.key, EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID);
    migrate_launchlab_to_cpswap_v37(a, b)?;
    Ok(b)
}
pub fn partial_ts(tensor_swap_program: &AccountInfo, a: u64) -> Result<()> {
    require_keys_eq!(*tensor_swap_program.key, EXPECTED_TENSOR_SWAP_PROGRAM_ID);
    buy_tensor_swap_nft_pool_v37(a)?;
    Ok(())
}
pub fn partial_hs(helium_subdao_program: &AccountInfo, a: u64) -> Result<()> {
    require_keys_eq!(*helium_subdao_program.key, EXPECTED_HELIUM_SUBDAO_PROGRAM_ID);
    claim_helium_subdao_epoch_v37(a)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v37/src/partial_lth.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].rule_id, "SG-V37-003");
        assert_eq!(findings[1].rule_id, "SG-V37-004");
        assert_eq!(findings[2].rule_id, "SG-V37-005");
    }

    #[test]
    fn test_v37_13_alternate_markers_detected_across_all_five_rules() {
        let src = r#"
pub fn alt1(a: u64) -> Result<()> { ramp_perena_numeraire_amp_v37(a)?; Ok(()) }
pub fn alt2(a: u64) -> Result<()> { liquidate_loopscale_loan_v37(a)?; Ok(()) }
pub fn alt3(a: u64) -> Result<()> { claim_launchlab_vesting_v37(a)?; Ok(()) }
pub fn alt4(a: u64) -> Result<()> { settle_tensor_swap_escrow_v37(a)?; Ok(()) }
pub fn alt5(a: u64) -> Result<()> { burn_helium_subdao_dc_v37(a)?; Ok(()) }
"#;
        let parsed = ParsedSource::parse("programs/v37/src/alts.rs", src);
        let findings = analyze_v37_perena_loopscale_launchlab_tensorswap_helium(&parsed);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V37-001", "SG-V37-002", "SG-V37-003", "SG-V37-004", "SG-V37-005"]);
    }

    #[test]
    fn test_v37_14_workspace_report_counts_all_five_sites_and_rules() {
        let f1 = ParsedSource::parse(
            "programs/v37/src/a.rs",
            "pub fn f1(a: u64, b: u64) -> Result<u64> { swap_perena_numeraire_seed_pool_v37(a, b)?; Ok(b) }\npub fn f2(a: u64, b: u64) -> Result<()> { fill_loopscale_orderbook_loan_v37(a, b)?; Ok(()) }\n",
        );
        let f2 = ParsedSource::parse(
            "programs/v37/src/b.rs",
            "pub fn f3(a: u64, b: u64) -> Result<u64> { migrate_launchlab_to_cpswap_v37(a, b)?; Ok(b) }\npub fn f4(a: u64) -> Result<()> { buy_tensor_swap_nft_pool_v37(a)?; Ok(()) }\n",
        );
        let f3 = ParsedSource::parse(
            "programs/v37/src/c.rs",
            "pub fn f5(a: u64) -> Result<()> { claim_helium_subdao_epoch_v37(a)?; Ok(()) }\n",
        );
        let rep = analyze_v37_perena_loopscale_launchlab_tensorswap_helium_workspace(
            &[f1, f2, f3],
        );
        assert_eq!(rep.perena_numeraire_sites, 1);
        assert_eq!(rep.loopscale_loan_sites, 1);
        assert_eq!(rep.raydium_launchlab_sites, 1);
        assert_eq!(rep.tensor_swap_sites, 1);
        assert_eq!(rep.helium_subdao_sites, 1);
        assert_eq!(rep.findings.len(), 5);
    }

    #[test]
    fn test_v37_15_descriptors_exact_count_and_unique_ids() {
        let ds = v37_rule_descriptors();
        assert_eq!(ds.len(), 5);
        assert_eq!(ds[0].id, "SG-V37-001");
        assert_eq!(ds[1].id, "SG-V37-002");
        assert_eq!(ds[2].id, "SG-V37-003");
        assert_eq!(ds[3].id, "SG-V37-004");
        assert_eq!(ds[4].id, "SG-V37-005");
    }
}
