// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 37 multi-file fixture (SG-V37-001 & SG-V37-002 zero-FP).

pub fn run_perena_seed_pool_swap_safe(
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
    require!(numeraire_amp_factor >= MIN_NUMERAIRE_AMP_FACTOR && numeraire_amp_factor <= MAX_NUMERAIRE_AMP_FACTOR && seed_pool_peg_dev_bps <= MAX_SEED_POOL_PEG_DEV_BPS, ErrorCode::PerenaAmp);
    let virtual_price_before_u128 = u128::from(virtual_price_before).checked_mul(1_000_000).ok_or(ErrorCode::MathOverflow)?;
    let virtual_price_after_u128 = u128::from(virtual_price_after).checked_mul(1_000_000).ok_or(ErrorCode::MathOverflow)?;
    require!(virtual_price_after_u128 >= virtual_price_before_u128 && numeraire_swap_out >= min_numeraire_swap_out, ErrorCode::PerenaPeg);
    require!(numeraire_lp_signer.is_signer && !seed_pool_paused, ErrorCode::PerenaAuth);
    swap_perena_numeraire_seed_pool_v37(amount_in, min_numeraire_swap_out)?;
    Ok(numeraire_swap_out)
}

pub fn run_loopscale_orderbook_fill_safe(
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
    require!(loopscale_apr_bps <= MAX_LOOPSCALE_APR_BPS && collateral_haircut_bps <= MAX_COLLATERAL_HAIRCUT_BPS && current_loan_ts <= loan_maturity_ts, ErrorCode::LoopscaleTerm);
    let loan_principal_debt_u128 = u128::from(principal).checked_mul(10_000).ok_or(ErrorCode::MathOverflow)?;
    let haircut_collateral_u128 = u128::from(collateral_usd).checked_mul(u128::from(10_000u64.saturating_sub(collateral_haircut_bps))).ok_or(ErrorCode::MathOverflow)?;
    require!(loan_principal_debt_u128 <= haircut_collateral_u128 && loopscale_borrower_signer.is_signer && !loopscale_loan_settled, ErrorCode::LoopscaleDebt);
    loopscale_loan_settled = true;
    let _ = loopscale_loan_settled;
    fill_loopscale_orderbook_loan_v37(principal, collateral_usd)?;
    Ok(())
}
