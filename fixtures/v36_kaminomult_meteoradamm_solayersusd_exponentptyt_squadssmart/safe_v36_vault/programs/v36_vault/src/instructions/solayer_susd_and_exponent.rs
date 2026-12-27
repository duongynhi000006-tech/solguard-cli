// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 36 multi-file fixture (SG-V36-003 & SG-V36-004 zero-FP).

pub fn run_solayer_susd_mint_safe(
    solayer_susd_program: &AccountInfo,
    susd_holder_authority: &AccountInfo,
    susd_yield_index: u64,
    prev_susd_yield_index: u64,
    max_susd_yield_index: u64,
    epoch_redeemed_susd: u64,
    max_epoch_susd_cap: u64,
    tbill_reserve_usd: u64,
    susd_total_supply: u64,
    mut susd_epoch_settled: bool,
    deposit_usdc: u64,
) -> Result<()> {
    require_keys_eq!(*solayer_susd_program.key, EXPECTED_SOLAYER_SUSD_PROGRAM_ID);
    require!(susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap, ErrorCode::SusdIndex);
    let susd_backing_u128 = u128::from(tbill_reserve_usd).checked_mul(1_000_000).ok_or(ErrorCode::MathOverflow)?;
    let susd_liability_u128 = u128::from(susd_total_supply).checked_mul(u128::from(susd_yield_index)).ok_or(ErrorCode::MathOverflow)?;
    require!(susd_backing_u128 >= susd_liability_u128 && susd_holder_authority.is_signer && !susd_epoch_settled, ErrorCode::SusdSolvency);
    susd_epoch_settled = true;
    let _ = susd_epoch_settled;
    mint_solayer_susd_v36(deposit_usdc)?;
    Ok(())
}

pub fn run_exponent_pt_yt_strip_safe(
    exponent_pt_yt_program: &AccountInfo,
    exponent_user_signer: &AccountInfo,
    current_pt_yt_ts: i64,
    pt_yt_maturity_ts: i64,
    is_maturity_redeem: bool,
    implied_apy_bps: u64,
    sy_amount: u64,
    sy_exchange_rate: u64,
    pt_amount_out: u64,
    min_pt_amount_out: u64,
    pt_yt_market_expired_for_strip: bool,
) -> Result<()> {
    require_keys_eq!(*exponent_pt_yt_program.key, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID);
    require!((current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS, ErrorCode::ExpMaturity);
    let pt_minted_u128 = u128::from(sy_amount).checked_mul(u128::from(sy_exchange_rate)).ok_or(ErrorCode::MathOverflow)?;
    let yt_minted_u128 = pt_minted_u128;
    require!(pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out, ErrorCode::ExpStrip);
    require!(exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip, ErrorCode::ExpAuth);
    strip_exponent_pt_yt_v36(sy_amount)?;
    Ok(())
}
