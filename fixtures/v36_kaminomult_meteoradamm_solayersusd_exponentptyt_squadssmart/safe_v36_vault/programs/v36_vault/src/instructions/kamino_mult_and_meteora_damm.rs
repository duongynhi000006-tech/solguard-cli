// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 36 multi-file fixture (SG-V36-001 & SG-V36-002 zero-FP).

pub fn run_kamino_multiply_loop_safe(
    kamino_multiply_program: &AccountInfo,
    multiply_user_owner: &AccountInfo,
    multiply_ltv_bps: u64,
    max_multiply_ltv_bps: u64,
    multiply_flash_fee_bps: u64,
    collateral_usd: u64,
    borrow_amt: u64,
    multiply_swap_out: u64,
    min_multiply_swap_out: u64,
    multiply_loop_paused: bool,
) -> Result<()> {
    require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);
    require!(multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS, ErrorCode::MultiplyLtv);
    let leveraged_debt_u128 = u128::from(borrow_amt).checked_mul(10_000).ok_or(ErrorCode::MathOverflow)?;
    let max_leveraged_debt_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_multiply_ltv_bps)).ok_or(ErrorCode::MathOverflow)?;
    require!(leveraged_debt_u128 <= max_leveraged_debt_u128 && multiply_swap_out >= min_multiply_swap_out, ErrorCode::MultiplyDebt);
    require!(multiply_user_owner.is_signer && !multiply_loop_paused, ErrorCode::MultiplyAuth);
    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;
    Ok(())
}

pub fn run_meteora_damm_v2_swap_safe(
    meteora_damm_program: &AccountInfo,
    damm_v2_position_owner: &AccountInfo,
    damm_v2_fee_bps: u64,
    min_damm_v2_fee_bps: u64,
    max_damm_v2_fee_bps: u64,
    current_damm_v2_ts: i64,
    damm_v2_activation_ts: i64,
    damm_v2_sqrt_price_x64: u128,
    min_damm_v2_sqrt_x64: u128,
    max_damm_v2_sqrt_x64: u128,
    split_numerator_bps: u64,
    damm_v2_out: u64,
    min_damm_v2_out: u64,
    damm_v2_pool_locked: bool,
    amount_in: u64,
) -> Result<u64> {
    require_keys_eq!(*meteora_damm_program.key, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID);
    require!(damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts, ErrorCode::DammFee);
    let _net_amount_u128 = u128::from(amount_in).checked_mul(u128::from(10_000u64.saturating_sub(damm_v2_fee_bps))).ok_or(ErrorCode::MathOverflow)?;
    require!(damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64 && damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64 && split_numerator_bps <= 10_000, ErrorCode::DammSqrt);
    require!(damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked, ErrorCode::DammAuth);
    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;
    Ok(damm_v2_out)
}
