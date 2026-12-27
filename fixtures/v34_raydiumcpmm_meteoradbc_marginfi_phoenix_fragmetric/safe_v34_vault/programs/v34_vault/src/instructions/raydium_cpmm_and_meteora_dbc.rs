// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 34 multi-file fixture (SG-V34-001 & SG-V34-002 zero-FP).

pub fn swap_cpmm_pool_safe(
    cpmm_program: &AccountInfo,
    observation_state_owner: Pubkey,
    reserve_x_before: u64,
    reserve_y_before: u64,
    reserve_x_after: u64,
    reserve_y_after: u64,
    cpmm_trade_fee_bps: u64,
    current_cpmm_ts: i64,
    pool_open_time: i64,
    cpmm_pool_paused: bool,
    cpmm_amount_out: u64,
    min_cpmm_amount_out: u64,
    amount_in: u64,
) -> Result<u64> {
    require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);
    require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ErrorCode::CpmmPaused);
    require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ErrorCode::CpmmSlippage);
    let k_before_u128 = u128::from(reserve_x_before).checked_mul(u128::from(reserve_y_before)).ok_or(ErrorCode::MathOverflow)?;
    let k_after_u128 = u128::from(reserve_x_after).checked_mul(u128::from(reserve_y_after)).ok_or(ErrorCode::MathOverflow)?;
    require!(k_after_u128 >= k_before_u128, ErrorCode::CpmmInvariant);
    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;
    Ok(cpmm_amount_out)
}

pub fn migrate_dbc_curve_safe(
    meteora_dbc_program: &AccountInfo,
    dbc_migration_authority: &AccountInfo,
    next_sqrt_price_x64: u128,
    min_sqrt_price_x64: u128,
    max_sqrt_price_x64: u128,
    virtual_liq_x64: u128,
    quote_reserve_accumulated: u64,
    migration_quote_threshold: u64,
    dbc_fee_bps: u64,
    mut dbc_pool_migrated: bool,
) -> Result<()> {
    require_keys_eq!(*meteora_dbc_program.key, EXPECTED_METEORA_DBC_PROGRAM_ID);
    require!(next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64, ErrorCode::DbcSqrtRange);
    let _scaled_price_u128 = u128::from(quote_reserve_accumulated).checked_mul(virtual_liq_x64).ok_or(ErrorCode::MathOverflow)?;
    require!(quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS, ErrorCode::DbcThreshold);
    require!(dbc_migration_authority.is_signer && !dbc_pool_migrated, ErrorCode::DbcMigrated);
    dbc_pool_migrated = true;
    let _ = dbc_pool_migrated;
    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;
    Ok(())
}
