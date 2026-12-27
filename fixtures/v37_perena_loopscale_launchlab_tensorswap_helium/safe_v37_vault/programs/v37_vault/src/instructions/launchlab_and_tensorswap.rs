// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 37 multi-file fixture (SG-V37-003 & SG-V37-004 zero-FP).

pub fn run_launchlab_cpswap_migration_safe(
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
    require!(launchlab_quote_raised >= launchlab_migrate_threshold && launchlab_platform_fee_bps <= MAX_LAUNCHLAB_FEE_BPS && current_launchlab_ts >= launchlab_vesting_cliff_ts, ErrorCode::LaunchLabGrad);
    let launchlab_k_before_u128 = u128::from(base_res_before).checked_mul(u128::from(quote_res_before)).ok_or(ErrorCode::MathOverflow)?;
    let launchlab_k_after_u128 = u128::from(base_res_after).checked_mul(u128::from(quote_res_after)).ok_or(ErrorCode::MathOverflow)?;
    require!(launchlab_k_after_u128 >= launchlab_k_before_u128 && launchlab_amount_out >= min_launchlab_amount_out && launchlab_migrator_signer.is_signer && !launchlab_curve_migrated, ErrorCode::LaunchLabCurve);
    launchlab_curve_migrated = true;
    let _ = launchlab_curve_migrated;
    migrate_launchlab_to_cpswap_v37(launchlab_quote_raised, min_launchlab_amount_out)?;
    Ok(launchlab_amount_out)
}

pub fn run_tensor_swap_nft_buy_safe(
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
    require!(tensor_curve_delta_bps <= MAX_TENSOR_CURVE_DELTA_BPS && creator_royalty_bps >= min_creator_royalty_bps && tensor_maker_fee_bps <= MAX_TENSOR_MAKER_FEE_BPS, ErrorCode::TensorRoyalty);
    let tensor_escrow_paid_u128 = u128::from(escrow_lamports).checked_mul(10_000).ok_or(ErrorCode::MathOverflow)?;
    let tensor_total_price_u128 = u128::from(spot_price_lamports).checked_mul(u128::from(nft_qty)).ok_or(ErrorCode::MathOverflow)?;
    require!(tensor_escrow_paid_u128 >= tensor_total_price_u128 && tensor_pool_owner.is_signer && !tensor_order_filled, ErrorCode::TensorEscrow);
    tensor_order_filled = true;
    let _ = tensor_order_filled;
    buy_tensor_swap_nft_pool_v37(spot_price_lamports)?;
    Ok(())
}
