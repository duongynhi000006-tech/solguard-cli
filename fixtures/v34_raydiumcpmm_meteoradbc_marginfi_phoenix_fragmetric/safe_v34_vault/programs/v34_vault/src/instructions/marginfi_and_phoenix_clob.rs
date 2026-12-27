// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 34 multi-file fixture (SG-V34-003 & SG-V34-004 zero-FP).

pub fn borrow_marginfi_bank_safe(
    marginfi_program: &AccountInfo,
    marginfi_authority: &AccountInfo,
    asset_weight_maint_bps: u64,
    asset_weight_init_max_bps: u64,
    liability_weight_maint_bps: u64,
    bank_is_isolated: bool,
    active_liability_banks: u64,
    collateral_usd: u64,
    borrow_usd: u64,
    bank_borrow_after: u64,
    bank_borrow_limit: u64,
    marginfi_account_disabled: bool,
) -> Result<()> {
    require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID);
    require!(asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1), ErrorCode::MarginfiWeights);
    let weighted_assets_u128 = u128::from(collateral_usd).checked_mul(u128::from(asset_weight_maint_bps)).ok_or(ErrorCode::MathOverflow)? / 10_000;
    let weighted_liabilities_u128 = u128::from(borrow_usd).checked_mul(u128::from(liability_weight_maint_bps)).ok_or(ErrorCode::MathOverflow)? / 10_000;
    require!(weighted_assets_u128 >= weighted_liabilities_u128, ErrorCode::MarginfiHealth);
    require!(marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled, ErrorCode::MarginfiCap);
    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;
    Ok(())
}

pub fn place_phoenix_limit_safe(
    phoenix_program: &AccountInfo,
    phoenix_trader: &AccountInfo,
    seat_status: u64,
    phoenix_market_status: u64,
    price_in_ticks: u64,
    num_base_lots: u64,
    phoenix_maker_key: Pubkey,
    phoenix_taker_key: Pubkey,
    quote_lots_filled: u64,
    min_quote_lots_out: u64,
) -> Result<()> {
    require_keys_eq!(*phoenix_program.key, EXPECTED_PHOENIX_CLOB_PROGRAM_ID);
    require!(phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE, ErrorCode::PhoenixSeat);
    require!(price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key, ErrorCode::PhoenixTickStp);
    let _notional_u128 = u128::from(price_in_ticks).checked_mul(u128::from(num_base_lots)).ok_or(ErrorCode::MathOverflow)?;
    require!(quote_lots_filled >= min_quote_lots_out, ErrorCode::PhoenixMinQuote);
    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;
    Ok(())
}
