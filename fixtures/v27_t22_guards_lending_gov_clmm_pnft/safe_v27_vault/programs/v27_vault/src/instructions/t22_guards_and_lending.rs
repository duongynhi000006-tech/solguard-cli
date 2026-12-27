use anchor_lang::prelude::*;

pub fn execute_memo_gated_payout_safe(
    token_account: &AccountInfo,
    memo_program: &AccountInfo,
    memo_ix: &AccountInfo,
    cpi_guard_locked: bool,
    require_incoming_transfer_memos: bool,
    amount: u64,
) -> Result<()> {
    require!(
        cpi_guard_locked && require_incoming_transfer_memos,
        ErrCode::CpiGuardOrMemoDisabled
    );
    require_keys_eq!(*memo_program.key, spl_memo::ID);
    dispatch_cpi_guarded_transfer(token_account, memo_ix, amount)?;
    Ok(())
}

pub fn process_underwater_seize_safe(
    repay_amount: u64,
    total_debt: u64,
    max_close_factor_repay: u64,
    close_factor_bps: u64,
    liquidation_bonus_bps: u64,
    protocol_reserves: u64,
    bad_debt_reserve_floor: u64,
) -> Result<u64> {
    require!(
        liquidation_bonus_bps <= MAX_LIQ_BONUS_BPS && close_factor_bps <= MAX_CLOSE_FACTOR_BPS,
        ErrCode::LiqParam
    );
    require!(
        repay_amount <= max_close_factor_repay && protocol_reserves >= bad_debt_reserve_floor,
        ErrCode::CloseOrFloor
    );
    let _seized_u128 = (repay_amount as u128)
        .checked_mul(10_000u128 + liquidation_bonus_bps as u128)
        .ok_or(ErrCode::Overflow)?
        .div_ceil(10_000u128);
    let seized = compute_liquidation_bonus_seize(repay_amount, total_debt, liquidation_bonus_bps);
    Ok(seized)
}
