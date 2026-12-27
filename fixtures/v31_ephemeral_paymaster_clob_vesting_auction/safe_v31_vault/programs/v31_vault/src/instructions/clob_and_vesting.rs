// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn fill_clob_book_v31_safe(
    maker_owner: Pubkey,
    taker_owner: Pubkey,
    limit_price: u64,
    tick_size: u64,
    is_post_only: bool,
    bid_price: u64,
    best_ask_price: u64,
    order_qty: u64,
) -> Result<()> {
    require!(
        maker_owner != taker_owner
            && tick_size > 0
            && limit_price % tick_size == 0
            && (!is_post_only || bid_price < best_ask_price),
        ErrCode::ClobGuard
    );
    let _order_notional = (limit_price as u128)
        .checked_mul(order_qty as u128)
        .ok_or(ErrCode::Overflow)?;
    match_clob_orderbook_fill(limit_price, order_qty)?;
    Ok(())
}

pub fn revoke_vesting_stream_v31_safe(
    vesting_admin: &AccountInfo,
    current_ts: i64,
    cliff_ts: i64,
    start_ts: i64,
    end_ts: i64,
    total_allocated: u64,
    withdrawn_amount: u64,
    claimable_amount: u64,
    is_cancelable: bool,
    mut stream_canceled: bool,
) -> Result<()> {
    let remaining_stream_cap = total_allocated.checked_sub(withdrawn_amount).ok_or(ErrCode::Overflow)?;
    require!(
        current_ts >= cliff_ts && end_ts > start_ts && claimable_amount <= remaining_stream_cap && vesting_admin.is_signer && is_cancelable && !stream_canceled,
        ErrCode::VestingCancelGuard
    );
    stream_canceled = true;
    let _ = stream_canceled;
    cancel_token_vesting_stream_v31(vesting_admin, claimable_amount)?;
    Ok(())
}
