// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn fill_clob_book_v31_vuln(limit_price: u64, order_qty: u64) -> Result<()> {
    match_clob_orderbook_fill(limit_price, order_qty)?;
    Ok(())
}

pub fn revoke_vesting_stream_v31_vuln(
    vesting_admin: &AccountInfo,
    claimable_amount: u64,
) -> Result<()> {
    cancel_token_vesting_stream_v31(vesting_admin, claimable_amount)?;
    Ok(())
}
