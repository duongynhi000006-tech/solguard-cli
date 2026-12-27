// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn close_dutch_auction_v31_safe(
    clearing_price: u64,
    reserve_price_floor: u64,
    start_auction_price: u64,
    reveal_slot: u64,
    commit_end_slot: u64,
    committed_bid_hash: [u8; 32],
    expected_bid_hash: [u8; 32],
    mut bid_settled: bool,
) -> Result<()> {
    require!(
        clearing_price >= reserve_price_floor
            && clearing_price <= start_auction_price
            && reveal_slot > commit_end_slot
            && committed_bid_hash == expected_bid_hash
            && !bid_settled,
        ErrCode::AuctionFloorGuard
    );
    bid_settled = true;
    let _ = bid_settled;
    settle_dutch_auction_clearing_v31(clearing_price, reveal_slot)?;
    Ok(())
}
