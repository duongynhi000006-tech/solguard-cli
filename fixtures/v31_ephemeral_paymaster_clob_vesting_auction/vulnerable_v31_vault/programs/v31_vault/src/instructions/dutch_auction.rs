// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn close_dutch_auction_v31_vuln(clearing_price: u64, reveal_slot: u64) -> Result<()> {
    settle_dutch_auction_clearing_v31(clearing_price, reveal_slot)?;
    Ok(())
}
