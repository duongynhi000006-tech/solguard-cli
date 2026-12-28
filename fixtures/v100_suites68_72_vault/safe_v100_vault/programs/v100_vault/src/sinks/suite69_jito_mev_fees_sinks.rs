// SPDX-License-Identifier: Apache-2.0
//! Real-API sink hops for Suite 69: Jito Bundle Tip, Priority Fee, MEV Routed Swap, Dutch Auction & Backrun Rebate (SG-V69-001..SG-V69-005).
use anchor_lang::prelude::*;

pub fn sink_jito_tip_spoof(acct: &AccountInfo, tip_lamports: u64) -> Result<()> {
    settle_jito_bundle_tip(acct, tip_lamports)?;
    Ok(())
}

pub fn sink_priority_fee_drain(acct: &AccountInfo, priority_fee: u64) -> Result<()> {
    reimburse_keeper_priority_fee(acct, priority_fee)?;
    Ok(())
}

pub fn sink_mev_routed_swap_slippage(acct: &AccountInfo, amount: u64) -> Result<()> {
    execute_routed_swap_settlement(acct, amount)?;
    Ok(())
}

pub fn sink_keeper_auction_decay(acct: &AccountInfo, price: u64) -> Result<()> {
    fill_keeper_dutch_auction(acct, price)?;
    Ok(())
}

pub fn sink_backrun_rebate_leak(acct: &AccountInfo, rebate: u64) -> Result<()> {
    distribute_mev_surplus_rebate(acct, rebate)?;
    Ok(())
}
