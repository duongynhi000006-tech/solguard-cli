// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay hops for Suite 69: Jito Bundle Tip, Priority Fee, MEV Routed Swap, Dutch Auction & Backrun Rebate (SG-V69-001..SG-V69-005).
use anchor_lang::prelude::*;
use crate::sinks::suite69_jito_mev_fees_sinks;

pub fn relay_jito_tip_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite69_jito_mev_fees_sinks::sink_jito_tip_spoof(acct, amt)
}

pub fn relay_priority_fee_drain(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite69_jito_mev_fees_sinks::sink_priority_fee_drain(acct, amt)
}

pub fn relay_mev_routed_swap_slippage(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite69_jito_mev_fees_sinks::sink_mev_routed_swap_slippage(acct, amt)
}

pub fn relay_keeper_auction_decay(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite69_jito_mev_fees_sinks::sink_keeper_auction_decay(acct, amt)
}

pub fn relay_backrun_rebate_leak(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite69_jito_mev_fees_sinks::sink_backrun_rebate_leak(acct, amt)
}
