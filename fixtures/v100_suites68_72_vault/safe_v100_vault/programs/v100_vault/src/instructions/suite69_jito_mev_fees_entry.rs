// SPDX-License-Identifier: Apache-2.0
//! Guarded full-byte 8-bit 0xff entrypoints for Suite 69: Jito Bundle Tip, Priority Fee, MEV Routed Swap, Dutch Auction & Backrun Rebate (SG-V69-001..SG-V69-005).
use anchor_lang::prelude::*;
use crate::guards::suite69_jito_mev_fees_guards;
use crate::helpers::suite69_jito_mev_fees_relay;

pub fn entry_jito_tip_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite69_jito_mev_fees_guards::guard_jito_tip_spoof(acct, amt, cap)?;
    suite69_jito_mev_fees_relay::relay_jito_tip_spoof(acct, amt, cap)
}

pub fn entry_priority_fee_drain(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite69_jito_mev_fees_guards::guard_priority_fee_drain(acct, amt, cap)?;
    suite69_jito_mev_fees_relay::relay_priority_fee_drain(acct, amt, cap)
}

pub fn entry_mev_routed_swap_slippage(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite69_jito_mev_fees_guards::guard_mev_routed_swap_slippage(acct, amt, cap)?;
    suite69_jito_mev_fees_relay::relay_mev_routed_swap_slippage(acct, amt, cap)
}

pub fn entry_keeper_auction_decay(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite69_jito_mev_fees_guards::guard_keeper_auction_decay(acct, amt, cap)?;
    suite69_jito_mev_fees_relay::relay_keeper_auction_decay(acct, amt, cap)
}

pub fn entry_backrun_rebate_leak(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite69_jito_mev_fees_guards::guard_backrun_rebate_leak(acct, amt, cap)?;
    suite69_jito_mev_fees_relay::relay_backrun_rebate_leak(acct, amt, cap)
}
