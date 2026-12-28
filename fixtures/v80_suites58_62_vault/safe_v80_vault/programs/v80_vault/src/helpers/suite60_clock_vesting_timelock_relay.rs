// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay layer for Suite 60: Real-API Solana Clock, Slot, EpochSchedule, Vesting & Timelock Ordering Safety.
use anchor_lang::prelude::*;
use crate::sinks::suite60_clock_vesting_timelock_sinks;

pub fn relay_clock_unix_timestamp_wrap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_sinks::sink_clock_unix_timestamp_wrap(acct, amt, cap)
}

pub fn relay_vesting_cliff_zero_div(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_sinks::sink_vesting_cliff_zero_div(acct, amt, cap)
}

pub fn relay_timelock_eta_grace_window(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_sinks::sink_timelock_eta_grace_window(acct, amt, cap)
}

pub fn relay_epoch_schedule_boundary(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_sinks::sink_epoch_schedule_boundary(acct, amt, cap)
}

pub fn relay_auction_expiry_slot(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_sinks::sink_auction_expiry_slot(acct, amt, cap)
}
