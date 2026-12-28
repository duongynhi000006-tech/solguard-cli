// SPDX-License-Identifier: Apache-2.0
//! Guarded entrypoints passing full 6-bit 0x3f CFG/AST provenance for Suite 60: Real-API Solana Clock, Slot, EpochSchedule, Vesting & Timelock Ordering Safety.
use anchor_lang::prelude::*;
use crate::guards::suite60_clock_vesting_timelock_guards;
use crate::helpers::suite60_clock_vesting_timelock_relay;

pub fn entry_clock_unix_timestamp_wrap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_guards::guard_clock_unix_timestamp_wrap(acct, amt, cap)?;
    suite60_clock_vesting_timelock_relay::relay_clock_unix_timestamp_wrap(acct, amt, cap)
}

pub fn entry_vesting_cliff_zero_div(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_guards::guard_vesting_cliff_zero_div(acct, amt, cap)?;
    suite60_clock_vesting_timelock_relay::relay_vesting_cliff_zero_div(acct, amt, cap)
}

pub fn entry_timelock_eta_grace_window(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_guards::guard_timelock_eta_grace_window(acct, amt, cap)?;
    suite60_clock_vesting_timelock_relay::relay_timelock_eta_grace_window(acct, amt, cap)
}

pub fn entry_epoch_schedule_boundary(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_guards::guard_epoch_schedule_boundary(acct, amt, cap)?;
    suite60_clock_vesting_timelock_relay::relay_epoch_schedule_boundary(acct, amt, cap)
}

pub fn entry_auction_expiry_slot(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite60_clock_vesting_timelock_guards::guard_auction_expiry_slot(acct, amt, cap)?;
    suite60_clock_vesting_timelock_relay::relay_auction_expiry_slot(acct, amt, cap)
}
