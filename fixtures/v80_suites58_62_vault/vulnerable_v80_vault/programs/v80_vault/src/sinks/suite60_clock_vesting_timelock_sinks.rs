// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 60: Real-API Solana Clock, Slot, EpochSchedule, Vesting & Timelock Ordering Safety (SG-V60-001..SG-V60-005).
use anchor_lang::prelude::*;

pub fn sink_clock_unix_timestamp_wrap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _now = Clock::from_account_info(acct)?.unix_timestamp;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_vesting_cliff_zero_div(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _v = calculate_vested_amount(acct, amt, cap)?;
    let _ = _v;
    Ok(())
}

pub fn sink_timelock_eta_grace_window(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    execute_timelock_transaction(acct, amt, cap)?;
    Ok(())
    Ok(())
}

pub fn sink_epoch_schedule_boundary(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _sched = EpochSchedule::get()?;
    let _ = (acct, amt, cap, _sched);
    Ok(())
}

pub fn sink_auction_expiry_slot(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    settle_dutch_auction(acct, amt, cap)?;
    Ok(())
    Ok(())
}
