// SPDX-License-Identifier: Apache-2.0
//! Cross-file 6-bit CFG-ordered guard sanitizers for Suite 60: Real-API Solana Clock, Slot, EpochSchedule, Vesting & Timelock Ordering Safety.
use anchor_lang::prelude::*;

pub fn guard_clock_unix_timestamp_wrap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*clock_sysvar.key, sysvar::clock::ID);
    require!(monotonic_ts_ok && unix_timestamp >= 0, ProgramError::InvalidArgument);
    let duration_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_duration_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(duration_u128 <= max_duration_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_vesting_cliff_zero_div(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vesting_prog.key, crate::ID);
    require!(duration > 0 && cliff_reached && claimed <= total, ProgramError::InvalidArgument);
    let vested_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let vested_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(vested_u128 <= vested_cap_u128 && beneficiary.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_timelock_eta_grace_window(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*gov_prog.key, crate::ID);
    require!(eta_reached && within_grace_window && timelock_not_executed, ProgramError::InvalidArgument);
    let delay_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_delay_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(delay_u128 >= min_delay_u128 && governance.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_epoch_schedule_boundary(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*epoch_sysvar.key, sysvar::epoch_schedule::ID);
    require!(epoch_boundary_verified && current_epoch >= target_epoch, ProgramError::InvalidArgument);
    let epoch_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_epoch_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(epoch_u128 <= max_epoch_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_auction_expiry_slot(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*market_prog.key, crate::ID);
    require!(slot_not_expired && clearing_price_floor_ok && min_amount_out > 0, ProgramError::InvalidArgument);
    let clearing_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let floor_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(clearing_u128 >= floor_u128 && bidder.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
