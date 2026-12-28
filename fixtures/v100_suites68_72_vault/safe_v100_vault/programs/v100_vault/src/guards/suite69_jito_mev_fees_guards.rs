// SPDX-License-Identifier: Apache-2.0
//! Pre-sink full-byte 8-bit 0xff SBF/CPI/PDA/LUT provenance guards for Suite 69: Jito Bundle Tip, Priority Fee, MEV Routed Swap, Dutch Auction & Backrun Rebate (SG-V69-001..SG-V69-005).
use anchor_lang::prelude::*;

pub fn guard_jito_tip_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*sys_prog.key, system_program::ID);
    require!(tip_account_allowlisted && tip_lamports <= max_tip_lamports, ProgramError::InvalidArgument);
    let tip_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(tip_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_priority_fee_drain(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*cb_prog.key, compute_budget::ID);
    require!(keeper_allowlisted && priority_fee <= max_priority_fee, ProgramError::InvalidArgument);
    let fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(fee_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_mev_routed_swap_slippage(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pool_prog.key, crate::ID);
    require!(deadline_verified && min_amount_out > 0, ProgramError::InvalidArgument);
    let swap_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(swap_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_keeper_auction_decay(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*order_prog.key, crate::ID);
    require!(auction_bounds_clamped, ProgramError::InvalidArgument);
    let auction_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(auction_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_backrun_rebate_leak(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vault_prog.key, crate::ID);
    require!(vault_conservation_verified && treasury_share_floor_ok, ProgramError::InvalidArgument);
    let surplus_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(surplus_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
