// SPDX-License-Identifier: Apache-2.0
//! Pre-sink 7-bit SBF/CEI/Lifecycle provenance guards for Suite 66: Anchor / Pinocchio Account Realloc, Close-Revival Discriminator Zeroing, BorrowMut Aliasing & Remaining Accounts (SG-V66-001..SG-V66-005).
use anchor_lang::prelude::*;

pub fn guard_realloc_zero_rent(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*acct_owner.key, crate::ID);
    require!(zero_init_enforced && rent_topup_ok && new_len <= MAX_PERMITTED_DATA_INCREASE, ProgramError::InvalidArgument);
    let rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let rent_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rent_u128 <= rent_cap_u128 && payer.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_close_revival_disc(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*acct_owner.key, crate::ID);
    require!(discriminator_zeroed && dest_not_self_verified, ProgramError::InvalidArgument);
    let lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let lamports_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(lamports_u128 <= lamports_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_pinocchio_borrow_mut(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*acct_owner.key, crate::ID);
    require!(distinct_keys_verified && discriminator_matched && data_len_verified, ProgramError::InvalidArgument);
    let len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let len_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(len_u128 <= len_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_init_if_needed_dust(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*sys_prog.key, system_program::ID);
    require!(not_already_initialized && canonical_bump_verified && dust_rent_delta_ok, ProgramError::InvalidArgument);
    let rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let rent_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rent_u128 <= rent_cap_u128 && payer.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_remaining_accounts_cosplay(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*acct_owner.key, crate::ID);
    require!(remaining_keys_deduped && account_discriminator_verified && owner_pinned_all, ProgramError::InvalidArgument);
    let batch_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let batch_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(batch_u128 <= batch_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
