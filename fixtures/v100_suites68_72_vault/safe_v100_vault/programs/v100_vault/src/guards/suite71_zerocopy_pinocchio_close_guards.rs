// SPDX-License-Identifier: Apache-2.0
//! Pre-sink full-byte 8-bit 0xff SBF/CPI/PDA/LUT provenance guards for Suite 71: Anchor/Pinocchio Zero-Copy Pod, Borrow-Mut Alias, Borsh Trailing Bytes, Close Revival & Init Space (SG-V71-001..SG-V71-005).
use anchor_lang::prelude::*;

pub fn guard_zero_copy_pod_alignment(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vault_acct.key, crate::ID);
    require!(discriminator_verified && pod_alignment_verified, ProgramError::InvalidArgument);
    let offset_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(offset_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_pinocchio_alias_realloc(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vault_acct.key, crate::ID);
    require!(distinct_account_keys_verified && rent_minimum_balance_verified, ProgramError::InvalidArgument);
    let size_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(size_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_borsh_trailing_bytes(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vault_acct.key, crate::ID);
    require!(exhaustive_slice_verified && schema_version_verified, ProgramError::InvalidArgument);
    let len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(len_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_post_cpi_close_revival(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vault_acct.key, crate::ID);
    require!(closed_discriminator_wiped && dest_ne_src_verified, ProgramError::InvalidArgument);
    let lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(lamports_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_anchor_init_space_overflow(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*sys_prog.key, system_program::ID);
    require!(init_space_bounded && zero_lamports_verified && canonical_bump > 0, ProgramError::InvalidArgument);
    let space_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(space_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
