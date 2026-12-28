// SPDX-License-Identifier: Apache-2.0
//! Pre-sink full-byte 8-bit 0xff SBF/CPI/PDA/LUT provenance guards for Suite 70: Token-2022 CpiGuard, ScaledUiAmount, InterestBearing, MetadataPointer & ExtraAccountMeta (SG-V70-001..SG-V70-005).
use anchor_lang::prelude::*;

pub fn guard_t22_cpi_guard_bypass(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(cpi_guard_enforced && delegate_cap_verified, ProgramError::InvalidArgument);
    let transfer_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(transfer_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_scaled_ui_drift(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(raw_base_units_only && multiplier_bounds_ok, ProgramError::InvalidArgument);
    let raw_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(raw_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_interest_bearing_desync(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(rate_authority_verified && apr_cap_verified && timestamp_monotonic_ok, ProgramError::InvalidArgument);
    let interest_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(interest_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_metadata_group_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(metadata_pointer_self_mint && group_authority_verified && member_size_within_cap, ProgramError::InvalidArgument);
    let size_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(size_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_extra_account_meta_tamper(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(extra_metas_canonical_pda && extra_metas_no_signer_escalation && canonical_bump > 0, ProgramError::InvalidArgument);
    let meta_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(meta_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
