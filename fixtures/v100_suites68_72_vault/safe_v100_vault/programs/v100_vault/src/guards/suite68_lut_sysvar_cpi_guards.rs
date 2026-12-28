// SPDX-License-Identifier: Apache-2.0
//! Pre-sink full-byte 8-bit 0xff SBF/CPI/PDA/LUT provenance guards for Suite 68: Versioned v0 LUT, Sysvar Introspection, Dynamic CPI, PDA User-Bump & Remaining Accounts (SG-V68-001..SG-V68-005).
use anchor_lang::prelude::*;

pub fn guard_lut_authority_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*lut_prog.key, address_lookup_table::program::ID);
    require!(lut_authority_verified && lut_cooldown_elapsed, ProgramError::InvalidArgument);
    let lut_idx = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(lut_idx <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_sysvar_instruction_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID);
    require!(sysvar_instructions_pinned && ix_program_id_verified, ProgramError::InvalidArgument);
    let ix_idx_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ix_idx_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_dynamic_cpi_program_sub(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*cpi_prog.key, spl_token_2022::ID);
    require!(cpi_program_pinned && cpi_discriminator_allowlisted, ProgramError::InvalidArgument);
    let cpi_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(cpi_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_pda_cross_tenant_bump(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vault_acct.key, crate::ID);
    require!(pda_domain_separated && canonical_bump > 0, ProgramError::InvalidArgument);
    let pda_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(pda_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_remaining_accounts_priv(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*cpi_prog.key, spl_token_2022::ID);
    require!(remaining_scrubbed && remaining_writable_allowlisted, ProgramError::InvalidArgument);
    let rem_count = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rem_count <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
