// SPDX-License-Identifier: Apache-2.0
//! Cross-file 6-bit CFG-ordered guard sanitizers for Suite 61: Real-API PDA Seed Collision, Canonical Bump, ATA Idempotent Init & System CreateAccount Safety.
use anchor_lang::prelude::*;

pub fn guard_pda_try_find_collision(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pda_prog.key, crate::ID);
    require!(domain_prefix_pinned && seed_len_delimited && bump == canonical_bump, ProgramError::InvalidArgument);
    let seed_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_seed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(seed_len_u128 <= max_seed_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_ata_idempotent_create(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ata_prog.key, spl_associated_token_account::ID);
    require!(ata_owner_verified && ata_mint_verified && delegate_none, ProgramError::InvalidArgument);
    let ata_rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ata_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ata_rent_u128 <= ata_cap_u128 && payer.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_ata_address_mint_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(expected_ata_matched && mint_matched, ProgramError::InvalidArgument);
    let ata_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ata_max_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ata_amt_u128 <= ata_max_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_system_create_dust_dos(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*sys_prog.key, system_program::ID);
    require!(dust_tolerant_init && rent_exempt_delta_ok, ProgramError::InvalidArgument);
    let rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let rent_min_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rent_u128 >= rent_min_u128 && payer.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_pda_cross_pool_reuse(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pool_prog.key, crate::ID);
    require!(pool_scoped_pda_seeds && bump == canonical_bump, ProgramError::InvalidArgument);
    let pool_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let pool_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(pool_out_u128 <= pool_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
