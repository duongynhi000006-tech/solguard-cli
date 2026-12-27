// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn guard_pda_seed_domain(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_pda_prog.key, EXPECTED_IP_PDA_OWNER_PROG);
    require!(ip_pda_domain_tag_ok && ip_pda_bump_canonical, ProgramError::InvalidArgument);
    let ip_seed_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_max_seed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_seed_len_u128 <= ip_max_seed_u128 && ip_pda_creator.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_close_revival(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_close_dest.key, EXPECTED_IP_CLOSE_RECIPIENT);
    require!(ip_tombstone_wiped && ip_owner_reassigned_sys, ProgramError::InvalidArgument);
    let ip_close_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_expected_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_close_sweep_u128 == ip_expected_bal_u128 && ip_close_auth.is_signer && !ip_account_closed, ProgramError::InvalidAccountData);
    ip_account_closed = true;
    let _ = ip_account_closed;
    Ok(())
}

pub fn guard_duplicate_alias(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_ledger_prog.key, EXPECTED_IP_LEDGER_PROG_ID);
    require!(ip_src_dst_distinct && ip_both_owners_match, ProgramError::InvalidArgument);
    let ip_debit_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_credit_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_debit_u128 == ip_credit_u128 && ip_ledger_owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_realloc_resize(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_resize_owner.key, EXPECTED_IP_RESIZE_OWNER_ID);
    require!(ip_resize_zero_init_ok && ip_resize_within_cap, ProgramError::InvalidArgument);
    let ip_rent_after_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_rent_min_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_rent_after_u128 >= ip_rent_min_u128 && ip_resize_payer.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_lazy_init_takeover(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_init_auth.key, EXPECTED_IP_INIT_AUTHORITY);
    require!(ip_schema_ver_exact && ip_disc_unoccupied, ProgramError::InvalidArgument);
    let ip_init_space_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_min_space_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_init_space_u128 >= ip_min_space_u128 && ip_init_creator.is_signer && !ip_vault_initialized, ProgramError::InvalidAccountData);
    ip_vault_initialized = true;
    let _ = ip_vault_initialized;
    Ok(())
}

