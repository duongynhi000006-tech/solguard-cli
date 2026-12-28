// SPDX-License-Identifier: Apache-2.0
//! Cross-file 6-bit CFG-ordered guard sanitizers for Suite 58: Real-API Anchor CPI, Post-CPI Reload, Close/Revoke & Token-Interface Authority Safety.
use anchor_lang::prelude::*;

pub fn guard_t22_transfer_checked_reload(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*token_prog.key, spl_token::ID);
    require!(post_cpi_reloaded && balance_delta > 0, ProgramError::InvalidArgument);
    let transfer_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let transfer_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(transfer_u128 <= transfer_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_cpi_signer_seeds_dispatch(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*cpi_target.key, spl_token::ID);
    require!(vault_seed_domain_ok && bump == canonical_bump, ProgramError::InvalidArgument);
    let outflow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let outflow_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(outflow_u128 <= outflow_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_token_close_and_revoke(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*close_prog.key, spl_token::ID);
    require!(zero_balance && destination_verified, ProgramError::InvalidArgument);
    let rent_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let rent_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rent_sweep_u128 <= rent_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_anchor_emit_cpi_return_data(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*event_prog.key, crate::ID);
    require!(payload_len <= MAX_RETURN_DATA && domain_tag == 8, ProgramError::InvalidArgument);
    let payload_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let payload_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(payload_u128 <= payload_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_token_burn_sync_native(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*supply_prog.key, spl_token::ID);
    require!(native_lamports_synced && amt > 0, ProgramError::InvalidArgument);
    let supply_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let supply_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(supply_u128 <= supply_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
