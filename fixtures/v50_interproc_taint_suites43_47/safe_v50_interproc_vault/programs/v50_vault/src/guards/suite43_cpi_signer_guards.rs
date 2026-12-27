// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn guard_cpi_target_taint(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_callee_ref.key, EXPECTED_IP_CPI_CALLEE_ID);
    require!(ip_callee_executable_ok && ip_callee_owner_ok, ProgramError::InvalidArgument);
    let ip_cpi_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_cpi_max_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_cpi_amt_u128 <= ip_cpi_max_cap_u128 && ip_cpi_caller.is_signer && !ip_cpi_halted, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_pda_signer_leak(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_vault_prog.key, EXPECTED_IP_VAULT_PDA_PROG_ID);
    require!(ip_pda_canonical_bump_ok && ip_vault_owner_matches, ProgramError::InvalidArgument);
    let ip_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_vault_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_sweep_u128 <= ip_vault_limit_u128 && ip_vault_admin.is_signer && !ip_sweep_settled, ProgramError::InvalidAccountData);
    ip_sweep_settled = true;
    let _ = ip_sweep_settled;
    Ok(())
}

pub fn guard_rem_accounts_relay(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_slice_owner.key, EXPECTED_IP_EXTRA_SLICE_OWNER);
    require!(ip_extra_disc_verified && ip_extra_keys_deduped, ProgramError::InvalidArgument);
    let ip_slice_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_max_slice_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_slice_len_u128 <= ip_max_slice_u128 && ip_batch_signer.is_signer && !ip_slice_frozen, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_post_cpi_reload(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_reload_prog.key, EXPECTED_IP_RELOAD_TOKEN_PROG);
    require!(ip_post_cpi_reloaded_ok && ip_state_epoch_fresh, ProgramError::InvalidArgument);
    let ip_delta_after_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_min_delta_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_delta_after_u128 >= ip_min_delta_u128 && ip_reload_caller.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_cpi_return_data(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_ret_emitter.key, EXPECTED_IP_RET_EMITTER_ID);
    require!(ip_ret_len_exact && ip_ret_schema_valid, ProgramError::InvalidArgument);
    let ip_ret_val_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_ret_max_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_ret_val_u128 <= ip_ret_max_u128 && ip_ret_authority.is_signer && !ip_ret_consumed, ProgramError::InvalidAccountData);
    ip_ret_consumed = true;
    let _ = ip_ret_consumed;
    Ok(())
}

