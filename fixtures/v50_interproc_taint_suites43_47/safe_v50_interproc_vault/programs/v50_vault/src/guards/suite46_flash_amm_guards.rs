// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn guard_flash_introspect(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_sysvar_ref.key, EXPECTED_IP_SYSVAR_IX_ID);
    require!(ip_repay_ix_matched && ip_same_prog_repay, ProgramError::InvalidArgument);
    let ip_repay_due_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_borrowed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_repay_due_u128 >= ip_borrowed_u128 && ip_flash_borrower.is_signer && !ip_flash_active, ProgramError::InvalidAccountData);
    ip_flash_active = true;
    let _ = ip_flash_active;
    Ok(())
}

pub fn guard_vault_rounding(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_vlt_prog.key, EXPECTED_IP_VAULT_PROG_ID);
    require!(ip_virtual_offset_active && ip_rounding_favorable, ProgramError::InvalidArgument);
    let ip_shares_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_min_shares_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_shares_out_u128 >= ip_min_shares_u128 && ip_vault_depositor.is_signer && !ip_vault_paused, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_amm_k_slippage(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_amm_prog.key, EXPECTED_IP_AMM_POOL_PROG);
    require!(ip_swap_deadline_ok && ip_min_out_positive, ProgramError::InvalidArgument);
    let ip_k_after_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_k_before_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_k_after_u128 >= ip_k_before_u128 && ip_swap_trader.is_signer && !ip_amm_halted, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_perp_margin(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_perp_prog.key, EXPECTED_IP_PERP_PROG_ID);
    require!(ip_funding_clamped && ip_mark_fresh, ProgramError::InvalidArgument);
    let ip_margin_eq_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_maint_req_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_margin_eq_u128 >= ip_maint_req_u128 && ip_perp_owner.is_signer && !ip_perp_reduce_only, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_lending_liq(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_lend_prog.key, EXPECTED_IP_LENDING_PROG_ID);
    require!(ip_close_factor_ok && ip_liq_bonus_bounded, ProgramError::InvalidArgument);
    let ip_seize_val_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_max_seize_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_seize_val_u128 <= ip_max_seize_u128 && ip_liquidator.is_signer && !ip_liq_settled, ProgramError::InvalidAccountData);
    ip_liq_settled = true;
    let _ = ip_liq_settled;
    Ok(())
}

