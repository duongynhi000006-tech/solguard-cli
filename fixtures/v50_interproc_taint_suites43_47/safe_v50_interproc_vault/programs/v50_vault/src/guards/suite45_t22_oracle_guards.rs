// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn guard_t22_hook_reentrancy(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_hook_prog.key, EXPECTED_IP_T22_HOOK_PROG);
    require!(ip_cei_committed_before_hook && ip_hook_meta_pda_ok, ProgramError::InvalidArgument);
    let ip_hook_debit_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_hook_bal_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_hook_debit_u128 <= ip_hook_bal_u128 && ip_t22_owner.is_signer && !ip_hook_reentry_locked, ProgramError::InvalidAccountData);
    ip_hook_reentry_locked = true;
    let _ = ip_hook_reentry_locked;
    Ok(())
}

pub fn guard_t22_fee_credit(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_fee_prog.key, EXPECTED_IP_T22_FEE_MINT_PROG);
    require!(ip_fee_bps_bounded && ip_net_delta_measured, ProgramError::InvalidArgument);
    let ip_net_credited_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_actual_received_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_net_credited_u128 <= ip_actual_received_u128 && ip_depositor_signer.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_t22_perm_del(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_collat_prog.key, EXPECTED_IP_T22_COLLAT_PROG);
    require!(ip_perm_delegate_none && ip_mint_close_none, ProgramError::InvalidArgument);
    let ip_mint_cap_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_max_collat_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_mint_cap_u128 <= ip_max_collat_u128 && ip_risk_admin.is_signer && !ip_mint_blocked, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_oracle_conf_taint(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_orc_prog.key, EXPECTED_IP_ORACLE_PROG_ID);
    require!(ip_oracle_age_fresh && ip_oracle_positive, ProgramError::InvalidArgument);
    let ip_orc_conf_scaled_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_orc_limit_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_orc_conf_scaled_u128 <= ip_orc_limit_u128 && ip_orc_keeper.is_signer && !ip_orc_paused, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn guard_oracle_expo_scale(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_expo_feed.key, EXPECTED_IP_EXPO_FEED_ID);
    require!(ip_expo_in_safe_range && ip_denom_nonzero, ProgramError::InvalidArgument);
    let ip_scaled_px_u128 = u128::from(amt).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_max_px_u128 = u128::from(cap).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_scaled_px_u128 <= ip_max_px_u128 && ip_val_signer.is_signer && !ip_val_halted, ProgramError::InvalidAccountData);
    Ok(())
}

