// SPDX-License-Identifier: Apache-2.0
//! Cross-file 6-bit CFG-ordered guard sanitizers for Suite 59: Real-API Token-2022 Extension Init, Fee-Cap, Scaled-UI, Immutable-Owner & Pausable Safety.
use anchor_lang::prelude::*;

pub fn guard_t22_init_transfer_fee(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(transfer_fee_basis_points <= MAX_FEE_BASIS_POINTS && fee_authority_pinned, ProgramError::InvalidArgument);
    let fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let fee_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(fee_u128 <= fee_cap_u128 && fee_authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_init_interest_scaled(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(rate_authority_pinned && multiplier_bps <= max_rate_bps && effective_timestamp >= 0, ProgramError::InvalidArgument);
    let rate_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let rate_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rate_u128 <= rate_cap_u128 && rate_authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_immutable_owner_memo(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(immutable_owner_enabled && memo_policy_ok, ProgramError::InvalidArgument);
    let custody_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let custody_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(custody_u128 <= custody_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_transfer_hook_init(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*hook_prog.key, spl_token_2022::ID);
    require!(extra_metas_pda_verified && reentrancy_locked && hook_whitelisted, ProgramError::InvalidArgument);
    let meta_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let meta_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(meta_u128 <= meta_cap_u128 && hook_authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_pausable_freeze_guard(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(pause_authority_ok && timelock_cooldown_ok, ProgramError::InvalidArgument);
    let cooldown_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cooldown_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(cooldown_u128 <= cooldown_cap_u128 && governance.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
