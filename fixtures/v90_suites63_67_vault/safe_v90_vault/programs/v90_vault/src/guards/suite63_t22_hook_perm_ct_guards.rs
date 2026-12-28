// SPDX-License-Identifier: Apache-2.0
//! Pre-sink 7-bit SBF/CEI/Lifecycle provenance guards for Suite 63: Token-2022 Transfer-Hook Reentrancy, Permanent-Delegate, Confidential-Transfer & Withheld-Fee Safety (SG-V63-001..SG-V63-005).
use anchor_lang::prelude::*;

pub fn guard_t22_hook_execute(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(hook_program_allowlisted && extra_metas_pda_verified && reentrancy_locked, ProgramError::InvalidArgument);
    let hook_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let hook_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(hook_u128 <= hook_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_perm_delegate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(permanent_delegate_rejected, ProgramError::InvalidArgument);
    let custody_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let custody_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(custody_u128 <= custody_cap_u128 && governance.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_confidential_zk(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(proof_context_verified && auditor_elgamal_pinned, ProgramError::InvalidArgument);
    let ct_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ct_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ct_u128 <= ct_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_withheld_harvest(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(withdraw_withheld_authority_pinned && mint_epoch_verified, ProgramError::InvalidArgument);
    let withheld_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let withheld_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(withheld_u128 <= withheld_cap_u128 && fee_authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_t22_default_state_close(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);
    require!(default_state_initialized_ok && close_authority_governance_locked, ProgramError::InvalidArgument);
    let supply_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let supply_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(supply_u128 <= supply_cap_u128 && governance.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
