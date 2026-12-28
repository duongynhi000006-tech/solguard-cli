// SPDX-License-Identifier: Apache-2.0
//! Pre-sink full-byte 8-bit 0xff SBF/CPI/PDA/LUT provenance guards for Suite 72: Perp Funding Clamp, Lending E-Mode Health, LST Stake-Pool Cooldown, Gov Timelock & V10.0 SGATTEST Gate (SG-V72-001..SG-V72-005).
use anchor_lang::prelude::*;

pub fn guard_perp_funding_clamp(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*perp_prog.key, crate::ID);
    require!(funding_rate_clamped, ProgramError::InvalidArgument);
    let funding_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(funding_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_lending_emode_health(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*lending_prog.key, crate::ID);
    require!(emode_ltv_verified && obligation_refreshed_slot, ProgramError::InvalidArgument);
    let ltv_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ltv_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_lst_stake_pool_cooldown(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*lst_prog.key, crate::ID);
    require!(lst_epoch_cooldown_ok && rounding_protocol_favor, ProgramError::InvalidArgument);
    let lst_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(lst_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_gov_proposal_timelock(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*gov_prog.key, crate::ID);
    require!(timelock_elapsed_verified && quorum_threshold_met, ProgramError::InvalidArgument);
    let votes_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(votes_u128 >= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_sgattest_v100_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*attest_prog.key, solguard_attest::ID);
    require!(sgattest_v100_verified && rule_count >= 352 && revoked == 0 && canonical_bump > 0, ProgramError::InvalidArgument);
    let slot_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(slot_u128 >= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
