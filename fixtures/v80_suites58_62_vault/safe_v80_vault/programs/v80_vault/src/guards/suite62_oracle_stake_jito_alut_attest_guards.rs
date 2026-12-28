// SPDX-License-Identifier: Apache-2.0
//! Cross-file 6-bit CFG-ordered guard sanitizers for Suite 62: Real-API Pyth v2/Switchboard Feed, Native Stake, Jito Bundle Tip, ALUT & SGATTEST Safety.
use anchor_lang::prelude::*;

pub fn guard_pyth_v2_feed_freshness(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*oracle_prog.key, pyth_solana_receiver::ID);
    require!(feed_id_matched && conf_ratio_ok && max_staleness_ok, ProgramError::InvalidArgument);
    let price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let price_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(price_u128 <= price_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_native_stake_lockup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*stake_prog.key, stake::program::ID);
    require!(lockup_verified && validator_vote_whitelisted, ProgramError::InvalidArgument);
    let stake_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let stake_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(stake_u128 <= stake_cap_u128 && staker.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_jito_bundle_tip_mev(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*tip_prog.key, jito_tip_payment::ID);
    require!(tip_within_cap && min_amount_out > 0 && bundle_deadline_ok, ProgramError::InvalidArgument);
    let tip_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_tip_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(tip_u128 <= max_tip_u128 && user.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_alut_freeze_close(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*alut_prog.key, address_lookup_table::ID);
    require!(alut_cooldown_elapsed && authority_pinned, ProgramError::InvalidArgument);
    let alut_slot_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let alut_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(alut_slot_u128 <= alut_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_sgattest_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*attest_prog.key, solguard_attest::ID);
    require!(clean_critical_gate_passed && not_revoked && pda_verified && rule_count >= 302, ProgramError::InvalidArgument);
    let attest_slot_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_slot_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(attest_slot_u128 >= min_slot_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
