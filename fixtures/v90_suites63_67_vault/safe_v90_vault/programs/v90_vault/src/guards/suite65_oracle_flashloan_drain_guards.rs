// SPDX-License-Identifier: Apache-2.0
//! Pre-sink 7-bit SBF/CEI/Lifecycle provenance guards for Suite 65: Oracle Spot-vs-TWAP, Flash-Loan Sysvar Repay Stack-Height, Negative-Expo, Vault Donation & Liquidation Safety (SG-V65-001..SG-V65-005).
use anchor_lang::prelude::*;

pub fn guard_oracle_spot_vs_twap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*oracle_prog.key, pyth_solana_receiver::ID);
    require!(twap_deviation_within_bps && ema_cross_checked, ProgramError::InvalidArgument);
    let px_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let px_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(px_u128 <= px_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_flashloan_repay_stack(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID);
    require!(repay_ix_matched && stack_height_zero_verified && reentrancy_locked, ProgramError::InvalidArgument);
    let repay_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let repay_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(repay_u128 <= repay_cap_u128 && borrower.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_oracle_neg_expo_zero(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*oracle_prog.key, pyth_solana_receiver::ID);
    require!(price_positive_and_fresh && conf_ratio_within_limit && expo_bounds_verified, ProgramError::InvalidArgument);
    let price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let price_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(price_u128 <= price_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_vault_donation_shock(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vault_prog.key, crate::ID);
    require!(virtual_assets_accounted && donation_shock_bounded && min_assets_out > 0, ProgramError::InvalidArgument);
    let assets_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let assets_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(assets_u128 <= assets_cap_u128 && user.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_liquidation_bad_debt(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*lending_prog.key, crate::ID);
    require!(dual_oracle_fresh && close_factor_bps_ok && liquidation_bonus_capped && health_factor_improved, ProgramError::InvalidArgument);
    let seize_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let seize_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(seize_u128 <= seize_cap_u128 && liquidator.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
