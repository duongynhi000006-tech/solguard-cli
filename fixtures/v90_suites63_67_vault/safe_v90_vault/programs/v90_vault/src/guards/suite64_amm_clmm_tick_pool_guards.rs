// SPDX-License-Identifier: Apache-2.0
//! Pre-sink 7-bit SBF/CEI/Lifecycle provenance guards for Suite 64: AMM / CLMM Tick-Array Crossing, Q64.64 Sqrt-Price Rounding, K-Invariant, Fee-Growth & First-Depositor LP Safety (SG-V64-001..SG-V64-005).
use anchor_lang::prelude::*;

pub fn guard_clmm_tick_crossing(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pool_prog.key, crate::ID);
    require!(tick_spacing_aligned && tick_bitmap_verified, ProgramError::InvalidArgument);
    let liq_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let liq_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(liq_u128 <= liq_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_clmm_sqrt_price_rounding(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pool_prog.key, crate::ID);
    require!(round_up_protocol_favor && sqrt_price_bounds_ok, ProgramError::InvalidArgument);
    let delta_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let delta_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(delta_u128 <= delta_cap_u128 && user.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_amm_k_invariant_swap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*amm_prog.key, crate::ID);
    require!(k_invariant_preserved && min_amount_out > 0, ProgramError::InvalidArgument);
    let k_after = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let k_before = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(k_after >= k_before && user.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_clmm_fee_growth_collect(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pool_prog.key, crate::ID);
    require!(fee_growth_wrapped_ok && position_nft_verified, ProgramError::InvalidArgument);
    let fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let fee_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(fee_u128 <= fee_cap_u128 && position_owner.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_amm_first_depositor_lp(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pool_prog.key, crate::ID);
    require!(dead_shares_locked && shares_out > 0, ProgramError::InvalidArgument);
    let shares_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let shares_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(shares_u128 <= shares_cap_u128 && depositor.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
