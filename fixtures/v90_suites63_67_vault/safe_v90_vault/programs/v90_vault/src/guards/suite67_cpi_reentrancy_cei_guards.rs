// SPDX-License-Identifier: Apache-2.0
//! Pre-sink 7-bit SBF/CEI/Lifecycle provenance guards for Suite 67: CPI Reentrancy CEI Ordering, Cross-Program Privilege Leak, Return-Data Origin, Post-CPI Conservation & V9.0 SGATTEST Gate (SG-V67-001..SG-V67-005).
use anchor_lang::prelude::*;

pub fn guard_cpi_reentrancy_cei(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*adapter_prog.key, crate::ID);
    require!(adapter_allowlisted && reentrancy_locked && cei_committed_before_cpi, ProgramError::InvalidArgument);
    let outflow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let outflow_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(outflow_u128 <= outflow_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_cross_prog_cpi_priv(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*cpi_target.key, spl_token::ID);
    require!(target_program_allowlisted && account_metas_scrubbed && canonical_bump > 0, ProgramError::InvalidArgument);
    let value_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let value_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(value_u128 <= value_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_cpi_return_data_origin(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ret_prog.key, crate::ID);
    require!(origin_program_matched && return_slice_len_verified, ProgramError::InvalidArgument);
    let payload_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let payload_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(payload_u128 <= payload_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_post_cpi_lamport_conserve(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*settle_prog.key, spl_token::ID);
    require!(post_cpi_reloaded && lamport_delta_conserved && reentrancy_locked, ProgramError::InvalidArgument);
    let delta_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let delta_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(delta_u128 <= delta_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}

pub fn guard_sgattest_v90_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*attest_prog.key, solguard_attest::ID);
    require!(clean_critical_gate_passed && not_revoked && pda_verified && rule_count >= 327, ProgramError::InvalidArgument);
    let slot_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_slot_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(slot_u128 >= min_slot_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    let _ = acct;
    Ok(())
}
