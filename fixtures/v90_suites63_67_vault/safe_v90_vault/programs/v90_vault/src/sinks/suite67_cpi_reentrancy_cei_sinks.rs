// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 67: CPI Reentrancy CEI Ordering, Cross-Program Privilege Leak, Return-Data Origin, Post-CPI Conservation & V9.0 SGATTEST Gate (SG-V67-001..SG-V67-005).
use anchor_lang::prelude::*;

pub fn sink_cpi_reentrancy_cei(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    invoke_signed_cpi_callback(acct, amt)?;
    let _ = cap;
    Ok(())
}

pub fn sink_cross_prog_cpi_priv(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    forward_cross_program_cpi(&ix, &[acct], &[&[b"pool", &[bump]]])?;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_cpi_return_data_origin(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ret = parse_cpi_return_data_checked(acct, amt)?;
    let _ = (cap, _ret);
    Ok(())
}

pub fn sink_post_cpi_lamport_conserve(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    cpi_external_settlement_and_credit(acct, amt)?;
    let _ = cap;
    Ok(())
}

pub fn sink_sgattest_v90_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    verify_v90_attestation_gate(acct, amt)?;
    let _ = cap;
    Ok(())
}
