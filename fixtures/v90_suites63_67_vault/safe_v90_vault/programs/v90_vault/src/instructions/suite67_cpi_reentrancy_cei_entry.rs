// SPDX-License-Identifier: Apache-2.0
//! Guarded 7-bit 0x7f entrypoints for Suite 67: CPI Reentrancy CEI Ordering, Cross-Program Privilege Leak, Return-Data Origin, Post-CPI Conservation & V9.0 SGATTEST Gate (SG-V67-001..SG-V67-005).
use anchor_lang::prelude::*;
use crate::guards::suite67_cpi_reentrancy_cei_guards;
use crate::helpers::suite67_cpi_reentrancy_cei_relay;

pub fn entry_cpi_reentrancy_cei(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_guards::guard_cpi_reentrancy_cei(acct, amt, cap)?;
    suite67_cpi_reentrancy_cei_relay::relay_cpi_reentrancy_cei(acct, amt, cap)
}

pub fn entry_cross_prog_cpi_priv(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_guards::guard_cross_prog_cpi_priv(acct, amt, cap)?;
    suite67_cpi_reentrancy_cei_relay::relay_cross_prog_cpi_priv(acct, amt, cap)
}

pub fn entry_cpi_return_data_origin(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_guards::guard_cpi_return_data_origin(acct, amt, cap)?;
    suite67_cpi_reentrancy_cei_relay::relay_cpi_return_data_origin(acct, amt, cap)
}

pub fn entry_post_cpi_lamport_conserve(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_guards::guard_post_cpi_lamport_conserve(acct, amt, cap)?;
    suite67_cpi_reentrancy_cei_relay::relay_post_cpi_lamport_conserve(acct, amt, cap)
}

pub fn entry_sgattest_v90_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_guards::guard_sgattest_v90_pda_gate(acct, amt, cap)?;
    suite67_cpi_reentrancy_cei_relay::relay_sgattest_v90_pda_gate(acct, amt, cap)
}
