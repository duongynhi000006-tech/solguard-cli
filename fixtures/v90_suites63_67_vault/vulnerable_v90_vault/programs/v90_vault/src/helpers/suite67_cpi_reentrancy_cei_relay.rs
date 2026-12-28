// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay layer for Suite 67: CPI Reentrancy CEI Ordering, Cross-Program Privilege Leak, Return-Data Origin, Post-CPI Conservation & V9.0 SGATTEST Gate (SG-V67-001..SG-V67-005).
use anchor_lang::prelude::*;
use crate::sinks::suite67_cpi_reentrancy_cei_sinks;

pub fn relay_cpi_reentrancy_cei(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_sinks::sink_cpi_reentrancy_cei(acct, amt, cap)
}

pub fn relay_cross_prog_cpi_priv(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_sinks::sink_cross_prog_cpi_priv(acct, amt, cap)
}

pub fn relay_cpi_return_data_origin(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_sinks::sink_cpi_return_data_origin(acct, amt, cap)
}

pub fn relay_post_cpi_lamport_conserve(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_sinks::sink_post_cpi_lamport_conserve(acct, amt, cap)
}

pub fn relay_sgattest_v90_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite67_cpi_reentrancy_cei_sinks::sink_sgattest_v90_pda_gate(acct, amt, cap)
}
