// SPDX-License-Identifier: Apache-2.0
//! Vulnerable entrypoints missing full-byte 8-bit SBF/CPI/PDA/LUT provenance for Suite 68: Versioned v0 LUT, Sysvar Introspection, Dynamic CPI, PDA User-Bump & Remaining Accounts (SG-V68-001..SG-V68-005).
use anchor_lang::prelude::*;
use crate::helpers::suite68_lut_sysvar_cpi_relay;

pub fn entry_lut_authority_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite68_lut_sysvar_cpi_relay::relay_lut_authority_spoof(acct, amt, cap)
}

pub fn entry_sysvar_instruction_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite68_lut_sysvar_cpi_relay::relay_sysvar_instruction_spoof(acct, amt, cap)
}

pub fn entry_dynamic_cpi_program_sub(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite68_lut_sysvar_cpi_relay::relay_dynamic_cpi_program_sub(acct, amt, cap)
}

pub fn entry_pda_cross_tenant_bump(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite68_lut_sysvar_cpi_relay::relay_pda_cross_tenant_bump(acct, amt, cap)
}

pub fn entry_remaining_accounts_priv(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite68_lut_sysvar_cpi_relay::relay_remaining_accounts_priv(acct, amt, cap)
}
