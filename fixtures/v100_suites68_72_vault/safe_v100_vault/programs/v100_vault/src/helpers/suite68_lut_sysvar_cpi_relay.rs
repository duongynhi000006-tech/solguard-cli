// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay hops for Suite 68: Versioned v0 LUT, Sysvar Introspection, Dynamic CPI, PDA User-Bump & Remaining Accounts (SG-V68-001..SG-V68-005).
use anchor_lang::prelude::*;
use crate::sinks::suite68_lut_sysvar_cpi_sinks;

pub fn relay_lut_authority_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite68_lut_sysvar_cpi_sinks::sink_lut_authority_spoof(acct, amt)
}

pub fn relay_sysvar_instruction_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite68_lut_sysvar_cpi_sinks::sink_sysvar_instruction_spoof(acct, amt)
}

pub fn relay_dynamic_cpi_program_sub(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite68_lut_sysvar_cpi_sinks::sink_dynamic_cpi_program_sub(acct, amt)
}

pub fn relay_pda_cross_tenant_bump(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite68_lut_sysvar_cpi_sinks::sink_pda_cross_tenant_bump(acct, amt)
}

pub fn relay_remaining_accounts_priv(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite68_lut_sysvar_cpi_sinks::sink_remaining_accounts_priv(acct, amt)
}
