// SPDX-License-Identifier: Apache-2.0
//! Real-API sink hops for Suite 68: Versioned v0 LUT, Sysvar Introspection, Dynamic CPI, PDA User-Bump & Remaining Accounts (SG-V68-001..SG-V68-005).
use anchor_lang::prelude::*;

pub fn sink_lut_authority_spoof(acct: &AccountInfo, slot: u64) -> Result<()> {
    v100_alut_extend_accounts(acct, slot)?;
    Ok(())
}

pub fn sink_sysvar_instruction_spoof(acct: &AccountInfo, ix_idx: u64) -> Result<()> {
    verify_v0_sysvar_instruction_chain(acct, ix_idx)?;
    Ok(())
}

pub fn sink_dynamic_cpi_program_sub(acct: &AccountInfo, amount: u64) -> Result<()> {
    invoke_dynamic_cpi_program(acct, amount)?;
    Ok(())
}

pub fn sink_pda_cross_tenant_bump(acct: &AccountInfo, amount: u64) -> Result<()> {
    derive_vault_pda_with_user_bump(acct, amount)?;
    Ok(())
}

pub fn sink_remaining_accounts_priv(acct: &AccountInfo, count: u64) -> Result<()> {
    forward_remaining_accounts_cpi(acct, count)?;
    Ok(())
}
