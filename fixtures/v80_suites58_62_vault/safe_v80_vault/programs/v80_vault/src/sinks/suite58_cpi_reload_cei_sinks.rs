// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 58: Real-API Anchor CPI, Post-CPI Reload, Close/Revoke & Token-Interface Authority Safety (SG-V58-001..SG-V58-005).
use anchor_lang::prelude::*;

pub fn sink_t22_transfer_checked_reload(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    anchor_spl::token::transfer(cpi_ctx, amt)?;
    vault.reload()?;
    let _after = vault.amount;
    let _ = (acct, cap);
    Ok(())
}

pub fn sink_cpi_signer_seeds_dispatch(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    invoke_signed_with_seeds(&ix, &[acct], &[&[b"vault", &[bump]]])?;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_token_close_and_revoke(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    token_interface::set_authority(cpi_ctx, AuthorityType::AccountOwner, Some(*acct.key))?;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_anchor_emit_cpi_return_data(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    sol_set_return_data(&payload_bytes);
    let _ = (acct, amt, cap);
    Ok(())
}

pub fn sink_token_burn_sync_native(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    token_interface::sync_native(cpi_ctx)?;
    let _ = (acct, amt, cap);
    Ok(())
}
