// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 66: Anchor / Pinocchio Account Realloc, Close-Revival Discriminator Zeroing, BorrowMut Aliasing & Remaining Accounts (SG-V66-001..SG-V66-005).
use anchor_lang::prelude::*;

pub fn sink_realloc_zero_rent(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    realloc_account_with_rent(acct, amt as usize, true)?;
    let _ = cap;
    Ok(())
}

pub fn sink_close_revival_disc(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    close_vault_account_manual(acct, dest)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_pinocchio_borrow_mut(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _buf = pinocchio_load_mut_checked(acct, amt as usize)?;
    let _ = (cap, _buf);
    Ok(())
}

pub fn sink_init_if_needed_dust(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    initialize_or_reuse_pda_account(acct, amt)?;
    let _ = cap;
    Ok(())
}

pub fn sink_remaining_accounts_cosplay(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    dispatch_remaining_accounts_batch(acct, remaining_accounts, amt)?;
    let _ = cap;
    Ok(())
}
