// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay layer for Suite 66: Anchor / Pinocchio Account Realloc, Close-Revival Discriminator Zeroing, BorrowMut Aliasing & Remaining Accounts (SG-V66-001..SG-V66-005).
use anchor_lang::prelude::*;
use crate::sinks::suite66_realloc_close_pinocchio_sinks;

pub fn relay_realloc_zero_rent(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_sinks::sink_realloc_zero_rent(acct, amt, cap)
}

pub fn relay_close_revival_disc(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_sinks::sink_close_revival_disc(acct, amt, cap)
}

pub fn relay_pinocchio_borrow_mut(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_sinks::sink_pinocchio_borrow_mut(acct, amt, cap)
}

pub fn relay_init_if_needed_dust(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_sinks::sink_init_if_needed_dust(acct, amt, cap)
}

pub fn relay_remaining_accounts_cosplay(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_sinks::sink_remaining_accounts_cosplay(acct, amt, cap)
}
