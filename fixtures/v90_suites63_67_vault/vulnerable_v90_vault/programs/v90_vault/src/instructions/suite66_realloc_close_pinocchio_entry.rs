// SPDX-License-Identifier: Apache-2.0
//! Vulnerable entrypoints missing 7-bit SBF/CEI/Lifecycle provenance for Suite 66: Anchor / Pinocchio Account Realloc, Close-Revival Discriminator Zeroing, BorrowMut Aliasing & Remaining Accounts (SG-V66-001..SG-V66-005).
use anchor_lang::prelude::*;
use crate::helpers::suite66_realloc_close_pinocchio_relay;

pub fn entry_realloc_zero_rent(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_relay::relay_realloc_zero_rent(acct, amt, cap)
}

pub fn entry_close_revival_disc(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_relay::relay_close_revival_disc(acct, amt, cap)
}

pub fn entry_pinocchio_borrow_mut(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_relay::relay_pinocchio_borrow_mut(acct, amt, cap)
}

pub fn entry_init_if_needed_dust(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_relay::relay_init_if_needed_dust(acct, amt, cap)
}

pub fn entry_remaining_accounts_cosplay(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite66_realloc_close_pinocchio_relay::relay_remaining_accounts_cosplay(acct, amt, cap)
}
