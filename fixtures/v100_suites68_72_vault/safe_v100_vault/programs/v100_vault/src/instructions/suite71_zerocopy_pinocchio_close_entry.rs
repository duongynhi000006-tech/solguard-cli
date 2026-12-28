// SPDX-License-Identifier: Apache-2.0
//! Guarded full-byte 8-bit 0xff entrypoints for Suite 71: Anchor/Pinocchio Zero-Copy Pod, Borrow-Mut Alias, Borsh Trailing Bytes, Close Revival & Init Space (SG-V71-001..SG-V71-005).
use anchor_lang::prelude::*;
use crate::guards::suite71_zerocopy_pinocchio_close_guards;
use crate::helpers::suite71_zerocopy_pinocchio_close_relay;

pub fn entry_zero_copy_pod_alignment(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite71_zerocopy_pinocchio_close_guards::guard_zero_copy_pod_alignment(acct, amt, cap)?;
    suite71_zerocopy_pinocchio_close_relay::relay_zero_copy_pod_alignment(acct, amt, cap)
}

pub fn entry_pinocchio_alias_realloc(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite71_zerocopy_pinocchio_close_guards::guard_pinocchio_alias_realloc(acct, amt, cap)?;
    suite71_zerocopy_pinocchio_close_relay::relay_pinocchio_alias_realloc(acct, amt, cap)
}

pub fn entry_borsh_trailing_bytes(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite71_zerocopy_pinocchio_close_guards::guard_borsh_trailing_bytes(acct, amt, cap)?;
    suite71_zerocopy_pinocchio_close_relay::relay_borsh_trailing_bytes(acct, amt, cap)
}

pub fn entry_post_cpi_close_revival(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite71_zerocopy_pinocchio_close_guards::guard_post_cpi_close_revival(acct, amt, cap)?;
    suite71_zerocopy_pinocchio_close_relay::relay_post_cpi_close_revival(acct, amt, cap)
}

pub fn entry_anchor_init_space_overflow(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite71_zerocopy_pinocchio_close_guards::guard_anchor_init_space_overflow(acct, amt, cap)?;
    suite71_zerocopy_pinocchio_close_relay::relay_anchor_init_space_overflow(acct, amt, cap)
}
