// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay hops for Suite 71: Anchor/Pinocchio Zero-Copy Pod, Borrow-Mut Alias, Borsh Trailing Bytes, Close Revival & Init Space (SG-V71-001..SG-V71-005).
use anchor_lang::prelude::*;
use crate::sinks::suite71_zerocopy_pinocchio_close_sinks;

pub fn relay_zero_copy_pod_alignment(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite71_zerocopy_pinocchio_close_sinks::sink_zero_copy_pod_alignment(acct, amt)
}

pub fn relay_pinocchio_alias_realloc(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite71_zerocopy_pinocchio_close_sinks::sink_pinocchio_alias_realloc(acct, amt)
}

pub fn relay_borsh_trailing_bytes(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite71_zerocopy_pinocchio_close_sinks::sink_borsh_trailing_bytes(acct, amt)
}

pub fn relay_post_cpi_close_revival(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite71_zerocopy_pinocchio_close_sinks::sink_post_cpi_close_revival(acct, amt)
}

pub fn relay_anchor_init_space_overflow(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite71_zerocopy_pinocchio_close_sinks::sink_anchor_init_space_overflow(acct, amt)
}
