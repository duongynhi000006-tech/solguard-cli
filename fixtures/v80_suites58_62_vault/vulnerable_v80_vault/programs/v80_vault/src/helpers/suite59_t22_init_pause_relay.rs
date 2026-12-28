// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay layer for Suite 59: Real-API Token-2022 Extension Init, Fee-Cap, Scaled-UI, Immutable-Owner & Pausable Safety.
use anchor_lang::prelude::*;
use crate::sinks::suite59_t22_init_pause_sinks;

pub fn relay_t22_init_transfer_fee(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite59_t22_init_pause_sinks::sink_t22_init_transfer_fee(acct, amt, cap)
}

pub fn relay_t22_init_interest_scaled(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite59_t22_init_pause_sinks::sink_t22_init_interest_scaled(acct, amt, cap)
}

pub fn relay_t22_immutable_owner_memo(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite59_t22_init_pause_sinks::sink_t22_immutable_owner_memo(acct, amt, cap)
}

pub fn relay_t22_transfer_hook_init(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite59_t22_init_pause_sinks::sink_t22_transfer_hook_init(acct, amt, cap)
}

pub fn relay_t22_pausable_freeze_guard(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite59_t22_init_pause_sinks::sink_t22_pausable_freeze_guard(acct, amt, cap)
}
