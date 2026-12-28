// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay layer for Suite 58: Real-API Anchor CPI, Post-CPI Reload, Close/Revoke & Token-Interface Authority Safety.
use anchor_lang::prelude::*;
use crate::sinks::suite58_cpi_reload_cei_sinks;

pub fn relay_t22_transfer_checked_reload(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_sinks::sink_t22_transfer_checked_reload(acct, amt, cap)
}

pub fn relay_cpi_signer_seeds_dispatch(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_sinks::sink_cpi_signer_seeds_dispatch(acct, amt, cap)
}

pub fn relay_token_close_and_revoke(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_sinks::sink_token_close_and_revoke(acct, amt, cap)
}

pub fn relay_anchor_emit_cpi_return_data(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_sinks::sink_anchor_emit_cpi_return_data(acct, amt, cap)
}

pub fn relay_token_burn_sync_native(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_sinks::sink_token_burn_sync_native(acct, amt, cap)
}
