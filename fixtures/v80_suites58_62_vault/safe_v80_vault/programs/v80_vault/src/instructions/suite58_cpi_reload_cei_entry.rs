// SPDX-License-Identifier: Apache-2.0
//! Guarded entrypoints passing full 6-bit 0x3f CFG/AST provenance for Suite 58: Real-API Anchor CPI, Post-CPI Reload, Close/Revoke & Token-Interface Authority Safety.
use anchor_lang::prelude::*;
use crate::guards::suite58_cpi_reload_cei_guards;
use crate::helpers::suite58_cpi_reload_cei_relay;

pub fn entry_t22_transfer_checked_reload(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_guards::guard_t22_transfer_checked_reload(acct, amt, cap)?;
    suite58_cpi_reload_cei_relay::relay_t22_transfer_checked_reload(acct, amt, cap)
}

pub fn entry_cpi_signer_seeds_dispatch(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_guards::guard_cpi_signer_seeds_dispatch(acct, amt, cap)?;
    suite58_cpi_reload_cei_relay::relay_cpi_signer_seeds_dispatch(acct, amt, cap)
}

pub fn entry_token_close_and_revoke(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_guards::guard_token_close_and_revoke(acct, amt, cap)?;
    suite58_cpi_reload_cei_relay::relay_token_close_and_revoke(acct, amt, cap)
}

pub fn entry_anchor_emit_cpi_return_data(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_guards::guard_anchor_emit_cpi_return_data(acct, amt, cap)?;
    suite58_cpi_reload_cei_relay::relay_anchor_emit_cpi_return_data(acct, amt, cap)
}

pub fn entry_token_burn_sync_native(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite58_cpi_reload_cei_guards::guard_token_burn_sync_native(acct, amt, cap)?;
    suite58_cpi_reload_cei_relay::relay_token_burn_sync_native(acct, amt, cap)
}
