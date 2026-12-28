// SPDX-License-Identifier: Apache-2.0
//! Guarded full-byte 8-bit 0xff entrypoints for Suite 70: Token-2022 CpiGuard, ScaledUiAmount, InterestBearing, MetadataPointer & ExtraAccountMeta (SG-V70-001..SG-V70-005).
use anchor_lang::prelude::*;
use crate::guards::suite70_t22_cpi_guard_ext_guards;
use crate::helpers::suite70_t22_cpi_guard_ext_relay;

pub fn entry_t22_cpi_guard_bypass(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite70_t22_cpi_guard_ext_guards::guard_t22_cpi_guard_bypass(acct, amt, cap)?;
    suite70_t22_cpi_guard_ext_relay::relay_t22_cpi_guard_bypass(acct, amt, cap)
}

pub fn entry_t22_scaled_ui_drift(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite70_t22_cpi_guard_ext_guards::guard_t22_scaled_ui_drift(acct, amt, cap)?;
    suite70_t22_cpi_guard_ext_relay::relay_t22_scaled_ui_drift(acct, amt, cap)
}

pub fn entry_t22_interest_bearing_desync(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite70_t22_cpi_guard_ext_guards::guard_t22_interest_bearing_desync(acct, amt, cap)?;
    suite70_t22_cpi_guard_ext_relay::relay_t22_interest_bearing_desync(acct, amt, cap)
}

pub fn entry_t22_metadata_group_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite70_t22_cpi_guard_ext_guards::guard_t22_metadata_group_spoof(acct, amt, cap)?;
    suite70_t22_cpi_guard_ext_relay::relay_t22_metadata_group_spoof(acct, amt, cap)
}

pub fn entry_t22_extra_account_meta_tamper(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite70_t22_cpi_guard_ext_guards::guard_t22_extra_account_meta_tamper(acct, amt, cap)?;
    suite70_t22_cpi_guard_ext_relay::relay_t22_extra_account_meta_tamper(acct, amt, cap)
}
