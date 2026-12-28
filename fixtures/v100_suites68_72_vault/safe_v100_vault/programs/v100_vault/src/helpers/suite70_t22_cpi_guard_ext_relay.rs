// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay hops for Suite 70: Token-2022 CpiGuard, ScaledUiAmount, InterestBearing, MetadataPointer & ExtraAccountMeta (SG-V70-001..SG-V70-005).
use anchor_lang::prelude::*;
use crate::sinks::suite70_t22_cpi_guard_ext_sinks;

pub fn relay_t22_cpi_guard_bypass(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite70_t22_cpi_guard_ext_sinks::sink_t22_cpi_guard_bypass(acct, amt)
}

pub fn relay_t22_scaled_ui_drift(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite70_t22_cpi_guard_ext_sinks::sink_t22_scaled_ui_drift(acct, amt)
}

pub fn relay_t22_interest_bearing_desync(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite70_t22_cpi_guard_ext_sinks::sink_t22_interest_bearing_desync(acct, amt)
}

pub fn relay_t22_metadata_group_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite70_t22_cpi_guard_ext_sinks::sink_t22_metadata_group_spoof(acct, amt)
}

pub fn relay_t22_extra_account_meta_tamper(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite70_t22_cpi_guard_ext_sinks::sink_t22_extra_account_meta_tamper(acct, amt)
}
