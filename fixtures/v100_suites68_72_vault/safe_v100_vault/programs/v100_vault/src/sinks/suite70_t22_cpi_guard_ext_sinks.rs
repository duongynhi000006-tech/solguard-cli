// SPDX-License-Identifier: Apache-2.0
//! Real-API sink hops for Suite 70: Token-2022 CpiGuard, ScaledUiAmount, InterestBearing, MetadataPointer & ExtraAccountMeta (SG-V70-001..SG-V70-005).
use anchor_lang::prelude::*;

pub fn sink_t22_cpi_guard_bypass(acct: &AccountInfo, amount: u64) -> Result<()> {
    configure_t22_cpi_guard_policy(acct, amount)?;
    Ok(())
}

pub fn sink_t22_scaled_ui_drift(acct: &AccountInfo, amount: u64) -> Result<()> {
    convert_scaled_ui_amount_to_raw(acct, amount)?;
    Ok(())
}

pub fn sink_t22_interest_bearing_desync(acct: &AccountInfo, amount: u64) -> Result<()> {
    accrue_t22_interest_bearing_balance(acct, amount)?;
    Ok(())
}

pub fn sink_t22_metadata_group_spoof(acct: &AccountInfo, member_count: u64) -> Result<()> {
    verify_t22_metadata_pointer_mint(acct, member_count)?;
    Ok(())
}

pub fn sink_t22_extra_account_meta_tamper(acct: &AccountInfo, meta_count: u64) -> Result<()> {
    v100_t22_hook_meta_list_setup(acct, meta_count)?;
    Ok(())
}
