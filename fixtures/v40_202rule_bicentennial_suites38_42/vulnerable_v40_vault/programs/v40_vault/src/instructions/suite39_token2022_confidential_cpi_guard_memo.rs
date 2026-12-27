// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn exec_ct_transfer_v39(pending_credits_before: u64, max_pending_credits: u64) -> Result<()> {
    execute_t22_confidential_transfer_v39(pending_credits_before, max_pending_credits)?;
    Ok(())
}

pub fn exec_ct_mint_v39(ct_current_supply: u64, ct_mint_delta: u64) -> Result<()> {
    execute_t22_confidential_mint_v39(ct_current_supply, ct_mint_delta)?;
    Ok(())
}

pub fn exec_cpi_guard_v39(transfer_amount: u64, approved_allowance: u64) -> Result<()> {
    invoke_t22_cpi_guarded_transfer_v39(transfer_amount, approved_allowance)?;
    Ok(())
}

pub fn exec_memo_ui_v39(ui_amount: u64, min_raw_amount: u64) -> Result<()> {
    deposit_t22_scaled_ui_memo_v39(ui_amount, min_raw_amount)?;
    Ok(())
}

pub fn exec_frozen_grp_v39(member_number: u64, group_max_size: u64) -> Result<()> {
    thaw_t22_default_frozen_v39(member_number, group_max_size)?;
    Ok(())
}
