// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 59: Real-API Token-2022 Extension Init, Fee-Cap, Scaled-UI, Immutable-Owner & Pausable Safety (SG-V59-001..SG-V59-005).
use anchor_lang::prelude::*;

pub fn sink_t22_init_transfer_fee(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    initialize_transfer_fee_config(&spl_token_2022::ID, acct.key, Some(acct.key), Some(acct.key), 50, cap)?;
    let _ = amt;
    Ok(())
}

pub fn sink_t22_init_interest_scaled(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    update_scaled_ui_amount_multiplier(&spl_token_2022::ID, acct.key, acct.key, &[], 1_050_000_000, clock_ts)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_t22_immutable_owner_memo(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    initialize_immutable_owner(&spl_token_2022::ID, acct.key)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_t22_transfer_hook_init(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    transfer_hook::instruction::update(&spl_token_2022::ID, acct.key, acct.key, &[], Some(*acct.key))?;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_t22_pausable_freeze_guard(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    pausable::instruction::pause(&spl_token_2022::ID, acct.key, acct.key)?;
    let _ = (amt, cap);
    Ok(())
}
