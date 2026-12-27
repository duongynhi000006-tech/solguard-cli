// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn sink_t22_hook_reentrancy(amt: u64, cap: u64) -> Result<()> {
    ip_t22_hook_dispatch_v45(amt, cap)?;
    Ok(())
}

pub fn sink_t22_fee_credit(amt: u64, cap: u64) -> Result<()> {
    ip_t22_fee_deposit_v45(amt, cap)?;
    Ok(())
}

pub fn sink_t22_perm_del(amt: u64, cap: u64) -> Result<()> {
    ip_t22_onboard_mint_v45(amt, cap)?;
    Ok(())
}

pub fn sink_oracle_conf_taint(amt: u64, cap: u64) -> Result<()> {
    ip_oracle_quote_settle_v45(amt, cap)?;
    Ok(())
}

pub fn sink_oracle_expo_scale(amt: u64, cap: u64) -> Result<()> {
    ip_oracle_scale_expo_v45(amt, cap)?;
    Ok(())
}

