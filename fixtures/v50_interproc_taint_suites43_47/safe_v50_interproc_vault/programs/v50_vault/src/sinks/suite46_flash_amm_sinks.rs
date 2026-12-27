// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn sink_flash_introspect(amt: u64, cap: u64) -> Result<()> {
    ip_flash_borrow_dispatch_v46(amt, cap)?;
    Ok(())
}

pub fn sink_vault_rounding(amt: u64, cap: u64) -> Result<()> {
    ip_vault_share_settle_v46(amt, cap)?;
    Ok(())
}

pub fn sink_amm_k_slippage(amt: u64, cap: u64) -> Result<()> {
    ip_amm_swap_route_v46(amt, cap)?;
    Ok(())
}

pub fn sink_perp_margin(amt: u64, cap: u64) -> Result<()> {
    ip_perp_update_margin_v46(amt, cap)?;
    Ok(())
}

pub fn sink_lending_liq(amt: u64, cap: u64) -> Result<()> {
    ip_lending_seize_collat_v46(amt, cap)?;
    Ok(())
}

