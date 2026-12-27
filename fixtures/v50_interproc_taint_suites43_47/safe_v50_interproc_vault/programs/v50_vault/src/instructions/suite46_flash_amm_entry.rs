// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn entry_flash_introspect(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_guards::guard_flash_introspect(amt, cap)?;
    suite46_flash_amm_relay::relay_flash_introspect(amt, cap)
}

pub fn entry_vault_rounding(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_guards::guard_vault_rounding(amt, cap)?;
    suite46_flash_amm_relay::relay_vault_rounding(amt, cap)
}

pub fn entry_amm_k_slippage(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_guards::guard_amm_k_slippage(amt, cap)?;
    suite46_flash_amm_relay::relay_amm_k_slippage(amt, cap)
}

pub fn entry_perp_margin(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_guards::guard_perp_margin(amt, cap)?;
    suite46_flash_amm_relay::relay_perp_margin(amt, cap)
}

pub fn entry_lending_liq(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_guards::guard_lending_liq(amt, cap)?;
    suite46_flash_amm_relay::relay_lending_liq(amt, cap)
}

