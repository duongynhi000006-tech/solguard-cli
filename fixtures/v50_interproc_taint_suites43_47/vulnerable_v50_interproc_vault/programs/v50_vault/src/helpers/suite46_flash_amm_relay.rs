// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn relay_flash_introspect(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_sinks::sink_flash_introspect(amt, cap)
}

pub fn relay_vault_rounding(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_sinks::sink_vault_rounding(amt, cap)
}

pub fn relay_amm_k_slippage(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_sinks::sink_amm_k_slippage(amt, cap)
}

pub fn relay_perp_margin(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_sinks::sink_perp_margin(amt, cap)
}

pub fn relay_lending_liq(amt: u64, cap: u64) -> Result<()> {
    suite46_flash_amm_sinks::sink_lending_liq(amt, cap)
}

