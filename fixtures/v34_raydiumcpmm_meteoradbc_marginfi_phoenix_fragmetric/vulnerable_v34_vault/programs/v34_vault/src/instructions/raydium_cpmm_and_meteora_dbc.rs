// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 34 multi-file fixture (SG-V34-001 & SG-V34-002).

pub fn swap_cpmm_pool(amount_in: u64, min_cpmm_amount_out: u64) -> Result<u64> {
    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;
    Ok(min_cpmm_amount_out)
}

pub fn migrate_dbc_curve(next_sqrt_price_x64: u128, quote_reserve_accumulated: u64) -> Result<()> {
    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;
    Ok(())
}
