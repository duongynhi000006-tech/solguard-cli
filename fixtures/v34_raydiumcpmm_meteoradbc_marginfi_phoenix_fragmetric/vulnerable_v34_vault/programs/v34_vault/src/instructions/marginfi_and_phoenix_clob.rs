// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 34 multi-file fixture (SG-V34-003 & SG-V34-004).

pub fn borrow_marginfi_bank(collateral_usd: u64, borrow_usd: u64) -> Result<()> {
    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;
    Ok(())
}

pub fn place_phoenix_limit(price_in_ticks: u64, num_base_lots: u64) -> Result<()> {
    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;
    Ok(())
}
