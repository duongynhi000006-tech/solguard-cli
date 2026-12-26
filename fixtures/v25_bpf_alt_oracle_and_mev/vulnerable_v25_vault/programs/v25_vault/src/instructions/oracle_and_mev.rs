// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 25 vulnerable fixture: SG-V25-003 (Oracle neg-expo/conf) + SG-V25-004 (DEX/Jito MEV)
use anchor_lang::prelude::*;

pub fn quote_collateral_pyth(price: i64, conf: u64, expo: i32) -> Result<u64> {
    let factor = 10u64.pow((-expo) as u32);
    let _ = scale_oracle_price_exponent(price, conf, factor);
    Ok((price as u64) / factor)
}

pub fn execute_liquidation_bundle(
    amount_in: u64,
    min_amount_out: u64,
    jito_tip_lamports: u64,
) -> Result<u64> {
    let amount_out = execute_dex_swap_with_tip(amount_in, min_amount_out, jito_tip_lamports)?;
    Ok(amount_out)
}
