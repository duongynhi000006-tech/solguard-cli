// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn quote_scaled_swap(
    cfg: &ScaledUiAmountConfig,
    amount: u64,
    fee_bps: u64,
) -> Result<u64> {
    let scaled = compute_scaled_fee_bps(cfg, amount, fee_bps);
    Ok(scaled * fee_bps / 10_000)
}

pub fn launch_lp_mint(
    mint: &AccountInfo,
    creator: &AccountInfo,
) -> Result<()> {
    initialize_mint_close_authority(mint.key, Some(creator.key))?;
    Ok(())
}
