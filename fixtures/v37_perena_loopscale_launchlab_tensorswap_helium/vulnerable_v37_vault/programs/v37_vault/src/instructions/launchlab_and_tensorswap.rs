// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 37 multi-file fixture (SG-V37-003 & SG-V37-004).

pub fn run_launchlab_cpswap_migration(quote_raised: u64, min_launchlab_amount_out: u64) -> Result<u64> {
    migrate_launchlab_to_cpswap_v37(quote_raised, min_launchlab_amount_out)?;
    Ok(min_launchlab_amount_out)
}

pub fn run_tensor_swap_nft_buy(spot_price_lamports: u64) -> Result<()> {
    buy_tensor_swap_nft_pool_v37(spot_price_lamports)?;
    Ok(())
}
