// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 37 multi-file fixture (SG-V37-001 & SG-V37-002).

pub fn run_perena_seed_pool_swap(amount_in: u64, min_numeraire_swap_out: u64) -> Result<u64> {
    swap_perena_numeraire_seed_pool_v37(amount_in, min_numeraire_swap_out)?;
    Ok(min_numeraire_swap_out)
}

pub fn run_loopscale_orderbook_fill(principal: u64, collateral_usd: u64) -> Result<()> {
    fill_loopscale_orderbook_loan_v37(principal, collateral_usd)?;
    Ok(())
}
