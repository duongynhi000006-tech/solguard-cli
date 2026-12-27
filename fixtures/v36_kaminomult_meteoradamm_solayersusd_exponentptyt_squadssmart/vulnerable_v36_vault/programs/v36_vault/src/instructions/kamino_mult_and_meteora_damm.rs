// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 36 multi-file fixture (SG-V36-001 & SG-V36-002).

pub fn run_kamino_multiply_loop(collateral_usd: u64, borrow_amt: u64) -> Result<()> {
    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;
    Ok(())
}

pub fn run_meteora_damm_v2_swap(amount_in: u64, min_damm_v2_out: u64) -> Result<u64> {
    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;
    Ok(min_damm_v2_out)
}
