// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 36 multi-file fixture (SG-V36-003 & SG-V36-004).

pub fn run_solayer_susd_mint(deposit_usdc: u64) -> Result<()> {
    mint_solayer_susd_v36(deposit_usdc)?;
    Ok(())
}

pub fn run_exponent_pt_yt_strip(sy_amount: u64) -> Result<()> {
    strip_exponent_pt_yt_v36(sy_amount)?;
    Ok(())
}
