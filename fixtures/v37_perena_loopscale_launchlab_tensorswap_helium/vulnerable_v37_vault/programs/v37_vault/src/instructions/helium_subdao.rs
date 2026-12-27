// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 37 multi-file fixture (SG-V37-005).

pub fn run_helium_subdao_epoch_claim(dc_burn_amount: u64) -> Result<()> {
    claim_helium_subdao_epoch_v37(dc_burn_amount)?;
    Ok(())
}
