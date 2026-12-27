// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 35 multi-file fixture (SG-V35-001 & SG-V35-002).

pub fn settle_jito_tip_ballot(tip_claim_amount: u64, ballot_epoch: u64) -> Result<u64> {
    claim_jito_tip_router_merkle_v35(tip_claim_amount, ballot_epoch)?;
    Ok(tip_claim_amount)
}

pub fn open_jup_perps_vault(collateral_usd: u64, leverage_x: u64) -> Result<()> {
    open_jup_perps_position_v35(collateral_usd, leverage_x)?;
    Ok(())
}
