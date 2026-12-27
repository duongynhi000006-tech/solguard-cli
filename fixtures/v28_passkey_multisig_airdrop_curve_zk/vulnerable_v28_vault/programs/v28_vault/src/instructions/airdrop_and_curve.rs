// SPDX-License-Identifier: Apache-2.0
// Vulnerable Suite 28 fixture: SG-V28-003 (Merkle Distributor) & SG-V28-004 (Bonding Curve Graduation)
use anchor_lang::prelude::*;

pub fn distribute_airdrop_claim(
    distributor: &AccountInfo,
    claimant: &AccountInfo,
    leaf_index: u64,
    amount: u64,
) -> Result<()> {
    claim_merkle_airdrop_tokens(distributor, claimant, leaf_index, amount)?;
    Ok(())
}

pub fn launch_curve_graduation(
    amm_program: &AccountInfo,
    virtual_sol_reserves: u64,
    virtual_token_reserves: u64,
) -> Result<()> {
    graduate_bonding_curve_pool(amm_program, virtual_sol_reserves, virtual_token_reserves)?;
    Ok(())
}
