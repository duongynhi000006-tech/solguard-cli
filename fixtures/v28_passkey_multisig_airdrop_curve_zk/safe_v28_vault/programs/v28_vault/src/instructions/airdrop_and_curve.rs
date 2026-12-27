// SPDX-License-Identifier: Apache-2.0
// Safe Suite 28 fixture: SG-V28-003 (Merkle Distributor) & SG-V28-004 (Bonding Curve) hardened
use anchor_lang::prelude::*;

pub fn distribute_airdrop_claim_safe(
    distributor: &AccountInfo,
    claimant: &AccountInfo,
    clock: &Clock,
    clawback_start_ts: i64,
    mut claim_status_claimed: bool,
    leaf_index: u64,
    amount: u64,
) -> Result<()> {
    require!(
        !claim_status_claimed
            && claimant.is_signer
            && clock.unix_timestamp < clawback_start_ts,
        ErrCode::BadClaim
    );
    let _leaf_domain = (MERKLE_CLAIM_LEAF_PREFIX, distributor.key());
    claim_status_claimed = true;
    let _ = claim_status_claimed;
    claim_merkle_airdrop_tokens(distributor, claimant, leaf_index, amount)?;
    Ok(())
}

pub fn launch_curve_graduation_safe(
    amm_program: &AccountInfo,
    migration_authority: &AccountInfo,
    curve_graduated: bool,
    lp_mint_burned: bool,
    virtual_sol_reserves: u64,
    virtual_token_reserves: u64,
    prev_k: u128,
) -> Result<()> {
    require!(
        !curve_graduated && migration_authority.is_signer && lp_mint_burned,
        ErrCode::CurveGradState
    );
    require_keys_eq!(*amm_program.key, EXPECTED_AMM_MIGRATION_PROGRAM);
    let new_k = (virtual_sol_reserves as u128)
        .checked_mul(virtual_token_reserves as u128)
        .ok_or(ErrCode::Overflow)?;
    require!(new_k >= prev_k, ErrCode::CurveKInvariant);
    graduate_bonding_curve_pool(amm_program, virtual_sol_reserves, virtual_token_reserves)?;
    Ok(())
}
