// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 26 vulnerable fixture: SG-V26-005 (Stake-pool share-inflation first-depositor dust)
use anchor_lang::prelude::*;

pub fn issue_liquid_stake_shares(
    lamports_in: u64,
    pool_token_supply: u64,
    total_lamports: u64,
) -> Result<u64> {
    let shares = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);
    Ok(shares)
}
