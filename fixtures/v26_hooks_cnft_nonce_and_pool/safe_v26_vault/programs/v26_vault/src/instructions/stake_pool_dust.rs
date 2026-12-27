// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 26 hardened fixture: SG-V26-005 (0 FP)
use anchor_lang::prelude::*;

pub fn issue_liquid_stake_shares_safe(
    lamports_in: u64,
    pool_token_supply: u64,
    total_lamports: u64,
) -> Result<u64> {
    require!(lamports_in >= MIN_FIRST_STAKE_LAMPORTS, ErrCode::DustStake);
    let minted_shares = (((lamports_in as u128)
        .checked_mul((pool_token_supply as u128).saturating_add(VIRTUAL_POOL_SHARES))
        .ok_or(ErrCode::Overflow)?)
        / ((total_lamports as u128).saturating_add(VIRTUAL_POOL_SHARES))) as u64;
    require!(minted_shares > 0, ErrCode::ZeroShares);
    let _ = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);
    Ok(minted_shares)
}
