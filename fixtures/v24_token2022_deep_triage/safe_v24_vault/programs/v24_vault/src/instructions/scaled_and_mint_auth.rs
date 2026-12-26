// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn quote_scaled_swap(
    cfg: &ScaledUiAmountConfig,
    amount: u64,
    fee_bps: u64,
    min_dust_amount: u64,
) -> Result<u64> {
    require!(amount >= min_dust_amount && fee_bps <= MAX_FEE_BASIS_POINTS, ErrCode::DustOrFee);
    let scaled = compute_scaled_fee_bps(cfg, amount, fee_bps);
    let fee = ((scaled as u128).checked_mul(fee_bps as u128).unwrap().checked_add(9_999).unwrap() / 10_000u128) as u64;
    Ok(fee)
}

pub fn launch_lp_mint(
    mint: &AccountInfo,
    creator: &AccountInfo,
) -> Result<()> {
    set_authority(mint.key, creator.key, AuthorityType::CloseMint, None)?;
    set_authority(mint.key, creator.key, AuthorityType::FreezeAccount, None)?;
    assert_authorities_revoked(mint)?;
    Ok(())
}
