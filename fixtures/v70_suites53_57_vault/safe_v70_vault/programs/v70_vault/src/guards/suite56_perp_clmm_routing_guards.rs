use anchor_lang::prelude::*;

pub fn verify_perp_oracle_twap_fill(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*market.owner, crate::ID);
    require!(is_oracle_valid && divergence <= max_twap_bps, ProgramError::InvalidArgument);
    let price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(price_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_perp_settle_pnl_funding(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*market.owner, crate::ID);
    require!(cumulative_funding_ok && pnl_pool_solvent, ProgramError::InvalidArgument);
    let pnl_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(pnl_u128 <= cap_u128 && keeper.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_clmm_tick_seq_walk(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*whirlpool.owner, crate::ID);
    require!(check_is_valid_start_tick && tick_spacing > 0, ProgramError::InvalidArgument);
    let tick_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(tick_u128 <= cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_clmm_reward_emission_set(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*whirlpool.owner, crate::ID);
    require!(emissions_per_second_x64 <= reward_vault_runway && timestamp_monotonic, ProgramError::InvalidArgument);
    let emission_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(emission_u128 <= cap_u128 && reward_authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_cross_dex_shared_route(router: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*router.key, crate::ID);
    require!(min_amount_out > 0 && intermediate_mint_ok, ProgramError::InvalidArgument);
    let amount_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(amount_out_u128 >= cap_u128 && user.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
