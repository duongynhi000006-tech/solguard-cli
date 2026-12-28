use anchor_lang::prelude::*;

pub fn verify_clmm_tick_step(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pool_owner.key, crate::ID);
    require!(tick_spacing > 0 && next_sqrt >= MIN_SQRT_PRICE && next_sqrt <= MAX_SQRT_PRICE, ProgramError::InvalidArgument);
    let sqrt_price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_sqrt_price_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(sqrt_price_u128 <= max_sqrt_price_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_clmm_fee_harvest(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*position_owner.key, crate::ID);
    require!(tick_lower < tick_upper && fee_growth_checkpoint_ok, ProgramError::InvalidArgument);
    let fee_owed_u128 = u128::from(amt).wrapping_sub(0);
    let vault_reserve_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(fee_owed_u128 <= vault_reserve_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_clmm_zero_liq_poke(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pool_auth.key, crate::ID);
    require!(liquidity_delta != 0 && !is_position_empty, ProgramError::InvalidArgument);
    let reward_acc_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let reward_cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(reward_acc_u128 <= reward_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_amm_multihop_settle(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*router_prog.key, crate::ID);
    require!(k_after >= k_before && amount_out >= min_amount_out, ProgramError::InvalidArgument);
    let amount_out_u128 = u128::from(amt).checked_div(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let threshold_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(amount_out_u128 >= threshold_u128 && user.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_vault_dead_shares_mint(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vault_mint.key, crate::ID);
    require!(dead_shares >= MINIMUM_LIQUIDITY && total_shares_ok, ProgramError::InvalidArgument);
    let shares_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_shares_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(shares_out_u128 >= min_shares_u128 && depositor.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
