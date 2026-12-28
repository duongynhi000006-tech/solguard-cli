use anchor_lang::prelude::*;

pub fn verify_lending_borrow_accrual(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*reserve.owner, crate::ID);
    require!(!last_update.is_stale && slots_elapsed == 0, ProgramError::InvalidArgument);
    let borrow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(borrow_u128 <= cap_u128 && borrower.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_lending_liquidation_seize(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*obligation.owner, crate::ID);
    require!(debt_val > unhealthy_borrow_value && bonus <= max_liquidation_bonus, ProgramError::InvalidArgument);
    let seize_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(seize_u128 <= cap_u128 && liquidator.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_lst_exchange_redeem(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pool.owner, crate::ID);
    require!(last_update_epoch == current_epoch && msol_supply > 0, ProgramError::InvalidArgument);
    let lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(lamports_u128 <= cap_u128 && user.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_vault_redeem_rounding(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*vault.owner, crate::ID);
    require!(shares_out > 0 && floor_rounded, ProgramError::InvalidArgument);
    let shares_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(shares_u128 <= cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_margin_emode_tier(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*obligation.owner, crate::ID);
    require!(elevation_group == 0 && !isolated_tier && borrow_limit > 0, ProgramError::InvalidArgument);
    let ltv_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ltv_u128 <= cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
