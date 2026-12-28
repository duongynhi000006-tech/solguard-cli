use anchor_lang::prelude::*;

pub fn verify_jito_bundle_swap(tip_acc: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*tip_account.key, JITO_TIP_ACCOUNTS[0]);
    require!(min_amount_out > 0 && now <= deadline, ProgramError::InvalidArgument);
    let tip_lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_tip_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(tip_lamports_u128 <= max_tip_cap_u128 && trader.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_oracle_pyth_read(feed: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*oracle_owner.key, pyth_solana_receiver::ID);
    require!(publish_time > 0 && conf_ratio_ok && exponent >= -12, ProgramError::InvalidArgument);
    let oracle_price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_conf_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(oracle_price_u128 >= max_conf_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_flashloan_sysvar_check(ix_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID);
    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT && flash_repay_found, ProgramError::InvalidArgument);
    let repay_amount_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let borrow_fee_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(repay_amount_u128 >= borrow_fee_u128 && borrower.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_perp_funding_settle(mkt: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*market_owner.key, crate::ID);
    require!(funding_clamped && insurance_fund_ok, ProgramError::InvalidArgument);
    let liquidation_fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_liq_fee_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(liquidation_fee_u128 <= max_liq_fee_u128 && liquidator.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_nonce_alt_submit(nonce_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*sys_prog.key, system_program::ID);
    require!(ix_index == 0 && deactivation_slot == u64::MAX, ProgramError::InvalidArgument);
    let nonce_slot_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_slot_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(nonce_slot_u128 <= max_slot_u128 && fee_payer.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
