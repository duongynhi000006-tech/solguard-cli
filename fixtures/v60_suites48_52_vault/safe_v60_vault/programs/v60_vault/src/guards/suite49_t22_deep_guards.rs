use anchor_lang::prelude::*;

pub fn verify_hook_extrameta_exec(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*hook_program.key, spl_token_2022::ID);
    require!(!reentrancy_locked && !extra_meta.is_writable, ProgramError::InvalidArgument);
    let post_balance_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_balance_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(post_balance_u128 >= expected_balance_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_transfer_fee_settle(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*token_2022_prog.key, spl_token_2022::ID);
    require!(post_balance >= pre_balance && fee_bps <= maximum_fee, ProgramError::InvalidArgument);
    let net_amount_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let nominal_amount_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(net_amount_u128 <= nominal_amount_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_perm_delegate_onboard(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*mint_owner.key, spl_token_2022::ID);
    require!(perm_delegate.is_none() && close_auth.is_none(), ProgramError::InvalidArgument);
    let collateral_cap_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let protocol_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(collateral_cap_u128 <= protocol_limit_u128 && admin.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_confidential_pending_apply(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*zk_proof_prog.key, zk_elgamal_proof::ID);
    require!(verify_proof && decryptable_zero_ok, ProgramError::InvalidArgument);
    let commitment_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let auditor_cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(commitment_u128 <= auditor_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_scaled_ui_quote_settle(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*scaled_mint_prog.key, spl_token_2022::ID);
    require!(raw_amount > 0 && multiplier_fresh, ProgramError::InvalidArgument);
    let scaled_quote_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_quote_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(scaled_quote_u128 <= max_quote_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
