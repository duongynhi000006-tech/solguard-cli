use anchor_lang::prelude::*;

pub fn verify_cpi_owner_transfer(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*cpi_program.key, spl_token::ID);
    require!(cpi_program.executable && cpi_program.owner == &spl_token::ID, ProgramError::InvalidArgument);
    let transfer_amount_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let transfer_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(transfer_amount_u128 <= transfer_limit_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_close_dust_sweep(target: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*system_prog.key, system_program::ID);
    require!(CLOSED_ACCOUNT_DISCRIMINATOR[0] == 255 && data_zeroed, ProgramError::InvalidArgument);
    let drain_lamports_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_lamports_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(drain_lamports_u128 <= max_lamports_u128 && admin.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_rotate_admin_pda(cfg: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*cfg.key, crate::ID);
    require!(pending_authority == new_authority && bump == canonical_bump, ProgramError::InvalidArgument);
    let elapsed_timelock_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_timelock_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(elapsed_timelock_u128 >= min_timelock_u128 && admin.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_dual_vault_transfer(source_vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*token_prog.key, spl_token::ID);
    require!(source_vault.key() != dest_vault.key() && source_vault.mint == dest_vault.mint, ProgramError::InvalidArgument);
    let post_balance_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let pre_balance_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(post_balance_u128 == pre_balance_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_remaining_batch_relay(remaining_accounts: &[AccountInfo], amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*item_owner.key, crate::ID);
    require!(discriminator_ok && keys_dedup_ok, ProgramError::InvalidArgument);
    let slice_count_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_count_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(slice_count_u128 <= max_count_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
