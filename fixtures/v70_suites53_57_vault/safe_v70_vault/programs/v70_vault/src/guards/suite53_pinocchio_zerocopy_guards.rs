use anchor_lang::prelude::*;

pub fn verify_zc_load_init(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*acct.owner, crate::ID);
    require!(!is_initialized && DISCRIMINATOR[0] == 1, ProgramError::InvalidArgument);
    let space_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(space_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_bytemuck_pod_cast(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*acct.owner, crate::ID);
    require!(data.len() == core::mem::size_of::<VaultPod>() && DISCRIMINATOR[0] == 7, ProgramError::InvalidArgument);
    let len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(len_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_pinocchio_raw_cpi(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require!(acct.is_owned_by(&spl_token::ID), ProgramError::IllegalOwner);
    require!(src.key() != dst.key() && acct.executable, ProgramError::InvalidArgument);
    let lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(lamports_u128 <= cap_u128 && authority.is_signer(), ProgramError::MissingRequiredSignature);
    Ok(())
}

pub fn verify_realloc_zero_rent(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*sys_prog.key, system_program::ID);
    require!(delta <= MAX_PERMITTED_DATA_INCREASE && zero_init, ProgramError::InvalidArgument);
    let rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_balance_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rent_u128 >= min_balance_u128 && payer.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_create_pda_bump(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*pda_prog.key, crate::ID);
    require!(bump == canonical_bump, ProgramError::InvalidSeeds);
    let seed_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(seed_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
