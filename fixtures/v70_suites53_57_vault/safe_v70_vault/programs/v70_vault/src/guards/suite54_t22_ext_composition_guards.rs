pub fn verify_default_state_setup(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*mint.owner, spl_token_2022::ID);
    require!(freeze_authority.is_none() && default_state == AccountState::Initialized, ProgramError::InvalidArgument);
    let escrow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(escrow_u128 <= cap_u128 && governance.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_cpi_guard_memo_setup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*acct.owner, spl_token_2022::ID);
    require!(cpi_guard_enabled && memo_verified, ProgramError::InvalidArgument);
    let memo_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(memo_len_u128 <= cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_group_member_admit(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*mint.owner, spl_token_2022::ID);
    require!(non_transferable.is_none() && size < max_size, ProgramError::InvalidArgument);
    let member_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(member_u128 <= cap_u128 && update_authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_metadata_withheld_harvest(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*mint.owner, spl_token_2022::ID);
    require!(withdraw_withheld_authority == fee_authority.key() && metadata_address == mint.key(), ProgramError::InvalidArgument);
    let withheld_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(withheld_u128 <= cap_u128 && fee_authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_conf_mint_burn_supply(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*zk_prog.key, zk_elgamal_proof::ID);
    require!(auditor_elgamal_pubkey == expected_auditor && decryptable_supply && verify_proof, ProgramError::InvalidArgument);
    let supply_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let mint_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(supply_u128 <= mint_cap_u128 && mint_authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
