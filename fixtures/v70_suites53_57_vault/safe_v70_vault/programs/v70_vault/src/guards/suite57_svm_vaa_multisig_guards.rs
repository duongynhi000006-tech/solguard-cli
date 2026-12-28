use anchor_lang::prelude::*;

pub fn verify_compute_budget_priority(cb: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*cb.key, compute_budget::ID);
    require!(amt <= MAX_COMPUTE_UNIT_PRICE && cu_limit <= MAX_COMPUTE_UNIT_LIMIT, ProgramError::InvalidArgument);
    let budget_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(budget_u128 <= cap_u128 && fee_payer.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_sysvar_ix_index_load(ix_sysvar: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID);
    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT && ix_program_id == crate::ID, ProgramError::InvalidArgument);
    let index_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(index_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_bridge_vaa_deliver(vaa: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*bridge_prog.key, wormhole::ID);
    require!(emitter_chain == 2 && emitter_address == expected_emitter && guardian_set_ok && used_nonces_unspent, ProgramError::InvalidArgument);
    let inbound_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let rate_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(inbound_u128 <= rate_limit_u128 && relayer.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_multisig_vault_exec(msig: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*msig_prog.key, squads_multisig::ID);
    require!(threshold >= 1 && members_unique && tx_idx > stale_transaction_index, ProgramError::InvalidArgument);
    let spend_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(spend_u128 <= cap_u128 && member.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_precompile_ed25519_check(precompile: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*precompile.key, secp256r1_program::ID);
    require!(instruction_index == u16::MAX && domain_separator_ok && nonce_unspent, ProgramError::InvalidArgument);
    let offset_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(offset_u128 <= cap_u128 && verifier.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
