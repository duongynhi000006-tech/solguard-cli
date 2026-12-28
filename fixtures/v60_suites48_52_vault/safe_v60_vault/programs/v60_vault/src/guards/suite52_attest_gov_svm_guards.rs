use anchor_lang::prelude::*;

pub fn verify_attest_gate_consume(attest: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*attest_owner.key, ATTEST_PROGRAM_ID);
    require!(!record.is_revoked() && record.clean_critical_gate_passed(), ProgramError::InvalidArgument);
    let rule_count_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_rule_count_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rule_count_u128 >= min_rule_count_u128 && verifier.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_cpi_retdata_decode(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*emitter_prog.key, crate::ID);
    require!(data.len() == 32 && discriminator_ok, ProgramError::InvalidArgument);
    let decoded_value_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let value_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(decoded_value_u128 <= value_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_gov_proposal_exec(prop: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*gov_prog.key, crate::ID);
    require!(now >= voting_completed_at && snapshot_slot > 0, ProgramError::InvalidArgument);
    let quorum_bps_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_quorum_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(quorum_bps_u128 >= min_quorum_u128 && executor.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_zk_compressed_spend(leaf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*compression_prog.key, light_system_program::ID);
    require!(nullifier_unspent && root_index < 256, ProgramError::InvalidArgument);
    let out_sum_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let in_sum_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(out_sum_u128 == in_sum_u128 && owner.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

pub fn verify_bpf_v4_upgrade_exec(buf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*loader_prog.key, bpf_loader_v4::ID);
    require!(buffer_authority == admin.key() && cooldown_ok, ProgramError::InvalidArgument);
    let elf_size_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_size_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(elf_size_u128 <= max_size_u128 && upgrade_authority.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}
