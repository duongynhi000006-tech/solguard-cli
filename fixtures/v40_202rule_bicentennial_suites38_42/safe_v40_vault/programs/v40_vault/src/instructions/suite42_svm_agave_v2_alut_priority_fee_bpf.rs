// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn verify_alut_v42_safe(alut_index: u64, alut_addresses_len: u64) -> Result<()> {
    require_keys_eq!(*alut_program_ref.key, EXPECTED_ADDRESS_LOOKUP_TABLE_PROGRAM_ID);
    require!(alut_authority_is_none && alut_deactivation_slot == u64::MAX && alut_last_extended_slot < current_agave_slot && alut_resolved_key == EXPECTED_ALUT_TARGET_KEY, ProgramError::InvalidArgument);
    let alut_index_u128 = u128::from(alut_index).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let alut_addresses_len_u128 = u128::from(alut_addresses_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(alut_index_u128 < alut_addresses_len_u128 && alut_tx_signer.is_signer, ProgramError::InvalidAccountData);
    verify_agave_v2_alut_lookup_v42(alut_index, alut_addresses_len)?;
    Ok(())
}

pub fn guard_cu_fee_v42_safe(requested_cu_limit: u64, requested_cu_price: u64) -> Result<()> {
    require_keys_eq!(*compute_budget_program.key, EXPECTED_COMPUTE_BUDGET_PROGRAM_ID);
    require!(requested_cu_limit <= MAX_ALLOWED_CU_LIMIT && requested_cu_price <= MAX_CU_PRICE_MICRO_LAMPORTS, ProgramError::InvalidArgument);
    let computed_priority_fee_u128 = u128::from(requested_cu_limit).checked_mul(u128::from(requested_cu_price)).ok_or(ProgramError::ArithmeticOverflow)? / 1_000_000;
    let max_priority_fee_cap_u128 = u128::from(max_priority_fee_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(computed_priority_fee_u128 <= max_priority_fee_cap_u128 && cu_budget_payer.is_signer && !priority_fee_grief_detected, ProgramError::InvalidAccountData);
    enforce_compute_budget_fee_v42(requested_cu_limit, requested_cu_price)?;
    Ok(())
}

pub fn auth_bpf_upg_v42_safe(upgrade_buffer_len: u64, max_upgrade_binary_bytes: u64) -> Result<()> {
    require_keys_eq!(*bpf_upgrade_loader_v3_program.key, EXPECTED_BPF_UPGRADE_LOADER_V3_ID);
    require!(programdata_auth_key == EXPECTED_MULTISIG_UPGRADE_AUTH && buffer_close_dest == EXPECTED_TREASURY_VAULT && current_upgrade_slot >= upgrade_timelock_slot, ProgramError::InvalidArgument);
    let upgrade_buffer_len_u128 = u128::from(upgrade_buffer_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_upgrade_binary_bytes_u128 = u128::from(max_upgrade_binary_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(upgrade_buffer_len_u128 <= max_upgrade_binary_bytes_u128 && upgrade_multisig_signer.is_signer, ProgramError::InvalidAccountData);
    authorize_bpf_upgrade_v42(upgrade_buffer_len, max_upgrade_binary_bytes)?;
    Ok(())
}

pub fn merge_stake_v42_safe(src_stake_lamports: u64, dst_stake_lamports: u64) -> Result<()> {
    require_keys_eq!(*stake_v4_program.key, EXPECTED_STAKE_PROGRAM_ID);
    require!(stake_merge_state_compatible && current_stake_epoch >= stake_cooldown_epoch && lockup_custodian_signer.is_signer, ProgramError::InvalidArgument);
    let merged_stake_lamports_u128 = u128::from(src_stake_lamports).checked_add(u128::from(dst_stake_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_merged_stake_u128 = u128::from(expected_merged_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(merged_stake_lamports_u128 == expected_merged_stake_u128 && !stake_op_replayed, ProgramError::InvalidAccountData);
    stake_op_replayed = true;
    let _ = stake_op_replayed;
    merge_stake_v4_accounts_v42(src_stake_lamports, dst_stake_lamports)?;
    Ok(())
}

pub fn dispatch_cpi_v42_safe(vault_lamports_before: u64, vault_lamports_after: u64) -> Result<()> {
    require_keys_eq!(*svm_cpi_router_program.key, EXPECTED_SVM_CPI_ROUTER_ID);
    require!(loaded_accounts_data_bytes <= MAX_SVM_LOADED_DATA_BYTES && svm_cpi_depth <= MAX_SVM_CPI_DEPTH && svm_return_data_len <= MAX_SVM_RETURN_DATA_BYTES, ProgramError::InvalidArgument);
    let total_lamports_after_u128 = u128::from(vault_lamports_after).checked_add(u128::from(fee_lamports_after)).ok_or(ProgramError::ArithmeticOverflow)?;
    let total_lamports_before_u128 = u128::from(vault_lamports_before).checked_add(u128::from(fee_lamports_before)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(total_lamports_after_u128 == total_lamports_before_u128 && svm_cpi_caller_signer.is_signer, ProgramError::InvalidAccountData);
    dispatch_agave_v2_deep_cpi_v42(vault_lamports_before, vault_lamports_after)?;
    Ok(())
}
