// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn exec_ct_transfer_v39_safe(pending_credits_before: u64, max_pending_credits: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(zk_elgamal_range_proof_verified && zk_ciphertext_validity_verified && ct_auditor_pubkey == EXPECTED_CT_AUDITOR_PUBKEY, ProgramError::InvalidArgument);
    let pending_credit_count_u128 = u128::from(pending_credits_before).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_pending_credit_cap_u128 = u128::from(max_pending_credits).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(pending_credit_count_u128 <= max_pending_credit_cap_u128 && ct_owner_signer.is_signer && !ct_transfers_paused, ProgramError::InvalidAccountData);
    execute_t22_confidential_transfer_v39(pending_credits_before, max_pending_credits)?;
    Ok(())
}

pub fn exec_ct_mint_v39_safe(ct_current_supply: u64, ct_mint_delta: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(supply_elgamal_equality_proof_ok && ct_supply_pubkey == EXPECTED_CT_SUPPLY_PUBKEY, ProgramError::InvalidArgument);
    let ct_new_supply_u128 = u128::from(ct_current_supply).checked_add(u128::from(ct_mint_delta)).ok_or(ProgramError::ArithmeticOverflow)?;
    let ct_max_supply_cap_u128 = u128::from(ct_supply_cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ct_new_supply_u128 <= ct_max_supply_cap_u128 && ct_mint_authority.is_signer && !ct_mint_burn_paused, ProgramError::InvalidAccountData);
    execute_t22_confidential_mint_v39(ct_current_supply, ct_mint_delta)?;
    Ok(())
}

pub fn exec_cpi_guard_v39_safe(transfer_amount: u64, approved_allowance: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(t22_cpi_guard_enabled && !t22_delegate_close_allowed && close_dest_key == expected_owner_close_dest, ProgramError::InvalidArgument);
    let t22_cpi_transfer_amount_u128 = u128::from(transfer_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let t22_cpi_allowance_u128 = u128::from(approved_allowance).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(t22_cpi_transfer_amount_u128 <= t22_cpi_allowance_u128 && t22_account_owner.is_signer, ProgramError::InvalidAccountData);
    invoke_t22_cpi_guarded_transfer_v39(transfer_amount, approved_allowance)?;
    Ok(())
}

pub fn exec_memo_ui_v39_safe(ui_amount: u64, min_raw_amount: u64) -> Result<()> {
    require_keys_eq!(*spl_memo_program.key, EXPECTED_SPL_MEMO_PROGRAM_ID);
    require!(preceding_ix_is_spl_memo && t22_ui_multiplier_bps >= MIN_SCALED_UI_BPS && t22_ui_multiplier_bps <= MAX_SCALED_UI_BPS, ProgramError::InvalidArgument);
    let t22_raw_amount_u128 = u128::from(ui_amount).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(t22_ui_multiplier_bps.max(1));
    let min_t22_raw_amount_u128 = u128::from(min_raw_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(t22_raw_amount_u128 >= min_t22_raw_amount_u128 && t22_memo_signer.is_signer, ProgramError::InvalidAccountData);
    deposit_t22_scaled_ui_memo_v39(ui_amount, min_raw_amount)?;
    Ok(())
}

pub fn exec_frozen_grp_v39_safe(member_number: u64, group_max_size: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(t22_kyc_allowlist_verified && t22_group_address == EXPECTED_T22_GROUP_ADDRESS, ProgramError::InvalidArgument);
    let t22_member_index_u128 = u128::from(member_number).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let t22_group_max_size_u128 = u128::from(group_max_size).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(t22_member_index_u128 <= t22_group_max_size_u128 && t22_freeze_or_group_authority.is_signer && !t22_member_revoked, ProgramError::InvalidAccountData);
    thaw_t22_default_frozen_v39(member_number, group_max_size)?;
    Ok(())
}
