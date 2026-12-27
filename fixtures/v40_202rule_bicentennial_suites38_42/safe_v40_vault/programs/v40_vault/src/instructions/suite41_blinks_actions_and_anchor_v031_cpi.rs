// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn exec_blink_v41_safe(blink_amount_out: u64, min_blink_amount_out: u64) -> Result<()> {
    require_keys_eq!(*blink_router_program.key, EXPECTED_BLINK_DOMAIN_HASH);
    require!(current_blink_ts <= blink_quote_expiry_ts && blink_chain_id == EXPECTED_SOLANA_MAINNET_CHAIN, ProgramError::InvalidArgument);
    let blink_amount_out_u128 = u128::from(blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_blink_amount_out_u128 = u128::from(min_blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(blink_amount_out_u128 >= min_blink_amount_out_u128 && blink_user_signer.is_signer && !blink_nonce_used, ProgramError::InvalidAccountData);
    blink_nonce_used = true;
    let _ = blink_nonce_used;
    execute_solana_blink_action_v41(blink_amount_out, min_blink_amount_out)?;
    Ok(())
}

pub fn relay_blink_nonce_v41_safe(relayer_tip_lamports: u64, max_relayer_tip_lamports: u64) -> Result<()> {
    require_keys_eq!(*system_program_ref.key, EXPECTED_SYSTEM_PROGRAM_ID);
    require!(ix0_is_blink_nonce_advance && blink_fee_payer_key == EXPECTED_BLINK_FEE_PAYER, ProgramError::InvalidArgument);
    let blink_relayer_tip_u128 = u128::from(relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_blink_relayer_tip_u128 = u128::from(max_relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(blink_relayer_tip_u128 <= max_blink_relayer_tip_u128 && blink_nonce_authority.is_signer && !blink_tx_replayed, ProgramError::InvalidAccountData);
    blink_tx_replayed = true;
    let _ = blink_tx_replayed;
    execute_durable_nonce_blink_v41(relayer_tip_lamports, max_relayer_tip_lamports)?;
    Ok(())
}

pub fn realloc_v031_v41_safe(lamports_before: u64, required_rent_exempt: u64) -> Result<()> {
    require_keys_eq!(*anchor_disc_tag.key, EXPECTED_ANCHOR_V031_DISC);
    require!(anchor_alloc_space >= expected_init_space_with_disc && realloc_zero_init_enabled, ProgramError::InvalidArgument);
    let account_lamports_after_u128 = u128::from(lamports_before).checked_add(u128::from(rent_topup_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;
    let required_rent_exempt_u128 = u128::from(required_rent_exempt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(account_lamports_after_u128 >= required_rent_exempt_u128 && anchor_payer_signer.is_signer, ProgramError::InvalidAccountData);
    init_anchor_v031_space_v41(lamports_before, required_rent_exempt)?;
    Ok(())
}

pub fn emit_event_v41_safe(event_payload_len: u64, max_event_payload_bytes: u64) -> Result<()> {
    require_keys_eq!(*event_cpi_program.key, EXPECTED_SELF_PROGRAM_ID);
    require!(event_authority_pda == expected_event_authority_pda && event_discriminator_valid, ProgramError::InvalidArgument);
    let event_payload_len_u128 = u128::from(event_payload_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_event_payload_bytes_u128 = u128::from(max_event_payload_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(event_payload_len_u128 <= max_event_payload_bytes_u128 && event_authority_account.is_signer, ProgramError::InvalidAccountData);
    emit_anchor_v031_event_cpi_v41(event_payload_len, max_event_payload_bytes)?;
    Ok(())
}

pub fn batch_rem_v41_safe(rem_accounts_len: u64, max_remaining_accounts: u64) -> Result<()> {
    require_keys_eq!(*token_interface_program.key, EXPECTED_TOKEN_INTERFACE_PROGRAM_ID);
    require!(rem_acc_owner == EXPECTED_REMAINING_OWNER_ID && rem_acc_disc == EXPECTED_REMAINING_DISC && rem_accounts_deduped, ProgramError::InvalidArgument);
    let rem_accounts_count_u128 = u128::from(rem_accounts_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_remaining_accounts_u128 = u128::from(max_remaining_accounts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rem_accounts_count_u128 <= max_remaining_accounts_u128 && rem_batch_authority.is_signer, ProgramError::InvalidAccountData);
    process_anchor_v031_remaining_v41(rem_accounts_len, max_remaining_accounts)?;
    Ok(())
}
