// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn exec_blink_v41(blink_amount_out: u64, min_blink_amount_out: u64) -> Result<()> {
    execute_solana_blink_action_v41(blink_amount_out, min_blink_amount_out)?;
    Ok(())
}

pub fn relay_blink_nonce_v41(relayer_tip_lamports: u64, max_relayer_tip_lamports: u64) -> Result<()> {
    execute_durable_nonce_blink_v41(relayer_tip_lamports, max_relayer_tip_lamports)?;
    Ok(())
}

pub fn realloc_v031_v41(lamports_before: u64, required_rent_exempt: u64) -> Result<()> {
    init_anchor_v031_space_v41(lamports_before, required_rent_exempt)?;
    Ok(())
}

pub fn emit_event_v41(event_payload_len: u64, max_event_payload_bytes: u64) -> Result<()> {
    emit_anchor_v031_event_cpi_v41(event_payload_len, max_event_payload_bytes)?;
    Ok(())
}

pub fn batch_rem_v41(rem_accounts_len: u64, max_remaining_accounts: u64) -> Result<()> {
    process_anchor_v031_remaining_v41(rem_accounts_len, max_remaining_accounts)?;
    Ok(())
}
