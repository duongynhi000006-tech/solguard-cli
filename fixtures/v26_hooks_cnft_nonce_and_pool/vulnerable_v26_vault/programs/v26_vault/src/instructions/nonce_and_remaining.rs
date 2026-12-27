// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 26 vulnerable fixture: SG-V26-003 (Durable Nonce ordering) + SG-V26-004 (remaining_accounts slice dedup)
use anchor_lang::prelude::*;

pub fn queue_offline_treasury_nonce(
    nonce_custodian: &AccountInfo,
    nonce_blockhash: [u8; 32],
) -> Result<()> {
    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;
    Ok(())
}

pub fn settle_remaining_slice_fees(
    remaining_slice: &[AccountInfo],
    fee_lamports: u64,
) -> Result<()> {
    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;
    Ok(())
}
