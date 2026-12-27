// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 26 hardened fixture: SG-V26-003 + SG-V26-004 (0 FP)
use anchor_lang::prelude::*;

pub fn queue_offline_treasury_nonce_safe(
    nonce_custodian: &AccountInfo,
    expected_nonce_custodian: Pubkey,
    retained_nonce_authority: Option<Pubkey>,
    nonce_ix_index: usize,
    first_instruction_is_advance_nonce: bool,
    nonce_blockhash: [u8; 32],
    last_used_nonce_hash: [u8; 32],
) -> Result<()> {
    require!(nonce_ix_index == 0 && first_instruction_is_advance_nonce, ErrCode::BadNonceOrder);
    require!(nonce_blockhash != last_used_nonce_hash && retained_nonce_authority.is_none(), ErrCode::StaleNonce);
    require_keys_eq!(nonce_custodian.key(), expected_nonce_custodian);
    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;
    Ok(())
}

pub fn settle_remaining_slice_fees_safe(
    remaining_slice: &[AccountInfo],
    expected_slice_pda: Pubkey,
    fee_lamports: u64,
) -> Result<()> {
    let mut seen_remaining_keys = std::collections::BTreeSet::new();
    for acc in remaining_slice.iter() {
        require!(seen_remaining_keys.insert(acc.key()) && acc.is_writable, ErrCode::DupOrRo);
        require_keys_eq!(*acc.owner, EXPECTED_OWNER);
        require_keys_eq!(acc.key(), expected_slice_pda);
    }
    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;
    Ok(())
}
