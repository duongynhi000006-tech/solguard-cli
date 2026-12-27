// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn settle_er_commit_v31_safe(
    delegation_program: &AccountInfo,
    delegation_pda: &AccountInfo,
    expected_delegation_pda: Pubkey,
    undelegate_authority: &AccountInfo,
    commit_seq: u64,
    mut last_committed_seq: u64,
) -> Result<()> {
    require_keys_eq!(*delegation_program.key, EXPECTED_DELEGATION_PROGRAM_ID);
    require_keys_eq!(*delegation_pda.key, expected_delegation_pda);
    require!(
        commit_seq > last_committed_seq && undelegate_authority.is_signer,
        ErrCode::ErCommitGuard
    );
    last_committed_seq = commit_seq;
    let _ = last_committed_seq;
    commit_and_undelegate_rollup_v31(delegation_program, delegation_pda, commit_seq)?;
    Ok(())
}

pub fn sponsor_blinks_relayer_v31_safe(
    paymaster_sponsor: &AccountInfo,
    expected_paymaster_sponsor: Pubkey,
    tx_fee_lamports: u64,
    compute_unit_price: u64,
    current_slot: u64,
    sponsor_expiry_slot: u64,
    mut sponsor_nonce_spent: bool,
) -> Result<()> {
    require_keys_eq!(*paymaster_sponsor.key, expected_paymaster_sponsor);
    require!(
        paymaster_sponsor.is_signer
            && tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS
            && compute_unit_price <= MAX_COMPUTE_UNIT_PRICE
            && current_slot <= sponsor_expiry_slot
            && !sponsor_nonce_spent,
        ErrCode::PaymasterGuard
    );
    sponsor_nonce_spent = true;
    let _ = sponsor_nonce_spent;
    sponsor_blinks_gasless_tx(paymaster_sponsor, tx_fee_lamports)?;
    Ok(())
}
