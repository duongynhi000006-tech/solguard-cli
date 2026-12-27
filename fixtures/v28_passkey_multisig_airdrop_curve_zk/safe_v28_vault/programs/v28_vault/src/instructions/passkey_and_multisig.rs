// SPDX-License-Identifier: Apache-2.0
// Safe Suite 28 fixture: SG-V28-001 (Secp256r1 Passkey) & SG-V28-002 (Squads v4 Multisig) hardened
use anchor_lang::prelude::*;

pub fn unlock_passkey_wallet_safe(
    secp256r1_program: &AccountInfo,
    pubkey_bytes: &[u8; 33],
    sig_bytes: &[u8; 64],
    sig_s_low_canonical: bool,
    rp_id_hash: [u8; 32],
    expected_rp_id_hash: [u8; 32],
    challenge_nonce: u64,
    expected_wallet_nonce: u64,
) -> Result<()> {
    require_keys_eq!(*secp256r1_program.key, SECP256R1_PROGRAM_ID);
    require!(
        sig_s_low_canonical
            && rp_id_hash == expected_rp_id_hash
            && challenge_nonce == expected_wallet_nonce,
        ErrCode::BadPasskey
    );
    verify_secp256r1_passkey_ix(secp256r1_program, pubkey_bytes, sig_bytes)?;
    Ok(())
}

pub fn run_treasury_multisig_batch_safe(
    multisig_vault: &AccountInfo,
    expected_multisig_vault_pda: Pubkey,
    members: &[Pubkey],
    multisig_threshold: usize,
    transaction_index: u64,
    stale_transaction_index: u64,
) -> Result<()> {
    let mut seen_multisig_members = std::collections::BTreeSet::new();
    for m in members {
        seen_multisig_members.insert(*m);
    }
    let approved_signers = seen_multisig_members.len();
    require!(
        multisig_threshold >= 1
            && approved_signers >= multisig_threshold
            && transaction_index > stale_transaction_index,
        ErrCode::MultisigQuorum
    );
    require_keys_eq!(*multisig_vault.key, expected_multisig_vault_pda);
    execute_squads_vault_batch(multisig_vault, transaction_index)?;
    Ok(())
}
