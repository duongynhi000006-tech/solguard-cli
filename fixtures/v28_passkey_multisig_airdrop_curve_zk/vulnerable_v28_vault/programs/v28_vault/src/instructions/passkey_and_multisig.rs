// SPDX-License-Identifier: Apache-2.0
// Vulnerable Suite 28 fixture: SG-V28-001 (Secp256r1 Passkey) & SG-V28-002 (Squads v4 Multisig)
use anchor_lang::prelude::*;

pub fn unlock_passkey_wallet(
    secp256r1_program: &AccountInfo,
    pubkey_bytes: &[u8; 33],
    sig_bytes: &[u8; 64],
) -> Result<()> {
    verify_secp256r1_passkey_ix(secp256r1_program, pubkey_bytes, sig_bytes)?;
    Ok(())
}

pub fn run_treasury_multisig_batch(
    multisig_vault: &AccountInfo,
    transaction_index: u64,
) -> Result<()> {
    execute_squads_vault_batch(multisig_vault, transaction_index)?;
    Ok(())
}
