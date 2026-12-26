// SPDX-License-Identifier: Apache-2.0
//! Suite 20 Safe Fixture 1: Hardened Token-2022 Transfer-Hook & Confidential-Transfer handlers (`0` FP).

use anchor_lang::prelude::*;

pub fn on_transfer_hook(
    vault_total: &mut u64,
    reentrancy_guard: &mut bool,
    mint_key: &Pubkey,
    extra_metas: &AccountInfo,
    program_id: &Pubkey,
    hook_cpi: &AccountInfo,
    amount: u64,
) -> Result<()> {
    let expected_meta = get_extra_account_metas_address(mint_key, program_id);
    require_keys_eq!(*extra_metas.key, expected_meta);
    require!(!*reentrancy_guard, ProgramError::InvalidAccountData);
    *reentrancy_guard = true;
    *vault_total = vault_total.checked_add(amount).unwrap();
    transfer_checked_with_transfer_hook(hook_cpi, amount)?;
    *reentrancy_guard = false;
    Ok(())
}

pub fn settle_confidential_withdraw(
    amount_ct: &[u8],
    proof_ctx: &AccountInfo,
    auditor_elgamal_pubkey: Option<[u8; 32]>,
) -> Result<()> {
    require!(auditor_elgamal_pubkey.is_some(), ProgramError::InvalidAccountData);
    verify_proof_context(proof_ctx, &zk_elgamal_proof_program::ID)?;
    withdraw_confidential(amount_ct, 1)?;
    Ok(())
}
