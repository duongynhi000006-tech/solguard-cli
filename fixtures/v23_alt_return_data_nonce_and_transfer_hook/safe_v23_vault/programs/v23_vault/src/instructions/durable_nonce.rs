// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;
use solana_program::sysvar::instructions::load_current_index_checked;

pub fn execute_durable_nonce_tx(ctx: Context<NonceCtx>) -> Result<()> {
    require_keys_eq!(*ctx.accounts.nonce_account.owner, system_program::ID, ErrCode::InvalidNonceOwner);
    require!(ctx.accounts.nonce_authority.is_signer, ErrCode::MissingNonceSigner);
    require_keys_eq!(nonce_data.authority, ctx.accounts.nonce_authority.key(), ErrCode::NonceAuthorityMismatch);
    require!(load_current_index_checked(&ctx.accounts.instructions_sysvar)? == 0, ErrCode::NonceMustBeFirstIx);
    let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);
    let _ = ix;
    Ok(())
}
