// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn execute_durable_nonce_tx(ctx: Context<NonceCtx>) -> Result<()> {
    let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);
    let _ = ix;
    Ok(())
}
