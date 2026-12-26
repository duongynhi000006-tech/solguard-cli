// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct InitHookMetasCtx<'info> {
    pub authority: Signer<'info>,
    /// CHECK: missing canonical extra-account-metas PDA seed derivation
    #[account(mut)]
    pub extra_account_metas: UncheckedAccount<'info>,
}

/// Triggers SG-V17-005: Token-2022 Transfer-Hook `extra_account_metas` initialized without PDA/mint verification.
pub fn init_hook_extra_metas_unchecked(
    ctx: Context<InitHookMetasCtx>,
    metas: Vec<ExtraAccountMeta>,
) -> Result<()> {
    let mut data = ctx.accounts.extra_account_metas.try_borrow_mut_data()?;
    ExtraAccountMetaList::init::<ExecuteInstruction>(&mut data, &metas)?;
    Ok(())
}
