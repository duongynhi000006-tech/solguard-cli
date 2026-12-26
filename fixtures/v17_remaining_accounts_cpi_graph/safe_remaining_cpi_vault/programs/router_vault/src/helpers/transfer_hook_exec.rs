// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct InitHookMetasSafeCtx<'info> {
    pub authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut, seeds = [b"extra-account-metas", mint.key().as_ref()], bump)]
    pub extra_account_metas: UncheckedAccount<'info>,
}

pub fn init_hook_extra_metas_safe(
    ctx: Context<InitHookMetasSafeCtx>,
    metas: Vec<ExtraAccountMeta>,
) -> Result<()> {
    let mut data = ctx.accounts.extra_account_metas.try_borrow_mut_data()?;
    ExtraAccountMetaList::init::<ExecuteInstruction>(&mut data, &metas)?;
    Ok(())
}
