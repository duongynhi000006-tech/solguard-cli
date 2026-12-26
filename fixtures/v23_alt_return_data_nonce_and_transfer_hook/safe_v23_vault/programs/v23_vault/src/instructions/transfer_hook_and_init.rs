// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn dispatch_hook_cpi<'info>(ctx: Context<HookExecCtx<'info>>, accounts: &[AccountInfo<'info>], amount: u64) -> Result<()> {
    require!(!ctx.accounts.vault.reentrancy_guard, ErrCode::ReentrancyDetected);
    ctx.accounts.vault.reentrancy_guard = true;
    let expected_meta = get_extra_account_metas_address(&ctx.accounts.mint.key(), &ctx.accounts.hook_program.key());
    require_keys_eq!(ctx.accounts.extra_metas.key(), expected_meta, ErrCode::SpoofedExtraMetaList);
    let ix_data = TransferHookInstruction::Execute { amount }.pack();
    execute_transfer_hook_cpi(ctx.accounts.hook_program.key, &ix_data, accounts)?;
    ctx.accounts.vault.reentrancy_guard = false;
    Ok(())
}

#[derive(Accounts)]
pub struct SharedPoolInit<'info> {
    #[account(init_if_needed, payer = admin, space = 8 + 128, seeds = [b"global_pool"], bump)]
    pub pool: Account<'info, GlobalPool>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}

pub fn init_or_update_pool(ctx: Context<SharedPoolInit>, fee_bps: u16) -> Result<()> {
    require!(!ctx.accounts.pool.is_closed, ErrCode::RevivedClosedPool);
    if !ctx.accounts.pool.is_initialized {
        ctx.accounts.pool.is_initialized = true;
        ctx.accounts.pool.authority = ctx.accounts.admin.key();
    } else {
        require_keys_eq!(ctx.accounts.pool.authority, ctx.accounts.admin.key(), ErrCode::UnauthorizedAdmin);
    }
    ctx.accounts.pool.fee_bps = fee_bps;
    Ok(())
}
