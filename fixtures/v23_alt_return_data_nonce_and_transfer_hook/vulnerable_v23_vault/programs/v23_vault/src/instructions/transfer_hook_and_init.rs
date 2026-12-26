// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn dispatch_hook_cpi<'info>(hook_program: &AccountInfo<'info>, accounts: &[AccountInfo<'info>], amount: u64) -> Result<()> {
    let ix_data = TransferHookInstruction::Execute { amount }.pack();
    execute_transfer_hook_cpi(hook_program.key, &ix_data, accounts)?;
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
    if !ctx.accounts.pool.is_initialized {
        ctx.accounts.pool.is_initialized = true;
        ctx.accounts.pool.authority = ctx.accounts.admin.key();
    }
    ctx.accounts.pool.fee_bps = fee_bps;
    Ok(())
}
