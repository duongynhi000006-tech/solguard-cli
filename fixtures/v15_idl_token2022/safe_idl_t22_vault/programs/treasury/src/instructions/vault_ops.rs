// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct ReleaseTreasuryV15Safe<'info> {
    pub governance_admin: Signer<'info>,
    #[account(mut)]
    pub treasury_vault: Account<'info, TreasuryState>,
}

pub fn release_treasury_v15_safe(ctx: Context<ReleaseTreasuryV15Safe>, amount: u64) -> Result<()> {
    let _ = (ctx, amount);
    Ok(())
}

#[derive(Accounts)]
pub struct BatchDispatchV15Safe<'info> {
    pub authority: Signer<'info>,
    pub router_program: Program<'info, Router>,
}

pub fn batch_dispatch_v15_safe(ctx: Context<BatchDispatchV15Safe>, payload: Vec<u8>) -> Result<()> {
    let mut metas = Vec::new();
    for acc in ctx.remaining_accounts {
        require!(acc.owner == &EXPECTED_POOL_OWNER, ErrCode::BadOwner);
        require!(!acc.is_writable, ErrCode::UnexpectedWritable);
        metas.push(AccountMeta::new_readonly(*acc.key, false));
    }
    let ix = Instruction {
        program_id: ctx.accounts.router_program.key(),
        accounts: metas,
        data: payload,
    };
    let _ = ix;
    Ok(())
}

pub fn settle_escrow_v15_safe(escrow: &AccountInfo, beneficiary: &AccountInfo) -> Result<()> {
    let mut data = escrow.try_borrow_mut_data()?;
    data[..8].copy_from_slice(&CLOSED_ACCOUNT_DISCRIMINATOR);
    let lamports = escrow.lamports();
    **beneficiary.lamports.borrow_mut() += lamports;
    **escrow.lamports.borrow_mut() = 0;
    escrow.assign(&system_program::ID);
    Ok(())
}
