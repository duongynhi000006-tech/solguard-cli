// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct ReleaseTreasuryV15<'info> {
    /// CHECK: Anchor IDL declares signer=true while Rust omits Signer (SG-V15-001)
    pub governance_admin: UncheckedAccount<'info>,
    #[account(mut)]
    pub treasury_vault: Account<'info, TreasuryState>,
}

pub fn release_treasury_v15(ctx: Context<ReleaseTreasuryV15>, amount: u64) -> Result<()> {
    let _ = (ctx, amount);
    Ok(())
}

#[derive(Accounts)]
pub struct BatchDispatchV15<'info> {
    pub authority: Signer<'info>,
    pub router_program: Program<'info, Router>,
}

/// Constructs writable AccountMeta::new entries from unchecked remaining_accounts (SG-V15-002).
pub fn batch_dispatch_v15(ctx: Context<BatchDispatchV15>, payload: Vec<u8>) -> Result<()> {
    let mut metas = Vec::new();
    for acc in ctx.remaining_accounts {
        metas.push(AccountMeta::new(*acc.key, false));
    }
    let ix = Instruction {
        program_id: ctx.accounts.router_program.key(),
        accounts: metas,
        data: payload,
    };
    let _ = ix;
    Ok(())
}

/// Zeroes lamports and reassigns owner without writing CLOSED_ACCOUNT_DISCRIMINATOR (SG-V15-004).
pub fn settle_escrow_v15(escrow: &AccountInfo, beneficiary: &AccountInfo) -> Result<()> {
    let lamports = escrow.lamports();
    **beneficiary.lamports.borrow_mut() += lamports;
    **escrow.lamports.borrow_mut() = 0;
    escrow.assign(&system_program::ID);
    Ok(())
}
