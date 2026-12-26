// SPDX-License-Identifier: Apache-2.0
//! Suite 21 Hardened Safe Fixture (File 2/3):
//! - Verifies `.owner`, `.key()`, and `.is_signer` on `ctx.remaining_accounts[0]`
//! - Zeroes account data, reassigns to `system_program::ID`, and calls `resize(0)?` on drain

use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct RotateTreasuryV21SafeCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub config: Account<'info, VaultConfig>,
}

#[derive(Accounts)]
pub struct SettleEscrowV21SafeCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub escrow: Account<'info, EscrowState>,
    #[account(mut)]
    pub dest: SystemAccount<'info>,
}

pub fn rotate_treasury_from_extra_v21_safe(
    ctx: Context<RotateTreasuryV21SafeCtx>,
    expected_auth: Pubkey,
) -> Result<()> {
    let extra_auth = &ctx.remaining_accounts[0];
    require!(
        extra_auth.owner == ctx.program_id
            && extra_auth.key() == expected_auth
            && extra_auth.is_signer,
        ErrCode::Unauthorized
    );
    ctx.accounts.config.authority = extra_auth.key();
    Ok(())
}

pub fn settle_and_drain_escrow_v21_safe(ctx: Context<SettleEscrowV21SafeCtx>) -> Result<()> {
    let escrow_info = ctx.accounts.escrow.to_account_info();
    let dest_info = ctx.accounts.dest.to_account_info();
    let lamports = escrow_info.lamports();
    escrow_info.sub_lamports(lamports)?;
    dest_info.add_lamports(lamports)?;
    escrow_info.try_borrow_mut_data()?.fill(0);
    escrow_info.assign(&system_program::ID);
    escrow_info.resize(0)?;
    Ok(())
}
