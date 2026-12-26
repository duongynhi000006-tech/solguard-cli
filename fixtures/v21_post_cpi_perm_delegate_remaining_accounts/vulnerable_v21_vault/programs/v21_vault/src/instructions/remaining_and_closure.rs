// SPDX-License-Identifier: Apache-2.0
//! Suite 21 Vulnerable Fixture (File 2/3):
//! - SG-V21-003: Unvalidated `ctx.remaining_accounts` privileged authority escalation
//! - SG-V21-004: Account closure revival (`lamports = 0` without data wipe + assign + resize)

use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct RotateTreasuryV21Ctx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub config: Account<'info, VaultConfig>,
}

#[derive(Accounts)]
pub struct SettleEscrowV21Ctx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub escrow: Account<'info, EscrowState>,
    #[account(mut)]
    pub dest: SystemAccount<'info>,
}

pub fn rotate_treasury_from_extra_v21(ctx: Context<RotateTreasuryV21Ctx>) -> Result<()> {
    let extra_auth = &ctx.remaining_accounts[0];
    ctx.accounts.config.authority = extra_auth.key();
    Ok(())
}

pub fn settle_and_drain_escrow_v21(ctx: Context<SettleEscrowV21Ctx>) -> Result<()> {
    let escrow_info = ctx.accounts.escrow.to_account_info();
    let dest_info = ctx.accounts.dest.to_account_info();
    let lamports = escrow_info.lamports();
    escrow_info.sub_lamports(lamports)?;
    dest_info.add_lamports(lamports)?;
    Ok(())
}
