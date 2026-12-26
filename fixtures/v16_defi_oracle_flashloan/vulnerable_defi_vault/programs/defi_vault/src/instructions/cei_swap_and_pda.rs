// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct VulnerableVaultSwapCtx<'info> {
    pub owner: Signer<'info>,
    #[account(mut, has_one = owner)]
    pub vault: Account<'info, UserVault>,
    #[account(mut)]
    pub pool: Account<'info, AmmPool>,
    pub token_program: Program<'info, Token>,
}

/// Triggers SG-V16-003: CEI violation -- mutates `vault.total_deposits` strictly AFTER `token::transfer` CPI.
pub fn withdraw_after_cpi_cei_bug(ctx: Context<VulnerableVaultSwapCtx>, amount: u64) -> Result<()> {
    let seeds = &[b"user_vault", ctx.accounts.owner.key.as_ref(), &[ctx.accounts.vault.bump]];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[seeds],
    );
    token::transfer(cpi_ctx, amount)?;
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    Ok(())
}

/// Triggers SG-V16-004: AMM swap computes output & transfers without enforcing `min_amount_out > 0`.
pub fn amm_swap_missing_slippage_floor(ctx: Context<VulnerableVaultSwapCtx>, amount_in: u64) -> Result<()> {
    let amount_out = amount_in
        .checked_mul(ctx.accounts.pool.reserve_out)
        .unwrap()
        .checked_div(ctx.accounts.pool.reserve_in + amount_in)
        .unwrap();
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    token::transfer(cpi_ctx, amount_out)?;
    Ok(())
}

/// Triggers SG-V16-005: Unverified user-supplied `bump_seed` passed directly into CPI `signer_seeds`.
pub fn release_escrow_unverified_bump(
    ctx: Context<VulnerableVaultSwapCtx>,
    amount: u64,
    bump_seed: u8,
) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[b"escrow", ctx.accounts.owner.key.as_ref(), &[bump_seed]];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[signer_seeds],
    );
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
