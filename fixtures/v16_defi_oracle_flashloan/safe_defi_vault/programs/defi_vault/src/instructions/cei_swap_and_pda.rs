// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct SafeVaultSwapCtx<'info> {
    pub owner: Signer<'info>,
    #[account(mut, has_one = owner)]
    pub vault: Account<'info, UserVault>,
    #[account(mut)]
    pub pool: Account<'info, AmmPool>,
    pub token_program: Program<'info, Token>,
}

/// Hardened CEI withdrawal: mutates `vault.total_deposits` strictly BEFORE external CPI.
pub fn withdraw_pre_cpi_cei_safe(ctx: Context<SafeVaultSwapCtx>, amount: u64) -> Result<()> {
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    let seeds = &[b"user_vault", ctx.accounts.owner.key.as_ref(), &[ctx.accounts.vault.bump]];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[seeds],
    );
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}

/// Hardened AMM swap: enforces explicit positive `min_amount_out > 0` and `amount_out >= min_amount_out`.
pub fn amm_swap_guarded_slippage(
    ctx: Context<SafeVaultSwapCtx>,
    amount_in: u64,
    min_amount_out: u64,
) -> Result<()> {
    require!(min_amount_out > 0, ErrCode::ZeroSlippageFloor);
    let amount_out = amount_in
        .checked_mul(ctx.accounts.pool.reserve_out)
        .unwrap()
        .checked_div(ctx.accounts.pool.reserve_in + amount_in)
        .unwrap();
    require!(amount_out >= min_amount_out, ErrCode::SlippageExceeded);
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    token::transfer(cpi_ctx, amount_out)?;
    Ok(())
}

/// Hardened canonical PDA signer: derives canonical bump via `Pubkey::find_program_address` with separator.
pub fn release_escrow_canonical(
    ctx: Context<SafeVaultSwapCtx>,
    amount: u64,
) -> Result<()> {
    let (pda, canonical_bump) =
        Pubkey::find_program_address(&[b"escrow", b":", ctx.accounts.owner.key.as_ref()], ctx.program_id);
    let signer_seeds: &[&[u8]] = &[b"escrow", b":", ctx.accounts.owner.key.as_ref(), &[canonical_bump]];
    let _ = pda;
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[signer_seeds],
    );
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
