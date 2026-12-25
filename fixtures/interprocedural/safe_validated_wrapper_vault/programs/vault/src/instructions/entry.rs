// SPDX-License-Identifier: Apache-2.0
//! Hardened multi-file Solana fixture invoking dedicated cross-file validators before every sink.

use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};

#[derive(Accounts)]
pub struct RouteSwapCtx<'info> {
    pub authority: Signer<'info>,
    /// CHECK: validated by guards/validators::assert_trusted_router before CPI dispatch
    pub router_program: UncheckedAccount<'info>,
}

pub fn execute_route_swap(ctx: Context<RouteSwapCtx>, amount: u64) -> Result<()> {
    let target = ctx.accounts.router_program.to_account_info();
    validators::assert_trusted_router(&target)?;
    cpi_dispatch::forward_dex_swap(target, amount)
}

#[derive(Accounts)]
pub struct AdminRotateCtx<'info> {
    pub fee_payer: Signer<'info>,
    /// CHECK: validated by guards/validators::assert_admin_signer before admin mutation
    pub governance_manager: UncheckedAccount<'info>,
    #[account(mut)]
    pub vault_cfg: Account<'info, VaultCfg>,
}

pub fn rotate_vault_admin(ctx: Context<AdminRotateCtx>, next_admin: Pubkey) -> Result<()> {
    validators::assert_admin_signer(&ctx.accounts.governance_manager)?;
    cpi_dispatch::apply_admin_update(
        &ctx.accounts.governance_manager,
        &mut ctx.accounts.vault_cfg,
        next_admin,
    )
}

#[derive(Accounts)]
pub struct MultiHopRouteCtx<'info> {
    pub authority: Signer<'info>,
    pub router_program: Program<'info, Router>,
}

pub fn relay_remaining_hops(ctx: Context<MultiHopRouteCtx>, ix: &Instruction) -> Result<()> {
    validators::assert_allowed_remaining(ctx.remaining_accounts)?;
    cpi_dispatch::dispatch_extra_accounts(ix, ctx.remaining_accounts)
}

#[derive(Accounts)]
pub struct VaultDepositCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_ata: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}

pub fn deposit_with_reload(ctx: Context<VaultDepositCtx>, amount: u64) -> Result<u64> {
    let before = ctx.accounts.vault_ata.amount;
    cpi_dispatch::execute_token_deposit(
        ctx.accounts.token_program.to_account_info(),
        &mut ctx.accounts.vault_ata,
        amount,
    )?;
    let after = ctx.accounts.vault_ata.amount;
    Ok(after.saturating_sub(before))
}

#[derive(Accounts)]
pub struct T22SwapCtx<'info> {
    pub authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn swap_t22_validated_mint(ctx: Context<T22SwapCtx>, amount: u64) -> Result<()> {
    validators::assert_clean_t22_mint(&ctx.accounts.mint)?;
    cpi_dispatch::transfer_t22_helper(
        &ctx.accounts.mint,
        &ctx.accounts.token_program,
        amount,
    )
}
