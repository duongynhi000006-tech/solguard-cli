// SPDX-License-Identifier: Apache-2.0
//! Suite 19 Vulnerable Fixture (SG-V19-002..005): Anchor v0.30/v0.31 zero-copy `AccountLoader`,
//! `InterfaceAccount` unconstrained authority/mint binding, `invoke_signed` caller-supplied PDA bump,
//! and post-CPI `InterfaceAccount<Mint>` stale `.supply` read without `.reload()?`.

use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};

#[derive(Accounts)]
pub struct UpdateZeroCopyPool<'info> {
    #[account(mut)]
    pub pool_ledger: AccountLoader<'info, ZeroCopyPool>,
    pub authority: Signer<'info>,
}

pub fn update_zero_copy_fee(ctx: Context<UpdateZeroCopyPool>, new_bps: u64) -> Result<()> {
    let mut state = ctx.accounts.pool_ledger.load_mut()?;
    state.fee_bps = new_bps;
    Ok(())
}

#[derive(Accounts)]
pub struct MintIfaceShares<'info> {
    #[account(mut)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub dest_ata: InterfaceAccount<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

pub fn mint_iface_shares(ctx: Context<MintIfaceShares>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(
        ctx.accounts.token_program.to_account_info(),
        MintTo {
            mint: ctx.accounts.share_mint.to_account_info(),
            to: ctx.accounts.dest_ata.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        },
    );
    token_interface::mint_to(cpi_ctx, amount)?;
    Ok(())
}

#[derive(Accounts)]
pub struct ReleaseVaultPda<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub dest: SystemAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn release_vault_with_arg_bump(
    ctx: Context<ReleaseVaultPda>,
    vault_bump: u8,
    amount: u64,
) -> Result<()> {
    let seeds: &[&[u8]] = &[b"vault", &[vault_bump]];
    let signer_seeds = &[seeds];
    let ix = system_instruction::transfer(
        &ctx.accounts.vault.key(),
        &ctx.accounts.dest.key(),
        amount,
    );
    invoke_signed(
        &ix,
        &[
            ctx.accounts.vault.to_account_info(),
            ctx.accounts.dest.to_account_info(),
        ],
        signer_seeds,
    )?;
    Ok(())
}

#[derive(Accounts)]
pub struct MintIfaceStale<'info> {
    #[account(mut, token::token_program = token_program, token::authority = authority)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    #[account(mut, mint::authority = authority, mint::token_program = token_program)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    pub authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn mint_iface_stale_read(ctx: Context<MintIfaceStale>, amount: u64) -> Result<u64> {
    let cpi_ctx = CpiContext::new(
        ctx.accounts.token_program.to_account_info(),
        MintTo {
            mint: ctx.accounts.share_mint.to_account_info(),
            to: ctx.accounts.vault_ata.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        },
    );
    token_interface::mint_to(cpi_ctx, amount)?;
    let post_supply = ctx.accounts.share_mint.supply;
    Ok(post_supply)
}
