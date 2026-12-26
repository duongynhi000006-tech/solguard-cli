// SPDX-License-Identifier: Apache-2.0
//! Suite 19 Hardened Clean Fixture (SG-V19-002..005): Zero-copy `AccountLoader` with
//! `has_one = authority` + `Signer`, `InterfaceAccount` with `Interface<TokenInterface>` &
//! `mint::authority` / `token::token_program`, canonical `Pubkey::find_program_address` bump
//! verification, and post-CPI `.reload()?` before `InterfaceAccount<Mint>` `.supply` read.

use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};

#[derive(Accounts)]
pub struct UpdateZeroCopyPoolSafe<'info> {
    #[account(mut, has_one = authority)]
    pub pool_ledger: AccountLoader<'info, ZeroCopyPool>,
    pub authority: Signer<'info>,
}

pub fn update_zero_copy_fee_safe(
    ctx: Context<UpdateZeroCopyPoolSafe>,
    new_bps: u64,
) -> Result<()> {
    let mut state = ctx.accounts.pool_ledger.load_mut()?;
    state.fee_bps = new_bps;
    Ok(())
}

#[derive(Accounts)]
pub struct MintIfaceSharesSafe<'info> {
    #[account(mut, mint::authority = authority, mint::token_program = token_program)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    #[account(mut, token::mint = share_mint, token::authority = recipient, token::token_program = token_program)]
    pub dest_ata: InterfaceAccount<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub recipient: SystemAccount<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn mint_iface_shares_safe(ctx: Context<MintIfaceSharesSafe>, amount: u64) -> Result<()> {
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
pub struct ReleaseVaultPdaSafe<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub dest: SystemAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn release_vault_canonical_safe(
    ctx: Context<ReleaseVaultPdaSafe>,
    vault_bump: u8,
    amount: u64,
) -> Result<()> {
    let (_pda, canonical_bump) = Pubkey::find_program_address(&[b"vault"], ctx.program_id);
    require_eq!(vault_bump, canonical_bump, ErrCode::InvalidBump);
    let seeds: &[&[u8]] = &[b"vault", &[canonical_bump]];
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
pub struct MintIfaceSafe<'info> {
    #[account(mut, token::token_program = token_program, token::authority = authority)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    #[account(mut, mint::authority = authority, mint::token_program = token_program)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    pub authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn mint_iface_reloaded_safe(ctx: Context<MintIfaceSafe>, amount: u64) -> Result<u64> {
    let cpi_ctx = CpiContext::new(
        ctx.accounts.token_program.to_account_info(),
        MintTo {
            mint: ctx.accounts.share_mint.to_account_info(),
            to: ctx.accounts.vault_ata.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        },
    );
    token_interface::mint_to(cpi_ctx, amount)?;
    ctx.accounts.share_mint.reload()?;
    let post_supply = ctx.accounts.share_mint.supply;
    Ok(post_supply)
}
