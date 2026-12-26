// SPDX-License-Identifier: Apache-2.0
//! Suite 21 Vulnerable Fixture (File 1/3):
//! - SG-V21-001: Post-CPI stale deserialized `Account<'info, TokenAccount>` read without `.reload()?`
//! - SG-V21-002: Token-2022 mint acceptance omitting `PermanentDelegate` and `TransferFeeConfig` guards

use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};

#[derive(Accounts)]
pub struct VaultMintV21Ctx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_state: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct OnboardT22MintV21Ctx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_cfg: Account<'info, VaultConfig>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn execute_staking_emission_v21(ctx: Context<VaultMintV21Ctx>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {});
    token::mint_to(cpi_ctx, amount)?;
    let post_assets = ctx.accounts.vault_state.total_assets;
    require!(post_assets >= amount, ErrCode::Slippage);
    Ok(())
}

pub fn enable_token_mint_v21(ctx: Context<OnboardT22MintV21Ctx>) -> Result<()> {
    ctx.accounts.vault_cfg.collateral_mint = ctx.accounts.mint.key();
    Ok(())
}
