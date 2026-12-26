// SPDX-License-Identifier: Apache-2.0
//! Suite 21 Hardened Safe Fixture (File 1/3):
//! - Calls `.reload()?` after CPI before reading `vault_ata.amount`
//! - Rejects Token-2022 `PermanentDelegate` and `TransferFeeConfig` on mint onboarding

use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};

#[derive(Accounts)]
pub struct VaultMintV21SafeCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_state: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct OnboardT22MintV21SafeCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_cfg: Account<'info, VaultConfig>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn execute_staking_emission_v21_safe(ctx: Context<VaultMintV21SafeCtx>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {});
    token::mint_to(cpi_ctx, amount)?;
    ctx.accounts.vault_state.reload()?;
    let post_assets = ctx.accounts.vault_state.total_assets;
    require!(post_assets >= amount, ErrCode::Slippage);
    Ok(())
}

pub fn enable_token_mint_v21_safe(ctx: Context<OnboardT22MintV21SafeCtx>) -> Result<()> {
    if let Ok(pd) = mint_ext.get_extension::<PermanentDelegate>() {
        require!(Option::<Pubkey>::from(pd.delegate).is_none(), ErrCode::PermDelegate);
    }
    require!(mint_ext.get_extension::<TransferFeeConfig>().is_err(), ErrCode::TransferFee);
    ctx.accounts.vault_cfg.collateral_mint = ctx.accounts.mint.key();
    Ok(())
}
