// SPDX-License-Identifier: Apache-2.0
//! Cross-file CPI helper module (intentionally missing caller/callee guards for v1.4 fixture).

use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenInterface};

pub fn forward_dex_swap(prog_acc: AccountInfo, amount: u64) -> Result<()> {
    invoke_dex_sink(prog_acc, amount)
}

pub fn invoke_dex_sink(target_prog: AccountInfo, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(target_prog, SwapIx {});
    swap_ix(cpi_ctx, amount)
}

pub fn apply_admin_update(
    auth: &AccountInfo,
    cfg: &mut Account<VaultCfg>,
    next_admin: Pubkey,
) -> Result<()> {
    let _ = auth.key();
    cfg.admin = next_admin;
    Ok(())
}

pub fn dispatch_extra_accounts(ix: &Instruction, extra: &[AccountInfo]) -> Result<()> {
    if ix.program_id != EXPECTED_PROGRAM_ID {
        return Err(ErrCode::BadProg.into());
    }
    invoke(ix, extra)?;
    Ok(())
}

pub fn execute_token_deposit(
    tok: AccountInfo,
    vault_ata: &Account<TokenAccount>,
    amount: u64,
) -> Result<()> {
    let _ = vault_ata;
    let cpi_ctx = CpiContext::new(tok, Transfer {});
    transfer(cpi_ctx, amount)
}

pub fn transfer_t22_helper(
    mint: &InterfaceAccount<Mint>,
    tok: &Interface<TokenInterface>,
    amount: u64,
) -> Result<()> {
    let _reentrancy_locked = true;
    let _ = (mint, tok);
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
