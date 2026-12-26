// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct VulnerableDefiLendCtx<'info> {
    pub borrower: Signer<'info>,
    #[account(mut)]
    pub pool: Account<'info, LendingPool>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}

/// Triggers SG-V16-001: Pyth EMA/Lazer unchecked feed read bypassing publish_time & conf ratio guards.
pub fn price_collateral_direct_bypass(oracle: &PythLazerFeed) -> Result<u64> {
    let p = oracle.get_ema_price_unchecked()?;
    require!(p.price > 0, ErrCode::InvalidPrice);
    Ok(p.price as u64)
}

/// Triggers SG-V16-002: `load_instruction_at_checked` checks program_id + repay_amount but omits
/// `load_current_index_checked` forward sibling-index ordering (`repay_idx > current_idx`).
pub fn flash_borrow_replayable_ix(
    ctx: Context<VulnerableDefiLendCtx>,
    repay_idx: usize,
    borrow_amount: u64,
) -> Result<()> {
    require!(!ctx.accounts.pool.flash_loan_active, ErrCode::Reentrant);
    ctx.accounts.pool.flash_loan_active = true;
    let repay_ix = load_instruction_at_checked(repay_idx, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    let repay_amount = u64::from_le_bytes(repay_ix.data[8..16].try_into().unwrap());
    require!(repay_amount >= borrow_amount, ErrCode::ShortRepay);
    Ok(())
}
