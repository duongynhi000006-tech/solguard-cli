// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct SafeDefiLendCtx<'info> {
    pub borrower: Signer<'info>,
    #[account(mut)]
    pub pool: Account<'info, LendingPool>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}

/// Hardened Pyth EMA/Lazer feed consumption: enforces both publish_time freshness & conf/price ratio.
pub fn price_collateral_guarded(oracle: &PythLazerFeed, clock: &Clock) -> Result<u64> {
    let p = oracle.get_ema_price_no_older_than(clock, 30)?;
    require!(clock.unix_timestamp - p.publish_time <= 30, ErrCode::StaleOracle);
    require!(p.price > 0, ErrCode::InvalidPrice);
    require!(
        p.conf.saturating_mul(10_000) <= (p.price as u64).saturating_mul(100),
        ErrCode::WideConfidence
    );
    Ok(p.price as u64)
}

/// Hardened flash-loan introspection: checks reentrancy lock, forward sibling index, program ID, & repay amount.
pub fn flash_borrow_hardened(
    ctx: Context<SafeDefiLendCtx>,
    repay_idx: usize,
    borrow_amount: u64,
) -> Result<()> {
    require!(!ctx.accounts.pool.flash_loan_active, ErrCode::Reentrant);
    ctx.accounts.pool.flash_loan_active = true;
    let current_idx = load_current_index_checked(&ctx.accounts.ix_sysvar)? as usize;
    require!(repay_idx > current_idx, ErrCode::NonForwardRepayIndex);
    let repay_ix = load_instruction_at_checked(repay_idx, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    let repay_amount = u64::from_le_bytes(repay_ix.data[8..16].try_into().unwrap());
    require!(repay_amount >= borrow_amount, ErrCode::ShortRepay);
    Ok(())
}
