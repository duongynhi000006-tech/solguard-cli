use anchor_lang::prelude::*;
use solana_program::instruction::{get_stack_height, TRANSACTION_LEVEL_STACK_HEIGHT};
use solana_program::sysvar::instructions::{
    load_current_index_checked, load_instruction_at_checked,
};

#[derive(Accounts)]
pub struct VerifyRelayerIxSafe<'info> {
    pub caller: Signer<'info>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}

pub fn verify_relayer_caller_ix(
    ctx: Context<VerifyRelayerIxSafe>,
    target_idx: usize,
) -> Result<()> {
    require!(
        get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT,
        ErrCode::CpiNotAllowed
    );
    let cur_idx = load_current_index_checked(&ctx.accounts.instructions_sysvar)? as usize;
    require!(target_idx > cur_idx, ErrCode::InvalidRelativeIndex);
    let ix = load_instruction_at_checked(target_idx, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_RELAYER_ID);
    Ok(())
}

pub fn flash_repay_settlement(ctx: Context<FlashRepayCtx>, flash_fee: u64) -> Result<()> {
    ctx.accounts.vault.reload()?;
    let balance_before = ctx.accounts.pool.pre_balance;
    let balance_after = ctx.accounts.vault.amount;
    let min_required = balance_before
        .checked_add(flash_fee)
        .ok_or(ErrCode::Overflow)?;
    require!(
        balance_after >= min_required,
        ErrCode::FlashLoanInvariantViolated
    );
    ctx.accounts.pool.flash_loan_active = false;
    Ok(())
}
