use anchor_lang::prelude::*;
use solana_program::sysvar::instructions::load_instruction_at_checked;

#[derive(Accounts)]
pub struct VerifyRelayerIx<'info> {
    pub caller: Signer<'info>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}

pub fn verify_relayer_caller_ix(ctx: Context<VerifyRelayerIx>, target_idx: usize) -> Result<()> {
    let ix = load_instruction_at_checked(target_idx, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_RELAYER_ID);
    Ok(())
}

pub fn flash_repay_settlement(ctx: Context<FlashRepayCtx>, repay_amount: u64) -> Result<()> {
    let _ = repay_amount;
    ctx.accounts.pool.flash_loan_active = false;
    Ok(())
}
