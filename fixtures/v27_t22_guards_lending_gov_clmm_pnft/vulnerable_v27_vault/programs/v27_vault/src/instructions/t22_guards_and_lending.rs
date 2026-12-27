use anchor_lang::prelude::*;

pub fn execute_memo_gated_payout(
    token_account: &AccountInfo,
    memo_ix: &AccountInfo,
    amount: u64,
) -> Result<()> {
    dispatch_cpi_guarded_transfer(token_account, memo_ix, amount)?;
    Ok(())
}

pub fn process_underwater_seize(
    repay_amount: u64,
    total_debt: u64,
    liquidation_bonus_bps: u64,
) -> Result<u64> {
    let seized = compute_liquidation_bonus_seize(repay_amount, total_debt, liquidation_bonus_bps);
    Ok(seized)
}
