use anchor_lang::prelude::*;

pub fn sweep_protocol_fee(ctx: Context<SweepFeeCtx>, fee_lamports: u64) -> Result<()> {
    let vault_info = ctx.accounts.vault.to_account_info();
    let treasury_info = ctx.accounts.treasury.to_account_info();
    **vault_info.try_borrow_mut_lamports()? -= fee_lamports;
    **treasury_info.try_borrow_mut_lamports()? += fee_lamports;
    Ok(())
}

pub fn append_order_entries(ctx: Context<OrderBookCtx>, entries: Vec<u64>) -> Result<()> {
    ctx.accounts.orderbook.entries.extend(entries);
    Ok(())
}
