use anchor_lang::prelude::*;

pub const MAX_ENTRIES: usize = 64;

pub fn sweep_protocol_fee(ctx: Context<SweepFeeCtx>, fee_lamports: u64) -> Result<()> {
    let vault_info = ctx.accounts.vault.to_account_info();
    let min_rent = Rent::get()?.minimum_balance(vault_info.data_len());
    let post_bal = vault_info
        .lamports()
        .checked_sub(fee_lamports)
        .ok_or(ErrCode::InsufficientLamports)?;
    require!(post_bal >= min_rent, ErrCode::RentExemptionViolation);
    vault_info.sub_lamports(fee_lamports)?;
    ctx.accounts.treasury.add_lamports(fee_lamports)?;
    Ok(())
}

pub fn append_order_entries(ctx: Context<OrderBookCtx>, entries: Vec<u64>) -> Result<()> {
    require!(entries.len() <= MAX_ENTRIES, ErrCode::TooManyEntries);
    require!(
        ctx.accounts
            .orderbook
            .entries
            .len()
            .saturating_add(entries.len())
            <= MAX_ENTRIES,
        ErrCode::OrderBookFull
    );
    ctx.accounts.orderbook.entries.extend(entries);
    Ok(())
}
