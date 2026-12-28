use anchor_lang::prelude::*;

pub fn exec_jito_bundle_swap(tip_acc: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _s = slippage;
    pay_jito_tip(tip_acc, amt, cap)?;
    Ok(())
}

pub fn exec_oracle_pyth_read(feed: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _p = oracle_feed;
    get_pyth_price(feed, amt, cap)?;
    Ok(())
}

pub fn exec_flashloan_sysvar_check(ix_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ix = ix_sysvar;
    flash_borrow_reserve_liquidity(ix_acct, amt, cap)?;
    Ok(())
}

pub fn exec_perp_funding_settle(mkt: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _m = perp_market;
    update_funding_rate(mkt, amt, cap)?;
    Ok(())
}

pub fn exec_nonce_alt_submit(nonce_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _lt = lookup_table_addresses;
    durable_nonce_execute(nonce_acct, amt, cap)?;
    Ok(())
}
