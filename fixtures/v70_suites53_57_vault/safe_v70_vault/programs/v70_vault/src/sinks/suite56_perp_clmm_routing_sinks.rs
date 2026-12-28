use anchor_lang::prelude::*;

pub fn exec_perp_oracle_twap_fill(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    fill_perp_order(market, amt, cap)?;
    Ok(())
}

pub fn exec_perp_settle_pnl_funding(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    settle_pnl(market, amt, cap)?;
    Ok(())
}

pub fn exec_clmm_tick_seq_walk(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _seq = TickArraySequence::new(whirlpool, amt, cap)?;
    Ok(())
}

pub fn exec_clmm_reward_emission_set(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    update_emission_parameters(whirlpool, amt, cap)?;
    Ok(())
}

pub fn exec_cross_dex_shared_route(router: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    shared_accounts_route(router, amt, cap)?;
    Ok(())
}
