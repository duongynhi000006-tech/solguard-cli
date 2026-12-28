use anchor_lang::prelude::*;

pub fn handle_perp_oracle_twap_fill(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_guards::verify_perp_oracle_twap_fill(market, amt, cap)?;
    suite56_perp_clmm_routing_relay::relay_perp_oracle_twap_fill(market, amt, cap)
}

pub fn handle_perp_settle_pnl_funding(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_guards::verify_perp_settle_pnl_funding(market, amt, cap)?;
    suite56_perp_clmm_routing_relay::relay_perp_settle_pnl_funding(market, amt, cap)
}

pub fn handle_clmm_tick_seq_walk(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_guards::verify_clmm_tick_seq_walk(whirlpool, amt, cap)?;
    suite56_perp_clmm_routing_relay::relay_clmm_tick_seq_walk(whirlpool, amt, cap)
}

pub fn handle_clmm_reward_emission_set(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_guards::verify_clmm_reward_emission_set(whirlpool, amt, cap)?;
    suite56_perp_clmm_routing_relay::relay_clmm_reward_emission_set(whirlpool, amt, cap)
}

pub fn handle_cross_dex_shared_route(router: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_guards::verify_cross_dex_shared_route(router, amt, cap)?;
    suite56_perp_clmm_routing_relay::relay_cross_dex_shared_route(router, amt, cap)
}
