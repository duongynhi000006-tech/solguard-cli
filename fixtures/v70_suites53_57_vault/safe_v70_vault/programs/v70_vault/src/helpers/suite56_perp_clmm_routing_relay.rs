use anchor_lang::prelude::*;

pub fn relay_perp_oracle_twap_fill(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_sinks::exec_perp_oracle_twap_fill(market, amt, cap)
}

pub fn relay_perp_settle_pnl_funding(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_sinks::exec_perp_settle_pnl_funding(market, amt, cap)
}

pub fn relay_clmm_tick_seq_walk(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_sinks::exec_clmm_tick_seq_walk(whirlpool, amt, cap)
}

pub fn relay_clmm_reward_emission_set(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_sinks::exec_clmm_reward_emission_set(whirlpool, amt, cap)
}

pub fn relay_cross_dex_shared_route(router: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite56_perp_clmm_routing_sinks::exec_cross_dex_shared_route(router, amt, cap)
}
