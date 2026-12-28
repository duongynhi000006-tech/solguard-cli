use anchor_lang::prelude::*;

pub fn relay_clmm_tick_step(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_sinks::exec_clmm_tick_step(pool, amt, cap)
}

pub fn relay_clmm_fee_harvest(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_sinks::exec_clmm_fee_harvest(pos, amt, cap)
}

pub fn relay_clmm_zero_liq_poke(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_sinks::exec_clmm_zero_liq_poke(pos, amt, cap)
}

pub fn relay_amm_multihop_settle(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_sinks::exec_amm_multihop_settle(pool, amt, cap)
}

pub fn relay_vault_dead_shares_mint(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_sinks::exec_vault_dead_shares_mint(vault, amt, cap)
}
