use anchor_lang::prelude::*;

pub fn handle_clmm_tick_step(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_guards::verify_clmm_tick_step(pool, amt, cap)?;
    suite50_clmm_amm_relay::relay_clmm_tick_step(pool, amt, cap)
}

pub fn handle_clmm_fee_harvest(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_guards::verify_clmm_fee_harvest(pos, amt, cap)?;
    suite50_clmm_amm_relay::relay_clmm_fee_harvest(pos, amt, cap)
}

pub fn handle_clmm_zero_liq_poke(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_guards::verify_clmm_zero_liq_poke(pos, amt, cap)?;
    suite50_clmm_amm_relay::relay_clmm_zero_liq_poke(pos, amt, cap)
}

pub fn handle_amm_multihop_settle(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_guards::verify_amm_multihop_settle(pool, amt, cap)?;
    suite50_clmm_amm_relay::relay_amm_multihop_settle(pool, amt, cap)
}

pub fn handle_vault_dead_shares_mint(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite50_clmm_amm_guards::verify_vault_dead_shares_mint(vault, amt, cap)?;
    suite50_clmm_amm_relay::relay_vault_dead_shares_mint(vault, amt, cap)
}
