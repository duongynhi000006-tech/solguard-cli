use anchor_lang::prelude::*;

pub fn exec_clmm_tick_step(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ta = tick_array;
    compute_swap_step(pool, amt, cap)?;
    Ok(())
}

pub fn exec_clmm_fee_harvest(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _fg = fee_growth_global;
    fee_growth_inside(pos, amt, cap)?;
    Ok(())
}

pub fn exec_clmm_zero_liq_poke(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ld = liquidity_delta;
    modify_position_liquidity(pos, amt, cap)?;
    Ok(())
}

pub fn exec_amm_multihop_settle(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _r = reserve_in;
    swap_exact_in(pool, amt, cap)?;
    Ok(())
}

pub fn exec_vault_dead_shares_mint(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ts = total_shares;
    mint_vault_shares(vault, amt, cap)?;
    Ok(())
}
