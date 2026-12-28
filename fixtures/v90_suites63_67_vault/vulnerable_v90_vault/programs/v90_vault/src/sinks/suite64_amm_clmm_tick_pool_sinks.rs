// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 64: AMM / CLMM Tick-Array Crossing, Q64.64 Sqrt-Price Rounding, K-Invariant, Fee-Growth & First-Depositor LP Safety (SG-V64-001..SG-V64-005).
use anchor_lang::prelude::*;

pub fn sink_clmm_tick_crossing(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _next = cross_clmm_tick_array(acct, tick_curr, spacing)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_clmm_sqrt_price_rounding(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _step = compute_clmm_sqrt_price_step(acct, q64_price, amt, true)?;
    let _ = cap;
    Ok(())
}

pub fn sink_amm_k_invariant_swap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _out = swap_exact_in_cpmm(acct, amt, cap)?;
    let _ = _out;
    Ok(())
}

pub fn sink_clmm_fee_growth_collect(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _fees = collect_clmm_position_fees(acct, q64_fee_checkpoint, amt)?;
    let _ = (cap, _fees);
    Ok(())
}

pub fn sink_amm_first_depositor_lp(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _lp = mint_initial_lp_shares(acct, amt, cap)?;
    let _ = _lp;
    Ok(())
}
