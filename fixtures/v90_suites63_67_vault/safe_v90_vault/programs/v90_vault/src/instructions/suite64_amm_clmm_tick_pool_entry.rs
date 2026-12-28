// SPDX-License-Identifier: Apache-2.0
//! Guarded 7-bit 0x7f entrypoints for Suite 64: AMM / CLMM Tick-Array Crossing, Q64.64 Sqrt-Price Rounding, K-Invariant, Fee-Growth & First-Depositor LP Safety (SG-V64-001..SG-V64-005).
use anchor_lang::prelude::*;
use crate::guards::suite64_amm_clmm_tick_pool_guards;
use crate::helpers::suite64_amm_clmm_tick_pool_relay;

pub fn entry_clmm_tick_crossing(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_guards::guard_clmm_tick_crossing(acct, amt, cap)?;
    suite64_amm_clmm_tick_pool_relay::relay_clmm_tick_crossing(acct, amt, cap)
}

pub fn entry_clmm_sqrt_price_rounding(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_guards::guard_clmm_sqrt_price_rounding(acct, amt, cap)?;
    suite64_amm_clmm_tick_pool_relay::relay_clmm_sqrt_price_rounding(acct, amt, cap)
}

pub fn entry_amm_k_invariant_swap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_guards::guard_amm_k_invariant_swap(acct, amt, cap)?;
    suite64_amm_clmm_tick_pool_relay::relay_amm_k_invariant_swap(acct, amt, cap)
}

pub fn entry_clmm_fee_growth_collect(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_guards::guard_clmm_fee_growth_collect(acct, amt, cap)?;
    suite64_amm_clmm_tick_pool_relay::relay_clmm_fee_growth_collect(acct, amt, cap)
}

pub fn entry_amm_first_depositor_lp(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_guards::guard_amm_first_depositor_lp(acct, amt, cap)?;
    suite64_amm_clmm_tick_pool_relay::relay_amm_first_depositor_lp(acct, amt, cap)
}
