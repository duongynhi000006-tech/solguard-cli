// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay layer for Suite 64: AMM / CLMM Tick-Array Crossing, Q64.64 Sqrt-Price Rounding, K-Invariant, Fee-Growth & First-Depositor LP Safety (SG-V64-001..SG-V64-005).
use anchor_lang::prelude::*;
use crate::sinks::suite64_amm_clmm_tick_pool_sinks;

pub fn relay_clmm_tick_crossing(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_sinks::sink_clmm_tick_crossing(acct, amt, cap)
}

pub fn relay_clmm_sqrt_price_rounding(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_sinks::sink_clmm_sqrt_price_rounding(acct, amt, cap)
}

pub fn relay_amm_k_invariant_swap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_sinks::sink_amm_k_invariant_swap(acct, amt, cap)
}

pub fn relay_clmm_fee_growth_collect(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_sinks::sink_clmm_fee_growth_collect(acct, amt, cap)
}

pub fn relay_amm_first_depositor_lp(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite64_amm_clmm_tick_pool_sinks::sink_amm_first_depositor_lp(acct, amt, cap)
}
