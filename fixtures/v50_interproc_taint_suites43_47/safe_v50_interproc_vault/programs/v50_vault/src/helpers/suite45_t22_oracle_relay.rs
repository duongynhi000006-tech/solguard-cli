// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn relay_t22_hook_reentrancy(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_sinks::sink_t22_hook_reentrancy(amt, cap)
}

pub fn relay_t22_fee_credit(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_sinks::sink_t22_fee_credit(amt, cap)
}

pub fn relay_t22_perm_del(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_sinks::sink_t22_perm_del(amt, cap)
}

pub fn relay_oracle_conf_taint(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_sinks::sink_oracle_conf_taint(amt, cap)
}

pub fn relay_oracle_expo_scale(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_sinks::sink_oracle_expo_scale(amt, cap)
}

