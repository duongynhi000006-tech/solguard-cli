// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn entry_t22_hook_reentrancy(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_guards::guard_t22_hook_reentrancy(amt, cap)?;
    suite45_t22_oracle_relay::relay_t22_hook_reentrancy(amt, cap)
}

pub fn entry_t22_fee_credit(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_guards::guard_t22_fee_credit(amt, cap)?;
    suite45_t22_oracle_relay::relay_t22_fee_credit(amt, cap)
}

pub fn entry_t22_perm_del(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_guards::guard_t22_perm_del(amt, cap)?;
    suite45_t22_oracle_relay::relay_t22_perm_del(amt, cap)
}

pub fn entry_oracle_conf_taint(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_guards::guard_oracle_conf_taint(amt, cap)?;
    suite45_t22_oracle_relay::relay_oracle_conf_taint(amt, cap)
}

pub fn entry_oracle_expo_scale(amt: u64, cap: u64) -> Result<()> {
    suite45_t22_oracle_guards::guard_oracle_expo_scale(amt, cap)?;
    suite45_t22_oracle_relay::relay_oracle_expo_scale(amt, cap)
}

