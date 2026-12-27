// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn entry_pda_seed_domain(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_guards::guard_pda_seed_domain(amt, cap)?;
    suite44_pda_lifecycle_relay::relay_pda_seed_domain(amt, cap)
}

pub fn entry_close_revival(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_guards::guard_close_revival(amt, cap)?;
    suite44_pda_lifecycle_relay::relay_close_revival(amt, cap)
}

pub fn entry_duplicate_alias(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_guards::guard_duplicate_alias(amt, cap)?;
    suite44_pda_lifecycle_relay::relay_duplicate_alias(amt, cap)
}

pub fn entry_realloc_resize(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_guards::guard_realloc_resize(amt, cap)?;
    suite44_pda_lifecycle_relay::relay_realloc_resize(amt, cap)
}

pub fn entry_lazy_init_takeover(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_guards::guard_lazy_init_takeover(amt, cap)?;
    suite44_pda_lifecycle_relay::relay_lazy_init_takeover(amt, cap)
}

