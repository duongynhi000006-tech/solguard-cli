// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn relay_pda_seed_domain(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_sinks::sink_pda_seed_domain(amt, cap)
}

pub fn relay_close_revival(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_sinks::sink_close_revival(amt, cap)
}

pub fn relay_duplicate_alias(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_sinks::sink_duplicate_alias(amt, cap)
}

pub fn relay_realloc_resize(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_sinks::sink_realloc_resize(amt, cap)
}

pub fn relay_lazy_init_takeover(amt: u64, cap: u64) -> Result<()> {
    suite44_pda_lifecycle_sinks::sink_lazy_init_takeover(amt, cap)
}

