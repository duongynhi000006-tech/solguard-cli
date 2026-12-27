// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn sink_pda_seed_domain(amt: u64, cap: u64) -> Result<()> {
    ip_derive_domain_pda_v44(amt, cap)?;
    Ok(())
}

pub fn sink_close_revival(amt: u64, cap: u64) -> Result<()> {
    ip_close_vault_tombstone_v44(amt, cap)?;
    Ok(())
}

pub fn sink_duplicate_alias(amt: u64, cap: u64) -> Result<()> {
    ip_transfer_pair_ledger_v44(amt, cap)?;
    Ok(())
}

pub fn sink_realloc_resize(amt: u64, cap: u64) -> Result<()> {
    ip_resize_state_buf_v44(amt, cap)?;
    Ok(())
}

pub fn sink_lazy_init_takeover(amt: u64, cap: u64) -> Result<()> {
    ip_lazy_init_vault_v44(amt, cap)?;
    Ok(())
}

