// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn sink_cpi_target_taint(amt: u64, cap: u64) -> Result<()> {
    ip_cpi_target_dispatch_v43(amt, cap)?;
    Ok(())
}

pub fn sink_pda_signer_leak(amt: u64, cap: u64) -> Result<()> {
    ip_pda_signed_sweep_v43(amt, cap)?;
    Ok(())
}

pub fn sink_rem_accounts_relay(amt: u64, cap: u64) -> Result<()> {
    ip_relay_extra_slice_v43(amt, cap)?;
    Ok(())
}

pub fn sink_post_cpi_reload(amt: u64, cap: u64) -> Result<()> {
    ip_read_post_cpi_state_v43(amt, cap)?;
    Ok(())
}

pub fn sink_cpi_return_data(amt: u64, cap: u64) -> Result<()> {
    ip_consume_ret_bytes_v43(amt, cap)?;
    Ok(())
}

