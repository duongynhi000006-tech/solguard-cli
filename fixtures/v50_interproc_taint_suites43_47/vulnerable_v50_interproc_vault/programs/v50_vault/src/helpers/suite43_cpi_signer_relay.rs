// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn relay_cpi_target_taint(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_sinks::sink_cpi_target_taint(amt, cap)
}

pub fn relay_pda_signer_leak(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_sinks::sink_pda_signer_leak(amt, cap)
}

pub fn relay_rem_accounts_relay(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_sinks::sink_rem_accounts_relay(amt, cap)
}

pub fn relay_post_cpi_reload(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_sinks::sink_post_cpi_reload(amt, cap)
}

pub fn relay_cpi_return_data(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_sinks::sink_cpi_return_data(amt, cap)
}

