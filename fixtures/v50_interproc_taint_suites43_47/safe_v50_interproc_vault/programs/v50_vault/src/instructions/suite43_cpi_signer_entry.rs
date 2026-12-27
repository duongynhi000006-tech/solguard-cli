// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn entry_cpi_target_taint(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_guards::guard_cpi_target_taint(amt, cap)?;
    suite43_cpi_signer_relay::relay_cpi_target_taint(amt, cap)
}

pub fn entry_pda_signer_leak(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_guards::guard_pda_signer_leak(amt, cap)?;
    suite43_cpi_signer_relay::relay_pda_signer_leak(amt, cap)
}

pub fn entry_rem_accounts_relay(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_guards::guard_rem_accounts_relay(amt, cap)?;
    suite43_cpi_signer_relay::relay_rem_accounts_relay(amt, cap)
}

pub fn entry_post_cpi_reload(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_guards::guard_post_cpi_reload(amt, cap)?;
    suite43_cpi_signer_relay::relay_post_cpi_reload(amt, cap)
}

pub fn entry_cpi_return_data(amt: u64, cap: u64) -> Result<()> {
    suite43_cpi_signer_guards::guard_cpi_return_data(amt, cap)?;
    suite43_cpi_signer_relay::relay_cpi_return_data(amt, cap)
}

