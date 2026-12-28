// SPDX-License-Identifier: Apache-2.0
//! Guarded full-byte 8-bit 0xff entrypoints for Suite 72: Perp Funding Clamp, Lending E-Mode Health, LST Stake-Pool Cooldown, Gov Timelock & V10.0 SGATTEST Gate (SG-V72-001..SG-V72-005).
use anchor_lang::prelude::*;
use crate::guards::suite72_perp_lending_lst_gov_guards;
use crate::helpers::suite72_perp_lending_lst_gov_relay;

pub fn entry_perp_funding_clamp(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite72_perp_lending_lst_gov_guards::guard_perp_funding_clamp(acct, amt, cap)?;
    suite72_perp_lending_lst_gov_relay::relay_perp_funding_clamp(acct, amt, cap)
}

pub fn entry_lending_emode_health(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite72_perp_lending_lst_gov_guards::guard_lending_emode_health(acct, amt, cap)?;
    suite72_perp_lending_lst_gov_relay::relay_lending_emode_health(acct, amt, cap)
}

pub fn entry_lst_stake_pool_cooldown(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite72_perp_lending_lst_gov_guards::guard_lst_stake_pool_cooldown(acct, amt, cap)?;
    suite72_perp_lending_lst_gov_relay::relay_lst_stake_pool_cooldown(acct, amt, cap)
}

pub fn entry_gov_proposal_timelock(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite72_perp_lending_lst_gov_guards::guard_gov_proposal_timelock(acct, amt, cap)?;
    suite72_perp_lending_lst_gov_relay::relay_gov_proposal_timelock(acct, amt, cap)
}

pub fn entry_sgattest_v100_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite72_perp_lending_lst_gov_guards::guard_sgattest_v100_pda_gate(acct, amt, cap)?;
    suite72_perp_lending_lst_gov_relay::relay_sgattest_v100_pda_gate(acct, amt, cap)
}
