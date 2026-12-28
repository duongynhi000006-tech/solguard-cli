// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay hops for Suite 72: Perp Funding Clamp, Lending E-Mode Health, LST Stake-Pool Cooldown, Gov Timelock & V10.0 SGATTEST Gate (SG-V72-001..SG-V72-005).
use anchor_lang::prelude::*;
use crate::sinks::suite72_perp_lending_lst_gov_sinks;

pub fn relay_perp_funding_clamp(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite72_perp_lending_lst_gov_sinks::sink_perp_funding_clamp(acct, amt)
}

pub fn relay_lending_emode_health(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite72_perp_lending_lst_gov_sinks::sink_lending_emode_health(acct, amt)
}

pub fn relay_lst_stake_pool_cooldown(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite72_perp_lending_lst_gov_sinks::sink_lst_stake_pool_cooldown(acct, amt)
}

pub fn relay_gov_proposal_timelock(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite72_perp_lending_lst_gov_sinks::sink_gov_proposal_timelock(acct, amt)
}

pub fn relay_sgattest_v100_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ = cap;
    suite72_perp_lending_lst_gov_sinks::sink_sgattest_v100_pda_gate(acct, amt)
}
