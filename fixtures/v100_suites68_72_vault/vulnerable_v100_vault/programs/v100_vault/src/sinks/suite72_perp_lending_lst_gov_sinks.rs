// SPDX-License-Identifier: Apache-2.0
//! Real-API sink hops for Suite 72: Perp Funding Clamp, Lending E-Mode Health, LST Stake-Pool Cooldown, Gov Timelock & V10.0 SGATTEST Gate (SG-V72-001..SG-V72-005).
use anchor_lang::prelude::*;

pub fn sink_perp_funding_clamp(acct: &AccountInfo, funding_rate: u64) -> Result<()> {
    settle_perp_funding_rate_v100(acct, funding_rate)?;
    Ok(())
}

pub fn sink_lending_emode_health(acct: &AccountInfo, collateral: u64) -> Result<()> {
    verify_emode_borrow_health_factor(acct, collateral)?;
    Ok(())
}

pub fn sink_lst_stake_pool_cooldown(acct: &AccountInfo, lamports: u64) -> Result<()> {
    compute_lst_mint_burn_rate(acct, lamports)?;
    Ok(())
}

pub fn sink_gov_proposal_timelock(acct: &AccountInfo, yes_votes: u64) -> Result<()> {
    execute_governance_proposal_tx(acct, yes_votes)?;
    Ok(())
}

pub fn sink_sgattest_v100_pda_gate(acct: &AccountInfo, slot: u64) -> Result<()> {
    verify_sgattest_v100_onchain_pda(acct, slot)?;
    Ok(())
}
