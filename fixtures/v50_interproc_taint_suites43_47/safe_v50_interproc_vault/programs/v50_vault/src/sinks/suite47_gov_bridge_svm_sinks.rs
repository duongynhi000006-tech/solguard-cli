// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn sink_gov_timelock(amt: u64, cap: u64) -> Result<()> {
    ip_gov_exec_proposal_v47(amt, cap)?;
    Ok(())
}

pub fn sink_bridge_vaa(amt: u64, cap: u64) -> Result<()> {
    ip_xchain_settle_msg_v47(amt, cap)?;
    Ok(())
}

pub fn sink_zk_nullifier(amt: u64, cap: u64) -> Result<()> {
    ip_zk_settle_state_v47(amt, cap)?;
    Ok(())
}

pub fn sink_blinks_paymaster(amt: u64, cap: u64) -> Result<()> {
    ip_blink_sponsor_exec_v47(amt, cap)?;
    Ok(())
}

pub fn sink_agave_alut_upgrade(amt: u64, cap: u64) -> Result<()> {
    ip_svm_alut_upgrade_v47(amt, cap)?;
    Ok(())
}

