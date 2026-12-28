// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 62: Real-API Pyth v2/Switchboard Feed, Native Stake, Jito Bundle Tip, ALUT & SGATTEST Safety (SG-V62-001..SG-V62-005).
use anchor_lang::prelude::*;

pub fn sink_pyth_v2_feed_freshness(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _fid = get_feed_id_from_hex("0xef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d")?;
    let _ = (acct, amt, cap, _fid);
    Ok(())
}

pub fn sink_native_stake_lockup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ix = stake::instruction::delegate_stake(acct.key, acct.key, acct.key);
    let _ = (amt, cap, _ix);
    Ok(())
}

pub fn sink_jito_bundle_tip_mev(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    submit_jito_bundle_tip(acct, amt, cap)?;
    Ok(())
    Ok(())
}

pub fn sink_alut_freeze_close(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ix = close_lookup_table(*acct.key, *acct.key, *acct.key);
    let _ = (amt, cap, _ix);
    Ok(())
}

pub fn sink_sgattest_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    verify_sgattest_pda_gate(acct, amt, cap)?;
    Ok(())
    Ok(())
}
