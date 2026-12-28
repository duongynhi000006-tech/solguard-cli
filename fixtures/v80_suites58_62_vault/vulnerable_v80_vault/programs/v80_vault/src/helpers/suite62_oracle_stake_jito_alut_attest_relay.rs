// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay layer for Suite 62: Real-API Pyth v2/Switchboard Feed, Native Stake, Jito Bundle Tip, ALUT & SGATTEST Safety.
use anchor_lang::prelude::*;
use crate::sinks::suite62_oracle_stake_jito_alut_attest_sinks;

pub fn relay_pyth_v2_feed_freshness(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_sinks::sink_pyth_v2_feed_freshness(acct, amt, cap)
}

pub fn relay_native_stake_lockup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_sinks::sink_native_stake_lockup(acct, amt, cap)
}

pub fn relay_jito_bundle_tip_mev(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_sinks::sink_jito_bundle_tip_mev(acct, amt, cap)
}

pub fn relay_alut_freeze_close(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_sinks::sink_alut_freeze_close(acct, amt, cap)
}

pub fn relay_sgattest_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_sinks::sink_sgattest_pda_gate(acct, amt, cap)
}
