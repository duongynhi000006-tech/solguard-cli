// SPDX-License-Identifier: Apache-2.0
//! Guarded entrypoints passing full 6-bit 0x3f CFG/AST provenance for Suite 62: Real-API Pyth v2/Switchboard Feed, Native Stake, Jito Bundle Tip, ALUT & SGATTEST Safety.
use anchor_lang::prelude::*;
use crate::guards::suite62_oracle_stake_jito_alut_attest_guards;
use crate::helpers::suite62_oracle_stake_jito_alut_attest_relay;

pub fn entry_pyth_v2_feed_freshness(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_guards::guard_pyth_v2_feed_freshness(acct, amt, cap)?;
    suite62_oracle_stake_jito_alut_attest_relay::relay_pyth_v2_feed_freshness(acct, amt, cap)
}

pub fn entry_native_stake_lockup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_guards::guard_native_stake_lockup(acct, amt, cap)?;
    suite62_oracle_stake_jito_alut_attest_relay::relay_native_stake_lockup(acct, amt, cap)
}

pub fn entry_jito_bundle_tip_mev(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_guards::guard_jito_bundle_tip_mev(acct, amt, cap)?;
    suite62_oracle_stake_jito_alut_attest_relay::relay_jito_bundle_tip_mev(acct, amt, cap)
}

pub fn entry_alut_freeze_close(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_guards::guard_alut_freeze_close(acct, amt, cap)?;
    suite62_oracle_stake_jito_alut_attest_relay::relay_alut_freeze_close(acct, amt, cap)
}

pub fn entry_sgattest_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite62_oracle_stake_jito_alut_attest_guards::guard_sgattest_pda_gate(acct, amt, cap)?;
    suite62_oracle_stake_jito_alut_attest_relay::relay_sgattest_pda_gate(acct, amt, cap)
}
