// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn relay_gov_timelock(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_sinks::sink_gov_timelock(amt, cap)
}

pub fn relay_bridge_vaa(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_sinks::sink_bridge_vaa(amt, cap)
}

pub fn relay_zk_nullifier(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_sinks::sink_zk_nullifier(amt, cap)
}

pub fn relay_blinks_paymaster(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_sinks::sink_blinks_paymaster(amt, cap)
}

pub fn relay_agave_alut_upgrade(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_sinks::sink_agave_alut_upgrade(amt, cap)
}

