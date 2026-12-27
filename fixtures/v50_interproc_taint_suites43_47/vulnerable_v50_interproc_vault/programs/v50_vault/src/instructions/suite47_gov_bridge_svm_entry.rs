// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn entry_gov_timelock(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_relay::relay_gov_timelock(amt, cap)
}

pub fn entry_bridge_vaa(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_relay::relay_bridge_vaa(amt, cap)
}

pub fn entry_zk_nullifier(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_relay::relay_zk_nullifier(amt, cap)
}

pub fn entry_blinks_paymaster(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_relay::relay_blinks_paymaster(amt, cap)
}

pub fn entry_agave_alut_upgrade(amt: u64, cap: u64) -> Result<()> {
    suite47_gov_bridge_svm_relay::relay_agave_alut_upgrade(amt, cap)
}

