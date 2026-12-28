// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay layer for Suite 65: Oracle Spot-vs-TWAP, Flash-Loan Sysvar Repay Stack-Height, Negative-Expo, Vault Donation & Liquidation Safety (SG-V65-001..SG-V65-005).
use anchor_lang::prelude::*;
use crate::sinks::suite65_oracle_flashloan_drain_sinks;

pub fn relay_oracle_spot_vs_twap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_sinks::sink_oracle_spot_vs_twap(acct, amt, cap)
}

pub fn relay_flashloan_repay_stack(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_sinks::sink_flashloan_repay_stack(acct, amt, cap)
}

pub fn relay_oracle_neg_expo_zero(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_sinks::sink_oracle_neg_expo_zero(acct, amt, cap)
}

pub fn relay_vault_donation_shock(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_sinks::sink_vault_donation_shock(acct, amt, cap)
}

pub fn relay_liquidation_bad_debt(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_sinks::sink_liquidation_bad_debt(acct, amt, cap)
}
