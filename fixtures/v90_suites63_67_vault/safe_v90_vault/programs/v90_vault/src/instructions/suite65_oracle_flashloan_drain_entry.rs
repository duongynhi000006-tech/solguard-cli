// SPDX-License-Identifier: Apache-2.0
//! Guarded 7-bit 0x7f entrypoints for Suite 65: Oracle Spot-vs-TWAP, Flash-Loan Sysvar Repay Stack-Height, Negative-Expo, Vault Donation & Liquidation Safety (SG-V65-001..SG-V65-005).
use anchor_lang::prelude::*;
use crate::guards::suite65_oracle_flashloan_drain_guards;
use crate::helpers::suite65_oracle_flashloan_drain_relay;

pub fn entry_oracle_spot_vs_twap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_guards::guard_oracle_spot_vs_twap(acct, amt, cap)?;
    suite65_oracle_flashloan_drain_relay::relay_oracle_spot_vs_twap(acct, amt, cap)
}

pub fn entry_flashloan_repay_stack(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_guards::guard_flashloan_repay_stack(acct, amt, cap)?;
    suite65_oracle_flashloan_drain_relay::relay_flashloan_repay_stack(acct, amt, cap)
}

pub fn entry_oracle_neg_expo_zero(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_guards::guard_oracle_neg_expo_zero(acct, amt, cap)?;
    suite65_oracle_flashloan_drain_relay::relay_oracle_neg_expo_zero(acct, amt, cap)
}

pub fn entry_vault_donation_shock(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_guards::guard_vault_donation_shock(acct, amt, cap)?;
    suite65_oracle_flashloan_drain_relay::relay_vault_donation_shock(acct, amt, cap)
}

pub fn entry_liquidation_bad_debt(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite65_oracle_flashloan_drain_guards::guard_liquidation_bad_debt(acct, amt, cap)?;
    suite65_oracle_flashloan_drain_relay::relay_liquidation_bad_debt(acct, amt, cap)
}
