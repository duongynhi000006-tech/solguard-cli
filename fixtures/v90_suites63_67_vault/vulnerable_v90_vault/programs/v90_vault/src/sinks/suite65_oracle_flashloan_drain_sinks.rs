// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 65: Oracle Spot-vs-TWAP, Flash-Loan Sysvar Repay Stack-Height, Negative-Expo, Vault Donation & Liquidation Safety (SG-V65-001..SG-V65-005).
use anchor_lang::prelude::*;

pub fn sink_oracle_spot_vs_twap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _px = compute_spot_collateral_price(acct, amt, cap)?;
    let _ = _px;
    Ok(())
}

pub fn sink_flashloan_repay_stack(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    execute_flash_loan_borrow(acct, amt)?;
    let _ = cap;
    Ok(())
}

pub fn sink_oracle_neg_expo_zero(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _scaled = scale_oracle_negative_expo(acct, amt, -8)?;
    let _ = (cap, _scaled);
    Ok(())
}

pub fn sink_vault_donation_shock(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _out = redeem_vault_shares_at_exchange_rate(acct, amt, cap)?;
    let _ = _out;
    Ok(())
}

pub fn sink_liquidation_bad_debt(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _seized = liquidate_obligation_collateral(acct, amt, cap)?;
    let _ = _seized;
    Ok(())
}
