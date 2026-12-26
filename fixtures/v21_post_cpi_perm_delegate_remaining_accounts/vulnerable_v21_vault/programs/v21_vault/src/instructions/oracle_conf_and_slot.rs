// SPDX-License-Identifier: Apache-2.0
//! Suite 21 Vulnerable Fixture (File 3/3):
//! - SG-V21-005: Unchecked Pyth Pull `PriceFeedMessage` omitting proportional `conf / price` ratio & slot staleness

use anchor_lang::prelude::*;

pub fn price_collateral_from_pull_v21(msg: &PriceFeedMessage, amount: u64) -> Result<u128> {
    let px = msg.price as u128;
    Ok(px.saturating_mul(amount as u128))
}
