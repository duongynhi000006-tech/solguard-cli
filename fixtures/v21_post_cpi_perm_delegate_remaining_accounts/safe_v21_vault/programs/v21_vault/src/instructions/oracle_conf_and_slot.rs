// SPDX-License-Identifier: Apache-2.0
//! Suite 21 Hardened Safe Fixture (File 3/3):
//! - Enforces proportional `conf / price <= MAX_CONF_BPS` and `clock.slot - publish_slot <= MAX_STALE_SLOTS`

use anchor_lang::prelude::*;

pub fn price_collateral_from_pull_v21_safe(
    msg: &PriceFeedMessage,
    clock: &Clock,
    amount: u64,
) -> Result<u128> {
    require!(
        (msg.conf as u128).saturating_mul(10_000)
            <= (msg.price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS),
        ErrCode::WideConf
    );
    require!(
        clock.slot.saturating_sub(msg.publish_slot) <= MAX_STALE_SLOTS,
        ErrCode::StaleSlot
    );
    let px = msg.price as u128;
    Ok(px.saturating_mul(amount as u128))
}
