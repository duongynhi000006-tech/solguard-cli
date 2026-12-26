// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 25 hardened fixture (0 FP): SG-V25-003 + SG-V25-004
use anchor_lang::prelude::*;

pub fn quote_collateral_pyth_safe(
    price: i64,
    conf: u64,
    expo: i32,
    publish_time: i64,
    clock: &Clock,
) -> Result<u64> {
    require!(expo >= MIN_ORACLE_EXPO && expo <= 0, ErrCode::BadExpo);
    require!(
        (conf as u128).saturating_mul(10_000)
            <= (price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS),
        ErrCode::WideConf
    );
    require!(
        clock.unix_timestamp.saturating_sub(publish_time) <= MAX_ORACLE_AGE,
        ErrCode::StaleOracle
    );
    let factor = 10u128.checked_pow((-expo) as u32).ok_or(ErrCode::Overflow)?;
    let _ = scale_oracle_price_exponent(price, conf, factor);
    Ok(((price as u128) / factor) as u64)
}

pub fn execute_liquidation_bundle_safe(
    amount_in: u64,
    min_amount_out: u64,
    deadline_ts: i64,
    jito_tip_lamports: u64,
    clock: &Clock,
) -> Result<u64> {
    require!(
        min_amount_out > 0
            && clock.unix_timestamp <= deadline_ts
            && jito_tip_lamports <= MAX_JITO_TIP_LAMPORTS,
        ErrCode::BadSwapParams
    );
    let amount_out = execute_dex_swap_with_tip(amount_in, min_amount_out, jito_tip_lamports)?;
    require!(amount_out >= min_amount_out, ErrCode::SlippageExceeded);
    Ok(amount_out)
}
