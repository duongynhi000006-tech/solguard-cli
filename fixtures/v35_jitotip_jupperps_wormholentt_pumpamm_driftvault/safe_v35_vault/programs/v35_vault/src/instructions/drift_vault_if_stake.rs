// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 35 multi-file fixture (SG-V35-005 zero-FP).

pub fn remove_drift_if_stake_safe(
    drift_vault_program: &AccountInfo,
    drift_depositor_authority: &AccountInfo,
    current_drift_ts: i64,
    withdraw_requested_ts: i64,
    spot_market_deficit_u128: u128,
    vault_profit_share_bps: u64,
    withdraw_shares: u64,
    vault_equity_per_share: u64,
    vault_free_equity_u128: u128,
    mut withdraw_request_settled: bool,
) -> Result<u64> {
    require_keys_eq!(*drift_vault_program.key, EXPECTED_DRIFT_VAULT_PROGRAM_ID);
    require!(current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS && spot_market_deficit_u128 == 0 && vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS, ErrorCode::DriftCooldown);
    let redeemed_assets_u128 = u128::from(withdraw_shares).checked_mul(u128::from(vault_equity_per_share)).ok_or(ErrorCode::MathOverflow)? / 1_000_000;
    require!(redeemed_assets_u128 <= vault_free_equity_u128, ErrorCode::DriftEquity);
    require!(drift_depositor_authority.is_signer && !withdraw_request_settled, ErrorCode::DriftReplay);
    withdraw_request_settled = true;
    let _ = withdraw_request_settled;
    remove_drift_vault_if_stake_v35(withdraw_shares)?;
    Ok(withdraw_shares)
}
