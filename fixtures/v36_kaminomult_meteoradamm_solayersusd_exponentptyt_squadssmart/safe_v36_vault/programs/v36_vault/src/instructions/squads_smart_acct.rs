// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 36 multi-file fixture (SG-V36-005 zero-FP).

pub fn run_squads_smart_acct_policy_safe(
    squads_smart_acct_program: &AccountInfo,
    smart_acct_member: &AccountInfo,
    smart_acct_role_allowed: bool,
    smart_acct_frozen: bool,
    spent_before: u64,
    spend_lamports: u64,
    smart_acct_period_cap: u128,
    current_policy_ts: i64,
    policy_window_start_ts: i64,
    policy_window_end_ts: i64,
    smart_acct_dest_whitelisted: bool,
) -> Result<()> {
    require_keys_eq!(*squads_smart_acct_program.key, EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID);
    require!(smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen, ErrorCode::SmartAcctRole);
    let weighted_spend_u128 = u128::from(spend_lamports).checked_mul(1).ok_or(ErrorCode::MathOverflow)?;
    let smart_acct_spent_u128 = u128::from(spent_before).checked_add(weighted_spend_u128).ok_or(ErrorCode::MathOverflow)?;
    require!(smart_acct_spent_u128 <= smart_acct_period_cap, ErrorCode::SmartAcctCap);
    require!(current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted, ErrorCode::SmartAcctWindow);
    execute_squads_smart_account_v36(spend_lamports)?;
    Ok(())
}
