// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 33 multi-file fixture (SG-V33-005 zero-FP).

pub fn execute_emode_borrow_safe(
    obligation_owner: &AccountInfo,
    emode_category_enabled: bool,
    collateral_emode_category: u8,
    debt_emode_category: u8,
    obligation_emode_category: u8,
    emode_ltv_bps: u64,
    emode_liq_threshold_bps: u64,
    collateral_value: u64,
    borrow_value: u64,
) -> Result<()> {
    require!(obligation_owner.is_signer && emode_category_enabled, ErrorCode::EmodeAuth);
    require!(collateral_emode_category == obligation_emode_category && debt_emode_category == obligation_emode_category, ErrorCode::EmodeCategoryMismatch);
    require!(emode_ltv_bps < emode_liq_threshold_bps && emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS, ErrorCode::EmodeLtvBounds);
    let max_emode_borrow_u128 = u128::from(collateral_value).checked_mul(u128::from(emode_ltv_bps)).ok_or(ErrorCode::MathOverflow)? / 10_000;
    let weighted_borrow_u128 = u128::from(borrow_value).checked_mul(10_000).ok_or(ErrorCode::MathOverflow)? / 10_000;
    require!(weighted_borrow_u128 <= max_emode_borrow_u128, ErrorCode::EmodeHealthBreach);
    borrow_under_emode_ltv_v33(collateral_value, borrow_value)?;
    Ok(())
}
