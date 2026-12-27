// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 32 multi-file fixture (SG-V32-003 & SG-V32-004 zero-FP).

pub fn settle_perp_insurance_deficit_safe(
    drawdown_amount: u64,
    max_epoch_insurance_drawdown: u64,
    insurance_fund_balance: u64,
    adl_rank_score: u64,
    min_adl_trigger_score: u64,
    mut deficit_settled: bool,
) -> Result<()> {
    require!(drawdown_amount <= max_epoch_insurance_drawdown, ErrorCode::DrawdownCap);
    require!(insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR, ErrorCode::ReserveFloor);
    require!(adl_rank_score >= min_adl_trigger_score && !deficit_settled, ErrorCode::AdlBypass);
    deficit_settled = true;
    drawdown_perp_insurance_fund_v32(drawdown_amount)?;
    Ok(())
}

pub fn enroll_t22_group_member_safe(
    expected_group_update_authority: &AccountInfo,
    metadata_address: &AccountInfo,
    group_mint: Pubkey,
    member_mint: Pubkey,
    group_size: u64,
    max_group_size: u64,
) -> Result<()> {
    require_keys_eq!(*metadata_address.key, EXPECTED_TOKEN_METADATA_PROGRAM);
    require!(expected_group_update_authority.is_signer && member_mint != group_mint, ErrorCode::GroupAuth);
    require!(group_size.checked_add(1).ok_or(ErrorCode::MathOverflow)? <= max_group_size, ErrorCode::GroupCap);
    add_token2022_group_member_v32(group_mint, member_mint)?;
    Ok(())
}
