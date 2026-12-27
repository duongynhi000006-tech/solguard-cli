// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 32 multi-file fixture (SG-V32-003 & SG-V32-004).

pub fn settle_perp_insurance_deficit(drawdown_amount: u64) -> Result<()> {
    drawdown_perp_insurance_fund_v32(drawdown_amount)?;
    Ok(())
}

pub fn enroll_t22_group_member(group_mint: Pubkey, member_mint: Pubkey) -> Result<()> {
    add_token2022_group_member_v32(group_mint, member_mint)?;
    Ok(())
}
