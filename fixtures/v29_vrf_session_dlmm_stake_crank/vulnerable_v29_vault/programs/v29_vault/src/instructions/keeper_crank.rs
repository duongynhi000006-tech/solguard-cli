// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 29 fixture (SG-V29-005).

use anchor_lang::prelude::*;

pub fn settle_protocol_crank_payout(
    keeper: &AccountInfo,
    crank_bounty_lamports: u64,
) -> Result<()> {
    settle_keeper_crank_bounty(keeper, crank_bounty_lamports)?;
    Ok(())
}
