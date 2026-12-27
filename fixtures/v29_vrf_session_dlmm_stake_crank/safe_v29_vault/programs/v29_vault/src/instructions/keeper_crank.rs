// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 29 fixture (SG-V29-005 safe -> 0 findings).

use anchor_lang::prelude::*;

pub fn settle_protocol_crank_payout_safe(
    keeper: &AccountInfo,
    current_crank_slot: u64,
    next_crank_slot: u64,
    mut crank_epoch_executed: bool,
    crank_bounty_lamports: u64,
    vault_reserve_after: u64,
) -> Result<()> {
    require!(
        current_crank_slot >= next_crank_slot
            && !crank_epoch_executed
            && crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS
            && vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR,
        ErrCode::CrankGuard
    );
    crank_epoch_executed = true;
    settle_keeper_crank_bounty(keeper, crank_bounty_lamports)?;
    Ok(())
}
