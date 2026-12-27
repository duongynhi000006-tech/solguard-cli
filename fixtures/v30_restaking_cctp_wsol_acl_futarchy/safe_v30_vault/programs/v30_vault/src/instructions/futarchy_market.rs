// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 30 fixture (SG-V30-005 safe -> 0 findings).

use anchor_lang::prelude::*;

pub fn resolve_futarchy_market_safe(
    futarchy_autocrat_program: &AccountInfo,
    futarchy_twap_slots: u64,
    pass_twap_u128: u128,
    fail_twap_u128: u128,
    pass_threshold_margin: u128,
    mut futarchy_proposal_finalized: bool,
) -> Result<()> {
    require_keys_eq!(*futarchy_autocrat_program.key, EXPECTED_FUTARCHY_AUTOCRAT_ID);
    let fail_twap_threshold = fail_twap_u128.checked_add(pass_threshold_margin).ok_or(ErrCode::Overflow)?;
    require!(
        futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS
            && pass_twap_u128 > fail_twap_threshold
            && !futarchy_proposal_finalized,
        ErrCode::FutarchyTwap
    );
    futarchy_proposal_finalized = true;
    finalize_futarchy_proposal_v30(futarchy_autocrat_program, pass_twap_u128)?;
    Ok(())
}
