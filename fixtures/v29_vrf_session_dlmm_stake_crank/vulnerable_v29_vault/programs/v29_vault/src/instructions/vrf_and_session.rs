// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 29 fixture (SG-V29-001 & SG-V29-002).

use anchor_lang::prelude::*;

pub fn settle_vrf_lottery_draw(
    vrf_program: &AccountInfo,
    randomness: [u8; 32],
) -> Result<()> {
    fulfill_vrf_randomness_cb(vrf_program, randomness)?;
    Ok(())
}

pub fn dispatch_delegated_session_spend(
    session_token: &AccountInfo,
    spend_amount: u64,
) -> Result<()> {
    execute_session_key_action(session_token, spend_amount)?;
    Ok(())
}
