// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 29 fixture (SG-V29-001 & SG-V29-002 safe -> 0 findings).

use anchor_lang::prelude::*;

pub fn settle_vrf_lottery_draw_safe(
    vrf_program: &AccountInfo,
    randomness: [u8; 32],
    commit_slot: u64,
    reveal_slot: u64,
    vrf_status_settled: bool,
    mut vrf_request_consumed: bool,
) -> Result<()> {
    require_keys_eq!(*vrf_program.key, EXPECTED_VRF_PROGRAM_ID);
    require!(
        reveal_slot > commit_slot && vrf_status_settled && !vrf_request_consumed,
        ErrCode::VrfReplay
    );
    vrf_request_consumed = true;
    fulfill_vrf_randomness_cb(vrf_program, randomness)?;
    Ok(())
}

pub fn dispatch_delegated_session_spend_safe(
    session_token: &AccountInfo,
    session_signer: &AccountInfo,
    expected_session_token_pda: Pubkey,
    target_program_id: Pubkey,
    session_allowed_program: Pubkey,
    current_session_ts: i64,
    session_valid_until: i64,
    session_spent: u64,
    spend_amount: u64,
    max_session_cap: u64,
) -> Result<()> {
    require_keys_eq!(*session_token.key, expected_session_token_pda);
    require!(
        session_signer.is_signer
            && current_session_ts < session_valid_until
            && target_program_id == session_allowed_program,
        ErrCode::SessionScope
    );
    let next_spent = session_spent.checked_add(spend_amount).ok_or(ErrCode::Overflow)?;
    require!(next_spent <= max_session_cap, ErrCode::SessionCap);
    execute_session_key_action(session_token, spend_amount)?;
    Ok(())
}
