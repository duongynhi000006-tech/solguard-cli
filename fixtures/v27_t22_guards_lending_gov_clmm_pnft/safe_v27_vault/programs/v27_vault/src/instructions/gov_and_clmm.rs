use anchor_lang::prelude::*;

pub fn submit_dao_ballot_safe(
    voter_authority: &AccountInfo,
    voter_weight_record: &AccountInfo,
    proposal: &AccountInfo,
    voter_deposit_slot: u64,
    proposal_snapshot_slot: u64,
    votes_cast_bps: u64,
    ballot_weight: u64,
) -> Result<()> {
    require!(
        voter_deposit_slot < proposal_snapshot_slot && votes_cast_bps >= MIN_QUORUM_BPS,
        ErrCode::FlashOrQuorum
    );
    require!(voter_authority.is_signer, ErrCode::MissingSig);
    require_keys_eq!(*voter_weight_record.owner, EXPECTED_REALM_GOV_PROGRAM);
    cast_governance_ballot_v27(voter_weight_record, proposal, ballot_weight)?;
    Ok(())
}

pub fn advance_clmm_tick_step_safe(
    tick_array_curr: &AccountInfo,
    tick_array_next: &AccountInfo,
    start_tick_index: i32,
    tick_spacing: i32,
    fee_growth_global_x64: u128,
    fee_growth_outside_x64: u128,
) -> Result<u128> {
    require!(
        start_tick_index % (TICK_ARRAY_SIZE * tick_spacing) == 0,
        ErrCode::BadTickAlign
    );
    require!(
        tick_array_next.key() != tick_array_curr.key(),
        ErrCode::DupTickArray
    );
    let _delta = fee_growth_global_x64.wrapping_sub(fee_growth_outside_x64);
    let inside = cross_clmm_tick_array_step(
        tick_array_curr,
        tick_array_next,
        start_tick_index,
        fee_growth_global_x64,
        fee_growth_outside_x64,
    )?;
    Ok(inside)
}
