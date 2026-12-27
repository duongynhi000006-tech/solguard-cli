use anchor_lang::prelude::*;

pub fn submit_dao_ballot(
    voter_weight_record: &AccountInfo,
    proposal: &AccountInfo,
    ballot_weight: u64,
) -> Result<()> {
    cast_governance_ballot_v27(voter_weight_record, proposal, ballot_weight)?;
    Ok(())
}

pub fn advance_clmm_tick_step(
    tick_array_curr: &AccountInfo,
    tick_array_next: &AccountInfo,
    start_tick_index: i32,
    fee_growth_global_x64: u128,
    fee_growth_outside_x64: u128,
) -> Result<u128> {
    let inside = cross_clmm_tick_array_step(
        tick_array_curr,
        tick_array_next,
        start_tick_index,
        fee_growth_global_x64,
        fee_growth_outside_x64,
    )?;
    Ok(inside)
}
