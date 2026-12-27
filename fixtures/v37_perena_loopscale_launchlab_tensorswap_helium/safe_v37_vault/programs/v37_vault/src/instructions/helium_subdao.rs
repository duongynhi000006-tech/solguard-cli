// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 37 multi-file fixture (SG-V37-005 zero-FP).

pub fn run_helium_subdao_epoch_claim_safe(
    helium_subdao_program: &AccountInfo,
    subdao_delegator_signer: &AccountInfo,
    vehnt_lockup_end_ts: i64,
    current_subdao_ts: i64,
    dc_burn_amount: u64,
    subdao_epoch_id: u64,
    current_subdao_epoch: u64,
    dc_prior: u64,
    expected_dc_burn_u128: u128,
    staked_hnt: u64,
    lockup_multiplier: u64,
    max_vehnt_voting_power_u128: u128,
    mut subdao_epoch_claimed: bool,
) -> Result<()> {
    require_keys_eq!(*helium_subdao_program.key, EXPECTED_HELIUM_SUBDAO_PROGRAM_ID);
    require!(vehnt_lockup_end_ts > current_subdao_ts && dc_burn_amount > 0 && subdao_epoch_id == current_subdao_epoch, ErrorCode::HeliumEpoch);
    let subdao_dc_burned_u128 = u128::from(dc_prior).checked_add(u128::from(dc_burn_amount)).ok_or(ErrorCode::MathOverflow)?;
    let vehnt_voting_power_u128 = u128::from(staked_hnt).checked_mul(u128::from(lockup_multiplier)).ok_or(ErrorCode::MathOverflow)?;
    require!(subdao_dc_burned_u128 >= expected_dc_burn_u128 && vehnt_voting_power_u128 <= max_vehnt_voting_power_u128 && subdao_delegator_signer.is_signer && !subdao_epoch_claimed, ErrorCode::HeliumScore);
    subdao_epoch_claimed = true;
    let _ = subdao_epoch_claimed;
    claim_helium_subdao_epoch_v37(dc_burn_amount)?;
    Ok(())
}
