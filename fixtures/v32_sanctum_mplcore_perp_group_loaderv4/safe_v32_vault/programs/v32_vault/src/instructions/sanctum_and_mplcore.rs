// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 32 multi-file fixture (SG-V32-001 & SG-V32-002 zero-FP).

pub fn price_sanctum_lst_collateral_safe(
    sol_value_calculator: &AccountInfo,
    lst_pool_state: &AccountInfo,
    expected_lst_pool_state: Pubkey,
    lst_epoch_updated: u64,
    current_epoch: u64,
    lst_amount: u64,
    sol_per_lst_bps: u64,
) -> Result<u64> {
    require_keys_eq!(*sol_value_calculator.key, EXPECTED_SOL_VALUE_CALCULATOR_ID);
    require_keys_eq!(*lst_pool_state.key, expected_lst_pool_state);
    require!(lst_epoch_updated == current_epoch, ErrorCode::StaleLstEpoch);
    require!(sol_per_lst_bps >= MIN_SOL_PER_LST_BPS && sol_per_lst_bps <= MAX_SOL_PER_LST_BPS, ErrorCode::LstDepeg);
    let sol_floor = u128::from(lst_amount).checked_mul(u128::from(sol_per_lst_bps)).ok_or(ErrorCode::MathOverflow)? / 10_000;
    lst_to_sol_via_sanctum_v32(lst_amount, sol_floor as u64)?;
    Ok(sol_floor as u64)
}

pub fn attach_mpl_core_plugin_safe(
    mpl_core_program: &AccountInfo,
    core_collection: &AccountInfo,
    expected_collection_pda: Pubkey,
    asset_owner: &AccountInfo,
    update_authority: &AccountInfo,
    is_permanent_freeze_or_burn_delegate: bool,
    plugin_kind: u8,
) -> Result<()> {
    require_keys_eq!(*mpl_core_program.key, EXPECTED_MPL_CORE_PROGRAM_ID);
    require_keys_eq!(*core_collection.key, expected_collection_pda);
    require!(asset_owner.is_signer && update_authority.is_signer && !is_permanent_freeze_or_burn_delegate, ErrorCode::UnauthorizedCorePlugin);
    add_mpl_core_plugin_v32(core_collection, plugin_kind)?;
    Ok(())
}
