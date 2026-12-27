// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 29 fixture (SG-V29-003 & SG-V29-004 safe -> 0 findings).

use anchor_lang::prelude::*;

pub fn execute_dlmm_bin_swap_safe(
    bin_array: &AccountInfo,
    expected_bin_array_pda: Pubkey,
    min_bin_id: i32,
    active_bin_id: i32,
    max_bin_id: i32,
    bin_step_bps: u16,
    amount_in: u64,
) -> Result<()> {
    require_keys_eq!(*bin_array.key, expected_bin_array_pda);
    let mut seen_bin_arrays: BTreeSet<Pubkey> = BTreeSet::new();
    require!(
        seen_bin_arrays.insert(*bin_array.key)
            && min_bin_id <= active_bin_id
            && active_bin_id <= max_bin_id,
        ErrCode::BinArrayAlign
    );
    let _scaled = (amount_in as u128)
        .checked_mul(bin_step_bps as u128)
        .ok_or(ErrCode::Overflow)?;
    swap_dlmm_bin_array(bin_array, active_bin_id, amount_in)?;
    Ok(())
}

pub fn release_delegated_native_stake_safe(
    native_stake_program: &AccountInfo,
    stake_withdrawer: &AccountInfo,
    lockup_custodian: &AccountInfo,
    stake_epoch: u64,
    lockup_epoch: u64,
    validator_commission_pct: u8,
    lamports: u64,
) -> Result<()> {
    require_keys_eq!(*native_stake_program.key, NATIVE_STAKE_PROGRAM_ID);
    require!(
        stake_withdrawer.is_signer
            && (stake_epoch >= lockup_epoch || lockup_custodian.is_signer)
            && validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT,
        ErrCode::StakeGuard
    );
    withdraw_native_stake_account(native_stake_program, lamports)?;
    Ok(())
}
