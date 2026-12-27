// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 29 fixture (SG-V29-003 & SG-V29-004).

use anchor_lang::prelude::*;

pub fn execute_dlmm_bin_swap(
    bin_array: &AccountInfo,
    active_bin_id: i32,
    amount_in: u64,
) -> Result<()> {
    swap_dlmm_bin_array(bin_array, active_bin_id, amount_in)?;
    Ok(())
}

pub fn release_delegated_native_stake(
    native_stake_program: &AccountInfo,
    lamports: u64,
) -> Result<()> {
    withdraw_native_stake_account(native_stake_program, lamports)?;
    Ok(())
}
