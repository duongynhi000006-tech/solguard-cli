// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 25 hardened fixture (0 FP): SG-V25-005
use anchor_lang::prelude::*;

pub fn grow_orderbook_ring_safe(pda: &AccountInfo, new_len: usize) -> Result<()> {
    require!(
        new_len <= MAX_ZERO_COPY_BYTES && new_len % core::mem::size_of::<u64>() == 0,
        ErrCode::InvalidZeroCopyLen
    );
    let min_rent = Rent::get()?.minimum_balance(new_len);
    let rent_deficit = min_rent.saturating_sub(pda.lamports());
    require!(
        pda.lamports().saturating_add(rent_deficit) >= min_rent,
        ErrCode::AccountNotRentExempt
    );
    resize_zero_copy_pda(pda, new_len)?;
    let _ring: &mut [u64] = bytemuck::cast_slice_mut(&mut pda.try_borrow_mut_data()?);
    Ok(())
}
