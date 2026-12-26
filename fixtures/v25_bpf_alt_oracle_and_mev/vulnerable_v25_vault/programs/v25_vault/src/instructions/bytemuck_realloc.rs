// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 25 vulnerable fixture: SG-V25-005 (Bytemuck zero-copy PDA realloc & rent top-up)
use anchor_lang::prelude::*;

pub fn grow_orderbook_ring(pda: &AccountInfo, new_len: usize) -> Result<()> {
    resize_zero_copy_pda(pda, new_len)?;
    let _ring: &mut [u64] = bytemuck::cast_slice_mut(&mut pda.try_borrow_mut_data()?);
    Ok(())
}
