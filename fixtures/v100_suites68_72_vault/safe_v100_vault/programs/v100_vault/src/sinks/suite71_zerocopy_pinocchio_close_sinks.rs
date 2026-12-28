// SPDX-License-Identifier: Apache-2.0
//! Real-API sink hops for Suite 71: Anchor/Pinocchio Zero-Copy Pod, Borrow-Mut Alias, Borsh Trailing Bytes, Close Revival & Init Space (SG-V71-001..SG-V71-005).
use anchor_lang::prelude::*;

pub fn sink_zero_copy_pod_alignment(acct: &AccountInfo, size: u64) -> Result<()> {
    load_zero_copy_vault_state(acct, size)?;
    Ok(())
}

pub fn sink_pinocchio_alias_realloc(acct: &AccountInfo, new_len: u64) -> Result<()> {
    pinocchio_resize_account_buffer(acct, new_len)?;
    Ok(())
}

pub fn sink_borsh_trailing_bytes(acct: &AccountInfo, payload_len: u64) -> Result<()> {
    decode_borsh_instruction_payload(acct, payload_len)?;
    Ok(())
}

pub fn sink_post_cpi_close_revival(acct: &AccountInfo, lamports: u64) -> Result<()> {
    close_vault_and_cpi_refund(acct, lamports)?;
    Ok(())
}

pub fn sink_anchor_init_space_overflow(acct: &AccountInfo, space: u64) -> Result<()> {
    allocate_dynamic_account_space(acct, space)?;
    Ok(())
}
