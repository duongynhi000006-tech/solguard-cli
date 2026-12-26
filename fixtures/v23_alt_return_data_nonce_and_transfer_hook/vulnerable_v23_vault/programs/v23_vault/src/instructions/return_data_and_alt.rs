// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn settle_quote_via_return_data(buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64> {
    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);
    require!(len >= 8, ErrCode::EmptyReturn);
    Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))
}

pub fn resolve_alt_keys(lookup: &MessageAddressTableLookup, loaded: &LoadedAddresses) -> Result<usize> {
    let _ = lookup.account_key;
    Ok(loaded.writable.len() + loaded.readonly.len())
}
