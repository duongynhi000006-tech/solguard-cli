// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn settle_quote_via_return_data(buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64> {
    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);
    require_keys_eq!(*ret_pid, EXPECTED_CALLEE_ID, ErrCode::SpoofedReturnProgram);
    require!(len >= 8, ErrCode::EmptyReturn);
    Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))
}

pub fn resolve_alt_keys(table: &LookupTableMeta, lookup: &MessageAddressTableLookup, loaded: &LoadedAddresses, expected_alt_keys: &[Pubkey]) -> Result<usize> {
    require!(table.authority.is_none(), ErrCode::MutableAltAuthority);
    require!(table.deactivation_slot == u64::MAX, ErrCode::DeactivatingAlt);
    require_keys_eq!(lookup.account_key, expected_alt_keys[0], ErrCode::UnexpectedAlt);
    Ok(loaded.writable.len() + loaded.readonly.len())
}
