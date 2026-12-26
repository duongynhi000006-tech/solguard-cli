// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;
use std::collections::BTreeSet;

pub fn assert_pinned_downstream_target(target_prog: &AccountInfo) -> Result<()> {
    require_keys_eq!(*target_prog.key, EXPECTED_PROGRAM_ID);
    Ok(())
}

pub fn verify_remaining_writable_unique(
    accounts: &[AccountInfo],
    expected_owner: &Pubkey,
) -> Result<()> {
    let mut seen_keys = BTreeSet::new();
    for acc in accounts {
        require!(acc.owner == expected_owner, ErrCode::BadOwner);
        require!(acc.is_writable, ErrCode::NotWritable);
        require!(seen_keys.insert(acc.key()), ErrCode::DuplicateAccount);
    }
    Ok(())
}
