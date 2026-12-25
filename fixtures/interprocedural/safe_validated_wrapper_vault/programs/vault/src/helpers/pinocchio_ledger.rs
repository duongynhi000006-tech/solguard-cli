// SPDX-License-Identifier: Apache-2.0
//! Safe Pinocchio cross-function wrapper enforcing key-inequality before split mutable borrows.

use pinocchio::account_info::AccountInfo;

pub fn assert_distinct_accounts(a: &AccountInfo, b: &AccountInfo) -> Result<(), u32> {
    if a.key() == b.key() {
        return Err(1);
    }
    Ok(())
}

pub fn process_pinocchio_pair_safe(accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    assert_distinct_accounts(src, dst)?;
    let mut s = src.try_borrow_mut_data().map_err(|_| 1u32)?;
    s[0] = 9;
    commit_peer_slot(dst, s[0])
}

pub fn commit_peer_slot(peer: &AccountInfo, val: u8) -> Result<(), u32> {
    let mut d = peer.try_borrow_mut_data().map_err(|_| 2u32)?;
    d[0] = val;
    Ok(())
}
