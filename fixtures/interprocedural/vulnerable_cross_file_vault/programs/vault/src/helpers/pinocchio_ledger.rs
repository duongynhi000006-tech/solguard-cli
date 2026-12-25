// SPDX-License-Identifier: Apache-2.0
//! Cross-function Pinocchio split mutable-borrow aliasing fixture (`SG-V14-005`).

use pinocchio::account_info::AccountInfo;

pub fn process_pinocchio_pair(accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    let mut s = src.try_borrow_mut_data().map_err(|_| 1u32)?;
    s[0] = 9;
    commit_peer_slot(dst, s[0])
}

pub fn commit_peer_slot(peer: &AccountInfo, val: u8) -> Result<(), u32> {
    let mut d = peer.try_borrow_mut_data().map_err(|_| 2u32)?;
    d[0] = val;
    Ok(())
}
