// SPDX-License-Identifier: Apache-2.0
//! Guarded 7-bit 0x7f entrypoints for Suite 63: Token-2022 Transfer-Hook Reentrancy, Permanent-Delegate, Confidential-Transfer & Withheld-Fee Safety (SG-V63-001..SG-V63-005).
use anchor_lang::prelude::*;
use crate::guards::suite63_t22_hook_perm_ct_guards;
use crate::helpers::suite63_t22_hook_perm_ct_relay;

pub fn entry_t22_hook_execute(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite63_t22_hook_perm_ct_guards::guard_t22_hook_execute(acct, amt, cap)?;
    suite63_t22_hook_perm_ct_relay::relay_t22_hook_execute(acct, amt, cap)
}

pub fn entry_t22_perm_delegate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite63_t22_hook_perm_ct_guards::guard_t22_perm_delegate(acct, amt, cap)?;
    suite63_t22_hook_perm_ct_relay::relay_t22_perm_delegate(acct, amt, cap)
}

pub fn entry_t22_confidential_zk(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite63_t22_hook_perm_ct_guards::guard_t22_confidential_zk(acct, amt, cap)?;
    suite63_t22_hook_perm_ct_relay::relay_t22_confidential_zk(acct, amt, cap)
}

pub fn entry_t22_withheld_harvest(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite63_t22_hook_perm_ct_guards::guard_t22_withheld_harvest(acct, amt, cap)?;
    suite63_t22_hook_perm_ct_relay::relay_t22_withheld_harvest(acct, amt, cap)
}

pub fn entry_t22_default_state_close(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite63_t22_hook_perm_ct_guards::guard_t22_default_state_close(acct, amt, cap)?;
    suite63_t22_hook_perm_ct_relay::relay_t22_default_state_close(acct, amt, cap)
}
