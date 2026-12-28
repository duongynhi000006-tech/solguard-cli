// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 63: Token-2022 Transfer-Hook Reentrancy, Permanent-Delegate, Confidential-Transfer & Withheld-Fee Safety (SG-V63-001..SG-V63-005).
use anchor_lang::prelude::*;

pub fn sink_t22_hook_execute(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    invoke_t22_transfer_hook_checked(hook_prog, source, mint, dest, acct, amt)?;
    let _ = cap;
    Ok(())
}

pub fn sink_t22_perm_delegate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    validate_permanent_delegate_mint(mint, acct, amt)?;
    let _ = cap;
    Ok(())
}

pub fn sink_t22_confidential_zk(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ix = confidential_transfer::instruction::withdraw(t22_prog.key, acct.key, mint.key, amt, 6, new_bal, owner.key, &[], proof_offset)?;
    let _ = cap;
    Ok(())
}

pub fn sink_t22_withheld_harvest(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    settle_withheld_transfer_fees(t22_prog, mint, dest, acct, amt)?;
    let _ = cap;
    Ok(())
}

pub fn sink_t22_default_state_close(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    enforce_t22_default_state_close_policy(t22_prog, mint, acct, amt)?;
    let _ = cap;
    Ok(())
}
