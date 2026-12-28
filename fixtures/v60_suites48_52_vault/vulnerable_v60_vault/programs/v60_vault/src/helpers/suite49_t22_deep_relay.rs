use anchor_lang::prelude::*;

pub fn relay_hook_extrameta_exec(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_sinks::exec_hook_extrameta_exec(mint, amt, cap)
}

pub fn relay_transfer_fee_settle(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_sinks::exec_transfer_fee_settle(mint, amt, cap)
}

pub fn relay_perm_delegate_onboard(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_sinks::exec_perm_delegate_onboard(mint, amt, cap)
}

pub fn relay_confidential_pending_apply(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_sinks::exec_confidential_pending_apply(acct, amt, cap)
}

pub fn relay_scaled_ui_quote_settle(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_sinks::exec_scaled_ui_quote_settle(mint, amt, cap)
}
