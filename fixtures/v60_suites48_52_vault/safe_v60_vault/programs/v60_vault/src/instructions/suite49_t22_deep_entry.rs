use anchor_lang::prelude::*;

pub fn handle_hook_extrameta_exec(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_guards::verify_hook_extrameta_exec(mint, amt, cap)?;
    suite49_t22_deep_relay::relay_hook_extrameta_exec(mint, amt, cap)
}

pub fn handle_transfer_fee_settle(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_guards::verify_transfer_fee_settle(mint, amt, cap)?;
    suite49_t22_deep_relay::relay_transfer_fee_settle(mint, amt, cap)
}

pub fn handle_perm_delegate_onboard(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_guards::verify_perm_delegate_onboard(mint, amt, cap)?;
    suite49_t22_deep_relay::relay_perm_delegate_onboard(mint, amt, cap)
}

pub fn handle_confidential_pending_apply(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_guards::verify_confidential_pending_apply(acct, amt, cap)?;
    suite49_t22_deep_relay::relay_confidential_pending_apply(acct, amt, cap)
}

pub fn handle_scaled_ui_quote_settle(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite49_t22_deep_guards::verify_scaled_ui_quote_settle(mint, amt, cap)?;
    suite49_t22_deep_relay::relay_scaled_ui_quote_settle(mint, amt, cap)
}
