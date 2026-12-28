use anchor_lang::prelude::*;

pub fn handle_jito_bundle_swap(tip_acc: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_guards::verify_jito_bundle_swap(tip_acc, amt, cap)?;
    suite51_mev_oracle_flash_relay::relay_jito_bundle_swap(tip_acc, amt, cap)
}

pub fn handle_oracle_pyth_read(feed: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_guards::verify_oracle_pyth_read(feed, amt, cap)?;
    suite51_mev_oracle_flash_relay::relay_oracle_pyth_read(feed, amt, cap)
}

pub fn handle_flashloan_sysvar_check(ix_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_guards::verify_flashloan_sysvar_check(ix_acct, amt, cap)?;
    suite51_mev_oracle_flash_relay::relay_flashloan_sysvar_check(ix_acct, amt, cap)
}

pub fn handle_perp_funding_settle(mkt: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_guards::verify_perp_funding_settle(mkt, amt, cap)?;
    suite51_mev_oracle_flash_relay::relay_perp_funding_settle(mkt, amt, cap)
}

pub fn handle_nonce_alt_submit(nonce_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_guards::verify_nonce_alt_submit(nonce_acct, amt, cap)?;
    suite51_mev_oracle_flash_relay::relay_nonce_alt_submit(nonce_acct, amt, cap)
}
