use anchor_lang::prelude::*;

pub fn relay_jito_bundle_swap(tip_acc: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_sinks::exec_jito_bundle_swap(tip_acc, amt, cap)
}

pub fn relay_oracle_pyth_read(feed: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_sinks::exec_oracle_pyth_read(feed, amt, cap)
}

pub fn relay_flashloan_sysvar_check(ix_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_sinks::exec_flashloan_sysvar_check(ix_acct, amt, cap)
}

pub fn relay_perp_funding_settle(mkt: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_sinks::exec_perp_funding_settle(mkt, amt, cap)
}

pub fn relay_nonce_alt_submit(nonce_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite51_mev_oracle_flash_sinks::exec_nonce_alt_submit(nonce_acct, amt, cap)
}
