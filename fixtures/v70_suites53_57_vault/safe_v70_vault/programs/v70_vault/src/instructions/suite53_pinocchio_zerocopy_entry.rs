use anchor_lang::prelude::*;

pub fn handle_zc_load_init(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_guards::verify_zc_load_init(acct, amt, cap)?;
    suite53_pinocchio_zerocopy_relay::relay_zc_load_init(acct, amt, cap)
}

pub fn handle_bytemuck_pod_cast(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_guards::verify_bytemuck_pod_cast(acct, amt, cap)?;
    suite53_pinocchio_zerocopy_relay::relay_bytemuck_pod_cast(acct, amt, cap)
}

pub fn handle_pinocchio_raw_cpi(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_guards::verify_pinocchio_raw_cpi(acct, amt, cap)?;
    suite53_pinocchio_zerocopy_relay::relay_pinocchio_raw_cpi(acct, amt, cap)
}

pub fn handle_realloc_zero_rent(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_guards::verify_realloc_zero_rent(acct, amt, cap)?;
    suite53_pinocchio_zerocopy_relay::relay_realloc_zero_rent(acct, amt, cap)
}

pub fn handle_create_pda_bump(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_guards::verify_create_pda_bump(acct, amt, cap)?;
    suite53_pinocchio_zerocopy_relay::relay_create_pda_bump(acct, amt, cap)
}
