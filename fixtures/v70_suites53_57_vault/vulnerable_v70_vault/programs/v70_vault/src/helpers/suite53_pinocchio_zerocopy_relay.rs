use anchor_lang::prelude::*;

pub fn relay_zc_load_init(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_sinks::exec_zc_load_init(acct, amt, cap)
}

pub fn relay_bytemuck_pod_cast(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_sinks::exec_bytemuck_pod_cast(acct, amt, cap)
}

pub fn relay_pinocchio_raw_cpi(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_sinks::exec_pinocchio_raw_cpi(acct, amt, cap)
}

pub fn relay_realloc_zero_rent(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_sinks::exec_realloc_zero_rent(acct, amt, cap)
}

pub fn relay_create_pda_bump(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite53_pinocchio_zerocopy_sinks::exec_create_pda_bump(acct, amt, cap)
}
