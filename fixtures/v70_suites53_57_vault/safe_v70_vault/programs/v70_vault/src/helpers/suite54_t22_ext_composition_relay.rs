pub fn relay_default_state_setup(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_sinks::exec_default_state_setup(mint, amt, cap)
}

pub fn relay_cpi_guard_memo_setup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_sinks::exec_cpi_guard_memo_setup(acct, amt, cap)
}

pub fn relay_group_member_admit(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_sinks::exec_group_member_admit(mint, amt, cap)
}

pub fn relay_metadata_withheld_harvest(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_sinks::exec_metadata_withheld_harvest(mint, amt, cap)
}

pub fn relay_conf_mint_burn_supply(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_sinks::exec_conf_mint_burn_supply(mint, amt, cap)
}
