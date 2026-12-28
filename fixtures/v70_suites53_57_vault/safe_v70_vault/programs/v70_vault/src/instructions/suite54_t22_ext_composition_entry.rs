pub fn handle_default_state_setup(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_guards::verify_default_state_setup(mint, amt, cap)?;
    suite54_t22_ext_composition_relay::relay_default_state_setup(mint, amt, cap)
}

pub fn handle_cpi_guard_memo_setup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_guards::verify_cpi_guard_memo_setup(acct, amt, cap)?;
    suite54_t22_ext_composition_relay::relay_cpi_guard_memo_setup(acct, amt, cap)
}

pub fn handle_group_member_admit(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_guards::verify_group_member_admit(mint, amt, cap)?;
    suite54_t22_ext_composition_relay::relay_group_member_admit(mint, amt, cap)
}

pub fn handle_metadata_withheld_harvest(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_guards::verify_metadata_withheld_harvest(mint, amt, cap)?;
    suite54_t22_ext_composition_relay::relay_metadata_withheld_harvest(mint, amt, cap)
}

pub fn handle_conf_mint_burn_supply(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite54_t22_ext_composition_guards::verify_conf_mint_burn_supply(mint, amt, cap)?;
    suite54_t22_ext_composition_relay::relay_conf_mint_burn_supply(mint, amt, cap)
}
