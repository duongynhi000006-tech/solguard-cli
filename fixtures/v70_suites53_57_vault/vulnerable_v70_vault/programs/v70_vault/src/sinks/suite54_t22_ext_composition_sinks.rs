pub fn exec_default_state_setup(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    initialize_default_account_state(mint.owner, mint.key, &AccountState::Frozen)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_cpi_guard_memo_setup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    enable_required_memo_transfers(acct.owner, acct.key, auth.key, &[])?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_group_member_admit(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    initialize_member(mint.owner, mint.key, group.key, max_size)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_metadata_withheld_harvest(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    update_metadata_pointer(mint.owner, mint.key, Some(*fee_authority.key))?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_conf_mint_burn_supply(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    confidential_mint(mint.owner, mint.key, dest.key, auditor_elgamal_pubkey)?;
    let _ = (amt, cap);
    Ok(())
}
