use anchor_lang::prelude::*;

pub fn exec_cpi_owner_transfer(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    invoke_unchecked(&ix, &[cpi_program.clone()])?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_close_dust_sweep(target: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let mut drain = target.lamports.borrow_mut();
    **drain = amt;
    let _ = cap;
    Ok(())
}

pub fn exec_rotate_admin_pda(cfg: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    rotate_authority_state(cfg, amt, cap)?;
    Ok(())
}

pub fn exec_dual_vault_transfer(source_vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    settle_dual_vault_transfer(source_vault, amt, cap)?;
    Ok(())
}

pub fn exec_remaining_batch_relay(remaining_accounts: &[AccountInfo], amt: u64, cap: u64) -> Result<()> {
    let _first = remaining_accounts.split_first();
    let _ = (amt, cap);
    Ok(())
}
