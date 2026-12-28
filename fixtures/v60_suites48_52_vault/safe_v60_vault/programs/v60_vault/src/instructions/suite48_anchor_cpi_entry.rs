use anchor_lang::prelude::*;

pub fn handle_cpi_owner_transfer(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_guards::verify_cpi_owner_transfer(cpi_program, amt, cap)?;
    suite48_anchor_cpi_relay::relay_cpi_owner_transfer(cpi_program, amt, cap)
}

pub fn handle_close_dust_sweep(target: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_guards::verify_close_dust_sweep(target, amt, cap)?;
    suite48_anchor_cpi_relay::relay_close_dust_sweep(target, amt, cap)
}

pub fn handle_rotate_admin_pda(cfg: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_guards::verify_rotate_admin_pda(cfg, amt, cap)?;
    suite48_anchor_cpi_relay::relay_rotate_admin_pda(cfg, amt, cap)
}

pub fn handle_dual_vault_transfer(source_vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_guards::verify_dual_vault_transfer(source_vault, amt, cap)?;
    suite48_anchor_cpi_relay::relay_dual_vault_transfer(source_vault, amt, cap)
}

pub fn handle_remaining_batch_relay(remaining_accounts: &[AccountInfo], amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_guards::verify_remaining_batch_relay(remaining_accounts, amt, cap)?;
    suite48_anchor_cpi_relay::relay_remaining_batch_relay(remaining_accounts, amt, cap)
}
