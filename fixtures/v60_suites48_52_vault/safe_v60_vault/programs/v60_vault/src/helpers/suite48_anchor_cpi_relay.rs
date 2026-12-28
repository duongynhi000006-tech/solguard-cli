use anchor_lang::prelude::*;

pub fn relay_cpi_owner_transfer(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_sinks::exec_cpi_owner_transfer(cpi_program, amt, cap)
}

pub fn relay_close_dust_sweep(target: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_sinks::exec_close_dust_sweep(target, amt, cap)
}

pub fn relay_rotate_admin_pda(cfg: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_sinks::exec_rotate_admin_pda(cfg, amt, cap)
}

pub fn relay_dual_vault_transfer(source_vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_sinks::exec_dual_vault_transfer(source_vault, amt, cap)
}

pub fn relay_remaining_batch_relay(remaining_accounts: &[AccountInfo], amt: u64, cap: u64) -> Result<()> {
    suite48_anchor_cpi_sinks::exec_remaining_batch_relay(remaining_accounts, amt, cap)
}
