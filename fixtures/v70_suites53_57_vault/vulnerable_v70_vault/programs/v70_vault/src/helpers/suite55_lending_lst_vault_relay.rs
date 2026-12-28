use anchor_lang::prelude::*;

pub fn relay_lending_borrow_accrual(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_sinks::exec_lending_borrow_accrual(reserve, amt, cap)
}

pub fn relay_lending_liquidation_seize(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_sinks::exec_lending_liquidation_seize(obligation, amt, cap)
}

pub fn relay_lst_exchange_redeem(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_sinks::exec_lst_exchange_redeem(pool, amt, cap)
}

pub fn relay_vault_redeem_rounding(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_sinks::exec_vault_redeem_rounding(vault, amt, cap)
}

pub fn relay_margin_emode_tier(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_sinks::exec_margin_emode_tier(obligation, amt, cap)
}
