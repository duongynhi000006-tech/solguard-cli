use anchor_lang::prelude::*;

pub fn handle_lending_borrow_accrual(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_guards::verify_lending_borrow_accrual(reserve, amt, cap)?;
    suite55_lending_lst_vault_relay::relay_lending_borrow_accrual(reserve, amt, cap)
}

pub fn handle_lending_liquidation_seize(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_guards::verify_lending_liquidation_seize(obligation, amt, cap)?;
    suite55_lending_lst_vault_relay::relay_lending_liquidation_seize(obligation, amt, cap)
}

pub fn handle_lst_exchange_redeem(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_guards::verify_lst_exchange_redeem(pool, amt, cap)?;
    suite55_lending_lst_vault_relay::relay_lst_exchange_redeem(pool, amt, cap)
}

pub fn handle_vault_redeem_rounding(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_guards::verify_vault_redeem_rounding(vault, amt, cap)?;
    suite55_lending_lst_vault_relay::relay_vault_redeem_rounding(vault, amt, cap)
}

pub fn handle_margin_emode_tier(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite55_lending_lst_vault_guards::verify_margin_emode_tier(obligation, amt, cap)?;
    suite55_lending_lst_vault_relay::relay_margin_emode_tier(obligation, amt, cap)
}
