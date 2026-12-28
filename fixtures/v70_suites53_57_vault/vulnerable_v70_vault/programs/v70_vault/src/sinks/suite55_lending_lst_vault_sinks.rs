use anchor_lang::prelude::*;

pub fn exec_lending_borrow_accrual(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    borrow_obligation_liquidity(reserve, amt, cap)?;
    Ok(())
}

pub fn exec_lending_liquidation_seize(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    liquidate_obligation(obligation, amt, cap)?;
    Ok(())
}

pub fn exec_lst_exchange_redeem(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _lam = calc_lamports_from_msol_amount(pool, amt)?;
    let _ = cap;
    Ok(())
}

pub fn exec_vault_redeem_rounding(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    redeem_reserve_collateral(vault, amt, cap)?;
    Ok(())
}

pub fn exec_margin_emode_tier(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    request_elevation_group(obligation, amt, cap)?;
    Ok(())
}
