use anchor_lang::prelude::*;

pub fn exec_hook_extrameta_exec(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _t = token_2022;
    add_extra_account_metas(mint, amt, cap)?;
    Ok(())
}

pub fn exec_transfer_fee_settle(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _t = token_2022;
    let _fee = TransferFeeConfig::calculate_epoch_fee(&fee_cfg, mint, amt, cap)?;
    Ok(())
}

pub fn exec_perm_delegate_onboard(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _t = token_2022;
    let _pd = get_permanent_delegate(mint)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_confidential_pending_apply(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _p = elgamal_proof;
    confidential_transfer_settle(acct, amt, cap)?;
    Ok(())
}

pub fn exec_scaled_ui_quote_settle(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _m = multiplier;
    let _q = amount_to_ui_amount(mint, amt, cap)?;
    Ok(())
}
