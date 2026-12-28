use anchor_lang::prelude::*;

pub fn exec_compute_budget_priority(cb: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ix = ComputeBudgetInstruction::set_compute_unit_price(amt);
    let _ = (cb, cap);
    Ok(())
}

pub fn exec_sysvar_ix_index_load(ix_sysvar: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _cur = get_processed_sibling_instruction(ix_sysvar, 0)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_bridge_vaa_deliver(vaa: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    verify_vaa(vaa, amt, cap)?;
    Ok(())
}

pub fn exec_multisig_vault_exec(msig: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    vault_transaction_execute(msig, amt, cap)?;
    Ok(())
}

pub fn exec_precompile_ed25519_check(precompile: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    verify_secp256r1_ix(precompile, amt, cap)?;
    Ok(())
}
