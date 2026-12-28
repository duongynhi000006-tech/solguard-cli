use anchor_lang::prelude::*;

pub fn handle_compute_budget_priority(cb: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite57_svm_vaa_multisig_guards::verify_compute_budget_priority(cb, amt, cap)?;
    suite57_svm_vaa_multisig_relay::relay_compute_budget_priority(cb, amt, cap)
}

pub fn handle_sysvar_ix_index_load(ix_sysvar: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite57_svm_vaa_multisig_guards::verify_sysvar_ix_index_load(ix_sysvar, amt, cap)?;
    suite57_svm_vaa_multisig_relay::relay_sysvar_ix_index_load(ix_sysvar, amt, cap)
}

pub fn handle_bridge_vaa_deliver(vaa: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite57_svm_vaa_multisig_guards::verify_bridge_vaa_deliver(vaa, amt, cap)?;
    suite57_svm_vaa_multisig_relay::relay_bridge_vaa_deliver(vaa, amt, cap)
}

pub fn handle_multisig_vault_exec(msig: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite57_svm_vaa_multisig_guards::verify_multisig_vault_exec(msig, amt, cap)?;
    suite57_svm_vaa_multisig_relay::relay_multisig_vault_exec(msig, amt, cap)
}

pub fn handle_precompile_ed25519_check(precompile: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite57_svm_vaa_multisig_guards::verify_precompile_ed25519_check(precompile, amt, cap)?;
    suite57_svm_vaa_multisig_relay::relay_precompile_ed25519_check(precompile, amt, cap)
}
