use anchor_lang::prelude::*;

pub fn handle_attest_gate_consume(attest: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_guards::verify_attest_gate_consume(attest, amt, cap)?;
    suite52_attest_gov_svm_relay::relay_attest_gate_consume(attest, amt, cap)
}

pub fn handle_cpi_retdata_decode(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_guards::verify_cpi_retdata_decode(acct, amt, cap)?;
    suite52_attest_gov_svm_relay::relay_cpi_retdata_decode(acct, amt, cap)
}

pub fn handle_gov_proposal_exec(prop: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_guards::verify_gov_proposal_exec(prop, amt, cap)?;
    suite52_attest_gov_svm_relay::relay_gov_proposal_exec(prop, amt, cap)
}

pub fn handle_zk_compressed_spend(leaf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_guards::verify_zk_compressed_spend(leaf, amt, cap)?;
    suite52_attest_gov_svm_relay::relay_zk_compressed_spend(leaf, amt, cap)
}

pub fn handle_bpf_v4_upgrade_exec(buf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_guards::verify_bpf_v4_upgrade_exec(buf, amt, cap)?;
    suite52_attest_gov_svm_relay::relay_bpf_v4_upgrade_exec(buf, amt, cap)
}
