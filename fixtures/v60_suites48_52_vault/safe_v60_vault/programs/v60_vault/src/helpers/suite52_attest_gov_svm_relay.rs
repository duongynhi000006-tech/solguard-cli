use anchor_lang::prelude::*;

pub fn relay_attest_gate_consume(attest: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_sinks::exec_attest_gate_consume(attest, amt, cap)
}

pub fn relay_cpi_retdata_decode(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_sinks::exec_cpi_retdata_decode(acct, amt, cap)
}

pub fn relay_gov_proposal_exec(prop: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_sinks::exec_gov_proposal_exec(prop, amt, cap)
}

pub fn relay_zk_compressed_spend(leaf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_sinks::exec_zk_compressed_spend(leaf, amt, cap)
}

pub fn relay_bpf_v4_upgrade_exec(buf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite52_attest_gov_svm_sinks::exec_bpf_v4_upgrade_exec(buf, amt, cap)
}
