use anchor_lang::prelude::*;

pub fn exec_attest_gate_consume(attest: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _h = program_hash;
    consume_solguard_attestation(attest, amt, cap)?;
    Ok(())
}

pub fn exec_cpi_retdata_decode(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _rd = parse_cpi_return_data(acct, amt, cap)?;
    Ok(())
}

pub fn exec_gov_proposal_exec(prop: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _p = proposal_id;
    execute_proposal(prop, amt, cap)?;
    Ok(())
}

pub fn exec_zk_compressed_spend(leaf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _n = nullifier_hash;
    spend_compressed_account(leaf, amt, cap)?;
    Ok(())
}

pub fn exec_bpf_v4_upgrade_exec(buf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _b = buffer_key;
    deploy_program_v4(buf, amt, cap)?;
    Ok(())
}
