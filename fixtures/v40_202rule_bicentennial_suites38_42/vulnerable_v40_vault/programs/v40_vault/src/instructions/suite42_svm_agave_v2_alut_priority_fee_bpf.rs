// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn verify_alut_v42(alut_index: u64, alut_addresses_len: u64) -> Result<()> {
    verify_agave_v2_alut_lookup_v42(alut_index, alut_addresses_len)?;
    Ok(())
}

pub fn guard_cu_fee_v42(requested_cu_limit: u64, requested_cu_price: u64) -> Result<()> {
    enforce_compute_budget_fee_v42(requested_cu_limit, requested_cu_price)?;
    Ok(())
}

pub fn auth_bpf_upg_v42(upgrade_buffer_len: u64, max_upgrade_binary_bytes: u64) -> Result<()> {
    authorize_bpf_upgrade_v42(upgrade_buffer_len, max_upgrade_binary_bytes)?;
    Ok(())
}

pub fn merge_stake_v42(src_stake_lamports: u64, dst_stake_lamports: u64) -> Result<()> {
    merge_stake_v4_accounts_v42(src_stake_lamports, dst_stake_lamports)?;
    Ok(())
}

pub fn dispatch_cpi_v42(vault_lamports_before: u64, vault_lamports_after: u64) -> Result<()> {
    dispatch_agave_v2_deep_cpi_v42(vault_lamports_before, vault_lamports_after)?;
    Ok(())
}
