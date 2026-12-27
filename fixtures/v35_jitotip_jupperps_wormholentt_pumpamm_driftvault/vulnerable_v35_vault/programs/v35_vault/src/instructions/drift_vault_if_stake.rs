// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 35 multi-file fixture (SG-V35-005).

pub fn remove_drift_if_stake(withdraw_shares: u64) -> Result<u64> {
    remove_drift_vault_if_stake_v35(withdraw_shares)?;
    Ok(withdraw_shares)
}
