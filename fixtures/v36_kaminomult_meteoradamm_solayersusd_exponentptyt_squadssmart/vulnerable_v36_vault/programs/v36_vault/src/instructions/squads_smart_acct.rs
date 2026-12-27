// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 36 multi-file fixture (SG-V36-005).

pub fn run_squads_smart_acct_policy(spend_lamports: u64) -> Result<()> {
    execute_squads_smart_account_v36(spend_lamports)?;
    Ok(())
}
