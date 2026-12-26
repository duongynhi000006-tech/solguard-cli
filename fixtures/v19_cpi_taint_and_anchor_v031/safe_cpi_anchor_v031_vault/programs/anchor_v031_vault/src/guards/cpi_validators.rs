// SPDX-License-Identifier: Apache-2.0
//! Suite 19 Hardened Clean Fixture Guard: Validates owner and signer privilege on every
//! forwarded `remaining_accounts` element prior to CPI dispatch.

use anchor_lang::prelude::*;

pub fn verify_remaining_cpi_accounts(
    accounts: &[AccountInfo],
    expected_owner: &Pubkey,
) -> Result<()> {
    for acc in accounts.iter() {
        require!(
            acc.is_signer && acc.owner == expected_owner,
            ErrCode::IllegalOwner
        );
    }
    Ok(())
}
