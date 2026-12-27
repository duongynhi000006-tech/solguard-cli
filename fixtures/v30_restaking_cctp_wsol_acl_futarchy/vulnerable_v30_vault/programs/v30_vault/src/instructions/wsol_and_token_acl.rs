// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 30 fixture (SG-V30-003 & SG-V30-004).

use anchor_lang::prelude::*;

pub fn unwrap_wsol_escrow(
    wsol_mint: &AccountInfo,
    close_destination: &AccountInfo,
) -> Result<()> {
    unwrap_wsol_vault_account(wsol_mint, close_destination)?;
    Ok(())
}

pub fn redeem_rwa_note(
    token_acl_program: &AccountInfo,
    amount: u64,
) -> Result<()> {
    redeem_rwa_stablecoin_srfc37(token_acl_program, amount)?;
    Ok(())
}
