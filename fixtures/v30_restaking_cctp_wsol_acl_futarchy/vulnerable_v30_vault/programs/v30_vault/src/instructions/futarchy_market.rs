// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 30 fixture (SG-V30-005).

use anchor_lang::prelude::*;

pub fn resolve_futarchy_market(
    futarchy_autocrat_program: &AccountInfo,
    pass_twap_u128: u128,
) -> Result<()> {
    finalize_futarchy_proposal_v30(futarchy_autocrat_program, pass_twap_u128)?;
    Ok(())
}
