// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn relay_signed_hop(
    auth: &AccountInfo,
    target_prog: AccountInfo,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    execute_signed_downstream(auth, target_prog, signer_seeds)
}

pub fn execute_signed_downstream(
    auth: &AccountInfo,
    target_prog: AccountInfo,
    seeds: &[&[&[u8]]],
) -> Result<()> {
    require!(auth.is_signer, ErrCode::Unauthorized);
    let cpi_ctx = CpiContext::new_with_signer(target_prog, DownstreamIx {}, seeds);
    downstream_cpi(cpi_ctx)?;
    Ok(())
}
