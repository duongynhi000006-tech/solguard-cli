// SPDX-License-Identifier: Apache-2.0
//! Suite 19 Vulnerable Fixture (SG-V19-001 Entry): Instruction forwarding unverified
//! `ctx.remaining_accounts` across module boundaries into `remaining_cpi_bridge::relay_remaining_cpi`.

use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct RouteRemainingCtx<'info> {
    pub authority: Signer<'info>,
}

pub fn route_remaining_action<'info>(
    ctx: Context<RouteRemainingCtx<'info>>,
    payload: Vec<u8>,
) -> Result<()> {
    remaining_cpi_bridge::relay_remaining_cpi(ctx.remaining_accounts, payload)
}
