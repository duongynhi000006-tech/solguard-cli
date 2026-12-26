// SPDX-License-Identifier: Apache-2.0
//! Suite 19 Hardened Clean Fixture Entry: Sanitizes `ctx.remaining_accounts` via
//! `cpi_validators::verify_remaining_cpi_accounts` prior to cross-file CPI dispatch.

use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct RouteRemainingSafeCtx<'info> {
    pub authority: Signer<'info>,
}

pub fn route_remaining_action_safe<'info>(
    ctx: Context<RouteRemainingSafeCtx<'info>>,
    payload: Vec<u8>,
) -> Result<()> {
    cpi_validators::verify_remaining_cpi_accounts(ctx.remaining_accounts, ctx.program_id)?;
    remaining_cpi_bridge::relay_remaining_cpi(ctx.remaining_accounts, payload)
}
