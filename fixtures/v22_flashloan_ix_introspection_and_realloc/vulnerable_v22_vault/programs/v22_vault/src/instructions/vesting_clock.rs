use anchor_lang::prelude::*;

pub fn claim_vesting_tranche(ctx: Context<VestingCtx>) -> Result<u64> {
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let start_ts = ctx.accounts.schedule.start_ts;
    let end_ts = ctx.accounts.schedule.end_ts;
    let elapsed = (now - start_ts) as u64;
    let duration = (end_ts - start_ts) as u64;
    let vested = ctx.accounts.schedule.total_amount * elapsed / duration;
    Ok(vested)
}
