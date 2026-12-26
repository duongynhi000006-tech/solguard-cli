use anchor_lang::prelude::*;

pub fn claim_vesting_tranche(ctx: Context<VestingCtx>) -> Result<u64> {
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let start_ts = ctx.accounts.schedule.start_ts;
    let end_ts = ctx.accounts.schedule.end_ts;
    require!(end_ts > start_ts, ErrCode::InvalidVestingSchedule);
    if now < start_ts {
        return Ok(0);
    }
    let elapsed = u64::try_from(now.checked_sub(start_ts).ok_or(ErrCode::Overflow)?)?;
    let duration = u64::try_from(end_ts.checked_sub(start_ts).ok_or(ErrCode::Overflow)?)?;
    let vested = ctx
        .accounts
        .schedule
        .total_amount
        .checked_mul(elapsed)
        .ok_or(ErrCode::Overflow)?
        .checked_div(duration)
        .ok_or(ErrCode::ZeroDuration)?;
    Ok(vested)
}
