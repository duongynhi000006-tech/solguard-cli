// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 33 multi-file fixture (SG-V33-001 & SG-V33-002 zero-FP).

pub fn consume_surge_oracle_quote_safe(
    surge_program: &AccountInfo,
    enclave_mr_enclave: [u8; 32],
    quote_sig: &[u8; 64],
    quote_msg: &[u8],
    current_slot: u64,
    quote_slot: u64,
    quote_price: u64,
    ref_price: u64,
) -> Result<u64> {
    require_keys_eq!(*surge_program.key, EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID);
    require!(verify_ed25519_tee_quote_sig(quote_sig, quote_msg) && enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE, ErrorCode::InvalidTeeQuote);
    let age_slots = current_slot.checked_sub(quote_slot).ok_or(ErrorCode::SlotUnderflow)?;
    require!(age_slots <= MAX_SURGE_QUOTE_AGE_SLOTS, ErrorCode::StaleSurgeQuote);
    let diff = quote_price.abs_diff(ref_price);
    let dev_bps = u128::from(diff).checked_mul(10_000).ok_or(ErrorCode::MathOverflow)? / u128::from(ref_price.max(1));
    require!(dev_bps <= MAX_SURGE_DEVIATION_BPS, ErrorCode::SurgeDeviation);
    consume_switchboard_surge_quote_v33(quote_price, quote_slot)?;
    Ok(quote_price)
}

pub fn rebalance_kvault_reserve_safe(
    kvault_program: &AccountInfo,
    kvault_admin: &AccountInfo,
    target_alloc_bps: u64,
    sum_alloc_bps: u64,
    idle_liquidity_after: u64,
    min_idle_liquidity_floor: u64,
    pending_withdraw_demand: u64,
    deploy_amount: u64,
) -> Result<()> {
    require_keys_eq!(*kvault_program.key, EXPECTED_KVAULT_PROGRAM_ID);
    require!(kvault_admin.is_signer && target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS, ErrorCode::AllocCapExceeded);
    let next_sum = sum_alloc_bps.checked_add(target_alloc_bps).ok_or(ErrorCode::MathOverflow)?;
    require!(next_sum <= 10_000, ErrorCode::AllocWeightOverflow);
    require!(idle_liquidity_after >= min_idle_liquidity_floor && idle_liquidity_after >= pending_withdraw_demand, ErrorCode::IdleLiquidityFloor);
    rebalance_kamino_kvault_alloc_v33(target_alloc_bps, deploy_amount)?;
    Ok(())
}
