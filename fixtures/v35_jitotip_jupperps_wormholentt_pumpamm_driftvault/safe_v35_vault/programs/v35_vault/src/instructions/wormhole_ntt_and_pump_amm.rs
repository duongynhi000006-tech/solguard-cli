// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 35 multi-file fixture (SG-V35-003 & SG-V35-004 zero-FP).

pub fn release_ntt_inbound_safe(
    wormhole_ntt_program: &AccountInfo,
    ntt_relayer_payer: &AccountInfo,
    valid_transceiver_attestations: u64,
    ntt_quorum_threshold: u64,
    source_chain_id: u16,
    expected_ntt_peer_chain: u16,
    inbound_transfer_amount: u64,
    inbound_rate_capacity: u64,
    rate_scale_factor: u64,
    ntt_manager_paused: bool,
    mut ntt_digest_executed: bool,
) -> Result<()> {
    require_keys_eq!(*wormhole_ntt_program.key, EXPECTED_WORMHOLE_NTT_PROGRAM_ID);
    require!(valid_transceiver_attestations >= ntt_quorum_threshold && ntt_quorum_threshold > 0 && source_chain_id == expected_ntt_peer_chain, ErrorCode::NttQuorum);
    let _scaled_inbound_u128 = u128::from(inbound_transfer_amount).checked_mul(u128::from(rate_scale_factor.max(1))).ok_or(ErrorCode::MathOverflow)?;
    require!(inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused, ErrorCode::NttRateLimit);
    require!(ntt_relayer_payer.is_signer && !ntt_digest_executed, ErrorCode::NttReplay);
    ntt_digest_executed = true;
    let _ = ntt_digest_executed;
    release_wormhole_ntt_inbound_v35(inbound_transfer_amount, source_chain_id)?;
    Ok(())
}

pub fn swap_pump_amm_pool_safe(
    pump_amm_program: &AccountInfo,
    pump_pool_authority: &AccountInfo,
    pump_base_before: u64,
    pump_quote_before: u64,
    pump_base_after: u64,
    pump_quote_after: u64,
    coin_creator_fee_bps: u64,
    migration_lp_burned: bool,
    pump_quote_out: u64,
    min_pump_quote_out: u64,
    pump_canonical_pool_pda: Pubkey,
    expected_pump_pool_pda: Pubkey,
    pump_pool_disabled: bool,
    base_in: u64,
) -> Result<u64> {
    require_keys_eq!(*pump_amm_program.key, EXPECTED_PUMP_AMM_PROGRAM_ID);
    let pump_k_before_u128 = u128::from(pump_base_before).checked_mul(u128::from(pump_quote_before)).ok_or(ErrorCode::MathOverflow)?;
    let pump_k_after_u128 = u128::from(pump_base_after).checked_mul(u128::from(pump_quote_after)).ok_or(ErrorCode::MathOverflow)?;
    require!(pump_k_after_u128 >= pump_k_before_u128, ErrorCode::PumpInvariant);
    require!(coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned && min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out, ErrorCode::PumpFeeLp);
    require!(pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled, ErrorCode::PumpCanonical);
    swap_pump_amm_sell_v35(base_in, min_pump_quote_out)?;
    Ok(pump_quote_out)
}
