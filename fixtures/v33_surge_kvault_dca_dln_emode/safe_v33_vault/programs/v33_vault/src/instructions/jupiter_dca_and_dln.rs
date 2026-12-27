// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 33 multi-file fixture (SG-V33-003 & SG-V33-004 zero-FP).

pub fn execute_jupiter_dca_fill_safe(
    jupiter_dca_program: &AccountInfo,
    current_dca_ts: i64,
    next_cycle_ts: i64,
    cycle_frequency_secs: i64,
    in_deposited_remaining: u64,
    in_amount_per_cycle: u64,
    fill_out_amount: u64,
    min_out_amount_per_cycle: u64,
    max_out_amount_per_cycle: u64,
    keeper_fee_bps: u64,
    dca_order_closed: bool,
) -> Result<u64> {
    require_keys_eq!(*jupiter_dca_program.key, EXPECTED_JUPITER_DCA_PROGRAM_ID);
    require!(current_dca_ts >= next_cycle_ts && cycle_frequency_secs >= MIN_DCA_CYCLE_SECS, ErrorCode::DcaCycleCadence);
    require!(fill_out_amount >= min_out_amount_per_cycle && fill_out_amount <= max_out_amount_per_cycle, ErrorCode::DcaSlippageBand);
    require!(keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS && !dca_order_closed, ErrorCode::DcaKeeperFee);
    let rem = in_deposited_remaining.checked_sub(in_amount_per_cycle).ok_or(ErrorCode::DcaUnderflow)?;
    fill_jupiter_dca_cycle_v33(in_amount_per_cycle, fill_out_amount)?;
    Ok(rem)
}

pub fn fulfill_crosschain_dln_order_safe(
    dln_dst_program: &AccountInfo,
    computed_order_id: [u8; 32],
    expected_dln_order_id: [u8; 32],
    src_chain_id: u64,
    expected_src_chain_id: u64,
    take_amount_fulfilled: u64,
    expected_take_amount: u64,
    receiver_pubkey: Pubkey,
    expected_receiver_pubkey: Pubkey,
    mut dln_order_fulfilled: bool,
) -> Result<()> {
    require_keys_eq!(*dln_dst_program.key, EXPECTED_DLN_DST_PROGRAM_ID);
    require!(computed_order_id == expected_dln_order_id && src_chain_id == expected_src_chain_id, ErrorCode::DlnOrderHashMismatch);
    require!(take_amount_fulfilled >= expected_take_amount && receiver_pubkey == expected_receiver_pubkey, ErrorCode::DlnTakeAmountMismatch);
    require!(!dln_order_fulfilled, ErrorCode::DlnOrderAlreadyFulfilled);
    dln_order_fulfilled = true;
    fulfill_debridge_dln_order_v33(computed_order_id, take_amount_fulfilled)?;
    Ok(())
}
