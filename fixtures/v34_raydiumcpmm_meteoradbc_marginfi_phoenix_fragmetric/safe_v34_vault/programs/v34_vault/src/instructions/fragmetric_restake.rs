// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 34 multi-file fixture (SG-V34-005 zero-FP).

pub fn mint_fragmetric_receipt_safe(
    fragmetric_program: &AccountInfo,
    frag_user_authority: &AccountInfo,
    deposit_lamports: u64,
    fund_receipt_supply: u64,
    fund_net_nav_lamports: u64,
    min_receipt_shares_out: u64,
    current_frag_epoch: u64,
    withdrawal_claimable_epoch: u64,
    frag_withdrawal_fee_bps: u64,
    ncn_slash_snapshot_synced: bool,
    mut frag_batch_settled: bool,
) -> Result<u64> {
    require_keys_eq!(*fragmetric_program.key, EXPECTED_FRAGMETRIC_PROGRAM_ID);
    let receipt_shares_minted = (u128::from(deposit_lamports).checked_mul(u128::from(fund_receipt_supply.max(1))).ok_or(ErrorCode::MathOverflow)? / u128::from(fund_net_nav_lamports.max(1))) as u64;
    require!(receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out, ErrorCode::FragReceiptFloor);
    require!(current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced, ErrorCode::FragQueueSlash);
    require!(frag_user_authority.is_signer && !frag_batch_settled, ErrorCode::FragBatchReplay);
    frag_batch_settled = true;
    let _ = frag_batch_settled;
    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;
    Ok(receipt_shares_minted)
}
