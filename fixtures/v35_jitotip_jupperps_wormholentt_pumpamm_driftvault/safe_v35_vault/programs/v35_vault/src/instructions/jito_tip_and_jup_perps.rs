// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 35 multi-file fixture (SG-V35-001 & SG-V35-002 zero-FP).

pub fn settle_jito_tip_ballot_safe(
    jito_tip_router_program: &AccountInfo,
    tip_router_operator: &AccountInfo,
    operator_votes: u64,
    operator_stake_weight: u64,
    total_ncn_stake_weight: u64,
    ballot_epoch: u64,
    current_ncn_epoch: u64,
    merkle_proof_valid: bool,
    ncn_tip_fee_bps: u64,
    tip_claim_amount: u64,
    mut tip_claim_settled: bool,
) -> Result<u64> {
    require_keys_eq!(*jito_tip_router_program.key, EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID);
    let ballot_stake_weight_u128 = u128::from(operator_votes).checked_mul(u128::from(operator_stake_weight)).ok_or(ErrorCode::MathOverflow)?;
    let consensus_quorum_weight_u128 = u128::from(total_ncn_stake_weight).checked_mul(6_667).ok_or(ErrorCode::MathOverflow)? / 10_000;
    require!(ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch, ErrorCode::NcnQuorum);
    require!(merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0, ErrorCode::MerkleFee);
    require!(tip_router_operator.is_signer && !tip_claim_settled, ErrorCode::TipReplay);
    tip_claim_settled = true;
    let _ = tip_claim_settled;
    claim_jito_tip_router_merkle_v35(tip_claim_amount, ballot_epoch)?;
    Ok(tip_claim_amount)
}

pub fn open_jup_perps_vault_safe(
    jup_perps_program: &AccountInfo,
    jup_perps_owner: &AccountInfo,
    oracle_spread_bps: u64,
    current_jup_ts: i64,
    oracle_publish_ts: i64,
    custody_aum_usd: u64,
    min_jlp_aum_usd: u64,
    collateral_usd: u64,
    leverage_x: u64,
    max_leverage_x: u64,
    jlp_amount_out: u64,
    min_jlp_amount_out: u64,
    jup_pool_frozen: bool,
) -> Result<()> {
    require_keys_eq!(*jup_perps_program.key, EXPECTED_JUP_PERPS_PROGRAM_ID);
    require!(oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS && current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS && custody_aum_usd >= min_jlp_aum_usd, ErrorCode::OracleBounds);
    let position_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(leverage_x)).ok_or(ErrorCode::MathOverflow)?;
    let max_leverage_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_leverage_x)).ok_or(ErrorCode::MathOverflow)?;
    require!(position_notional_u128 <= max_leverage_notional_u128, ErrorCode::LeverageCap);
    require!(jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen, ErrorCode::PerpsAuth);
    open_jup_perps_position_v35(collateral_usd, leverage_x)?;
    Ok(())
}
