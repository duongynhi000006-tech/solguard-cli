// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn consume_pyth_v38_safe(pyth_price: u64, pyth_conf: u64) -> Result<()> {
    require_keys_eq!(*pyth_pull_receiver_program.key, EXPECTED_PYTH_PULL_RECEIVER_ID);
    require!(pull_feed_digest == EXPECTED_PULL_FEED_DIGEST && pyth_verification_level_full && pyth_publish_age_secs <= MAX_PYTH_PULL_STALE_SECS, ProgramError::InvalidArgument);
    let pyth_conf_scaled_u128 = u128::from(pyth_conf).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let pyth_price_conf_limit_u128 = u128::from(pyth_price).checked_mul(u128::from(max_pyth_conf_bps)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(pyth_conf_scaled_u128 <= pyth_price_conf_limit_u128 && pyth_price > 0 && !pyth_pull_oracle_paused, ProgramError::InvalidAccountData);
    consume_pyth_pull_v2_price_v38(pyth_price, pyth_conf)?;
    Ok(())
}

pub fn ingest_vaa_v38_safe(vaa_publish_ts: u64, guardian_sig_count: u64) -> Result<()> {
    require_keys_eq!(*wormhole_core_bridge_program.key, EXPECTED_WORMHOLE_CORE_BRIDGE_ID);
    require!(guardian_sig_count >= MIN_WORMHOLE_GUARDIAN_QUORUM && vaa_guardian_set_idx == current_guardian_set_idx, ProgramError::InvalidArgument);
    let vaa_publish_ts_u128 = u128::from(vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let last_vaa_publish_ts_u128 = u128::from(last_vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(vaa_publish_ts_u128 > last_vaa_publish_ts_u128 && vaa_relayer_signer.is_signer && !vaa_digest_consumed, ProgramError::InvalidAccountData);
    vaa_digest_consumed = true;
    let _ = vaa_digest_consumed;
    verify_pyth_wormhole_vaa_v38(vaa_publish_ts, guardian_sig_count)?;
    Ok(())
}

pub fn consume_sb_feed_v38_safe(sb_median_price: u64, sb_std_dev: u64) -> Result<()> {
    require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);
    require!(sb_mr_enclave == EXPECTED_SB_MR_ENCLAVE && sb_oracle_samples >= MIN_SB_ONDEMAND_QUORUM && sb_quote_slot_age <= MAX_SB_ONDEMAND_SLOT_AGE, ProgramError::InvalidArgument);
    let sb_std_dev_scaled_u128 = u128::from(sb_std_dev).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let sb_max_spread_limit_u128 = u128::from(sb_median_price).checked_mul(u128::from(max_sb_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(sb_std_dev_scaled_u128 <= sb_max_spread_limit_u128 && sb_median_price > 0 && !sb_feed_circuit_tripped, ProgramError::InvalidAccountData);
    consume_sb_ondemand_pull_feed_v38(sb_median_price, sb_std_dev)?;
    Ok(())
}

pub fn reveal_sb_vrf_v38_safe(sb_rand_word: u64, sb_seed_slot: u64) -> Result<()> {
    require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);
    require!(sb_seed_slot < current_sb_slot && sb_reveal_slot >= sb_seed_slot, ProgramError::InvalidArgument);
    let sb_rand_word_u128 = u128::from(sb_rand_word).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let sb_unbiased_ceiling_u128 = u128::from(sb_range_buckets).checked_mul(u128::from(sb_bucket_width)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(sb_rand_word_u128 < sb_unbiased_ceiling_u128 && sb_reveal_authority.is_signer && !sb_randomness_consumed, ProgramError::InvalidAccountData);
    sb_randomness_consumed = true;
    let _ = sb_randomness_consumed;
    reveal_sb_ondemand_randomness_v38(sb_rand_word, sb_seed_slot)?;
    Ok(())
}

pub fn reconcile_dual_v38_safe(dual_oracle_diff: u64, dual_oracle_min_price: u64) -> Result<()> {
    require_keys_eq!(*dual_oracle_guard_program.key, EXPECTED_DUAL_ORACLE_GUARD_ID);
    require!(pyth_age_ok && sb_age_ok && dual_oracle_min_price > 0, ProgramError::InvalidArgument);
    let dual_oracle_delta_bps_u128 = u128::from(dual_oracle_diff).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_dual_oracle_spread_bps_u128 = u128::from(dual_oracle_min_price).checked_mul(u128::from(max_dual_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(dual_oracle_delta_bps_u128 <= max_dual_oracle_spread_bps_u128 && oracle_guardian_signer.is_signer && !dual_oracle_frozen, ProgramError::InvalidAccountData);
    reconcile_pyth_sb_dual_oracle_v38(dual_oracle_diff, dual_oracle_min_price)?;
    Ok(())
}
