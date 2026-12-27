// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn consume_pyth_v38(pyth_price: u64, pyth_conf: u64) -> Result<()> {
    consume_pyth_pull_v2_price_v38(pyth_price, pyth_conf)?;
    Ok(())
}

pub fn ingest_vaa_v38(vaa_publish_ts: u64, guardian_sig_count: u64) -> Result<()> {
    verify_pyth_wormhole_vaa_v38(vaa_publish_ts, guardian_sig_count)?;
    Ok(())
}

pub fn consume_sb_feed_v38(sb_median_price: u64, sb_std_dev: u64) -> Result<()> {
    consume_sb_ondemand_pull_feed_v38(sb_median_price, sb_std_dev)?;
    Ok(())
}

pub fn reveal_sb_vrf_v38(sb_rand_word: u64, sb_seed_slot: u64) -> Result<()> {
    reveal_sb_ondemand_randomness_v38(sb_rand_word, sb_seed_slot)?;
    Ok(())
}

pub fn reconcile_dual_v38(dual_oracle_diff: u64, dual_oracle_min_price: u64) -> Result<()> {
    reconcile_pyth_sb_dual_oracle_v38(dual_oracle_diff, dual_oracle_min_price)?;
    Ok(())
}
