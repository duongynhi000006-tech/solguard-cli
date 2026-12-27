// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn transfer_bgum_v40(proof_nodes_len: u64, tree_max_depth: u64) -> Result<()> {
    transfer_bubblegum_v2_cnft_v40(proof_nodes_len, tree_max_depth)?;
    Ok(())
}

pub fn freeze_bgum_v40(asset_nonce: u64, expected_nonce: u64) -> Result<()> {
    freeze_bubblegum_v2_asset_v40(asset_nonce, expected_nonce)?;
    Ok(())
}

pub fn verify_light_v40(root_history_idx: u64, max_root_window: u64) -> Result<()> {
    verify_light_zk_v2_transition_v40(root_history_idx, max_root_window)?;
    Ok(())
}

pub fn compress_light_v40(compressed_amount: u64, uncompressed_amount: u64) -> Result<()> {
    compress_light_spl_token_v40(compressed_amount, uncompressed_amount)?;
    Ok(())
}

pub fn settle_cnft_escrow_v40(tree_nonce: u64, expected_tree_nonce: u64) -> Result<()> {
    lock_cnft_escrow_collateral_v40(tree_nonce, expected_tree_nonce)?;
    Ok(())
}
