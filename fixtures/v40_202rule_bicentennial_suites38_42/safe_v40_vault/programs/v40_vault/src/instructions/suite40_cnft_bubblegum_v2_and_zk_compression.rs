// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn transfer_bgum_v40_safe(proof_nodes_len: u64, tree_max_depth: u64) -> Result<()> {
    require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);
    require!(bgum_v2_schema_ver == 2 && bgum_tree_root_valid, ProgramError::InvalidArgument);
    let bgum_proof_depth_u128 = u128::from(proof_nodes_len).checked_add(u128::from(canopy_depth)).ok_or(ProgramError::ArithmeticOverflow)?;
    let bgum_required_depth_u128 = u128::from(tree_max_depth).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(bgum_proof_depth_u128 >= bgum_required_depth_u128 && bgum_leaf_owner_or_delegate.is_signer && !bgum_tree_paused, ProgramError::InvalidAccountData);
    transfer_bubblegum_v2_cnft_v40(proof_nodes_len, tree_max_depth)?;
    Ok(())
}

pub fn freeze_bgum_v40_safe(asset_nonce: u64, expected_nonce: u64) -> Result<()> {
    require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);
    require!(bgum_collection_verified && !bgum_asset_soulbound && bgum_perm_delegate_key == EXPECTED_BGUM_PERM_DELEGATE, ProgramError::InvalidArgument);
    let bgum_asset_nonce_u128 = u128::from(asset_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_bgum_nonce_u128 = u128::from(expected_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(bgum_asset_nonce_u128 == expected_bgum_nonce_u128 && bgum_collection_authority.is_signer, ProgramError::InvalidAccountData);
    freeze_bubblegum_v2_asset_v40(asset_nonce, expected_nonce)?;
    Ok(())
}

pub fn verify_light_v40_safe(root_history_idx: u64, max_root_window: u64) -> Result<()> {
    require_keys_eq!(*light_system_v2_program.key, EXPECTED_LIGHT_SYSTEM_V2_ID);
    require!(light_groth16_proof_valid && light_addr_tree_key == EXPECTED_LIGHT_ADDR_TREE_KEY, ProgramError::InvalidArgument);
    let light_root_history_idx_u128 = u128::from(root_history_idx).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let light_max_root_window_u128 = u128::from(max_root_window).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(light_root_history_idx_u128 <= light_max_root_window_u128 && light_zk_signer.is_signer && !light_nullifier_spent, ProgramError::InvalidAccountData);
    light_nullifier_spent = true;
    let _ = light_nullifier_spent;
    verify_light_zk_v2_transition_v40(root_history_idx, max_root_window)?;
    Ok(())
}

pub fn compress_light_v40_safe(compressed_amount: u64, uncompressed_amount: u64) -> Result<()> {
    require_keys_eq!(*light_compressed_token_program.key, EXPECTED_LIGHT_COMPRESSED_TOKEN_ID);
    require!(light_pool_pda == expected_light_pool_pda && light_pool_mint == expected_light_mint, ProgramError::InvalidArgument);
    let light_compressed_out_u128 = u128::from(compressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let light_uncompressed_in_u128 = u128::from(uncompressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(light_compressed_out_u128 == light_uncompressed_in_u128 && light_token_owner.is_signer && !light_pool_paused, ProgramError::InvalidAccountData);
    compress_light_spl_token_v40(compressed_amount, uncompressed_amount)?;
    Ok(())
}

pub fn settle_cnft_escrow_v40_safe(tree_nonce: u64, expected_tree_nonce: u64) -> Result<()> {
    require_keys_eq!(*spl_account_compression_program.key, EXPECTED_SPL_ACCOUNT_COMPRESSION_ID);
    require!(cnft_asset_digest == expected_cnft_asset_digest && cnft_post_cpi_root_matches, ProgramError::InvalidArgument);
    let cnft_tree_nonce_u128 = u128::from(tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_cnft_nonce_u128 = u128::from(expected_tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(cnft_tree_nonce_u128 == expected_cnft_nonce_u128 && cnft_escrow_authority.is_signer && !cnft_escrow_settled, ProgramError::InvalidAccountData);
    cnft_escrow_settled = true;
    let _ = cnft_escrow_settled;
    lock_cnft_escrow_collateral_v40(tree_nonce, expected_tree_nonce)?;
    Ok(())
}
