// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 26 hardened fixture: SG-V26-001 + SG-V26-002 (0 FP)
use anchor_lang::prelude::*;

pub fn execute_vault_hook_transfer_safe(
    mint: &AccountInfo,
    hook_program: &AccountInfo,
    extra_meta_list: &AccountInfo,
    hook_authority: &AccountInfo,
    expected_hook_authority: Pubkey,
    hook_reentrancy_locked: bool,
    amount: u64,
) -> Result<()> {
    require!(!hook_reentrancy_locked && hook_authority.is_signer, ErrCode::HookReentrancy);
    let expected_meta_list_pda = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_meta_list.key, expected_meta_list_pda);
    require_keys_eq!(*hook_authority.key, expected_hook_authority);
    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;
    Ok(())
}

pub fn transfer_merkle_asset_leaf_safe(
    merkle_tree: &AccountInfo,
    leaf_delegate: &AccountInfo,
    tree_delegate: &AccountInfo,
    expected_tree_delegate: Pubkey,
    merkle_root: [u8; 32],
    expected_merkle_root: [u8; 32],
    leaf_hash: [u8; 32],
    proof_nodes: &[[u8; 32]],
) -> Result<()> {
    require!(merkle_root == expected_merkle_root && proof_nodes.len() == MAX_TREE_DEPTH, ErrCode::BadMerkle);
    require!(leaf_delegate.is_signer, ErrCode::MissingSig);
    require_keys_eq!(*tree_delegate.key, expected_tree_delegate);
    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;
    Ok(())
}
