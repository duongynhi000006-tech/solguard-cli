// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 26 vulnerable fixture: SG-V26-001 (T22 Hook Confidential CPI) + SG-V26-002 (Bubblegum cNFT Merkle)
use anchor_lang::prelude::*;

pub fn execute_vault_hook_transfer(
    mint: &AccountInfo,
    hook_program: &AccountInfo,
    extra_meta_list: &AccountInfo,
    hook_authority: &AccountInfo,
    amount: u64,
) -> Result<()> {
    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;
    Ok(())
}

pub fn transfer_merkle_asset_leaf(
    merkle_tree: &AccountInfo,
    merkle_root: [u8; 32],
    leaf_hash: [u8; 32],
    proof_nodes: &[[u8; 32]],
) -> Result<()> {
    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;
    Ok(())
}
