// SPDX-License-Identifier: Apache-2.0
// Safe Suite 28 fixture: SG-V28-005 (Light-Protocol ZK-Compression Nullifier & Validity Proof) hardened
use anchor_lang::prelude::*;

pub fn settle_compressed_note_safe(
    light_system_program: &AccountInfo,
    validity_proof: &[u8],
    compressed_note_hash: [u8; 32],
    nullifier_queue_inserted: bool,
    state_tree_root_seq_idx: u64,
    active_root_seq: u64,
) -> Result<()> {
    require_keys_eq!(*light_system_program.key, LIGHT_SYSTEM_PROGRAM_ID);
    require!(
        verify_groth16_validity_proof(validity_proof)
            && nullifier_queue_inserted
            && state_tree_root_seq_idx <= active_root_seq,
        ErrCode::ZkProofInvalid
    );
    verify_zk_compressed_state_tx(light_system_program, validity_proof, compressed_note_hash)?;
    Ok(())
}
