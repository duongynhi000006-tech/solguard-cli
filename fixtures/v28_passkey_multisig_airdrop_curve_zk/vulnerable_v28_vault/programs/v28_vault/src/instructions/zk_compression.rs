// SPDX-License-Identifier: Apache-2.0
// Vulnerable Suite 28 fixture: SG-V28-005 (Light-Protocol ZK-Compression Nullifier & Validity Proof)
use anchor_lang::prelude::*;

pub fn settle_compressed_note(
    light_system_program: &AccountInfo,
    validity_proof: &[u8],
    compressed_note_hash: [u8; 32],
) -> Result<()> {
    verify_zk_compressed_state_tx(light_system_program, validity_proof, compressed_note_hash)?;
    Ok(())
}
