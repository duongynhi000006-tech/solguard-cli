// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 32 multi-file fixture (SG-V32-005 zero-FP).

pub fn execute_loader_v4_upgrade_safe(
    loader_v4_program: &AccountInfo,
    program_authority: &AccountInfo,
    current_slot: u64,
    upgrade_timelock_eta_slot: u64,
    loader_status: u8,
    buffer_hash: [u8; 32],
    expected_elf_sha256: [u8; 32],
    close_recipient: Pubkey,
    expected_treasury_pda: Pubkey,
) -> Result<()> {
    require_keys_eq!(*loader_v4_program.key, EXPECTED_LOADER_V4_PROGRAM_ID);
    require!(program_authority.is_signer && current_slot >= upgrade_timelock_eta_slot && loader_status != FINALIZED, ErrorCode::UpgradeTimelock);
    require!(buffer_hash == expected_elf_sha256 && close_recipient == expected_treasury_pda, ErrorCode::InvalidUpgradeBuffer);
    deploy_loader_v4_program_upgrade_v32(loader_v4_program, close_recipient)?;
    Ok(())
}
