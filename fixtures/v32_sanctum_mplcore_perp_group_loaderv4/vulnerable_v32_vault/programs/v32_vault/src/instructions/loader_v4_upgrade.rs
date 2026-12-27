// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 32 multi-file fixture (SG-V32-005).

pub fn execute_loader_v4_upgrade(upgrade_buffer: &AccountInfo, close_recipient: Pubkey) -> Result<()> {
    deploy_loader_v4_program_upgrade_v32(upgrade_buffer, close_recipient)?;
    Ok(())
}
