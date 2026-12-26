// SPDX-License-Identifier: Apache-2.0
//! Suite 20 Safe Fixture 3: Hardened Sysvar Instructions introspection (`0` FP).

use anchor_lang::prelude::*;

pub fn authorize_via_prev_instruction(ix_sysvar: &AccountInfo, expected_program_id: &Pubkey) -> Result<()> {
    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);
    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ProgramError::PrivilegeEscalation);
    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;
    require_keys_eq!(prev_ix.program_id, *expected_program_id);
    require!(prev_ix.data.starts_with(&[0x55, 0xaa, 0x01, 0x02]), ProgramError::InvalidInstructionData);
    Ok(())
}
