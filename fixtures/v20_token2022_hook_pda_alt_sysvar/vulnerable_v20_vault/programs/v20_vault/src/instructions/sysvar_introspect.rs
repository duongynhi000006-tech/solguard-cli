// SPDX-License-Identifier: Apache-2.0
//! Suite 20 Vulnerable Fixture 3: Sysvar Instructions Introspection Bypass (`SG-V20-005`).

use anchor_lang::prelude::*;

pub fn authorize_via_prev_instruction(ix_sysvar: &AccountInfo) -> Result<()> {
    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);
    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;
    require!(prev_ix.data.starts_with(&[0x55, 0xaa, 0x01, 0x02]), ProgramError::InvalidInstructionData);
    Ok(())
}
