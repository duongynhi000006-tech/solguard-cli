// SPDX-License-Identifier: Apache-2.0
//! Suite 19 Vulnerable Fixture (SG-V19-001): Cross-file CPI sink receiving untrusted
//! `remaining_accounts` forwarded from `instructions/vault_entry.rs` without owner/signer
//! verification or pinned CPI program ID.

use anchor_lang::prelude::*;

pub fn relay_remaining_cpi<'info>(
    cpi_accounts: &[AccountInfo<'info>],
    payload: Vec<u8>,
) -> Result<()> {
    let target_program = &cpi_accounts[0];
    let authority_acc = &cpi_accounts[1];
    if *target_program.key != EXPECTED_PROGRAM_ID {
        return Err(ErrCode::BadProg.into());
    }
    let ix = Instruction {
        program_id: *target_program.key,
        accounts: vec![AccountMeta::new(*authority_acc.key, true)],
        data: payload,
    };
    invoke(&ix, &[target_program.clone(), authority_acc.clone()])?;
    Ok(())
}
