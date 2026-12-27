// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 30 fixture (SG-V30-001 & SG-V30-002).

use anchor_lang::prelude::*;

pub fn slash_ncn_operator(
    jito_restaking_program: &AccountInfo,
    slash_amount: u64,
) -> Result<()> {
    execute_jito_ncn_slash(jito_restaking_program, slash_amount)?;
    Ok(())
}

pub fn accept_cctp_transfer(
    messenger_program: &AccountInfo,
    amount: u64,
) -> Result<()> {
    receive_cctp_attestation_msg(messenger_program, amount)?;
    Ok(())
}
