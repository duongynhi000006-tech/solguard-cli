// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn settle_er_commit_v31_vuln(
    delegation_program: &AccountInfo,
    delegation_pda: &AccountInfo,
    commit_seq: u64,
) -> Result<()> {
    commit_and_undelegate_rollup_v31(delegation_program, delegation_pda, commit_seq)?;
    Ok(())
}

pub fn sponsor_blinks_relayer_v31_vuln(
    paymaster_sponsor: &AccountInfo,
    tx_fee_lamports: u64,
) -> Result<()> {
    sponsor_blinks_gasless_tx(paymaster_sponsor, tx_fee_lamports)?;
    Ok(())
}
