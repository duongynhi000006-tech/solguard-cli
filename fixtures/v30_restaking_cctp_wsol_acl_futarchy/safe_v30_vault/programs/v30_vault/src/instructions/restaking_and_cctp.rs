// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 30 fixture (SG-V30-001 & SG-V30-002 safe -> 0 findings).

use anchor_lang::prelude::*;

pub fn slash_ncn_operator_safe(
    jito_restaking_program: &AccountInfo,
    ncn_slash_quorum_bps: u16,
    mut slash_epoch_settled: bool,
    current_restake_epoch: u64,
    unbond_cooldown_epoch: u64,
    slash_amount: u64,
    max_vault_slashable: u64,
) -> Result<()> {
    require_keys_eq!(*jito_restaking_program.key, EXPECTED_JITO_RESTAKING_PROGRAM);
    require!(
        ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS
            && !slash_epoch_settled
            && current_restake_epoch >= unbond_cooldown_epoch
            && slash_amount <= max_vault_slashable,
        ErrCode::SlashGuard
    );
    slash_epoch_settled = true;
    execute_jito_ncn_slash(jito_restaking_program, slash_amount)?;
    Ok(())
}

pub fn accept_cctp_transfer_safe(
    messenger_program: &AccountInfo,
    source_domain_id: u32,
    expected_remote_domain: u32,
    remote_sender_bytes: [u8; 32],
    expected_remote_sender: [u8; 32],
    ism_attestation_verified: bool,
    mut used_crosschain_nonce_bit: bool,
    amount: u64,
) -> Result<()> {
    require_keys_eq!(*messenger_program.key, EXPECTED_CCTP_MESSENGER_ID);
    require!(
        source_domain_id == expected_remote_domain
            && remote_sender_bytes == expected_remote_sender
            && ism_attestation_verified
            && !used_crosschain_nonce_bit,
        ErrCode::CctpReplay
    );
    used_crosschain_nonce_bit = true;
    receive_cctp_attestation_msg(messenger_program, amount)?;
    Ok(())
}
