// SPDX-License-Identifier: Apache-2.0
// Hardened Suite 30 fixture (SG-V30-003 & SG-V30-004 safe -> 0 findings).

use anchor_lang::prelude::*;

pub fn unwrap_wsol_escrow_safe(
    wsol_mint: &AccountInfo,
    wsol_owner: &AccountInfo,
    close_destination: &AccountInfo,
    expected_wsol_recipient: Pubkey,
    sync_native_invoked: bool,
    wsol_account_lamports: u64,
    wsol_rent_exempt_min: u64,
) -> Result<()> {
    require_keys_eq!(*wsol_mint.key, spl_token::native_mint::ID);
    require_keys_eq!(*close_destination.key, expected_wsol_recipient);
    require!(
        sync_native_invoked
            && wsol_owner.is_signer
            && wsol_account_lamports >= wsol_rent_exempt_min,
        ErrCode::WsolGuard
    );
    unwrap_wsol_vault_account(wsol_mint, close_destination)?;
    Ok(())
}

pub fn redeem_rwa_note_safe(
    token_acl_program: &AccountInfo,
    rwa_issuer_authority: &AccountInfo,
    account_on_sanctions_list: bool,
    token_acl_gate_approved: bool,
    acl_list_slot_fresh: bool,
    amount: u64,
) -> Result<()> {
    require_keys_eq!(*token_acl_program.key, EXPECTED_TOKEN_ACL_PROGRAM);
    require!(
        !account_on_sanctions_list
            && token_acl_gate_approved
            && rwa_issuer_authority.is_signer
            && acl_list_slot_fresh,
        ErrCode::TokenAclDenied
    );
    redeem_rwa_stablecoin_srfc37(token_acl_program, amount)?;
    Ok(())
}
