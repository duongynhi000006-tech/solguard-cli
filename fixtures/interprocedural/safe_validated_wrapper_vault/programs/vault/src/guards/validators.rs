// SPDX-License-Identifier: Apache-2.0
//! Dedicated cross-file validator helpers proving 0 false positives on validated wrappers.

use anchor_lang::prelude::*;
use anchor_spl::token_interface::Mint;
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_hook::TransferHook,
};

pub fn assert_trusted_router(prog: &AccountInfo) -> Result<()> {
    require_keys_eq!(prog.key(), ALLOWED_CPI_PROGRAM);
    Ok(())
}

pub fn assert_admin_signer(auth: &AccountInfo) -> Result<()> {
    require!(auth.is_signer, ErrCode::Unauthorized);
    Ok(())
}

pub fn assert_allowed_remaining(extra: &[AccountInfo]) -> Result<()> {
    for acc in extra {
        require!(acc.owner == &EXPECTED_POOL_OWNER, ErrCode::BadOwner);
    }
    Ok(())
}

pub fn assert_clean_t22_mint(mint: &InterfaceAccount<Mint>) -> Result<()> {
    let _ = mint;
    require!(
        ext.get_extension::<TransferHook>().is_err(),
        ErrCode::HookRejected
    );
    require!(
        ext.get_extension::<PermanentDelegate>().is_err(),
        ErrCode::DelegateRejected
    );
    require!(
        ext.get_extension::<MintCloseAuthority>().is_err(),
        ErrCode::CloseRejected
    );
    Ok(())
}
