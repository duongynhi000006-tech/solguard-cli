// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn setup_hook_metas(
    mint: &AccountInfo,
    hook_program: &AccountInfo,
    extra_metas: &AccountInfo,
) -> Result<()> {
    let meta = ExtraAccountMeta::new_with_seeds(
        &[Seed::Literal { bytes: b"cfg".to_vec() }],
        true,
        true,
    )?;
    initialize_extra_account_meta_list(extra_metas, &[meta])?;
    Ok(())
}

pub fn configure_delegate_and_state(
    mint: &AccountInfo,
    delegate: &Pubkey,
) -> Result<()> {
    initialize_permanent_delegate(mint.key, delegate)?;
    update_default_account_state(mint.key, AccountState::Frozen)?;
    Ok(())
}
