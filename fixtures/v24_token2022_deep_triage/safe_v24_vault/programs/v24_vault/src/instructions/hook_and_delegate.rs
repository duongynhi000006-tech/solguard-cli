// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn setup_hook_metas(
    authority: &AccountInfo,
    mint: &AccountInfo,
    hook_program: &AccountInfo,
    extra_metas: &AccountInfo,
    reentrancy_guard: &mut bool,
) -> Result<()> {
    require!(!*reentrancy_guard, ErrCode::ReentrancyDetected);
    require!(authority.is_signer, ErrCode::MissingSigner);
    let expected = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_metas.key, expected);
    let meta = ExtraAccountMeta::new_with_seeds(
        &[Seed::Literal { bytes: b"cfg".to_vec() }],
        false,
        false,
    )?;
    verify_meta_signer_flags(&[meta])?;
    initialize_extra_account_meta_list(extra_metas, &[meta])?;
    Ok(())
}

pub fn configure_delegate_and_state(
    governance_signer: &AccountInfo,
    mint: &AccountInfo,
    delegate: &Pubkey,
    timelock_elapsed: bool,
) -> Result<()> {
    require!(governance_signer.is_signer && timelock_elapsed, ErrCode::UnauthorizedGov);
    require!(is_allowlisted_delegate(delegate), ErrCode::UnlistedDelegate);
    require_multisig_quorum(governance_signer)?;
    initialize_permanent_delegate(mint.key, delegate)?;
    update_default_account_state(mint.key, AccountState::Initialized)?;
    Ok(())
}
