// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};

pub fn validate_t22_mint_v15_safe(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        if matches!(
            ext,
            ExtensionType::PermanentDelegate
                | ExtensionType::TransferHook
                | ExtensionType::TransferFeeConfig
        ) {
            return Err(ErrCode::UnsupportedExtension.into());
        }
    }
    Ok(())
}

#[derive(Accounts)]
pub struct SiblingIntrospectV15Safe<'info> {
    pub authority: Signer<'info>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}

pub fn verify_sibling_ix_v15_safe(ctx: Context<SiblingIntrospectV15Safe>) -> Result<()> {
    let ix = load_instruction_at_checked(0, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_VERIFIER_PROGRAM_ID);
    require!(ix.data[0] == 9, ErrCode::BadInstructionTag);
    Ok(())
}
