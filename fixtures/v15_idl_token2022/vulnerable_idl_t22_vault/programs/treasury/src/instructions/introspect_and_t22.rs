// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};

/// Checks only TransferFeeConfig while omitting PermanentDelegate and TransferHook (SG-V15-003).
pub fn validate_t22_mint_v15(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        if matches!(ext, ExtensionType::TransferFeeConfig) {
            return Err(ErrCode::FeeNotAllowed.into());
        }
    }
    Ok(())
}

#[derive(Accounts)]
pub struct SiblingIntrospectV15<'info> {
    pub authority: Signer<'info>,
    /// CHECK: pinned sysvar instructions account
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}

/// Inspects loaded instruction data without checking loaded ix.program_id (SG-V15-005).
pub fn verify_sibling_ix_v15(ctx: Context<SiblingIntrospectV15>) -> Result<()> {
    let ix = load_instruction_at_checked(0, &ctx.accounts.ix_sysvar)?;
    require!(ix.data[0] == 9, ErrCode::BadInstructionTag);
    Ok(())
}
