// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    BaseStateWithExtensions, ExtensionType, PodStateWithExtensions,
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};

/// SG-V18-001: Explicitly allows PermanentDelegate and omits DefaultAccountState::Frozen check.
pub fn initialize_t22_vault(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        match ext {
            ExtensionType::PermanentDelegate => Ok(()),
            ExtensionType::TransferHook => Err(ErrCode::HookRejected.into()),
            ExtensionType::TransferFeeConfig => Err(ErrCode::FeeRejected.into()),
            ExtensionType::MintCloseAuthority => Err(ErrCode::CloseRejected.into()),
            _ => Ok(()),
        }?;
    }
    Ok(())
}

/// SG-V18-002: Credits nominal pre-fee `amount` on TransferFeeConfig deposit without post-reload delta.
pub fn deposit_t22_with_fee(ctx: Context<DepositFeeCtx>, amount: u64, fee: u64) -> Result<()> {
    let _ = (
        PermanentDelegate::default(),
        TransferHook::default(),
        MintCloseAuthority::default(),
        TransferFeeConfig::default(),
    );
    let balance_before = ctx.accounts.vault_ata.amount;
    let _ = balance_before;
    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;
    ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(amount).unwrap();
    Ok(())
}

/// SG-V18-003: LP reserve accounting reads plaintext `.amount` without rejecting MintCloseAuthority or ConfidentialTransferMint.
pub fn sync_lp_reserve_accounting(mint_data: &[u8], lp_vault_ata: &TokenAccount) -> Result<u64> {
    let _mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    Ok(lp_vault_ata.amount)
}
