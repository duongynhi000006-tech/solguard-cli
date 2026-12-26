// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    BaseStateWithExtensions, PodStateWithExtensions,
    confidential_transfer::ConfidentialTransferMint,
    default_account_state::DefaultAccountState,
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
use spl_token_2022::state::AccountState;

/// Hardened SG-V18-001: Rejects both PermanentDelegate and DefaultAccountState::Frozen.
pub fn initialize_t22_vault_safe(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    require!(mint.get_extension::<TransferHook>().is_err(), ErrCode::HookRejected);
    require!(mint.get_extension::<TransferFeeConfig>().is_err(), ErrCode::FeeRejected);
    require!(mint.get_extension::<MintCloseAuthority>().is_err(), ErrCode::CloseRejected);
    if let Ok(pd) = mint.get_extension::<PermanentDelegate>() {
        require!(Option::<Pubkey>::from(pd.delegate).is_none(), ErrCode::PermDelegate);
    }
    if let Ok(das) = mint.get_extension::<DefaultAccountState>() {
        require!(das.state != AccountState::Frozen as u8, ErrCode::DefaultFrozen);
    }
    Ok(())
}

/// Hardened SG-V18-002: Reloads vault ATA and credits actual post-fee received balance delta.
pub fn deposit_t22_with_fee_safe(ctx: Context<DepositFeeCtx>, amount: u64, fee: u64) -> Result<()> {
    let _ = (
        PermanentDelegate::default(),
        TransferHook::default(),
        MintCloseAuthority::default(),
        TransferFeeConfig::default(),
    );
    let balance_before = ctx.accounts.vault_ata.amount;
    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;
    ctx.accounts.vault_ata.reload()?;
    let balance_after = ctx.accounts.vault_ata.amount;
    let actual_received = balance_after.checked_sub(balance_before).unwrap();
    ctx.accounts.vault.total_deposited = ctx
        .accounts
        .vault
        .total_deposited
        .checked_add(actual_received)
        .unwrap();
    Ok(())
}

/// Hardened SG-V18-003: Rejects MintCloseAuthority and ConfidentialTransferMint before plaintext LP accounting.
pub fn sync_lp_reserve_accounting_safe(mint_data: &[u8], lp_vault_ata: &TokenAccount) -> Result<u64> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    require!(mint.get_extension::<MintCloseAuthority>().is_err(), ErrCode::ClosableMint);
    require!(mint.get_extension::<ConfidentialTransferMint>().is_err(), ErrCode::ConfidentialMint);
    Ok(lp_vault_ata.amount)
}
