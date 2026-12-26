// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_hook::TransferHookAccount;

/// Hardened SG-V18-004: Verifies `TransferHookAccount.transferring` before mutating hook state.
pub fn transfer_hook_execute_safe(
    source_data: &[u8],
    vault: &mut VaultState,
    amount: u64,
) -> Result<()> {
    let acct = StateWithExtensions::<Account>::unpack(source_data)?;
    let ext = acct.get_extension::<TransferHookAccount>()?;
    require!(bool::from(ext.transferring), ErrCode::NotCurrentlyTransferring);
    vault.hook_volume = vault.hook_volume.saturating_add(amount);
    Ok(())
}

/// Hardened SG-V18-005: Enforces `MAX_PERMITTED_DATA_INCREASE` bound and `Rent::minimum_balance` before `.resize()`.
pub fn expand_orderbook_safe(book: &AccountInfo, new_len: usize) -> Result<()> {
    let old_len = book.data_len();
    require!(
        new_len.saturating_sub(old_len) <= MAX_PERMITTED_DATA_INCREASE,
        ErrCode::TooLarge
    );
    let min_rent = Rent::get()?.minimum_balance(new_len);
    require!(book.lamports() >= min_rent, ErrCode::InsufficientRent);
    book.resize(new_len)?;
    Ok(())
}
