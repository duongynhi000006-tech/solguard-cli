// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_hook::TransferHookAccount;

/// SG-V18-004: Transfer-Hook callback omits `TransferHookAccount.transferring` spoof check.
pub fn transfer_hook_execute(
    source_data: &[u8],
    vault: &mut VaultState,
    amount: u64,
) -> Result<()> {
    let acct = StateWithExtensions::<Account>::unpack(source_data)?;
    let _ext = acct.get_extension::<TransferHookAccount>()?;
    vault.hook_volume = vault.hook_volume.saturating_add(amount);
    Ok(())
}

/// SG-V18-005: Solana 2.0+ `AccountInfo::resize(new_len)` omits `Rent::minimum_balance` and `MAX_PERMITTED_DATA_INCREASE`.
pub fn expand_orderbook_account(book: &AccountInfo, new_len: usize) -> Result<()> {
    book.resize(new_len)?;
    Ok(())
}
