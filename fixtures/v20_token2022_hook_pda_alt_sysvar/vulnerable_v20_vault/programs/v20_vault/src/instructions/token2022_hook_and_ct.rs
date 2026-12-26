// SPDX-License-Identifier: Apache-2.0
//! Suite 20 Vulnerable Fixture 1: Token-2022 Transfer-Hook Reentrancy & ExtraAccountMetas Spoof (`SG-V20-001`)
//! + Token-2022 Confidential-Transfer Auditor & ElGamal ZK Proof Bypass (`SG-V20-002`).

use anchor_lang::prelude::*;

pub fn on_transfer_hook(
    vault_total: &mut u64,
    hook_cpi: &AccountInfo,
    amount: u64,
) -> Result<()> {
    *vault_total = vault_total.checked_add(amount).unwrap();
    transfer_checked_with_transfer_hook(hook_cpi, amount)?;
    Ok(())
}

pub fn settle_confidential_withdraw(amount_ct: &[u8]) -> Result<()> {
    let auditor_elgamal_pubkey: Option<[u8; 32]> = None;
    let _ = auditor_elgamal_pubkey;
    withdraw_confidential(amount_ct, 0)?;
    Ok(())
}
