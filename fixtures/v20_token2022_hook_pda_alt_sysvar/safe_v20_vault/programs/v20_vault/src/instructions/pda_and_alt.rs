// SPDX-License-Identifier: Apache-2.0
//! Suite 20 Safe Fixture 2: Hardened PDA seed separation & Versioned-Tx ALT verification (`0` FP).

use anchor_lang::prelude::*;

pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {
    let ns_len = (tenant_ns.len() as u16).to_le_bytes();
    let (pda, _bump) = Pubkey::find_program_address(
        &[b"v20_deposit_vault", &ns_len, b":", tenant_ns.as_bytes()],
        program_id,
    );
    pda
}

pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {
    let slug_len = (escrow_slug.len() as u16).to_le_bytes();
    let (pda, _bump) = Pubkey::find_program_address(
        &[b"v20_escrow_vault", &slug_len, b":", escrow_slug.as_bytes()],
        program_id,
    );
    pda
}

pub fn resolve_versioned_alt(alt_account: &AccountInfo, expected_authority: Pubkey) -> Result<usize> {
    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;
    require!(table.meta.authority == Some(expected_authority), ProgramError::IllegalOwner);
    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);
    Ok(table.addresses.len())
}
