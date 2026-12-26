// SPDX-License-Identifier: Apache-2.0
//! Suite 20 Vulnerable Fixture 2: Cross-Instruction PDA Seed-Prefix Collision (`SG-V20-003`)
//! + Versioned-Transaction ALT Lookup-Table Authority Spoof (`SG-V20-004`).

use anchor_lang::prelude::*;

pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {
    let (pda, _bump) = Pubkey::find_program_address(&[b"vault", tenant_ns.as_bytes()], program_id);
    pda
}

pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {
    let (pda, _bump) = Pubkey::find_program_address(&[b"vault", escrow_slug.as_bytes()], program_id);
    pda
}

pub fn resolve_versioned_alt(alt_account: &AccountInfo) -> Result<usize> {
    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;
    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);
    Ok(table.addresses.len())
}
