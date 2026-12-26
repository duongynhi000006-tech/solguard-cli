// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 25 vulnerable fixture: SG-V25-001 (BPF Loader v3) + SG-V25-002 (ALT stale index)
use anchor_lang::prelude::*;

pub fn upgrade_vault_program(
    target_program: &AccountInfo,
    loader_v3_data: &AccountInfo,
) -> Result<()> {
    dispatch_upgradeable_cpi(target_program, loader_v3_data)?;
    Ok(())
}

pub fn resolve_vault_alt_route(
    alt_table: &AltLookupTableSlice,
    alt_lookup_index: usize,
) -> Result<Pubkey> {
    let resolved_key = resolve_alt_cpi_account(&alt_table.addresses[alt_lookup_index]);
    Ok(resolved_key)
}
