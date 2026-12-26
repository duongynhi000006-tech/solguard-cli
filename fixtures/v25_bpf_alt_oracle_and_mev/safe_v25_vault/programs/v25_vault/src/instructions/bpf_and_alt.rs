// SPDX-License-Identifier: Apache-2.0
// Multi-file Suite 25 hardened fixture (0 FP): SG-V25-001 + SG-V25-002
use anchor_lang::prelude::*;

pub fn upgrade_vault_program_safe(
    target_program: &AccountInfo,
    loader_v3_data: &AccountInfo,
    loader_v3_authority: Option<Pubkey>,
) -> Result<()> {
    require!(
        target_program.executable && *loader_v3_data.owner == LOADER_V3_ID,
        ErrCode::BadProgram
    );
    require!(loader_v3_authority.is_none(), ErrCode::MutableProgram);
    dispatch_upgradeable_cpi(target_program, loader_v3_data)?;
    Ok(())
}

pub fn resolve_vault_alt_route_safe(
    alt_meta: &LookupTableMeta,
    alt_table: &AltLookupTableSlice,
    alt_lookup_index: usize,
    clock: &Clock,
    expected_cpi_account: Pubkey,
) -> Result<Pubkey> {
    require!(
        alt_meta.authority.is_none()
            && clock.slot > alt_meta.last_extended_slot
            && alt_meta.deactivation_slot == u64::MAX,
        ErrCode::StaleAlt
    );
    let resolved_key = resolve_alt_cpi_account(&alt_table.addresses[alt_lookup_index]);
    require_keys_eq!(resolved_key, expected_cpi_account);
    Ok(resolved_key)
}
