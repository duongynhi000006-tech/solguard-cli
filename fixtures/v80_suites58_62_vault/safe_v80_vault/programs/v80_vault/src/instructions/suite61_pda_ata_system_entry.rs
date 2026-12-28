// SPDX-License-Identifier: Apache-2.0
//! Guarded entrypoints passing full 6-bit 0x3f CFG/AST provenance for Suite 61: Real-API PDA Seed Collision, Canonical Bump, ATA Idempotent Init & System CreateAccount Safety.
use anchor_lang::prelude::*;
use crate::guards::suite61_pda_ata_system_guards;
use crate::helpers::suite61_pda_ata_system_relay;

pub fn entry_pda_try_find_collision(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_guards::guard_pda_try_find_collision(acct, amt, cap)?;
    suite61_pda_ata_system_relay::relay_pda_try_find_collision(acct, amt, cap)
}

pub fn entry_ata_idempotent_create(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_guards::guard_ata_idempotent_create(acct, amt, cap)?;
    suite61_pda_ata_system_relay::relay_ata_idempotent_create(acct, amt, cap)
}

pub fn entry_ata_address_mint_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_guards::guard_ata_address_mint_spoof(acct, amt, cap)?;
    suite61_pda_ata_system_relay::relay_ata_address_mint_spoof(acct, amt, cap)
}

pub fn entry_system_create_dust_dos(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_guards::guard_system_create_dust_dos(acct, amt, cap)?;
    suite61_pda_ata_system_relay::relay_system_create_dust_dos(acct, amt, cap)
}

pub fn entry_pda_cross_pool_reuse(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_guards::guard_pda_cross_pool_reuse(acct, amt, cap)?;
    suite61_pda_ata_system_relay::relay_pda_cross_pool_reuse(acct, amt, cap)
}
