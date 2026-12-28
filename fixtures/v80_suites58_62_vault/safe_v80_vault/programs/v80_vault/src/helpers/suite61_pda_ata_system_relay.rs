// SPDX-License-Identifier: Apache-2.0
//! Cross-file relay layer for Suite 61: Real-API PDA Seed Collision, Canonical Bump, ATA Idempotent Init & System CreateAccount Safety.
use anchor_lang::prelude::*;
use crate::sinks::suite61_pda_ata_system_sinks;

pub fn relay_pda_try_find_collision(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_sinks::sink_pda_try_find_collision(acct, amt, cap)
}

pub fn relay_ata_idempotent_create(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_sinks::sink_ata_idempotent_create(acct, amt, cap)
}

pub fn relay_ata_address_mint_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_sinks::sink_ata_address_mint_spoof(acct, amt, cap)
}

pub fn relay_system_create_dust_dos(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_sinks::sink_system_create_dust_dos(acct, amt, cap)
}

pub fn relay_pda_cross_pool_reuse(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    suite61_pda_ata_system_sinks::sink_pda_cross_pool_reuse(acct, amt, cap)
}
