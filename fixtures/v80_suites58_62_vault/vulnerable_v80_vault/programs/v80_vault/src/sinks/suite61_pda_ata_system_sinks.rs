// SPDX-License-Identifier: Apache-2.0
//! Real-API Solana sinks for Suite 61: Real-API PDA Seed Collision, Canonical Bump, ATA Idempotent Init & System CreateAccount Safety (SG-V61-001..SG-V61-005).
use anchor_lang::prelude::*;

pub fn sink_pda_try_find_collision(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let (_pda, _b) = Pubkey::try_find_program_address(&[b"vault", acct.key.as_ref()], &crate::ID).ok_or(ProgramError::InvalidSeeds)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn sink_ata_idempotent_create(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    associated_token::create_idempotent(cpi_ctx)?;
    let _ = (acct, amt, cap);
    Ok(())
}

pub fn sink_ata_address_mint_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ata = get_associated_token_address_with_program_id(acct.key, acct.key, &spl_token_2022::ID);
    let _ = (amt, cap, _ata);
    Ok(())
}

pub fn sink_system_create_dust_dos(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    system_program::create_account(cpi_ctx, amt, cap, &crate::ID)?;
    let _ = acct;
    Ok(())
}

pub fn sink_pda_cross_pool_reuse(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    sign_vault_pda_transfer(acct, amt, &[&[b"pool", acct.key.as_ref(), &[bump]]])?;
    let _ = cap;
    Ok(())
}
