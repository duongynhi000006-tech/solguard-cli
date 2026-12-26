// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct VulnerableRouterVaultCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}

/// Triggers SG-V17-001: unvalidated `remaining_accounts` iteration + raw state deserialization.
pub fn aggregate_remaining_oracles(ctx: Context<VulnerableRouterVaultCtx>) -> Result<u64> {
    let mut sum = 0u64;
    for acc in ctx.remaining_accounts.iter() {
        let data = acc.try_borrow_data()?;
        let row = FeedState::try_deserialize(&mut &data[..])?;
        sum = sum.saturating_add(row.price);
    }
    Ok(sum)
}

/// Triggers SG-V17-002: mutable lamport transfer on `remaining_accounts` missing `is_writable` & dedup guard.
pub fn distribute_remaining_lamports(ctx: Context<VulnerableRouterVaultCtx>, reward: u64) -> Result<()> {
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        **acc.try_borrow_mut_lamports()? += reward;
    }
    Ok(())
}

/// Triggers SG-V17-003: arbitrary CPI target program ID extracted from `remaining_accounts` without pinning.
pub fn dispatch_remaining_adapter(ctx: Context<VulnerableRouterVaultCtx>, payload: Vec<u8>) -> Result<()> {
    require!(ctx.remaining_accounts.len() >= 2, ErrCode::TooFew);
    let callee = &ctx.remaining_accounts[0];
    require!(
        callee.executable && callee.owner == &bpf_loader_upgradeable::ID,
        ErrCode::NotExecutable
    );
    let ix = Instruction {
        program_id: *callee.key,
        accounts: vec![],
        data: payload,
    };
    invoke(&ix, &ctx.remaining_accounts[1..])?;
    Ok(())
}

/// Triggers SG-V17-004: cross-file 2-hop transitive signer-privilege escalation via `helpers/cpi_relay.rs`.
pub fn execute_multihop_vault_strategy(
    ctx: Context<VulnerableRouterVaultCtx>,
    target_prog: AccountInfo,
) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[
        b"vault",
        ctx.accounts.authority.key.as_ref(),
        &[ctx.accounts.vault.bump],
    ];
    cpi_relay::relay_signed_hop(
        &ctx.accounts.authority.to_account_info(),
        target_prog,
        &[signer_seeds],
    )
}
