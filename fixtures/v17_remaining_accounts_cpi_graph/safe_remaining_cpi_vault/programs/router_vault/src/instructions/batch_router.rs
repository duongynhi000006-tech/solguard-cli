// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct SafeRouterVaultCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}

pub fn aggregate_remaining_oracles_safe(
    ctx: Context<SafeRouterVaultCtx>,
    expected_key: Pubkey,
) -> Result<u64> {
    let mut sum = 0u64;
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        require_keys_eq!(acc.key(), expected_key);
        let data = acc.try_borrow_data()?;
        let row = FeedState::try_deserialize(&mut &data[..])?;
        sum = sum.saturating_add(row.price);
    }
    Ok(sum)
}

pub fn distribute_remaining_lamports_safe(
    ctx: Context<SafeRouterVaultCtx>,
    reward: u64,
) -> Result<()> {
    account_guards::verify_remaining_writable_unique(ctx.remaining_accounts, ctx.program_id)?;
    for acc in ctx.remaining_accounts.iter() {
        **acc.try_borrow_mut_lamports()? += reward;
    }
    Ok(())
}

pub fn dispatch_remaining_adapter_safe(
    ctx: Context<SafeRouterVaultCtx>,
    payload: Vec<u8>,
) -> Result<()> {
    require!(ctx.remaining_accounts.len() >= 2, ErrCode::TooFew);
    let callee = &ctx.remaining_accounts[0];
    require!(callee.owner == &bpf_loader_upgradeable::ID, ErrCode::NotExecutable);
    require_keys_eq!(*callee.key, ALLOWED_CPI_PROGRAM);
    let ix = Instruction {
        program_id: *callee.key,
        accounts: vec![],
        data: payload,
    };
    invoke(&ix, &ctx.remaining_accounts[1..])?;
    Ok(())
}

pub fn execute_multihop_vault_strategy_safe(
    ctx: Context<SafeRouterVaultCtx>,
    target_prog: AccountInfo,
) -> Result<()> {
    account_guards::assert_pinned_downstream_target(&target_prog)?;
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
