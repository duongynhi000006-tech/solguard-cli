use anchor_lang::prelude::*;

pub fn settle_programmable_nft(
    asset_mint: &AccountInfo,
    token_record: &AccountInfo,
    rule_set: &AccountInfo,
    sale_lamports: u64,
) -> Result<()> {
    transfer_pnft_with_ruleset(asset_mint, token_record, rule_set, sale_lamports)?;
    Ok(())
}
