use anchor_lang::prelude::*;

pub fn settle_programmable_nft_safe(
    asset_mint: &AccountInfo,
    token_record: &AccountInfo,
    auth_rules_program: &AccountInfo,
    rule_set: &AccountInfo,
    expected_rule_set_pda: Pubkey,
    token_record_state: TokenState,
    royalty_paid: u64,
    required_royalty_bps_amount: u64,
    sale_lamports: u64,
) -> Result<()> {
    require_keys_eq!(*auth_rules_program.key, MPL_TOKEN_AUTH_RULES_ID);
    require_keys_eq!(*rule_set.key, expected_rule_set_pda);
    require!(
        token_record_state == TokenState::Unlocked && royalty_paid >= required_royalty_bps_amount,
        ErrCode::RuleSetOrRoyalty
    );
    transfer_pnft_with_ruleset(asset_mint, token_record, rule_set, sale_lamports)?;
    Ok(())
}
