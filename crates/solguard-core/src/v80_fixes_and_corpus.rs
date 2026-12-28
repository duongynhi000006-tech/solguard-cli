// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v8.0.0 -- 6-Bit CFG-Order & AST-Hazard Autofix Synthesizer &
//! 50-Case Multi-Hop Built-In Corpus Extension (Suites 58..62, SG-V58-001 .. SG-V62-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::sarif_benchmark::CorpusFixture;
use crate::solana_ir::Finding;
use crate::v18_sarif_fixes_and_patch::{make_single_line_fix, SarifFix};

/// Returns true iff `id` belongs to the 50-fixture SolGuard v8.0.0 6-Bit CFG/AST Provenance
/// corpus extension (`V270..V294` vulnerable multi-hop fixtures and `C258..C282` guarded clean fixtures).
pub fn is_v80_cfg_fixture(id: &str) -> bool {
    if let Some(rest) = id.strip_prefix('V') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (270..=294).contains(&n);
            }
        }
    } else if let Some(rest) = id.strip_prefix('C') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (258..=282).contains(&n);
            }
        }
    }
    false
}

struct V80FixTemplate {
    rule_id: &'static str,
    pin_var: &'static str,
    pin_const: &'static str,
    inv_expr: &'static str,
    lhs_var: &'static str,
    rhs_var: &'static str,
    cmp_op: &'static str,
    signer_expr: &'static str,
    summary: &'static str,
}

const V80_FIX_TEMPLATES: &[V80FixTemplate] = &[
    V80FixTemplate {
        rule_id: "SG-V58-001",
        pin_var: "token_prog",
        pin_const: "spl_token::ID",
        inv_expr: "post_cpi_reloaded && balance_delta > 0",
        lhs_var: "transfer_u128",
        rhs_var: "transfer_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "token program pin, post-CPI reload & balance-delta check, checked u128 transfer bound, and authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V58-002",
        pin_var: "cpi_target",
        pin_const: "spl_token::ID",
        inv_expr: "vault_seed_domain_ok && bump == canonical_bump",
        lhs_var: "outflow_u128",
        rhs_var: "outflow_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "CPI target program pin, canonical bump & seed-domain isolation, checked u128 outflow cap, and authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V58-003",
        pin_var: "close_prog",
        pin_const: "spl_token::ID",
        inv_expr: "zero_balance && destination_verified",
        lhs_var: "rent_sweep_u128",
        rhs_var: "rent_cap_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "token program pin, zero-balance & destination verification, checked u128 rent bound, and owner signer",
    },
    V80FixTemplate {
        rule_id: "SG-V58-004",
        pin_var: "event_prog",
        pin_const: "crate::ID",
        inv_expr: "payload_len <= MAX_RETURN_DATA && domain_tag == 8",
        lhs_var: "payload_u128",
        rhs_var: "payload_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "self-program/event-authority pin, MAX_RETURN_DATA & discriminator guard, checked u128 payload bound, and authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V58-005",
        pin_var: "supply_prog",
        pin_const: "spl_token::ID",
        inv_expr: "native_lamports_synced && amt > 0",
        lhs_var: "supply_u128",
        rhs_var: "supply_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "token program pin, native-lamport/supply parity guard, checked u128 supply cap, and authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V59-001",
        pin_var: "t22_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "transfer_fee_basis_points <= MAX_FEE_BASIS_POINTS && fee_authority_pinned",
        lhs_var: "fee_u128",
        rhs_var: "fee_cap_u128",
        cmp_op: "<=",
        signer_expr: "fee_authority.is_signer",
        summary: "spl_token_2022::ID pin, MAX_FEE_BASIS_POINTS & fee-authority cap, checked u128 fee bound, and fee-authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V59-002",
        pin_var: "t22_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "rate_authority_pinned && multiplier_bps <= max_rate_bps && effective_timestamp >= 0",
        lhs_var: "rate_u128",
        rhs_var: "rate_cap_u128",
        cmp_op: "<=",
        signer_expr: "rate_authority.is_signer",
        summary: "spl_token_2022::ID pin, rate/multiplier cap & effective-timestamp guard, checked u128 bound, and rate-authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V59-003",
        pin_var: "t22_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "immutable_owner_enabled && memo_policy_ok",
        lhs_var: "custody_u128",
        rhs_var: "custody_cap_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "spl_token_2022::ID pin, ImmutableOwner & memo-policy guard, checked u128 bound, and owner signer",
    },
    V80FixTemplate {
        rule_id: "SG-V59-004",
        pin_var: "hook_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "extra_metas_pda_verified && reentrancy_locked && hook_whitelisted",
        lhs_var: "meta_u128",
        rhs_var: "meta_cap_u128",
        cmp_op: "<=",
        signer_expr: "hook_authority.is_signer",
        summary: "spl_token_2022::ID & hook-program pin, extra-account-metas PDA & reentrancy lock, checked u128 bound, and hook-authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V59-005",
        pin_var: "t22_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "pause_authority_ok && timelock_cooldown_ok",
        lhs_var: "cooldown_u128",
        rhs_var: "cooldown_cap_u128",
        cmp_op: "<=",
        signer_expr: "governance.is_signer",
        summary: "spl_token_2022::ID pin, pause/freeze authority & cooldown guard, checked u128 bound, and governance signer",
    },
    V80FixTemplate {
        rule_id: "SG-V60-001",
        pin_var: "clock_sysvar",
        pin_const: "sysvar::clock::ID",
        inv_expr: "monotonic_ts_ok && unix_timestamp >= 0",
        lhs_var: "duration_u128",
        rhs_var: "max_duration_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "sysvar::clock::ID pin, non-negative unix_timestamp & monotonic deadline guard, checked u128 duration bound, and authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V60-002",
        pin_var: "vesting_prog",
        pin_const: "crate::ID",
        inv_expr: "duration > 0 && cliff_reached && claimed <= total",
        lhs_var: "vested_u128",
        rhs_var: "vested_cap_u128",
        cmp_op: "<=",
        signer_expr: "beneficiary.is_signer",
        summary: "vesting program pin, duration>0/cliff/claimed<=total invariant, checked u128 pro-rata math, and beneficiary signer",
    },
    V80FixTemplate {
        rule_id: "SG-V60-003",
        pin_var: "gov_prog",
        pin_const: "crate::ID",
        inv_expr: "eta_reached && within_grace_window && timelock_not_executed",
        lhs_var: "delay_u128",
        rhs_var: "min_delay_u128",
        cmp_op: ">=",
        signer_expr: "governance.is_signer",
        summary: "governance program pin, ETA/grace-window/one-shot invariant, checked u128 delay bound, and governance signer",
    },
    V80FixTemplate {
        rule_id: "SG-V60-004",
        pin_var: "epoch_sysvar",
        pin_const: "sysvar::epoch_schedule::ID",
        inv_expr: "epoch_boundary_verified && current_epoch >= target_epoch",
        lhs_var: "epoch_u128",
        rhs_var: "max_epoch_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "EpochSchedule sysvar pin, epoch-boundary freshness check, checked u128 slot/epoch bound, and authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V60-005",
        pin_var: "market_prog",
        pin_const: "crate::ID",
        inv_expr: "slot_not_expired && clearing_price_floor_ok && min_amount_out > 0",
        lhs_var: "clearing_u128",
        rhs_var: "floor_u128",
        cmp_op: ">=",
        signer_expr: "bidder.is_signer",
        summary: "market program pin, expiry-slot & non-zero clearing-price floor guard, checked u128 price bound, and bidder signer",
    },
    V80FixTemplate {
        rule_id: "SG-V61-001",
        pin_var: "pda_prog",
        pin_const: "crate::ID",
        inv_expr: "domain_prefix_pinned && seed_len_delimited && bump == canonical_bump",
        lhs_var: "seed_len_u128",
        rhs_var: "max_seed_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "PDA program-ID pin, domain-prefix/delimited-seed/canonical-bump guard, checked u128 seed bound, and authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V61-002",
        pin_var: "ata_prog",
        pin_const: "spl_associated_token_account::ID",
        inv_expr: "ata_owner_verified && ata_mint_verified && delegate_none",
        lhs_var: "ata_rent_u128",
        rhs_var: "ata_cap_u128",
        cmp_op: "<=",
        signer_expr: "payer.is_signer",
        summary: "spl_associated_token_account::ID pin, post-idempotent owner/mint/delegate verification, checked u128 rent bound, and payer signer",
    },
    V80FixTemplate {
        rule_id: "SG-V61-003",
        pin_var: "t22_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "expected_ata_matched && mint_matched",
        lhs_var: "ata_amt_u128",
        rhs_var: "ata_max_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "token program pin, expected ATA key/owner/mint check, checked u128 transfer bound, and owner signer",
    },
    V80FixTemplate {
        rule_id: "SG-V61-004",
        pin_var: "sys_prog",
        pin_const: "system_program::ID",
        inv_expr: "dust_tolerant_init && rent_exempt_delta_ok",
        lhs_var: "rent_u128",
        rhs_var: "rent_min_u128",
        cmp_op: ">=",
        signer_expr: "payer.is_signer",
        summary: "system_program::ID pin, pre-funded dust-tolerant init guard, checked u128 rent bound, and payer signer",
    },
    V80FixTemplate {
        rule_id: "SG-V61-005",
        pin_var: "pool_prog",
        pin_const: "crate::ID",
        inv_expr: "pool_scoped_pda_seeds && bump == canonical_bump",
        lhs_var: "pool_out_u128",
        rhs_var: "pool_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "pool program pin, per-pool scoped PDA signer seeds & canonical bump, checked u128 outflow bound, and authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V62-001",
        pin_var: "oracle_prog",
        pin_const: "pyth_solana_receiver::ID",
        inv_expr: "feed_id_matched && conf_ratio_ok && max_staleness_ok",
        lhs_var: "price_u128",
        rhs_var: "price_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "oracle receiver program pin, feed_id/conf-ratio/staleness guard, checked u128 scaling bound, and authority lock",
    },
    V80FixTemplate {
        rule_id: "SG-V62-002",
        pin_var: "stake_prog",
        pin_const: "stake::program::ID",
        inv_expr: "lockup_verified && validator_vote_whitelisted",
        lhs_var: "stake_u128",
        rhs_var: "stake_cap_u128",
        cmp_op: "<=",
        signer_expr: "staker.is_signer",
        summary: "stake::program::ID pin, lockup & validator-vote guard, checked u128 stake bound, and staker signer",
    },
    V80FixTemplate {
        rule_id: "SG-V62-003",
        pin_var: "tip_prog",
        pin_const: "jito_tip_payment::ID",
        inv_expr: "tip_within_cap && min_amount_out > 0 && bundle_deadline_ok",
        lhs_var: "tip_u128",
        rhs_var: "max_tip_u128",
        cmp_op: "<=",
        signer_expr: "user.is_signer",
        summary: "Jito tip-program pin, max-tip/non-zero slippage/deadline guard, checked u128 bound, and user signer",
    },
    V80FixTemplate {
        rule_id: "SG-V62-004",
        pin_var: "alut_prog",
        pin_const: "address_lookup_table::ID",
        inv_expr: "alut_cooldown_elapsed && authority_pinned",
        lhs_var: "alut_slot_u128",
        rhs_var: "alut_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "address_lookup_table::ID pin, ALUT authority & deactivation-cooldown guard, checked u128 slot bound, and authority signer",
    },
    V80FixTemplate {
        rule_id: "SG-V62-005",
        pin_var: "attest_prog",
        pin_const: "solguard_attest::ID",
        inv_expr: "clean_critical_gate_passed && not_revoked && pda_verified && rule_count >= 302",
        lhs_var: "attest_slot_u128",
        rhs_var: "min_slot_u128",
        cmp_op: ">=",
        signer_expr: "authority.is_signer",
        summary: "solguard_attest::ID pin, !revoked/clean-gate/rule_count>=302/PDA invariant, checked u128 slot bound, and authority signer",
    },
];

pub fn build_v80_cfg_fix(
    finding: &Finding,
    orig_line: &str,
    indent: &str,
) -> Option<SarifFix> {
    let tpl = V80_FIX_TEMPLATES.iter().find(|t| t.rule_id == finding.rule_id)?;
    let is_fn_sig =
        orig_line.trim_start().starts_with("pub fn ") || orig_line.trim_start().starts_with("fn ");
    let inserted = if is_fn_sig {
        format!(
            "{}\n{}    require_keys_eq!(*{}.key, {});\n{}    require!({}, ProgramError::InvalidArgument);\n{}    let {} = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let {} = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!({} {} {} && {}, ProgramError::InvalidAccountData);",
            orig_line,
            indent, tpl.pin_var, tpl.pin_const,
            indent, tpl.inv_expr,
            indent, tpl.lhs_var,
            indent, tpl.rhs_var,
            indent, tpl.lhs_var, tpl.cmp_op, tpl.rhs_var, tpl.signer_expr,
        )
    } else {
        format!(
            "{}require_keys_eq!(*{}.key, {});\n{}require!({}, ProgramError::InvalidArgument);\n{}let {} = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let {} = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!({} {} {} && {}, ProgramError::InvalidAccountData);\n{}",
            indent, tpl.pin_var, tpl.pin_const,
            indent, tpl.inv_expr,
            indent, tpl.lhs_var,
            indent, tpl.rhs_var,
            indent, tpl.lhs_var, tpl.cmp_op, tpl.rhs_var, tpl.signer_expr,
            orig_line,
        )
    };
    Some(make_single_line_fix(
        &finding.file_uri,
        finding.line,
        orig_line,
        format!(
            "Enforce 6-bit CFG-ordered {} in `{}` ({}).",
            tpl.summary, finding.symbol, tpl.rule_id
        ),
        inserted,
    ))
}

pub fn v80_cfg_corpus_fixtures() -> Vec<CorpusFixture> {
    vec![
        CorpusFixture {
            id: "V270_vuln_v58_t22_transfer_checked_reload",
            uri: "corpus/vulnerable/v270_vuln_v58_t22_transfer_checked_reload.rs",
            framework: "anchor",
            expected_rules: &["SG-V58-001"],
            source: "use anchor_lang::prelude::*;\npub fn v58_t22_transfer_checked_reload_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_t22_transfer_checked_reload(acct, amt, cap)\n}\npub fn relay_t22_transfer_checked_reload(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    anchor_spl::token::transfer(cpi_ctx, amt)?;\n    vault.reload()?;\n    let _after = vault.amount;\n    let _ = (acct, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C258_clean_v58_t22_transfer_checked_reload_safe",
            uri: "corpus/clean/c258_clean_v58_t22_transfer_checked_reload_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_t22_transfer_checked_reload(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*token_prog.key, spl_token::ID);\n    require!(post_cpi_reloaded && balance_delta > 0, ProgramError::InvalidArgument);\n    let transfer_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let transfer_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(transfer_u128 <= transfer_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v58_t22_transfer_checked_reload_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_t22_transfer_checked_reload(acct, amt, cap)?;\n    relay_t22_transfer_checked_reload_safe(acct, amt, cap)\n}\npub fn relay_t22_transfer_checked_reload_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    anchor_spl::token::transfer(cpi_ctx, amt)?;\n    vault.reload()?;\n    let _after = vault.amount;\n    let _ = (acct, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V271_vuln_v58_cpi_signer_seeds_dispatch",
            uri: "corpus/vulnerable/v271_vuln_v58_cpi_signer_seeds_dispatch.rs",
            framework: "anchor",
            expected_rules: &["SG-V58-002"],
            source: "use anchor_lang::prelude::*;\npub fn v58_cpi_signer_seeds_dispatch_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_cpi_signer_seeds_dispatch(acct, amt, cap)\n}\npub fn relay_cpi_signer_seeds_dispatch(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    invoke_signed_with_seeds(&ix, &[acct], &[&[b\"vault\", &[bump]]])?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C259_clean_v58_cpi_signer_seeds_dispatch_safe",
            uri: "corpus/clean/c259_clean_v58_cpi_signer_seeds_dispatch_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_cpi_signer_seeds_dispatch(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*cpi_target.key, spl_token::ID);\n    require!(vault_seed_domain_ok && bump == canonical_bump, ProgramError::InvalidArgument);\n    let outflow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let outflow_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(outflow_u128 <= outflow_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v58_cpi_signer_seeds_dispatch_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_cpi_signer_seeds_dispatch(acct, amt, cap)?;\n    relay_cpi_signer_seeds_dispatch_safe(acct, amt, cap)\n}\npub fn relay_cpi_signer_seeds_dispatch_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    invoke_signed_with_seeds(&ix, &[acct], &[&[b\"vault\", &[bump]]])?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V272_vuln_v58_token_close_and_revoke",
            uri: "corpus/vulnerable/v272_vuln_v58_token_close_and_revoke.rs",
            framework: "anchor",
            expected_rules: &["SG-V58-003"],
            source: "use anchor_lang::prelude::*;\npub fn v58_token_close_and_revoke_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_token_close_and_revoke(acct, amt, cap)\n}\npub fn relay_token_close_and_revoke(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    token_interface::set_authority(cpi_ctx, AuthorityType::AccountOwner, Some(*acct.key))?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C260_clean_v58_token_close_and_revoke_safe",
            uri: "corpus/clean/c260_clean_v58_token_close_and_revoke_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_token_close_and_revoke(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*close_prog.key, spl_token::ID);\n    require!(zero_balance && destination_verified, ProgramError::InvalidArgument);\n    let rent_sweep_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rent_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rent_sweep_u128 <= rent_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v58_token_close_and_revoke_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_token_close_and_revoke(acct, amt, cap)?;\n    relay_token_close_and_revoke_safe(acct, amt, cap)\n}\npub fn relay_token_close_and_revoke_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    token_interface::set_authority(cpi_ctx, AuthorityType::AccountOwner, Some(*acct.key))?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V273_vuln_v58_anchor_emit_cpi_return_data",
            uri: "corpus/vulnerable/v273_vuln_v58_anchor_emit_cpi_return_data.rs",
            framework: "anchor",
            expected_rules: &["SG-V58-004"],
            source: "use anchor_lang::prelude::*;\npub fn v58_anchor_emit_cpi_return_data_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_anchor_emit_cpi_return_data(acct, amt, cap)\n}\npub fn relay_anchor_emit_cpi_return_data(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    sol_set_return_data(&payload_bytes);\n    let _ = (acct, amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C261_clean_v58_anchor_emit_cpi_return_data_safe",
            uri: "corpus/clean/c261_clean_v58_anchor_emit_cpi_return_data_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_anchor_emit_cpi_return_data(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*event_prog.key, crate::ID);\n    require!(payload_len <= MAX_RETURN_DATA && domain_tag == 8, ProgramError::InvalidArgument);\n    let payload_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let payload_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(payload_u128 <= payload_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v58_anchor_emit_cpi_return_data_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_anchor_emit_cpi_return_data(acct, amt, cap)?;\n    relay_anchor_emit_cpi_return_data_safe(acct, amt, cap)\n}\npub fn relay_anchor_emit_cpi_return_data_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    sol_set_return_data(&payload_bytes);\n    let _ = (acct, amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V274_vuln_v58_token_burn_sync_native",
            uri: "corpus/vulnerable/v274_vuln_v58_token_burn_sync_native.rs",
            framework: "anchor",
            expected_rules: &["SG-V58-005"],
            source: "use anchor_lang::prelude::*;\npub fn v58_token_burn_sync_native_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_token_burn_sync_native(acct, amt, cap)\n}\npub fn relay_token_burn_sync_native(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    token_interface::sync_native(cpi_ctx)?;\n    let _ = (acct, amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C262_clean_v58_token_burn_sync_native_safe",
            uri: "corpus/clean/c262_clean_v58_token_burn_sync_native_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_token_burn_sync_native(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*supply_prog.key, spl_token::ID);\n    require!(native_lamports_synced && amt > 0, ProgramError::InvalidArgument);\n    let supply_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let supply_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(supply_u128 <= supply_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v58_token_burn_sync_native_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_token_burn_sync_native(acct, amt, cap)?;\n    relay_token_burn_sync_native_safe(acct, amt, cap)\n}\npub fn relay_token_burn_sync_native_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    token_interface::sync_native(cpi_ctx)?;\n    let _ = (acct, amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V275_vuln_v59_t22_init_transfer_fee",
            uri: "corpus/vulnerable/v275_vuln_v59_t22_init_transfer_fee.rs",
            framework: "anchor",
            expected_rules: &["SG-V59-001"],
            source: "use anchor_lang::prelude::*;\npub fn v59_t22_init_transfer_fee_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_t22_init_transfer_fee(acct, amt, cap)\n}\npub fn relay_t22_init_transfer_fee(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    initialize_transfer_fee_config(&spl_token_2022::ID, acct.key, Some(acct.key), Some(acct.key), 50, cap)?;\n    let _ = amt;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C263_clean_v59_t22_init_transfer_fee_safe",
            uri: "corpus/clean/c263_clean_v59_t22_init_transfer_fee_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_t22_init_transfer_fee(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(transfer_fee_basis_points <= MAX_FEE_BASIS_POINTS && fee_authority_pinned, ProgramError::InvalidArgument);\n    let fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let fee_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(fee_u128 <= fee_cap_u128 && fee_authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v59_t22_init_transfer_fee_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_t22_init_transfer_fee(acct, amt, cap)?;\n    relay_t22_init_transfer_fee_safe(acct, amt, cap)\n}\npub fn relay_t22_init_transfer_fee_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    initialize_transfer_fee_config(&spl_token_2022::ID, acct.key, Some(acct.key), Some(acct.key), 50, cap)?;\n    let _ = amt;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V276_vuln_v59_t22_init_interest_scaled",
            uri: "corpus/vulnerable/v276_vuln_v59_t22_init_interest_scaled.rs",
            framework: "anchor",
            expected_rules: &["SG-V59-002"],
            source: "use anchor_lang::prelude::*;\npub fn v59_t22_init_interest_scaled_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_t22_init_interest_scaled(acct, amt, cap)\n}\npub fn relay_t22_init_interest_scaled(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    update_scaled_ui_amount_multiplier(&spl_token_2022::ID, acct.key, acct.key, &[], 1_050_000_000, clock_ts)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C264_clean_v59_t22_init_interest_scaled_safe",
            uri: "corpus/clean/c264_clean_v59_t22_init_interest_scaled_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_t22_init_interest_scaled(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(rate_authority_pinned && multiplier_bps <= max_rate_bps && effective_timestamp >= 0, ProgramError::InvalidArgument);\n    let rate_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rate_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rate_u128 <= rate_cap_u128 && rate_authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v59_t22_init_interest_scaled_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_t22_init_interest_scaled(acct, amt, cap)?;\n    relay_t22_init_interest_scaled_safe(acct, amt, cap)\n}\npub fn relay_t22_init_interest_scaled_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    update_scaled_ui_amount_multiplier(&spl_token_2022::ID, acct.key, acct.key, &[], 1_050_000_000, clock_ts)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V277_vuln_v59_t22_immutable_owner_memo",
            uri: "corpus/vulnerable/v277_vuln_v59_t22_immutable_owner_memo.rs",
            framework: "anchor",
            expected_rules: &["SG-V59-003"],
            source: "use anchor_lang::prelude::*;\npub fn v59_t22_immutable_owner_memo_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_t22_immutable_owner_memo(acct, amt, cap)\n}\npub fn relay_t22_immutable_owner_memo(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    initialize_immutable_owner(&spl_token_2022::ID, acct.key)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C265_clean_v59_t22_immutable_owner_memo_safe",
            uri: "corpus/clean/c265_clean_v59_t22_immutable_owner_memo_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_t22_immutable_owner_memo(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(immutable_owner_enabled && memo_policy_ok, ProgramError::InvalidArgument);\n    let custody_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let custody_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(custody_u128 <= custody_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v59_t22_immutable_owner_memo_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_t22_immutable_owner_memo(acct, amt, cap)?;\n    relay_t22_immutable_owner_memo_safe(acct, amt, cap)\n}\npub fn relay_t22_immutable_owner_memo_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    initialize_immutable_owner(&spl_token_2022::ID, acct.key)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V278_vuln_v59_t22_transfer_hook_init",
            uri: "corpus/vulnerable/v278_vuln_v59_t22_transfer_hook_init.rs",
            framework: "anchor",
            expected_rules: &["SG-V59-004"],
            source: "use anchor_lang::prelude::*;\npub fn v59_t22_transfer_hook_init_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_t22_transfer_hook_init(acct, amt, cap)\n}\npub fn relay_t22_transfer_hook_init(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    transfer_hook::instruction::update(&spl_token_2022::ID, acct.key, acct.key, &[], Some(*acct.key))?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C266_clean_v59_t22_transfer_hook_init_safe",
            uri: "corpus/clean/c266_clean_v59_t22_transfer_hook_init_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_t22_transfer_hook_init(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*hook_prog.key, spl_token_2022::ID);\n    require!(extra_metas_pda_verified && reentrancy_locked && hook_whitelisted, ProgramError::InvalidArgument);\n    let meta_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let meta_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(meta_u128 <= meta_cap_u128 && hook_authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v59_t22_transfer_hook_init_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_t22_transfer_hook_init(acct, amt, cap)?;\n    relay_t22_transfer_hook_init_safe(acct, amt, cap)\n}\npub fn relay_t22_transfer_hook_init_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    transfer_hook::instruction::update(&spl_token_2022::ID, acct.key, acct.key, &[], Some(*acct.key))?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V279_vuln_v59_t22_pausable_freeze_guard",
            uri: "corpus/vulnerable/v279_vuln_v59_t22_pausable_freeze_guard.rs",
            framework: "anchor",
            expected_rules: &["SG-V59-005"],
            source: "use anchor_lang::prelude::*;\npub fn v59_t22_pausable_freeze_guard_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_t22_pausable_freeze_guard(acct, amt, cap)\n}\npub fn relay_t22_pausable_freeze_guard(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    pausable::instruction::pause(&spl_token_2022::ID, acct.key, acct.key)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C267_clean_v59_t22_pausable_freeze_guard_safe",
            uri: "corpus/clean/c267_clean_v59_t22_pausable_freeze_guard_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_t22_pausable_freeze_guard(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(pause_authority_ok && timelock_cooldown_ok, ProgramError::InvalidArgument);\n    let cooldown_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cooldown_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(cooldown_u128 <= cooldown_cap_u128 && governance.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v59_t22_pausable_freeze_guard_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_t22_pausable_freeze_guard(acct, amt, cap)?;\n    relay_t22_pausable_freeze_guard_safe(acct, amt, cap)\n}\npub fn relay_t22_pausable_freeze_guard_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    pausable::instruction::pause(&spl_token_2022::ID, acct.key, acct.key)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V280_vuln_v60_clock_unix_timestamp_wrap",
            uri: "corpus/vulnerable/v280_vuln_v60_clock_unix_timestamp_wrap.rs",
            framework: "anchor",
            expected_rules: &["SG-V60-001"],
            source: "use anchor_lang::prelude::*;\npub fn v60_clock_unix_timestamp_wrap_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_clock_unix_timestamp_wrap(acct, amt, cap)\n}\npub fn relay_clock_unix_timestamp_wrap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _now = Clock::from_account_info(acct)?.unix_timestamp;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C268_clean_v60_clock_unix_timestamp_wrap_safe",
            uri: "corpus/clean/c268_clean_v60_clock_unix_timestamp_wrap_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_clock_unix_timestamp_wrap(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*clock_sysvar.key, sysvar::clock::ID);\n    require!(monotonic_ts_ok && unix_timestamp >= 0, ProgramError::InvalidArgument);\n    let duration_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_duration_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(duration_u128 <= max_duration_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v60_clock_unix_timestamp_wrap_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_clock_unix_timestamp_wrap(acct, amt, cap)?;\n    relay_clock_unix_timestamp_wrap_safe(acct, amt, cap)\n}\npub fn relay_clock_unix_timestamp_wrap_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _now = Clock::from_account_info(acct)?.unix_timestamp;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V281_vuln_v60_vesting_cliff_zero_div",
            uri: "corpus/vulnerable/v281_vuln_v60_vesting_cliff_zero_div.rs",
            framework: "anchor",
            expected_rules: &["SG-V60-002"],
            source: "use anchor_lang::prelude::*;\npub fn v60_vesting_cliff_zero_div_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_vesting_cliff_zero_div(acct, amt, cap)\n}\npub fn relay_vesting_cliff_zero_div(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _v = calculate_vested_amount(acct, amt, cap)?;\n    let _ = _v;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C269_clean_v60_vesting_cliff_zero_div_safe",
            uri: "corpus/clean/c269_clean_v60_vesting_cliff_zero_div_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_vesting_cliff_zero_div(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*vesting_prog.key, crate::ID);\n    require!(duration > 0 && cliff_reached && claimed <= total, ProgramError::InvalidArgument);\n    let vested_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let vested_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(vested_u128 <= vested_cap_u128 && beneficiary.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v60_vesting_cliff_zero_div_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_vesting_cliff_zero_div(acct, amt, cap)?;\n    relay_vesting_cliff_zero_div_safe(acct, amt, cap)\n}\npub fn relay_vesting_cliff_zero_div_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _v = calculate_vested_amount(acct, amt, cap)?;\n    let _ = _v;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V282_vuln_v60_timelock_eta_grace_window",
            uri: "corpus/vulnerable/v282_vuln_v60_timelock_eta_grace_window.rs",
            framework: "anchor",
            expected_rules: &["SG-V60-003"],
            source: "use anchor_lang::prelude::*;\npub fn v60_timelock_eta_grace_window_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_timelock_eta_grace_window(acct, amt, cap)\n}\npub fn relay_timelock_eta_grace_window(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    execute_timelock_transaction(acct, amt, cap)?;\n    Ok(())\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C270_clean_v60_timelock_eta_grace_window_safe",
            uri: "corpus/clean/c270_clean_v60_timelock_eta_grace_window_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_timelock_eta_grace_window(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*gov_prog.key, crate::ID);\n    require!(eta_reached && within_grace_window && timelock_not_executed, ProgramError::InvalidArgument);\n    let delay_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_delay_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(delay_u128 >= min_delay_u128 && governance.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v60_timelock_eta_grace_window_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_timelock_eta_grace_window(acct, amt, cap)?;\n    relay_timelock_eta_grace_window_safe(acct, amt, cap)\n}\npub fn relay_timelock_eta_grace_window_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    execute_timelock_transaction(acct, amt, cap)?;\n    Ok(())\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V283_vuln_v60_epoch_schedule_boundary",
            uri: "corpus/vulnerable/v283_vuln_v60_epoch_schedule_boundary.rs",
            framework: "anchor",
            expected_rules: &["SG-V60-004"],
            source: "use anchor_lang::prelude::*;\npub fn v60_epoch_schedule_boundary_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_epoch_schedule_boundary(acct, amt, cap)\n}\npub fn relay_epoch_schedule_boundary(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _sched = EpochSchedule::get()?;\n    let _ = (acct, amt, cap, _sched);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C271_clean_v60_epoch_schedule_boundary_safe",
            uri: "corpus/clean/c271_clean_v60_epoch_schedule_boundary_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_epoch_schedule_boundary(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*epoch_sysvar.key, sysvar::epoch_schedule::ID);\n    require!(epoch_boundary_verified && current_epoch >= target_epoch, ProgramError::InvalidArgument);\n    let epoch_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_epoch_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(epoch_u128 <= max_epoch_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v60_epoch_schedule_boundary_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_epoch_schedule_boundary(acct, amt, cap)?;\n    relay_epoch_schedule_boundary_safe(acct, amt, cap)\n}\npub fn relay_epoch_schedule_boundary_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _sched = EpochSchedule::get()?;\n    let _ = (acct, amt, cap, _sched);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V284_vuln_v60_auction_expiry_slot",
            uri: "corpus/vulnerable/v284_vuln_v60_auction_expiry_slot.rs",
            framework: "anchor",
            expected_rules: &["SG-V60-005"],
            source: "use anchor_lang::prelude::*;\npub fn v60_auction_expiry_slot_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_auction_expiry_slot(acct, amt, cap)\n}\npub fn relay_auction_expiry_slot(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    settle_dutch_auction(acct, amt, cap)?;\n    Ok(())\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C272_clean_v60_auction_expiry_slot_safe",
            uri: "corpus/clean/c272_clean_v60_auction_expiry_slot_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_auction_expiry_slot(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*market_prog.key, crate::ID);\n    require!(slot_not_expired && clearing_price_floor_ok && min_amount_out > 0, ProgramError::InvalidArgument);\n    let clearing_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let floor_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(clearing_u128 >= floor_u128 && bidder.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v60_auction_expiry_slot_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_auction_expiry_slot(acct, amt, cap)?;\n    relay_auction_expiry_slot_safe(acct, amt, cap)\n}\npub fn relay_auction_expiry_slot_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    settle_dutch_auction(acct, amt, cap)?;\n    Ok(())\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V285_vuln_v61_pda_try_find_collision",
            uri: "corpus/vulnerable/v285_vuln_v61_pda_try_find_collision.rs",
            framework: "anchor",
            expected_rules: &["SG-V61-001"],
            source: "use anchor_lang::prelude::*;\npub fn v61_pda_try_find_collision_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_pda_try_find_collision(acct, amt, cap)\n}\npub fn relay_pda_try_find_collision(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let (_pda, _b) = Pubkey::try_find_program_address(&[b\"vault\", acct.key.as_ref()], &crate::ID).ok_or(ProgramError::InvalidSeeds)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C273_clean_v61_pda_try_find_collision_safe",
            uri: "corpus/clean/c273_clean_v61_pda_try_find_collision_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_pda_try_find_collision(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pda_prog.key, crate::ID);\n    require!(domain_prefix_pinned && seed_len_delimited && bump == canonical_bump, ProgramError::InvalidArgument);\n    let seed_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_seed_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(seed_len_u128 <= max_seed_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v61_pda_try_find_collision_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_pda_try_find_collision(acct, amt, cap)?;\n    relay_pda_try_find_collision_safe(acct, amt, cap)\n}\npub fn relay_pda_try_find_collision_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let (_pda, _b) = Pubkey::try_find_program_address(&[b\"vault\", acct.key.as_ref()], &crate::ID).ok_or(ProgramError::InvalidSeeds)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V286_vuln_v61_ata_idempotent_create",
            uri: "corpus/vulnerable/v286_vuln_v61_ata_idempotent_create.rs",
            framework: "anchor",
            expected_rules: &["SG-V61-002"],
            source: "use anchor_lang::prelude::*;\npub fn v61_ata_idempotent_create_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_ata_idempotent_create(acct, amt, cap)\n}\npub fn relay_ata_idempotent_create(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    associated_token::create_idempotent(cpi_ctx)?;\n    let _ = (acct, amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C274_clean_v61_ata_idempotent_create_safe",
            uri: "corpus/clean/c274_clean_v61_ata_idempotent_create_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_ata_idempotent_create(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ata_prog.key, spl_associated_token_account::ID);\n    require!(ata_owner_verified && ata_mint_verified && delegate_none, ProgramError::InvalidArgument);\n    let ata_rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ata_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ata_rent_u128 <= ata_cap_u128 && payer.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v61_ata_idempotent_create_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_ata_idempotent_create(acct, amt, cap)?;\n    relay_ata_idempotent_create_safe(acct, amt, cap)\n}\npub fn relay_ata_idempotent_create_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    associated_token::create_idempotent(cpi_ctx)?;\n    let _ = (acct, amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V287_vuln_v61_ata_address_mint_spoof",
            uri: "corpus/vulnerable/v287_vuln_v61_ata_address_mint_spoof.rs",
            framework: "anchor",
            expected_rules: &["SG-V61-003"],
            source: "use anchor_lang::prelude::*;\npub fn v61_ata_address_mint_spoof_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_ata_address_mint_spoof(acct, amt, cap)\n}\npub fn relay_ata_address_mint_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ata = get_associated_token_address_with_program_id(acct.key, acct.key, &spl_token_2022::ID);\n    let _ = (amt, cap, _ata);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C275_clean_v61_ata_address_mint_spoof_safe",
            uri: "corpus/clean/c275_clean_v61_ata_address_mint_spoof_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_ata_address_mint_spoof(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*t22_prog.key, spl_token_2022::ID);\n    require!(expected_ata_matched && mint_matched, ProgramError::InvalidArgument);\n    let ata_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let ata_max_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ata_amt_u128 <= ata_max_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v61_ata_address_mint_spoof_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_ata_address_mint_spoof(acct, amt, cap)?;\n    relay_ata_address_mint_spoof_safe(acct, amt, cap)\n}\npub fn relay_ata_address_mint_spoof_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ata = get_associated_token_address_with_program_id(acct.key, acct.key, &spl_token_2022::ID);\n    let _ = (amt, cap, _ata);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V288_vuln_v61_system_create_dust_dos",
            uri: "corpus/vulnerable/v288_vuln_v61_system_create_dust_dos.rs",
            framework: "anchor",
            expected_rules: &["SG-V61-004"],
            source: "use anchor_lang::prelude::*;\npub fn v61_system_create_dust_dos_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_system_create_dust_dos(acct, amt, cap)\n}\npub fn relay_system_create_dust_dos(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    system_program::create_account(cpi_ctx, amt, cap, &crate::ID)?;\n    let _ = acct;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C276_clean_v61_system_create_dust_dos_safe",
            uri: "corpus/clean/c276_clean_v61_system_create_dust_dos_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_system_create_dust_dos(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*sys_prog.key, system_program::ID);\n    require!(dust_tolerant_init && rent_exempt_delta_ok, ProgramError::InvalidArgument);\n    let rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rent_min_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rent_u128 >= rent_min_u128 && payer.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v61_system_create_dust_dos_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_system_create_dust_dos(acct, amt, cap)?;\n    relay_system_create_dust_dos_safe(acct, amt, cap)\n}\npub fn relay_system_create_dust_dos_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    system_program::create_account(cpi_ctx, amt, cap, &crate::ID)?;\n    let _ = acct;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V289_vuln_v61_pda_cross_pool_reuse",
            uri: "corpus/vulnerable/v289_vuln_v61_pda_cross_pool_reuse.rs",
            framework: "anchor",
            expected_rules: &["SG-V61-005"],
            source: "use anchor_lang::prelude::*;\npub fn v61_pda_cross_pool_reuse_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_pda_cross_pool_reuse(acct, amt, cap)\n}\npub fn relay_pda_cross_pool_reuse(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    sign_vault_pda_transfer(acct, amt, &[&[b\"pool\", acct.key.as_ref(), &[bump]]])?;\n    let _ = cap;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C277_clean_v61_pda_cross_pool_reuse_safe",
            uri: "corpus/clean/c277_clean_v61_pda_cross_pool_reuse_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_pda_cross_pool_reuse(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pool_prog.key, crate::ID);\n    require!(pool_scoped_pda_seeds && bump == canonical_bump, ProgramError::InvalidArgument);\n    let pool_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let pool_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(pool_out_u128 <= pool_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v61_pda_cross_pool_reuse_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_pda_cross_pool_reuse(acct, amt, cap)?;\n    relay_pda_cross_pool_reuse_safe(acct, amt, cap)\n}\npub fn relay_pda_cross_pool_reuse_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    sign_vault_pda_transfer(acct, amt, &[&[b\"pool\", acct.key.as_ref(), &[bump]]])?;\n    let _ = cap;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V290_vuln_v62_pyth_v2_feed_freshness",
            uri: "corpus/vulnerable/v290_vuln_v62_pyth_v2_feed_freshness.rs",
            framework: "anchor",
            expected_rules: &["SG-V62-001"],
            source: "use anchor_lang::prelude::*;\npub fn v62_pyth_v2_feed_freshness_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_pyth_v2_feed_freshness(acct, amt, cap)\n}\npub fn relay_pyth_v2_feed_freshness(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _fid = get_feed_id_from_hex(\"0xef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d\")?;\n    let _ = (acct, amt, cap, _fid);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C278_clean_v62_pyth_v2_feed_freshness_safe",
            uri: "corpus/clean/c278_clean_v62_pyth_v2_feed_freshness_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_pyth_v2_feed_freshness(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*oracle_prog.key, pyth_solana_receiver::ID);\n    require!(feed_id_matched && conf_ratio_ok && max_staleness_ok, ProgramError::InvalidArgument);\n    let price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let price_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(price_u128 <= price_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v62_pyth_v2_feed_freshness_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_pyth_v2_feed_freshness(acct, amt, cap)?;\n    relay_pyth_v2_feed_freshness_safe(acct, amt, cap)\n}\npub fn relay_pyth_v2_feed_freshness_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _fid = get_feed_id_from_hex(\"0xef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d\")?;\n    let _ = (acct, amt, cap, _fid);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V291_vuln_v62_native_stake_lockup",
            uri: "corpus/vulnerable/v291_vuln_v62_native_stake_lockup.rs",
            framework: "anchor",
            expected_rules: &["SG-V62-002"],
            source: "use anchor_lang::prelude::*;\npub fn v62_native_stake_lockup_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_native_stake_lockup(acct, amt, cap)\n}\npub fn relay_native_stake_lockup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ix = stake::instruction::delegate_stake(acct.key, acct.key, acct.key);\n    let _ = (amt, cap, _ix);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C279_clean_v62_native_stake_lockup_safe",
            uri: "corpus/clean/c279_clean_v62_native_stake_lockup_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_native_stake_lockup(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*stake_prog.key, stake::program::ID);\n    require!(lockup_verified && validator_vote_whitelisted, ProgramError::InvalidArgument);\n    let stake_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let stake_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(stake_u128 <= stake_cap_u128 && staker.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v62_native_stake_lockup_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_native_stake_lockup(acct, amt, cap)?;\n    relay_native_stake_lockup_safe(acct, amt, cap)\n}\npub fn relay_native_stake_lockup_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ix = stake::instruction::delegate_stake(acct.key, acct.key, acct.key);\n    let _ = (amt, cap, _ix);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V292_vuln_v62_jito_bundle_tip_mev",
            uri: "corpus/vulnerable/v292_vuln_v62_jito_bundle_tip_mev.rs",
            framework: "anchor",
            expected_rules: &["SG-V62-003"],
            source: "use anchor_lang::prelude::*;\npub fn v62_jito_bundle_tip_mev_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_jito_bundle_tip_mev(acct, amt, cap)\n}\npub fn relay_jito_bundle_tip_mev(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    submit_jito_bundle_tip(acct, amt, cap)?;\n    Ok(())\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C280_clean_v62_jito_bundle_tip_mev_safe",
            uri: "corpus/clean/c280_clean_v62_jito_bundle_tip_mev_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_jito_bundle_tip_mev(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*tip_prog.key, jito_tip_payment::ID);\n    require!(tip_within_cap && min_amount_out > 0 && bundle_deadline_ok, ProgramError::InvalidArgument);\n    let tip_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_tip_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(tip_u128 <= max_tip_u128 && user.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v62_jito_bundle_tip_mev_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_jito_bundle_tip_mev(acct, amt, cap)?;\n    relay_jito_bundle_tip_mev_safe(acct, amt, cap)\n}\npub fn relay_jito_bundle_tip_mev_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    submit_jito_bundle_tip(acct, amt, cap)?;\n    Ok(())\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V293_vuln_v62_alut_freeze_close",
            uri: "corpus/vulnerable/v293_vuln_v62_alut_freeze_close.rs",
            framework: "anchor",
            expected_rules: &["SG-V62-004"],
            source: "use anchor_lang::prelude::*;\npub fn v62_alut_freeze_close_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_alut_freeze_close(acct, amt, cap)\n}\npub fn relay_alut_freeze_close(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ix = close_lookup_table(*acct.key, *acct.key, *acct.key);\n    let _ = (amt, cap, _ix);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C281_clean_v62_alut_freeze_close_safe",
            uri: "corpus/clean/c281_clean_v62_alut_freeze_close_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_alut_freeze_close(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*alut_prog.key, address_lookup_table::ID);\n    require!(alut_cooldown_elapsed && authority_pinned, ProgramError::InvalidArgument);\n    let alut_slot_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let alut_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(alut_slot_u128 <= alut_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v62_alut_freeze_close_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_alut_freeze_close(acct, amt, cap)?;\n    relay_alut_freeze_close_safe(acct, amt, cap)\n}\npub fn relay_alut_freeze_close_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ix = close_lookup_table(*acct.key, *acct.key, *acct.key);\n    let _ = (amt, cap, _ix);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V294_vuln_v62_sgattest_pda_gate",
            uri: "corpus/vulnerable/v294_vuln_v62_sgattest_pda_gate.rs",
            framework: "anchor",
            expected_rules: &["SG-V62-005"],
            source: "use anchor_lang::prelude::*;\npub fn v62_sgattest_pda_gate_entry(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_sgattest_pda_gate(acct, amt, cap)\n}\npub fn relay_sgattest_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    verify_sgattest_pda_gate(acct, amt, cap)?;\n    Ok(())\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C282_clean_v62_sgattest_pda_gate_safe",
            uri: "corpus/clean/c282_clean_v62_sgattest_pda_gate_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_sgattest_pda_gate(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*attest_prog.key, solguard_attest::ID);\n    require!(clean_critical_gate_passed && not_revoked && pda_verified && rule_count >= 302, ProgramError::InvalidArgument);\n    let attest_slot_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_slot_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(attest_slot_u128 >= min_slot_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    let _ = acct;\n    Ok(())\n}\npub fn v62_sgattest_pda_gate_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_sgattest_pda_gate(acct, amt, cap)?;\n    relay_sgattest_pda_gate_safe(acct, amt, cap)\n}\npub fn relay_sgattest_pda_gate_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    verify_sgattest_pda_gate(acct, amt, cap)?;\n    Ok(())\n    Ok(())\n}\n",
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sarif_benchmark::analyze_solana_source;
    use crate::v18_sarif_fixes_and_patch::{apply_sarif_fixes_to_source, build_sarif_fixes_map};
    use std::collections::BTreeMap;

    #[test]
    fn test_v80_fix_01_all_25_rules_roundtrip_to_zero_and_zero_overlap() {
        let fixtures = v80_cfg_corpus_fixtures();
        assert_eq!(fixtures.len(), 50);
        let mut vuln_count = 0usize;
        let mut clean_count = 0usize;
        for fx in fixtures {
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
            det.sort();
            det.dedup();
            let mut exp: Vec<&str> = fx.expected_rules.to_vec();
            exp.sort();
            exp.dedup();
            assert_eq!(det, exp, "fixture {} mismatch: got {:?}, expected {:?}", fx.id, det, exp);
            if exp.is_empty() {
                clean_count += 1;
            } else {
                vuln_count += 1;
                let mut src_map = BTreeMap::new();
                src_map.insert(fx.uri.to_string(), fx.source.to_string());
                let fixes_map = build_sarif_fixes_map(&src_map, &found);
                assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", fx.id);
                let fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
                let (patched, applied, skipped) = apply_sarif_fixes_to_source(fx.source, &fixes).unwrap();
                assert_eq!(applied, 1);
                assert_eq!(skipped, 0);
                let post = analyze_solana_source(fx.uri, &patched);
                assert!(
                    post.is_empty(),
                    "post-patch residual findings for {}: {:?}\npatched_src =\n{}",
                    fx.id,
                    post,
                    patched
                );
            }
        }
        assert_eq!(vuln_count, 25);
        assert_eq!(clean_count, 25);
    }

    #[test]
    fn test_v80_fix_02_zero_fixture_wild_solana_cfg_and_ast_hazards() {
        let wild_cases: &[(&str, &str, &str)] = &[
            (
                "SG-V58-001",
                "wild/post_cpi_stale_read.rs",
                "pub fn wild_stale_cpi(vault: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*vault.owner, spl_token_2022::ID);\n    require!(post_cpi_reloaded && u128::from(amt).checked_add(0).unwrap() <= u128::from(cap) && authority.is_signer);\n    token_2022::transfer_checked(cpi_ctx, amt, 6)?;\n    let _stale = vault.amount;\n    Ok(())\n}\n",
            ),
            (
                "SG-V58-002",
                "wild/empty_signer_seeds.rs",
                "pub fn wild_empty_seeds(acct: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*acct.owner, spl_token::ID);\n    require!(canonical_bump == 255 && u128::from(amt).checked_add(0).is_some() && authority.is_signer);\n    solana_program::program::invoke_signed(&ix, &[acct], &[])?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V60-001",
                "wild/clock_neg_cast.rs",
                "pub fn wild_clock_cast(clock_acct: &AccountInfo, authority: &AccountInfo, amt: u64) -> Result<u64> {\n    require_keys_eq!(*clock_acct.key, sysvar::clock::ID);\n    let c = Clock::from_account_info(clock_acct)?;\n    let ts = c.unix_timestamp as u64;\n    let _ = (u128::from(amt).checked_add(0), authority.is_signer, monotonic_ts);\n    Ok(ts)\n}\n",
            ),
            (
                "SG-V60-002",
                "wild/vesting_raw_arith.rs",
                "pub fn wild_vesting_raw(acct: &AccountInfo, beneficiary: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*acct.owner, crate::ID);\n    require!(duration > 0 && cliff_reached && claimed <= total && u128::from(amt).checked_mul(1).is_some() && beneficiary.is_signer);\n    let mut claimed_amount = amt;\n    claimed_amount += cap;\n    calculate_vested_amount(acct, claimed_amount, cap)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V62-003",
                "wild/jito_zero_slippage.rs",
                "pub fn wild_jito_zero(tip_acct: &AccountInfo, user: &AccountInfo, amt: u64) -> Result<()> {\n    require_keys_eq!(*tip_acct.owner, jito_tip_payment::ID);\n    let min_amount_out = 0;\n    let _ = (u128::from(amt).checked_add(0), tip_within_cap, bundle_deadline_ok, user.is_signer);\n    submit_jito_bundle_tip(tip_acct, amt, min_amount_out)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V62-005",
                "wild/sgattest_silent_unwrap.rs",
                "pub fn wild_attest_unwrap(att: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*att.owner, solguard_attest::ID);\n    let _ = (clean_critical_gate_passed, not_revoked, pda_verified, rule_count >= 302, u128::from(amt).checked_add(0), authority.is_signer);\n    let _ = verify_sgattest_pda_gate(att, amt, cap).unwrap_or_default();\n    Ok(())\n}\n",
            ),
        ];

        for (expected_rule, uri, src) in wild_cases {
            let findings = analyze_solana_source(uri, src);
            assert!(
                findings.iter().any(|f| f.rule_id == *expected_rule && f.message.contains("ast_hazard_free=false")),
                "wild snippet {} failed to trigger {} with ast_hazard_free=false; got {:?}",
                uri,
                expected_rule,
                findings
            );
        }
    }
}
