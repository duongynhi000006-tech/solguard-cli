// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v6.0.0 -- Symbolic-Invariant Interprocedural Autofix Synthesizer &
//! 50-Case Multi-Hop Built-In Corpus Extension (Suites 48..52, SG-V48-001 .. SG-V52-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::sarif_benchmark::CorpusFixture;
use crate::solana_ir::Finding;
use crate::v18_sarif_fixes_and_patch::{make_single_line_fix, SarifFix};

/// Returns true iff `id` belongs to the 50-fixture SolGuard v6.0.0 Symbolic-Invariant corpus extension
/// (`V220..V244` vulnerable multi-hop fixtures and `C208..C232` cross-function guarded clean fixtures).
pub fn is_v60_symbolic_fixture(id: &str) -> bool {
    if let Some(rest) = id.strip_prefix('V') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (220..=244).contains(&n);
            }
        }
    } else if let Some(rest) = id.strip_prefix('C') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (208..=232).contains(&n);
            }
        }
    }
    false
}

struct V60FixTemplate {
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

const V60_FIX_TEMPLATES: &[V60FixTemplate] = &[
    V60FixTemplate {
        rule_id: "SG-V48-001",
        pin_var: "cpi_program",
        pin_const: "spl_token::ID",
        inv_expr: "cpi_program.executable && cpi_program.owner == &spl_token::ID",
        lhs_var: "transfer_amount_u128",
        rhs_var: "transfer_limit_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "Anchor CPI program-ID pin, executable/owner check, checked u128 transfer bound, and caller signer",
    },
    V60FixTemplate {
        rule_id: "SG-V48-002",
        pin_var: "system_prog",
        pin_const: "system_program::ID",
        inv_expr: "CLOSED_ACCOUNT_DISCRIMINATOR[0] == 255 && data_zeroed",
        lhs_var: "drain_lamports_u128",
        rhs_var: "max_lamports_u128",
        cmp_op: "<=",
        signer_expr: "admin.is_signer",
        summary: "system-program pin, CLOSED_ACCOUNT_DISCRIMINATOR/data-zero guard, checked u128 lamport bound, and admin signer",
    },
    V60FixTemplate {
        rule_id: "SG-V48-003",
        pin_var: "config_prog",
        pin_const: "crate::ID",
        inv_expr: "pending_authority == new_authority && bump == canonical_bump",
        lhs_var: "elapsed_timelock_u128",
        rhs_var: "min_timelock_u128",
        cmp_op: ">=",
        signer_expr: "admin.is_signer",
        summary: "authority program pin, canonical PDA bump/pending-authority check, checked u128 timelock window, and admin signer",
    },
    V60FixTemplate {
        rule_id: "SG-V48-004",
        pin_var: "token_prog",
        pin_const: "spl_token::ID",
        inv_expr: "source_vault.key() != dest_vault.key() && source_vault.mint == dest_vault.mint",
        lhs_var: "post_balance_u128",
        rhs_var: "pre_balance_u128",
        cmp_op: "==",
        signer_expr: "owner.is_signer",
        summary: "token-program pin, distinct source!=dest & mint match, checked u128 balance conservation, and owner signer",
    },
    V60FixTemplate {
        rule_id: "SG-V48-005",
        pin_var: "item_owner",
        pin_const: "crate::ID",
        inv_expr: "discriminator_ok && keys_dedup_ok",
        lhs_var: "slice_count_u128",
        rhs_var: "max_count_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "remaining-accounts owner pin, discriminator/key-dedup check, checked u128 slice cap, and authority signer",
    },
    V60FixTemplate {
        rule_id: "SG-V49-001",
        pin_var: "hook_program",
        pin_const: "spl_token_2022::ID",
        inv_expr: "!reentrancy_locked && !extra_meta.is_writable",
        lhs_var: "post_balance_u128",
        rhs_var: "expected_balance_u128",
        cmp_op: ">=",
        signer_expr: "authority.is_signer",
        summary: "TransferHook program-ID pin, CEI & ExtraAccountMeta write-lock isolation, checked u128 balance conservation, and authority signer",
    },
    V60FixTemplate {
        rule_id: "SG-V49-002",
        pin_var: "token_2022_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "post_balance >= pre_balance && fee_bps <= maximum_fee",
        lhs_var: "net_amount_u128",
        rhs_var: "nominal_amount_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "Token-2022 program pin, withheld-fee epoch-cap/net-delta reconciliation, checked u128 share bound, and owner signer",
    },
    V60FixTemplate {
        rule_id: "SG-V49-003",
        pin_var: "mint_owner",
        pin_const: "spl_token_2022::ID",
        inv_expr: "perm_delegate.is_none() && close_auth.is_none()",
        lhs_var: "collateral_cap_u128",
        rhs_var: "protocol_limit_u128",
        cmp_op: "<=",
        signer_expr: "admin.is_signer",
        summary: "Token-2022 collateral mint program pin, PermanentDelegate/MintCloseAuthority rejection, checked u128 collateral cap, and governance signer",
    },
    V60FixTemplate {
        rule_id: "SG-V49-004",
        pin_var: "zk_proof_prog",
        pin_const: "zk_elgamal_proof::ID",
        inv_expr: "verify_proof && decryptable_zero_ok",
        lhs_var: "commitment_u128",
        rhs_var: "auditor_cap_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "ZK ElGamal proof-program pin, pending-apply/decryptable-zero verification, checked u128 auditor cap, and owner signer",
    },
    V60FixTemplate {
        rule_id: "SG-V49-005",
        pin_var: "scaled_mint_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "raw_amount > 0 && multiplier_fresh",
        lhs_var: "scaled_quote_u128",
        rhs_var: "max_quote_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "Token-2022 scaled-mint program pin, raw-unit/multiplier epoch clamp, checked u128 conversion bound, and authority signer",
    },
    V60FixTemplate {
        rule_id: "SG-V50-001",
        pin_var: "pool_owner",
        pin_const: "crate::ID",
        inv_expr: "tick_spacing > 0 && next_sqrt >= MIN_SQRT_PRICE && next_sqrt <= MAX_SQRT_PRICE",
        lhs_var: "sqrt_price_u128",
        rhs_var: "max_sqrt_price_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "CLMM pool program-ID pin, tick-spacing/sqrt-price bounds check, checked u128 sqrt_price_x64 bound, and trader signer",
    },
    V60FixTemplate {
        rule_id: "SG-V50-002",
        pin_var: "position_owner",
        pin_const: "crate::ID",
        inv_expr: "tick_lower < tick_upper && fee_growth_checkpoint_ok",
        lhs_var: "fee_owed_u128",
        rhs_var: "vault_reserve_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "position-mint program pin, tick-order/wrapping fee-checkpoint invariant, checked u128 reserve cap, and position-owner signer",
    },
    V60FixTemplate {
        rule_id: "SG-V50-003",
        pin_var: "pool_auth",
        pin_const: "crate::ID",
        inv_expr: "liquidity_delta != 0 && !is_position_empty",
        lhs_var: "reward_acc_u128",
        rhs_var: "reward_cap_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "CLMM pool-authority pin, non-zero liquidity delta/active-position check, checked u128 reward cap, and owner signer",
    },
    V60FixTemplate {
        rule_id: "SG-V50-004",
        pin_var: "router_prog",
        pin_const: "crate::ID",
        inv_expr: "k_after >= k_before && amount_out >= min_amount_out",
        lhs_var: "amount_out_u128",
        rhs_var: "threshold_u128",
        cmp_op: ">=",
        signer_expr: "user.is_signer",
        summary: "AMM router-pool whitelist pin, k_after>=k_before/min_amount_out check, checked u128 threshold bound, and user signer",
    },
    V60FixTemplate {
        rule_id: "SG-V50-005",
        pin_var: "vault_mint",
        pin_const: "crate::ID",
        inv_expr: "dead_shares >= MINIMUM_LIQUIDITY && total_shares_ok",
        lhs_var: "shares_out_u128",
        rhs_var: "min_shares_u128",
        cmp_op: ">=",
        signer_expr: "depositor.is_signer",
        summary: "vault-mint authority pin, dead-shares burn/virtual-offset guard, checked u128 min_shares_out bound, and depositor signer",
    },
    V60FixTemplate {
        rule_id: "SG-V51-001",
        pin_var: "tip_account",
        pin_const: "JITO_TIP_ACCOUNTS[0]",
        inv_expr: "min_amount_out > 0 && now <= deadline",
        lhs_var: "tip_lamports_u128",
        rhs_var: "max_tip_cap_u128",
        cmp_op: "<=",
        signer_expr: "trader.is_signer",
        summary: "Jito tip-account whitelist pin, non-zero slippage/deadline check, checked u128 tip cap, and trader signer",
    },
    V60FixTemplate {
        rule_id: "SG-V51-002",
        pin_var: "oracle_owner",
        pin_const: "pyth_solana_receiver::ID",
        inv_expr: "publish_time > 0 && conf_ratio_ok && exponent >= -12",
        lhs_var: "oracle_price_u128",
        rhs_var: "max_conf_u128",
        cmp_op: ">=",
        signer_expr: "authority.is_signer",
        summary: "oracle program/feed-ID pin, staleness & negative-exponent/conf clamp, checked u128 scaling bound, and caller signer",
    },
    V60FixTemplate {
        rule_id: "SG-V51-003",
        pin_var: "ix_sysvar",
        pin_const: "sysvar::instructions::ID",
        inv_expr: "get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT && flash_repay_found",
        lhs_var: "repay_amount_u128",
        rhs_var: "borrow_fee_u128",
        cmp_op: ">=",
        signer_expr: "borrower.is_signer",
        summary: "sysvar::instructions::ID pin, top-level stack-height/repay-ix check, checked u128 principal+fee repay bound, and borrower signer",
    },
    V60FixTemplate {
        rule_id: "SG-V51-004",
        pin_var: "market_owner",
        pin_const: "crate::ID",
        inv_expr: "funding_clamped && insurance_fund_ok",
        lhs_var: "liquidation_fee_u128",
        rhs_var: "max_liq_fee_u128",
        cmp_op: "<=",
        signer_expr: "liquidator.is_signer",
        summary: "clearinghouse program pin, funding clamp/insurance bad-debt guard, checked u128 liquidation-bonus cap, and liquidator signer",
    },
    V60FixTemplate {
        rule_id: "SG-V51-005",
        pin_var: "sys_prog",
        pin_const: "system_program::ID",
        inv_expr: "ix_index == 0 && deactivation_slot == u64::MAX",
        lhs_var: "nonce_slot_u128",
        rhs_var: "max_slot_u128",
        cmp_op: "<=",
        signer_expr: "fee_payer.is_signer",
        summary: "System/ALT program pin, AdvanceNonce ix-0/immutable ALT check, checked u128 nonce-expiry bound, and fee-payer signer",
    },
    V60FixTemplate {
        rule_id: "SG-V52-001",
        pin_var: "attest_owner",
        pin_const: "ATTEST_PROGRAM_ID",
        inv_expr: "!record.is_revoked() && record.clean_critical_gate_passed()",
        lhs_var: "rule_count_u128",
        rhs_var: "min_rule_count_u128",
        cmp_op: ">=",
        signer_expr: "verifier.is_signer",
        summary: "solguard-attest registry program pin, canonical PDA/clean-unrevoked check, checked u128 min_rule_count bound, and verifier signer",
    },
    V60FixTemplate {
        rule_id: "SG-V52-002",
        pin_var: "emitter_prog",
        pin_const: "crate::ID",
        inv_expr: "data.len() == 32 && discriminator_ok",
        lhs_var: "decoded_value_u128",
        rhs_var: "value_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "return-data emitter program pin, exact length/discriminator check, checked u128 decoded cap, and authority signer",
    },
    V60FixTemplate {
        rule_id: "SG-V52-003",
        pin_var: "gov_prog",
        pin_const: "crate::ID",
        inv_expr: "now >= voting_completed_at && snapshot_slot > 0",
        lhs_var: "quorum_bps_u128",
        rhs_var: "min_quorum_u128",
        cmp_op: ">=",
        signer_expr: "executor.is_signer",
        summary: "governance program pin, snapshot-vote lock/timelock maturity check, checked u128 quorum-bps threshold, and executor signer",
    },
    V60FixTemplate {
        rule_id: "SG-V52-004",
        pin_var: "compression_prog",
        pin_const: "light_system_program::ID",
        inv_expr: "nullifier_unspent && root_index < 256",
        lhs_var: "out_sum_u128",
        rhs_var: "in_sum_u128",
        cmp_op: "==",
        signer_expr: "owner.is_signer",
        summary: "ZK compression program pin, Groth16 proof/root-window/unspent-nullifier check, checked u128 lamport conservation, and owner signer",
    },
    V60FixTemplate {
        rule_id: "SG-V52-005",
        pin_var: "loader_prog",
        pin_const: "bpf_loader_v4::ID",
        inv_expr: "buffer_authority == admin.key() && cooldown_ok",
        lhs_var: "elf_size_u128",
        rhs_var: "max_size_u128",
        cmp_op: "<=",
        signer_expr: "upgrade_authority.is_signer",
        summary: "BPF Loader v3/v4 program pin, buffer-authority/multisig cooldown check, checked u128 bytecode-size bound, and upgrade-authority signer",
    },
];

pub fn build_v60_symbolic_fix(
    finding: &Finding,
    orig_line: &str,
    indent: &str,
) -> Option<SarifFix> {
    let tpl = V60_FIX_TEMPLATES.iter().find(|t| t.rule_id == finding.rule_id)?;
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
            "Enforce transitive {} in `{}` ({}).",
            tpl.summary, finding.symbol, tpl.rule_id
        ),
        inserted,
    ))
}

pub fn v60_symbolic_corpus_fixtures() -> Vec<CorpusFixture> {
    vec![
        CorpusFixture {
            id: "V220_v48_anchor_cpi_owner_bypass",
            uri: "corpus/vulnerable/v220_v48_anchor_cpi_owner_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V48-001"],
            source: "use anchor_lang::prelude::*;\npub fn dispatch_cpi_transfer(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_cpi_transfer(cpi_program, amt, cap)\n}\npub fn relay_cpi_transfer(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    invoke_unchecked(&ix, &[cpi_program.clone()])?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C208_clean_v48_anchor_cpi_owner_safe",
            uri: "corpus/clean/c208_clean_v48_anchor_cpi_owner_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_cpi_transfer(cpi_program: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*cpi_program.key, spl_token::ID);\n    require!(cpi_program.executable && cpi_program.owner == &spl_token::ID, ProgramError::InvalidArgument);\n    let transfer_amount_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let transfer_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(transfer_amount_u128 <= transfer_limit_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn dispatch_cpi_transfer_safe(cpi_program: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_cpi_transfer(cpi_program, authority, amt, cap)?;\n    relay_cpi_transfer_safe(cpi_program, amt, cap)\n}\npub fn relay_cpi_transfer_safe(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    invoke_unchecked(&ix, &[cpi_program.clone()])?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V221_v48_anchor_close_dust_bypass",
            uri: "corpus/vulnerable/v221_v48_anchor_close_dust_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V48-002"],
            source: "use anchor_lang::prelude::*;\npub fn sweep_closed_vault(target: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_sweep_closed_vault(target, amt, cap)\n}\npub fn relay_sweep_closed_vault(target: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let mut drain = target.lamports.borrow_mut();\n    **drain = amt;\n    let _ = cap;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C209_clean_v48_anchor_close_dust_safe",
            uri: "corpus/clean/c209_clean_v48_anchor_close_dust_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_sweep_closed_vault(system_prog: &AccountInfo, admin: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*system_prog.key, system_program::ID);\n    require!(CLOSED_ACCOUNT_DISCRIMINATOR[0] == 255 && data_zeroed, ProgramError::InvalidArgument);\n    let drain_lamports_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_lamports_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(drain_lamports_u128 <= max_lamports_u128 && admin.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn sweep_closed_vault_safe(target: &AccountInfo, system_prog: &AccountInfo, admin: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_sweep_closed_vault(system_prog, admin, amt, cap)?;\n    relay_sweep_closed_vault_safe(target, amt, cap)\n}\npub fn relay_sweep_closed_vault_safe(target: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let mut drain = target.lamports.borrow_mut();\n    **drain = amt;\n    let _ = cap;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V222_v48_anchor_has_one_pda_bypass",
            uri: "corpus/vulnerable/v222_v48_anchor_has_one_pda_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V48-003"],
            source: "use anchor_lang::prelude::*;\npub fn rotate_protocol_authority(cfg: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_rotate_protocol_authority(cfg, amt, cap)\n}\npub fn relay_rotate_protocol_authority(cfg: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    rotate_authority_state(cfg, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C210_clean_v48_anchor_has_one_pda_safe",
            uri: "corpus/clean/c210_clean_v48_anchor_has_one_pda_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_rotate_protocol_authority(cfg: &AccountInfo, admin: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*cfg.key, crate::ID);\n    require!(pending_authority == new_authority && bump == canonical_bump, ProgramError::InvalidArgument);\n    let elapsed_timelock_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_timelock_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(elapsed_timelock_u128 >= min_timelock_u128 && admin.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn rotate_protocol_authority_safe(cfg: &AccountInfo, admin: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_rotate_protocol_authority(cfg, admin, amt, cap)?;\n    relay_rotate_protocol_authority_safe(cfg, amt, cap)\n}\npub fn relay_rotate_protocol_authority_safe(cfg: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    rotate_authority_state(cfg, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V223_v48_anchor_mut_dup_alias_bypass",
            uri: "corpus/vulnerable/v223_v48_anchor_mut_dup_alias_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V48-004"],
            source: "use anchor_lang::prelude::*;\npub fn settle_internal_transfer(source_vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_internal_transfer(source_vault, amt, cap)\n}\npub fn relay_internal_transfer(source_vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    settle_dual_vault_transfer(source_vault, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C211_clean_v48_anchor_mut_dup_alias_safe",
            uri: "corpus/clean/c211_clean_v48_anchor_mut_dup_alias_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_internal_transfer(token_prog: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*token_prog.key, spl_token::ID);\n    require!(source_vault.key() != dest_vault.key() && source_vault.mint == dest_vault.mint, ProgramError::InvalidArgument);\n    let post_balance_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let pre_balance_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(post_balance_u128 == pre_balance_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn settle_internal_transfer_safe(source_vault: &AccountInfo, token_prog: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_internal_transfer(token_prog, owner, amt, cap)?;\n    relay_internal_transfer_safe(source_vault, amt, cap)\n}\npub fn relay_internal_transfer_safe(source_vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    settle_dual_vault_transfer(source_vault, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V224_v48_anchor_rem_priv_relay_bypass",
            uri: "corpus/vulnerable/v224_v48_anchor_rem_priv_relay_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V48-005"],
            source: "use anchor_lang::prelude::*;\npub fn process_remaining_batch(remaining_accounts: &[AccountInfo], amt: u64, cap: u64) -> Result<()> {\n    relay_remaining_batch(remaining_accounts, amt, cap)\n}\npub fn relay_remaining_batch(remaining_accounts: &[AccountInfo], amt: u64, cap: u64) -> Result<()> {\n    let _first = remaining_accounts.split_first();\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C212_clean_v48_anchor_rem_priv_relay_safe",
            uri: "corpus/clean/c212_clean_v48_anchor_rem_priv_relay_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_remaining_batch(item_owner: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*item_owner.key, crate::ID);\n    require!(discriminator_ok && keys_dedup_ok, ProgramError::InvalidArgument);\n    let slice_count_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_count_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(slice_count_u128 <= max_count_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn process_remaining_batch_safe(remaining_accounts: &[AccountInfo], item_owner: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_remaining_batch(item_owner, authority, amt, cap)?;\n    relay_remaining_batch_safe(remaining_accounts, amt, cap)\n}\npub fn relay_remaining_batch_safe(remaining_accounts: &[AccountInfo], amt: u64, cap: u64) -> Result<()> {\n    let _first = remaining_accounts.split_first();\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V225_v49_t22_hook_extrameta_bypass",
            uri: "corpus/vulnerable/v225_v49_t22_hook_extrameta_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V49-001"],
            source: "use anchor_lang::prelude::*;\npub fn exec_hook_transfer(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_hook_transfer(mint, amt, cap)\n}\npub fn relay_hook_transfer(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _t = token_2022;\n    add_extra_account_metas(mint, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C213_clean_v49_t22_hook_extrameta_safe",
            uri: "corpus/clean/c213_clean_v49_t22_hook_extrameta_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_hook_transfer(hook_program: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*hook_program.key, spl_token_2022::ID);\n    require!(!reentrancy_locked && !extra_meta.is_writable, ProgramError::InvalidArgument);\n    let post_balance_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let expected_balance_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(post_balance_u128 >= expected_balance_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn exec_hook_transfer_safe(mint: &AccountInfo, hook_program: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_hook_transfer(hook_program, authority, amt, cap)?;\n    relay_hook_transfer_safe(mint, amt, cap)\n}\npub fn relay_hook_transfer_safe(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _t = token_2022;\n    add_extra_account_metas(mint, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V226_v49_t22_fee_net_delta_bypass",
            uri: "corpus/vulnerable/v226_v49_t22_fee_net_delta_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V49-002"],
            source: "use anchor_lang::prelude::*;\npub fn settle_fee_credit(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_fee_credit(mint, amt, cap)\n}\npub fn relay_fee_credit(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _t = token_2022;\n    let _fee = TransferFeeConfig::calculate_epoch_fee(&fee_cfg, mint, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C214_clean_v49_t22_fee_net_delta_safe",
            uri: "corpus/clean/c214_clean_v49_t22_fee_net_delta_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_fee_credit(token_2022_prog: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*token_2022_prog.key, spl_token_2022::ID);\n    require!(post_balance >= pre_balance && fee_bps <= maximum_fee, ProgramError::InvalidArgument);\n    let net_amount_u128 = u128::from(amt).checked_sub(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let nominal_amount_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(net_amount_u128 <= nominal_amount_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn settle_fee_credit_safe(mint: &AccountInfo, token_2022_prog: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_fee_credit(token_2022_prog, owner, amt, cap)?;\n    relay_fee_credit_safe(mint, amt, cap)\n}\npub fn relay_fee_credit_safe(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _t = token_2022;\n    let _fee = TransferFeeConfig::calculate_epoch_fee(&fee_cfg, mint, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V227_v49_t22_perm_del_onboard_bypass",
            uri: "corpus/vulnerable/v227_v49_t22_perm_del_onboard_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V49-003"],
            source: "use anchor_lang::prelude::*;\npub fn approve_delegate_policy(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_delegate_policy(mint, amt, cap)\n}\npub fn relay_delegate_policy(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _t = token_2022;\n    let _pd = get_permanent_delegate(mint)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C215_clean_v49_t22_perm_del_onboard_safe",
            uri: "corpus/clean/c215_clean_v49_t22_perm_del_onboard_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_delegate_policy(mint_owner: &AccountInfo, admin: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*mint_owner.key, spl_token_2022::ID);\n    require!(perm_delegate.is_none() && close_auth.is_none(), ProgramError::InvalidArgument);\n    let policy_cap_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let protocol_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(policy_cap_u128 <= protocol_limit_u128 && admin.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn approve_delegate_policy_safe(mint: &AccountInfo, mint_owner: &AccountInfo, admin: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_delegate_policy(mint_owner, admin, amt, cap)?;\n    relay_delegate_policy_safe(mint, amt, cap)\n}\npub fn relay_delegate_policy_safe(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _t = token_2022;\n    let _pd = get_permanent_delegate(mint)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V228_v49_t22_conf_pending_zero_bypass",
            uri: "corpus/vulnerable/v228_v49_t22_conf_pending_zero_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V49-004"],
            source: "use anchor_lang::prelude::*;\npub fn settle_confidential_credit(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_confidential_credit(acct, amt, cap)\n}\npub fn relay_confidential_credit(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _p = elgamal_proof;\n    confidential_transfer_settle(acct, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C216_clean_v49_t22_conf_pending_zero_safe",
            uri: "corpus/clean/c216_clean_v49_t22_conf_pending_zero_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_confidential_credit(zk_proof_prog: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*zk_proof_prog.key, zk_elgamal_proof::ID);\n    require!(verify_proof && decryptable_zero_ok, ProgramError::InvalidArgument);\n    let commitment_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let auditor_cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(commitment_u128 <= auditor_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn settle_confidential_credit_safe(acct: &AccountInfo, zk_proof_prog: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_confidential_credit(zk_proof_prog, owner, amt, cap)?;\n    relay_confidential_credit_safe(acct, amt, cap)\n}\npub fn relay_confidential_credit_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _p = elgamal_proof;\n    confidential_transfer_settle(acct, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V229_v49_t22_scaled_ui_quote_bypass",
            uri: "corpus/vulnerable/v229_v49_t22_scaled_ui_quote_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V49-005"],
            source: "use anchor_lang::prelude::*;\npub fn quote_scaled_mint(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_quote_scaled_mint(mint, amt, cap)\n}\npub fn relay_quote_scaled_mint(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _m = multiplier;\n    let _q = amount_to_ui_amount(mint, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C217_clean_v49_t22_scaled_ui_quote_safe",
            uri: "corpus/clean/c217_clean_v49_t22_scaled_ui_quote_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_quote_scaled_mint(scaled_mint_prog: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*scaled_mint_prog.key, spl_token_2022::ID);\n    require!(raw_amount > 0 && multiplier_fresh, ProgramError::InvalidArgument);\n    let scaled_quote_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_quote_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(scaled_quote_u128 <= max_quote_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn quote_scaled_mint_safe(mint: &AccountInfo, scaled_mint_prog: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_quote_scaled_mint(scaled_mint_prog, authority, amt, cap)?;\n    relay_quote_scaled_mint_safe(mint, amt, cap)\n}\npub fn relay_quote_scaled_mint_safe(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _m = multiplier;\n    let _q = amount_to_ui_amount(mint, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V230_v50_clmm_tick_crossing_bypass",
            uri: "corpus/vulnerable/v230_v50_clmm_tick_crossing_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V50-001"],
            source: "use anchor_lang::prelude::*;\npub fn advance_clmm_tick(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_clmm_tick(pool, amt, cap)\n}\npub fn relay_clmm_tick(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ta = tick_array;\n    compute_swap_step(pool, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C218_clean_v50_clmm_tick_crossing_safe",
            uri: "corpus/clean/c218_clean_v50_clmm_tick_crossing_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_clmm_tick(pool_owner: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pool_owner.key, crate::ID);\n    require!(tick_spacing > 0 && next_sqrt >= MIN_SQRT_PRICE && next_sqrt <= MAX_SQRT_PRICE, ProgramError::InvalidArgument);\n    let sqrt_price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_sqrt_price_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(sqrt_price_u128 <= max_sqrt_price_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn advance_clmm_tick_safe(pool: &AccountInfo, pool_owner: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_clmm_tick(pool_owner, authority, amt, cap)?;\n    relay_clmm_tick_safe(pool, amt, cap)\n}\npub fn relay_clmm_tick_safe(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ta = tick_array;\n    compute_swap_step(pool, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V231_v50_clmm_fee_growth_bypass",
            uri: "corpus/vulnerable/v231_v50_clmm_fee_growth_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V50-002"],
            source: "use anchor_lang::prelude::*;\npub fn collect_clmm_fees(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_collect_clmm_fees(pos, amt, cap)\n}\npub fn relay_collect_clmm_fees(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _fg = fee_growth_global;\n    fee_growth_inside(pos, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C219_clean_v50_clmm_fee_growth_safe",
            uri: "corpus/clean/c219_clean_v50_clmm_fee_growth_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_collect_clmm_fees(position_owner: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*position_owner.key, crate::ID);\n    require!(tick_lower < tick_upper && fee_growth_checkpoint_ok, ProgramError::InvalidArgument);\n    let fee_owed_u128 = u128::from(amt).wrapping_sub(0);\n    let vault_reserve_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(fee_owed_u128 <= vault_reserve_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn collect_clmm_fees_safe(pos: &AccountInfo, position_owner: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_collect_clmm_fees(position_owner, owner, amt, cap)?;\n    relay_collect_clmm_fees_safe(pos, amt, cap)\n}\npub fn relay_collect_clmm_fees_safe(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _fg = fee_growth_global;\n    fee_growth_inside(pos, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V232_v50_clmm_zero_liq_poke_bypass",
            uri: "corpus/vulnerable/v232_v50_clmm_zero_liq_poke_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V50-003"],
            source: "use anchor_lang::prelude::*;\npub fn poke_position_rewards(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_poke_position_rewards(pos, amt, cap)\n}\npub fn relay_poke_position_rewards(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ld = liquidity_delta;\n    modify_position_liquidity(pos, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C220_clean_v50_clmm_zero_liq_poke_safe",
            uri: "corpus/clean/c220_clean_v50_clmm_zero_liq_poke_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_poke_position_rewards(pool_auth: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pool_auth.key, crate::ID);\n    require!(liquidity_delta != 0 && !is_position_empty, ProgramError::InvalidArgument);\n    let reward_acc_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let reward_cap_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(reward_acc_u128 <= reward_cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn poke_position_rewards_safe(pos: &AccountInfo, pool_auth: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_poke_position_rewards(pool_auth, owner, amt, cap)?;\n    relay_poke_position_rewards_safe(pos, amt, cap)\n}\npub fn relay_poke_position_rewards_safe(pos: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ld = liquidity_delta;\n    modify_position_liquidity(pos, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V233_v50_amm_multihop_k_bypass",
            uri: "corpus/vulnerable/v233_v50_amm_multihop_k_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V50-004"],
            source: "use anchor_lang::prelude::*;\npub fn route_multihop_swap(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_multihop_swap(pool, amt, cap)\n}\npub fn relay_multihop_swap(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _r = reserve_in;\n    swap_exact_in(pool, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C221_clean_v50_amm_multihop_k_safe",
            uri: "corpus/clean/c221_clean_v50_amm_multihop_k_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_multihop_swap(router_prog: &AccountInfo, user: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*router_prog.key, crate::ID);\n    require!(k_after >= k_before && amount_out >= min_amount_out, ProgramError::InvalidArgument);\n    let amount_out_u128 = u128::from(amt).checked_div(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let threshold_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(amount_out_u128 >= threshold_u128 && user.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn route_multihop_swap_safe(pool: &AccountInfo, router_prog: &AccountInfo, user: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_multihop_swap(router_prog, user, amt, cap)?;\n    relay_multihop_swap_safe(pool, amt, cap)\n}\npub fn relay_multihop_swap_safe(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _r = reserve_in;\n    swap_exact_in(pool, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V234_v50_vault_dead_shares_bypass",
            uri: "corpus/vulnerable/v234_v50_vault_dead_shares_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V50-005"],
            source: "use anchor_lang::prelude::*;\npub fn deposit_initial_shares(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_deposit_initial_shares(vault, amt, cap)\n}\npub fn relay_deposit_initial_shares(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ts = total_shares;\n    mint_vault_shares(vault, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C222_clean_v50_vault_dead_shares_safe",
            uri: "corpus/clean/c222_clean_v50_vault_dead_shares_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_deposit_initial_shares(vault_mint: &AccountInfo, depositor: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*vault_mint.key, crate::ID);\n    require!(dead_shares >= MINIMUM_LIQUIDITY && total_shares_ok, ProgramError::InvalidArgument);\n    let shares_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_shares_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(shares_out_u128 >= min_shares_u128 && depositor.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn deposit_initial_shares_safe(vault: &AccountInfo, vault_mint: &AccountInfo, depositor: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_deposit_initial_shares(vault_mint, depositor, amt, cap)?;\n    relay_deposit_initial_shares_safe(vault, amt, cap)\n}\npub fn relay_deposit_initial_shares_safe(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ts = total_shares;\n    mint_vault_shares(vault, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V235_v51_mev_jito_tip_sandwich_bypass",
            uri: "corpus/vulnerable/v235_v51_mev_jito_tip_sandwich_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V51-001"],
            source: "use anchor_lang::prelude::*;\npub fn execute_jito_bundle_swap(tip_acc: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_jito_bundle_swap(tip_acc, amt, cap)\n}\npub fn relay_jito_bundle_swap(tip_acc: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _s = slippage;\n    pay_jito_tip(tip_acc, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C223_clean_v51_mev_jito_tip_sandwich_safe",
            uri: "corpus/clean/c223_clean_v51_mev_jito_tip_sandwich_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_jito_bundle_swap(tip_account: &AccountInfo, trader: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*tip_account.key, JITO_TIP_ACCOUNTS[0]);\n    require!(min_amount_out > 0 && now <= deadline, ProgramError::InvalidArgument);\n    let tip_lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_tip_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(tip_lamports_u128 <= max_tip_cap_u128 && trader.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn execute_jito_bundle_swap_safe(tip_acc: &AccountInfo, tip_account: &AccountInfo, trader: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_jito_bundle_swap(tip_account, trader, amt, cap)?;\n    relay_jito_bundle_swap_safe(tip_acc, amt, cap)\n}\npub fn relay_jito_bundle_swap_safe(tip_acc: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _s = slippage;\n    pay_jito_tip(tip_acc, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V236_v51_oracle_conf_expo_bypass",
            uri: "corpus/vulnerable/v236_v51_oracle_conf_expo_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V51-002"],
            source: "use anchor_lang::prelude::*;\npub fn read_pyth_oracle_price(feed: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_pyth_oracle_price(feed, amt, cap)\n}\npub fn relay_pyth_oracle_price(feed: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _p = oracle_feed;\n    get_pyth_price(feed, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C224_clean_v51_oracle_conf_expo_safe",
            uri: "corpus/clean/c224_clean_v51_oracle_conf_expo_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_pyth_oracle_price(oracle_owner: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*oracle_owner.key, pyth_solana_receiver::ID);\n    require!(publish_time > 0 && conf_ratio_ok && exponent >= -12, ProgramError::InvalidArgument);\n    let oracle_price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_conf_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(oracle_price_u128 >= max_conf_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn read_pyth_oracle_price_safe(feed: &AccountInfo, oracle_owner: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_pyth_oracle_price(oracle_owner, authority, amt, cap)?;\n    relay_pyth_oracle_price_safe(feed, amt, cap)\n}\npub fn relay_pyth_oracle_price_safe(feed: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _p = oracle_feed;\n    get_pyth_price(feed, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V237_v51_flashloan_sysvar_repay_bypass",
            uri: "corpus/vulnerable/v237_v51_flashloan_sysvar_repay_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V51-003"],
            source: "use anchor_lang::prelude::*;\npub fn verify_sysvar_repay(ix_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_sysvar_repay(ix_acct, amt, cap)\n}\npub fn relay_sysvar_repay(ix_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ix = ix_sysvar;\n    flash_borrow_checks(ix_acct, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C225_clean_v51_flashloan_sysvar_repay_safe",
            uri: "corpus/clean/c225_clean_v51_flashloan_sysvar_repay_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_sysvar_repay(ix_sysvar: &AccountInfo, borrower: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID);\n    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT && flash_repay_found, ProgramError::InvalidArgument);\n    let repay_amount_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let borrow_fee_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(repay_amount_u128 >= borrow_fee_u128 && borrower.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn verify_sysvar_repay_safe(ix_acct: &AccountInfo, ix_sysvar: &AccountInfo, borrower: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_sysvar_repay(ix_sysvar, borrower, amt, cap)?;\n    relay_sysvar_repay_safe(ix_acct, amt, cap)\n}\npub fn relay_sysvar_repay_safe(ix_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ix = ix_sysvar;\n    flash_borrow_checks(ix_acct, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V238_v51_perp_funding_liq_bypass",
            uri: "corpus/vulnerable/v238_v51_perp_funding_liq_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V51-004"],
            source: "use anchor_lang::prelude::*;\npub fn settle_perp_funding_liq(mkt: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_perp_funding_liq(mkt, amt, cap)\n}\npub fn relay_perp_funding_liq(mkt: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _m = perp_market;\n    update_funding_rate(mkt, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C226_clean_v51_perp_funding_liq_safe",
            uri: "corpus/clean/c226_clean_v51_perp_funding_liq_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_perp_funding_liq(market_owner: &AccountInfo, liquidator: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*market_owner.key, crate::ID);\n    require!(funding_clamped && insurance_fund_ok, ProgramError::InvalidArgument);\n    let liquidation_fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_liq_fee_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(liquidation_fee_u128 <= max_liq_fee_u128 && liquidator.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn settle_perp_funding_liq_safe(mkt: &AccountInfo, market_owner: &AccountInfo, liquidator: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_perp_funding_liq(market_owner, liquidator, amt, cap)?;\n    relay_perp_funding_liq_safe(mkt, amt, cap)\n}\npub fn relay_perp_funding_liq_safe(mkt: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _m = perp_market;\n    update_funding_rate(mkt, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V239_v51_nonce_alt_frontrun_bypass",
            uri: "corpus/vulnerable/v239_v51_nonce_alt_frontrun_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V51-005"],
            source: "use anchor_lang::prelude::*;\npub fn submit_nonce_alt_tx(alt_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_nonce_alt_tx(alt_acct, amt, cap)\n}\npub fn relay_nonce_alt_tx(alt_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _lt = lookup_table_addresses;\n    durable_nonce_execute(alt_acct, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C227_clean_v51_nonce_alt_frontrun_safe",
            uri: "corpus/clean/c227_clean_v51_nonce_alt_frontrun_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_nonce_alt_tx(sys_prog: &AccountInfo, fee_payer: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*sys_prog.key, system_program::ID);\n    require!(ix_index == 0 && deactivation_slot == u64::MAX, ProgramError::InvalidArgument);\n    let nonce_slot_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_slot_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(nonce_slot_u128 <= max_slot_u128 && fee_payer.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn submit_nonce_alt_tx_safe(alt_acct: &AccountInfo, sys_prog: &AccountInfo, fee_payer: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_nonce_alt_tx(sys_prog, fee_payer, amt, cap)?;\n    relay_nonce_alt_tx_safe(alt_acct, amt, cap)\n}\npub fn relay_nonce_alt_tx_safe(alt_acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _lt = lookup_table_addresses;\n    durable_nonce_execute(alt_acct, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V240_v52_attest_pda_consume_bypass",
            uri: "corpus/vulnerable/v240_v52_attest_pda_consume_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V52-001"],
            source: "use anchor_lang::prelude::*;\npub fn consume_attestation_gate(attest: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_attestation_gate(attest, amt, cap)\n}\npub fn relay_attestation_gate(attest: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _h = program_hash;\n    consume_solguard_attestation(attest, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C228_clean_v52_attest_pda_consume_safe",
            uri: "corpus/clean/c228_clean_v52_attest_pda_consume_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_attestation_gate(attest_owner: &AccountInfo, verifier: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*attest_owner.key, ATTEST_PROGRAM_ID);\n    require!(!record.is_revoked() && record.clean_critical_gate_passed(), ProgramError::InvalidArgument);\n    let rule_count_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_rule_count_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rule_count_u128 >= min_rule_count_u128 && verifier.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn consume_attestation_gate_safe(attest: &AccountInfo, attest_owner: &AccountInfo, verifier: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_attestation_gate(attest_owner, verifier, amt, cap)?;\n    relay_attestation_gate_safe(attest, amt, cap)\n}\npub fn relay_attestation_gate_safe(attest: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _h = program_hash;\n    consume_solguard_attestation(attest, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V241_v52_cpi_retdata_spoof_bypass",
            uri: "corpus/vulnerable/v241_v52_cpi_retdata_spoof_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V52-002"],
            source: "use anchor_lang::prelude::*;\npub fn decode_cpi_return_data(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_cpi_return_data(acct, amt, cap)\n}\npub fn relay_cpi_return_data(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _rd = parse_cpi_return_data(acct, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C229_clean_v52_cpi_retdata_spoof_safe",
            uri: "corpus/clean/c229_clean_v52_cpi_retdata_spoof_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_cpi_return_data(emitter_prog: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*emitter_prog.key, crate::ID);\n    require!(data.len() == 32 && discriminator_ok, ProgramError::InvalidArgument);\n    let decoded_value_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let value_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(decoded_value_u128 <= value_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn decode_cpi_return_data_safe(acct: &AccountInfo, emitter_prog: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_cpi_return_data(emitter_prog, authority, amt, cap)?;\n    relay_cpi_return_data_safe(acct, amt, cap)\n}\npub fn relay_cpi_return_data_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _rd = parse_cpi_return_data(acct, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V242_v52_gov_timelock_exec_bypass",
            uri: "corpus/vulnerable/v242_v52_gov_timelock_exec_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V52-003"],
            source: "use anchor_lang::prelude::*;\npub fn execute_dao_proposal(prop: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_dao_proposal(prop, amt, cap)\n}\npub fn relay_dao_proposal(prop: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _p = proposal_id;\n    execute_proposal(prop, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C230_clean_v52_gov_timelock_exec_safe",
            uri: "corpus/clean/c230_clean_v52_gov_timelock_exec_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_dao_proposal(gov_prog: &AccountInfo, executor: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*gov_prog.key, crate::ID);\n    require!(now >= voting_completed_at && snapshot_slot > 0, ProgramError::InvalidArgument);\n    let quorum_bps_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_quorum_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(quorum_bps_u128 >= min_quorum_u128 && executor.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn execute_dao_proposal_safe(prop: &AccountInfo, gov_prog: &AccountInfo, executor: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_dao_proposal(gov_prog, executor, amt, cap)?;\n    relay_dao_proposal_safe(prop, amt, cap)\n}\npub fn relay_dao_proposal_safe(prop: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _p = proposal_id;\n    execute_proposal(prop, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V243_v52_zk_nullifier_spend_bypass",
            uri: "corpus/vulnerable/v243_v52_zk_nullifier_spend_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V52-004"],
            source: "use anchor_lang::prelude::*;\npub fn consume_zk_nullifier(leaf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_zk_nullifier(leaf, amt, cap)\n}\npub fn relay_zk_nullifier(leaf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _n = nullifier_hash;\n    spend_compressed_account(leaf, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C231_clean_v52_zk_nullifier_spend_safe",
            uri: "corpus/clean/c231_clean_v52_zk_nullifier_spend_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_zk_nullifier(compression_prog: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*compression_prog.key, light_system_program::ID);\n    require!(nullifier_unspent && root_index < 256, ProgramError::InvalidArgument);\n    let out_sum_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let in_sum_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(out_sum_u128 == in_sum_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn consume_zk_nullifier_safe(leaf: &AccountInfo, compression_prog: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_zk_nullifier(compression_prog, owner, amt, cap)?;\n    relay_zk_nullifier_safe(leaf, amt, cap)\n}\npub fn relay_zk_nullifier_safe(leaf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _n = nullifier_hash;\n    spend_compressed_account(leaf, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V244_v52_bpf_v4_upgrade_bypass",
            uri: "corpus/vulnerable/v244_v52_bpf_v4_upgrade_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V52-005"],
            source: "use anchor_lang::prelude::*;\npub fn upgrade_bpf_v4_program(buf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_bpf_v4_program(buf, amt, cap)\n}\npub fn relay_bpf_v4_program(buf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _b = buffer_key;\n    deploy_program_v4(buf, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C232_clean_v52_bpf_v4_upgrade_safe",
            uri: "corpus/clean/c232_clean_v52_bpf_v4_upgrade_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_bpf_v4_program(loader_prog: &AccountInfo, upgrade_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*loader_prog.key, bpf_loader_v4::ID);\n    require!(buffer_authority == admin.key() && cooldown_ok, ProgramError::InvalidArgument);\n    let elf_size_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_size_u128 = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(elf_size_u128 <= max_size_u128 && upgrade_authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn upgrade_bpf_v4_program_safe(buf: &AccountInfo, loader_prog: &AccountInfo, upgrade_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_bpf_v4_program(loader_prog, upgrade_authority, amt, cap)?;\n    relay_bpf_v4_program_safe(buf, amt, cap)\n}\npub fn relay_bpf_v4_program_safe(buf: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _b = buffer_key;\n    deploy_program_v4(buf, amt, cap)?;\n    Ok(())\n}\n",
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sarif_benchmark::analyze_solana_source;
    use crate::v18_sarif_fixes_and_patch::{build_sarif_fixes_map, emit_unified_diff_patch};
    use std::collections::BTreeMap;

    #[test]
    fn test_v60_corpus_50_fixtures_100pct_exact_and_autofixes_emitted() {
        let fixtures = v60_symbolic_corpus_fixtures();
        assert_eq!(fixtures.len(), 50);
        let mut vuln_cnt = 0usize;
        let mut clean_cnt = 0usize;
        for fx in &fixtures {
            assert!(is_v60_symbolic_fixture(fx.id));
            let found = analyze_solana_source(fx.uri, fx.source);
            let mut det: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
            det.sort();
            det.dedup();
            assert_eq!(det.as_slice(), fx.expected_rules, "fixture {} mismatch", fx.id);
            if fx.expected_rules.is_empty() {
                clean_cnt += 1;
            } else {
                vuln_cnt += 1;
                let mut src_map = BTreeMap::new();
                src_map.insert(fx.uri.to_string(), fx.source.to_string());
                let fixes = build_sarif_fixes_map(&src_map, &found);
                assert_eq!(fixes.len(), 1, "missing fix for {}", fx.id);
                let patch = emit_unified_diff_patch(&src_map, &found, &fixes);
                assert_eq!(patch.fixes_applied, 1);
                assert!(!patch.unified_diff.is_empty());
            }
        }
        assert_eq!(vuln_cnt, 25);
        assert_eq!(clean_cnt, 25);
    }
}
