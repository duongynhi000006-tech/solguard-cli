// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v7.0.0 -- Structural AST-Hazard & 5-Bit Provenance Autofix Synthesizer &
//! 50-Case Multi-Hop Built-In Corpus Extension (Suites 53..57, SG-V53-001 .. SG-V57-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::sarif_benchmark::CorpusFixture;
use crate::solana_ir::Finding;
use crate::v18_sarif_fixes_and_patch::{make_single_line_fix, SarifFix};

/// Returns true iff `id` belongs to the 50-fixture SolGuard v7.0.0 AST-Hazard & 5-Bit Provenance
/// corpus extension (`V245..V269` vulnerable multi-hop fixtures and `C233..C257` guarded clean fixtures).
pub fn is_v70_ast_fixture(id: &str) -> bool {
    if let Some(rest) = id.strip_prefix('V') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (245..=269).contains(&n);
            }
        }
    } else if let Some(rest) = id.strip_prefix('C') {
        if let Some(num_str) = rest.split('_').next() {
            if let Ok(n) = num_str.parse::<u32>() {
                return (233..=257).contains(&n);
            }
        }
    }
    false
}

struct V70FixTemplate {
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

const V70_FIX_TEMPLATES: &[V70FixTemplate] = &[
    V70FixTemplate {
        rule_id: "SG-V53-001",
        pin_var: "loader_owner",
        pin_const: "crate::ID",
        inv_expr: "!is_initialized && DISCRIMINATOR[0] == 1",
        lhs_var: "space_u128",
        rhs_var: "rent_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "zero-copy program owner pin, AccountLoader discriminator/init-state guard, checked u128 space bound, and authority signer",
    },
    V70FixTemplate {
        rule_id: "SG-V53-002",
        pin_var: "pod_owner",
        pin_const: "crate::ID",
        inv_expr: "data.len() == core::mem::size_of::<VaultPod>() && DISCRIMINATOR[0] == 7",
        lhs_var: "byte_len_u128",
        rhs_var: "max_len_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "Pod account owner pin, exact size_of/discriminator check, checked u128 byte bound, and authority signer",
    },
    V70FixTemplate {
        rule_id: "SG-V53-003",
        pin_var: "cpi_prog",
        pin_const: "spl_token::ID",
        inv_expr: "src.key() != dst.key() && cpi_prog.executable",
        lhs_var: "lamports_u128",
        rhs_var: "max_lamports_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer()",
        summary: "Pinocchio target program-ID pin, distinct-key aliasing/executable check, checked u128 lamport bound, and is_signer()",
    },
    V70FixTemplate {
        rule_id: "SG-V53-004",
        pin_var: "sys_prog",
        pin_const: "system_program::ID",
        inv_expr: "delta <= MAX_PERMITTED_DATA_INCREASE && zero_init",
        lhs_var: "rent_u128",
        rhs_var: "min_balance_u128",
        cmp_op: ">=",
        signer_expr: "payer.is_signer",
        summary: "system-program pin, MAX_PERMITTED_DATA_INCREASE & zero_init=true check, checked u128 rent top-up, and payer signer",
    },
    V70FixTemplate {
        rule_id: "SG-V53-005",
        pin_var: "pda_prog",
        pin_const: "crate::ID",
        inv_expr: "bump == canonical_bump",
        lhs_var: "seed_len_u128",
        rhs_var: "max_seed_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "PDA program-ID pin, canonical bump verification, checked u128 seed bound, and authority signer",
    },
    V70FixTemplate {
        rule_id: "SG-V54-001",
        pin_var: "t22_mint_owner",
        pin_const: "spl_token_2022::ID",
        inv_expr: "freeze_authority.is_none() && default_state == AccountState::Initialized",
        lhs_var: "escrow_u128",
        rhs_var: "escrow_cap_u128",
        cmp_op: "<=",
        signer_expr: "governance.is_signer",
        summary: "spl_token_2022 program pin, AccountState::Initialized & freeze-authority rejection, checked u128 escrow cap, and governance signer",
    },
    V70FixTemplate {
        rule_id: "SG-V54-002",
        pin_var: "memo_t22_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "cpi_guard_enabled && memo_verified",
        lhs_var: "memo_len_u128",
        rhs_var: "max_memo_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "spl_token_2022 program pin, cpi_guard_enabled & preceding memo verification, checked u128 memo bound, and owner signer",
    },
    V70FixTemplate {
        rule_id: "SG-V54-003",
        pin_var: "group_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "non_transferable.is_none() && size < max_size",
        lhs_var: "member_u128",
        rhs_var: "max_member_u128",
        cmp_op: "<=",
        signer_expr: "update_authority.is_signer",
        summary: "spl_token_2022 group program pin, NonTransferable rejection & size < max_size check, checked u128 member cap, and update-authority signer",
    },
    V70FixTemplate {
        rule_id: "SG-V54-004",
        pin_var: "meta_fee_prog",
        pin_const: "spl_token_2022::ID",
        inv_expr: "withdraw_withheld_authority == fee_authority.key() && metadata_address == mint.key()",
        lhs_var: "withheld_u128",
        rhs_var: "withheld_cap_u128",
        cmp_op: "<=",
        signer_expr: "fee_authority.is_signer",
        summary: "spl_token_2022 metadata/fee pin, withdraw_withheld_authority & metadata_address check, checked u128 withheld accounting, and fee-authority signer",
    },
    V70FixTemplate {
        rule_id: "SG-V54-005",
        pin_var: "zk_supply_prog",
        pin_const: "zk_elgamal_proof::ID",
        inv_expr: "auditor_elgamal_pubkey == expected_auditor && decryptable_supply && verify_proof",
        lhs_var: "supply_u128",
        rhs_var: "mint_cap_u128",
        cmp_op: "<=",
        signer_expr: "mint_authority.is_signer",
        summary: "zk_elgamal_proof program pin, auditor_elgamal_pubkey & decryptable-supply proof check, checked u128 supply cap, and mint-authority signer",
    },
    V70FixTemplate {
        rule_id: "SG-V55-001",
        pin_var: "lending_prog",
        pin_const: "crate::ID",
        inv_expr: "!last_update.is_stale && slots_elapsed == 0",
        lhs_var: "borrow_u128",
        rhs_var: "borrow_cap_u128",
        cmp_op: "<=",
        signer_expr: "borrower.is_signer",
        summary: "lending market pin, fresh !last_update.is_stale check, checked u128 interest/borrow math, and borrower signer",
    },
    V70FixTemplate {
        rule_id: "SG-V55-002",
        pin_var: "liq_market_prog",
        pin_const: "crate::ID",
        inv_expr: "debt_val > unhealthy_borrow_value && bonus <= max_liquidation_bonus",
        lhs_var: "seize_u128",
        rhs_var: "max_seize_u128",
        cmp_op: "<=",
        signer_expr: "liquidator.is_signer",
        summary: "lending liquidation market pin, unhealthy_borrow_value & max_liquidation_bonus check, checked u128 seize bound, and liquidator signer",
    },
    V70FixTemplate {
        rule_id: "SG-V55-003",
        pin_var: "stake_pool_prog",
        pin_const: "crate::ID",
        inv_expr: "last_update_epoch == current_epoch && msol_supply > 0",
        lhs_var: "lamports_u128",
        rhs_var: "pool_cap_u128",
        cmp_op: "<=",
        signer_expr: "user.is_signer",
        summary: "stake-pool program pin, current-epoch freshness & monotonic exchange-rate check, checked u128 lamport math, and user signer",
    },
    V70FixTemplate {
        rule_id: "SG-V55-004",
        pin_var: "vault_prog",
        pin_const: "crate::ID",
        inv_expr: "shares_out > 0 && floor_rounded",
        lhs_var: "shares_u128",
        rhs_var: "max_shares_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "vault/reserve program pin, rounding-against-user & non-zero output check, checked u128 share ratio math, and owner signer",
    },
    V70FixTemplate {
        rule_id: "SG-V55-005",
        pin_var: "margin_prog",
        pin_const: "crate::ID",
        inv_expr: "elevation_group == 0 && !isolated_tier && borrow_limit > 0",
        lhs_var: "ltv_u128",
        rhs_var: "max_ltv_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "margin market pin, elevation_group/isolated_tier & borrow_limit check, checked u128 weighted-LTV bound, and owner signer",
    },
    V70FixTemplate {
        rule_id: "SG-V56-001",
        pin_var: "perp_prog",
        pin_const: "crate::ID",
        inv_expr: "is_oracle_valid && divergence <= max_twap_bps",
        lhs_var: "price_u128",
        rhs_var: "price_cap_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "perp clearinghouse pin, is_oracle_valid & TWAP divergence check, checked u128 price math, and authority signer",
    },
    V70FixTemplate {
        rule_id: "SG-V56-002",
        pin_var: "settle_prog",
        pin_const: "crate::ID",
        inv_expr: "cumulative_funding_ok && pnl_pool_solvent",
        lhs_var: "pnl_u128",
        rhs_var: "pnl_cap_u128",
        cmp_op: "<=",
        signer_expr: "keeper.is_signer",
        summary: "perp settlement market pin, cumulative-funding sync & pnl_pool solvency check, checked u128 PnL math, and keeper signer",
    },
    V70FixTemplate {
        rule_id: "SG-V56-003",
        pin_var: "clmm_pool_prog",
        pin_const: "crate::ID",
        inv_expr: "check_is_valid_start_tick && tick_spacing > 0",
        lhs_var: "tick_u128",
        rhs_var: "max_tick_u128",
        cmp_op: "<=",
        signer_expr: "owner.is_signer",
        summary: "CLMM pool owner pin, check_is_valid_start_tick & tick_spacing check, checked integer tick bound, and owner signer",
    },
    V70FixTemplate {
        rule_id: "SG-V56-004",
        pin_var: "reward_pool_prog",
        pin_const: "crate::ID",
        inv_expr: "emissions_per_second_x64 <= reward_vault_runway && timestamp_monotonic",
        lhs_var: "emission_u128",
        rhs_var: "emission_cap_u128",
        cmp_op: "<=",
        signer_expr: "reward_authority.is_signer",
        summary: "CLMM reward-vault pin, emissions runway solvency & timestamp monotonicity check, checked u128 Q64.64 math, and reward-authority signer",
    },
    V70FixTemplate {
        rule_id: "SG-V56-005",
        pin_var: "router_prog",
        pin_const: "crate::ID",
        inv_expr: "min_amount_out > 0 && intermediate_mint_ok",
        lhs_var: "amount_out_u128",
        rhs_var: "min_out_u128",
        cmp_op: ">=",
        signer_expr: "user.is_signer",
        summary: "DEX router program-ID pin, non-zero min_amount_out & intermediate-mint continuity check, checked u128 output conservation, and user signer",
    },
    V70FixTemplate {
        rule_id: "SG-V57-001",
        pin_var: "cb_prog",
        pin_const: "compute_budget::ID",
        inv_expr: "amt <= MAX_COMPUTE_UNIT_PRICE && cu_limit <= MAX_COMPUTE_UNIT_LIMIT",
        lhs_var: "budget_u128",
        rhs_var: "max_budget_u128",
        cmp_op: "<=",
        signer_expr: "fee_payer.is_signer",
        summary: "compute_budget::ID pin, MAX_COMPUTE_UNIT_PRICE/LIMIT cap check, checked u128 micro-lamport fee budget, and fee-payer signer",
    },
    V70FixTemplate {
        rule_id: "SG-V57-002",
        pin_var: "ix_sysvar",
        pin_const: "sysvar::instructions::ID",
        inv_expr: "get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT && ix_program_id == crate::ID",
        lhs_var: "index_u128",
        rhs_var: "max_index_u128",
        cmp_op: "<=",
        signer_expr: "authority.is_signer",
        summary: "sysvar::instructions::ID pin, top-level stack-height & program_id check, checked u128 index bound, and authority signer",
    },
    V70FixTemplate {
        rule_id: "SG-V57-003",
        pin_var: "bridge_prog",
        pin_const: "wormhole::ID",
        inv_expr: "emitter_chain == 2 && emitter_address == expected_emitter && guardian_set_ok && used_nonces_unspent",
        lhs_var: "inbound_u128",
        rhs_var: "rate_limit_u128",
        cmp_op: "<=",
        signer_expr: "relayer.is_signer",
        summary: "bridge core program pin, emitter/guardian-quorum & used_nonces replay lock, checked u128 rate-limit cap, and relayer signer",
    },
    V70FixTemplate {
        rule_id: "SG-V57-004",
        pin_var: "msig_prog",
        pin_const: "squads_multisig::ID",
        inv_expr: "threshold >= 1 && members_unique && tx_idx > stale_transaction_index",
        lhs_var: "spend_u128",
        rhs_var: "spend_cap_u128",
        cmp_op: "<=",
        signer_expr: "member.is_signer",
        summary: "multisig program pin, threshold>=1/unique-member/stale_transaction_index check, checked u128 spend cap, and member signer",
    },
    V70FixTemplate {
        rule_id: "SG-V57-005",
        pin_var: "precompile_prog",
        pin_const: "secp256r1_program::ID",
        inv_expr: "instruction_index == u16::MAX && domain_separator_ok && nonce_unspent",
        lhs_var: "offset_u128",
        rhs_var: "max_offset_u128",
        cmp_op: "<=",
        signer_expr: "verifier.is_signer",
        summary: "precompile program-ID pin, instruction_index==u16::MAX/domain-separator/nonce check, checked u128 offset bound, and verifier signer",
    },
];

pub fn build_v70_ast_fix(
    finding: &Finding,
    orig_line: &str,
    indent: &str,
) -> Option<SarifFix> {
    let tpl = V70_FIX_TEMPLATES.iter().find(|t| t.rule_id == finding.rule_id)?;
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
            "Enforce 5-bit AST-hazard-free {} in `{}` ({}).",
            tpl.summary, finding.symbol, tpl.rule_id
        ),
        inserted,
    ))
}

pub fn v70_ast_corpus_fixtures() -> Vec<CorpusFixture> {
    vec![
        // --- Suite 53 (SG-V53-001..005): V245..V249 + C233..C237 ---
        CorpusFixture {
            id: "V245_v53_zerocopy_load_init_bypass",
            uri: "corpus/vulnerable/v245_v53_zerocopy_load_init_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V53-001"],
            source: "use anchor_lang::prelude::*;\npub fn init_zc_vault(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_init_zc_vault(acct, amt, cap)\n}\npub fn relay_init_zc_vault(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ldr = AccountLoader::try_from_unchecked(acct)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C233_clean_v53_zerocopy_load_init_safe",
            uri: "corpus/clean/c233_clean_v53_zerocopy_load_init_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_init_zc_vault(acct: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*acct.owner, crate::ID);\n    require!(!is_initialized && DISCRIMINATOR[0] == 1, ProgramError::InvalidArgument);\n    let space_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(space_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn init_zc_vault_safe(acct: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_init_zc_vault(acct, authority, amt, cap)?;\n    relay_init_zc_vault_safe(acct, amt, cap)\n}\npub fn relay_init_zc_vault_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ldr = AccountLoader::try_from_unchecked(acct)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V246_v53_bytemuck_pod_bypass",
            uri: "corpus/vulnerable/v246_v53_bytemuck_pod_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V53-002"],
            source: "use anchor_lang::prelude::*;\npub fn parse_pod_acct(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_parse_pod_acct(acct, amt, cap)\n}\npub fn relay_parse_pod_acct(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _pod = bytemuck::try_from_bytes::<VaultPod>(data)?;\n    let _ = (acct, amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C234_clean_v53_bytemuck_pod_safe",
            uri: "corpus/clean/c234_clean_v53_bytemuck_pod_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_parse_pod_acct(acct: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*acct.owner, crate::ID);\n    require!(data.len() == core::mem::size_of::<VaultPod>() && DISCRIMINATOR[0] == 7, ProgramError::InvalidArgument);\n    let len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(len_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn parse_pod_acct_safe(acct: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_parse_pod_acct(acct, authority, amt, cap)?;\n    relay_parse_pod_acct_safe(acct, amt, cap)\n}\npub fn relay_parse_pod_acct_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _pod = bytemuck::try_from_bytes::<VaultPod>(data)?;\n    let _ = (acct, amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V247_v53_pinocchio_raw_cpi_bypass",
            uri: "corpus/vulnerable/v247_v53_pinocchio_raw_cpi_bypass.rs",
            framework: "pinocchio",
            expected_rules: &["SG-V53-003"],
            source: "pub fn exec_pinocchio_cpi(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_pinocchio_cpi(acct, amt, cap)\n}\npub fn relay_pinocchio_cpi(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    invoke_signed_with_bounds(&ix, &[acct], &[])?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C235_clean_v53_pinocchio_raw_cpi_safe",
            uri: "corpus/clean/c235_clean_v53_pinocchio_raw_cpi_safe.rs",
            framework: "pinocchio",
            expected_rules: &[],
            source: "pub fn guard_pinocchio_cpi(acct: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require!(acct.is_owned_by(&spl_token::ID), ProgramError::IllegalOwner);\n    require!(src.key() != dst.key() && acct.executable, ProgramError::InvalidArgument);\n    let lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(lamports_u128 <= cap_u128 && authority.is_signer(), ProgramError::MissingRequiredSignature);\n    Ok(())\n}\npub fn exec_pinocchio_cpi_safe(acct: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_pinocchio_cpi(acct, authority, amt, cap)?;\n    relay_pinocchio_cpi_safe(acct, amt, cap)\n}\npub fn relay_pinocchio_cpi_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    invoke_signed_with_bounds(&ix, &[acct], &[])?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V248_v53_realloc_rent_bypass",
            uri: "corpus/vulnerable/v248_v53_realloc_rent_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V53-004"],
            source: "use anchor_lang::prelude::*;\npub fn grow_state_acct(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_grow_state_acct(acct, amt, cap)\n}\npub fn relay_grow_state_acct(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    AccountInfo::realloc(acct, new_len, true)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C236_clean_v53_realloc_rent_safe",
            uri: "corpus/clean/c236_clean_v53_realloc_rent_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_grow_state_acct(sys_prog: &AccountInfo, payer: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*sys_prog.key, system_program::ID);\n    require!(delta <= MAX_PERMITTED_DATA_INCREASE && zero_init, ProgramError::InvalidArgument);\n    let rent_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_balance_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(rent_u128 >= min_balance_u128 && payer.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn grow_state_acct_safe(acct: &AccountInfo, sys_prog: &AccountInfo, payer: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_grow_state_acct(sys_prog, payer, amt, cap)?;\n    relay_grow_state_acct_safe(acct, amt, cap)\n}\npub fn relay_grow_state_acct_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    AccountInfo::realloc(acct, new_len, true)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V249_v53_create_pda_bump_bypass",
            uri: "corpus/vulnerable/v249_v53_create_pda_bump_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V53-005"],
            source: "use anchor_lang::prelude::*;\npub fn derive_custom_pda(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_derive_custom_pda(acct, amt, cap)\n}\npub fn relay_derive_custom_pda(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _pda = Pubkey::create_with_seed(acct.key, \"vault\", pid)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C237_clean_v53_create_pda_bump_safe",
            uri: "corpus/clean/c237_clean_v53_create_pda_bump_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_derive_custom_pda(pda_prog: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pda_prog.key, crate::ID);\n    require!(bump == canonical_bump, ProgramError::InvalidSeeds);\n    let seed_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(seed_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn derive_custom_pda_safe(acct: &AccountInfo, pda_prog: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_derive_custom_pda(pda_prog, authority, amt, cap)?;\n    relay_derive_custom_pda_safe(acct, amt, cap)\n}\npub fn relay_derive_custom_pda_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _pda = Pubkey::create_with_seed(acct.key, \"vault\", pid)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        // --- Suite 54 (SG-V54-001..005): V250..V254 + C238..C242 ---
        CorpusFixture {
            id: "V250_v54_t22_default_state_bypass",
            uri: "corpus/vulnerable/v250_v54_t22_default_state_bypass.rs",
            framework: "token-2022",
            expected_rules: &["SG-V54-001"],
            source: "pub fn setup_default_state(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_setup_default_state(mint, amt, cap)\n}\npub fn relay_setup_default_state(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    initialize_default_account_state(mint.owner, mint.key, &AccountState::Frozen)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C238_clean_v54_t22_default_state_safe",
            uri: "corpus/clean/c238_clean_v54_t22_default_state_safe.rs",
            framework: "token-2022",
            expected_rules: &[],
            source: "pub fn guard_setup_default_state(mint: &AccountInfo, governance: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*mint.owner, spl_token_2022::ID);\n    require!(freeze_authority.is_none() && default_state == AccountState::Initialized, ProgramError::InvalidArgument);\n    let escrow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(escrow_u128 <= cap_u128 && governance.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn setup_default_state_safe(mint: &AccountInfo, governance: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_setup_default_state(mint, governance, amt, cap)?;\n    relay_setup_default_state_safe(mint, amt, cap)\n}\npub fn relay_setup_default_state_safe(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    initialize_default_account_state(mint.owner, mint.key, &AccountState::Frozen)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V251_v54_t22_cpi_guard_memo_bypass",
            uri: "corpus/vulnerable/v251_v54_t22_cpi_guard_memo_bypass.rs",
            framework: "token-2022",
            expected_rules: &["SG-V54-002"],
            source: "pub fn config_memo_guard(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_config_memo_guard(acct, amt, cap)\n}\npub fn relay_config_memo_guard(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    enable_required_memo_transfers(acct.owner, acct.key, auth.key, &[])?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C239_clean_v54_t22_cpi_guard_memo_safe",
            uri: "corpus/clean/c239_clean_v54_t22_cpi_guard_memo_safe.rs",
            framework: "token-2022",
            expected_rules: &[],
            source: "pub fn guard_config_memo_guard(acct: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*acct.owner, spl_token_2022::ID);\n    require!(cpi_guard_enabled && memo_verified, ProgramError::InvalidArgument);\n    let memo_len_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(memo_len_u128 <= cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn config_memo_guard_safe(acct: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_config_memo_guard(acct, owner, amt, cap)?;\n    relay_config_memo_guard_safe(acct, amt, cap)\n}\npub fn relay_config_memo_guard_safe(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    enable_required_memo_transfers(acct.owner, acct.key, auth.key, &[])?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V252_v54_t22_group_member_bypass",
            uri: "corpus/vulnerable/v252_v54_t22_group_member_bypass.rs",
            framework: "token-2022",
            expected_rules: &["SG-V54-003"],
            source: "pub fn add_group_member(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_add_group_member(mint, amt, cap)\n}\npub fn relay_add_group_member(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    initialize_member(mint.owner, mint.key, group.key, max_size)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C240_clean_v54_t22_group_member_safe",
            uri: "corpus/clean/c240_clean_v54_t22_group_member_safe.rs",
            framework: "token-2022",
            expected_rules: &[],
            source: "pub fn guard_add_group_member(mint: &AccountInfo, update_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*mint.owner, spl_token_2022::ID);\n    require!(non_transferable.is_none() && size < max_size, ProgramError::InvalidArgument);\n    let member_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(member_u128 <= cap_u128 && update_authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn add_group_member_safe(mint: &AccountInfo, update_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_add_group_member(mint, update_authority, amt, cap)?;\n    relay_add_group_member_safe(mint, amt, cap)\n}\npub fn relay_add_group_member_safe(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    initialize_member(mint.owner, mint.key, group.key, max_size)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V253_v54_t22_metadata_withheld_bypass",
            uri: "corpus/vulnerable/v253_v54_t22_metadata_withheld_bypass.rs",
            framework: "token-2022",
            expected_rules: &["SG-V54-004"],
            source: "pub fn harvest_mint_fees(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_harvest_mint_fees(mint, amt, cap)\n}\npub fn relay_harvest_mint_fees(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    update_metadata_pointer(mint.owner, mint.key, Some(*fee_authority.key))?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C241_clean_v54_t22_metadata_withheld_safe",
            uri: "corpus/clean/c241_clean_v54_t22_metadata_withheld_safe.rs",
            framework: "token-2022",
            expected_rules: &[],
            source: "pub fn guard_harvest_mint_fees(mint: &AccountInfo, fee_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*mint.owner, spl_token_2022::ID);\n    require!(withdraw_withheld_authority == fee_authority.key() && metadata_address == mint.key(), ProgramError::InvalidArgument);\n    let withheld_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(withheld_u128 <= cap_u128 && fee_authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn harvest_mint_fees_safe(mint: &AccountInfo, fee_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_harvest_mint_fees(mint, fee_authority, amt, cap)?;\n    relay_harvest_mint_fees_safe(mint, amt, cap)\n}\npub fn relay_harvest_mint_fees_safe(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    update_metadata_pointer(mint.owner, mint.key, Some(*fee_authority.key))?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V254_v54_t22_conf_mint_burn_bypass",
            uri: "corpus/vulnerable/v254_v54_t22_conf_mint_burn_bypass.rs",
            framework: "token-2022",
            expected_rules: &["SG-V54-005"],
            source: "pub fn mint_conf_supply(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_mint_conf_supply(mint, amt, cap)\n}\npub fn relay_mint_conf_supply(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    confidential_mint(mint.owner, mint.key, dest.key, auditor_elgamal_pubkey)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C242_clean_v54_t22_conf_mint_burn_safe",
            uri: "corpus/clean/c242_clean_v54_t22_conf_mint_burn_safe.rs",
            framework: "token-2022",
            expected_rules: &[],
            source: "pub fn guard_mint_conf_supply(zk_prog: &AccountInfo, mint_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*zk_prog.key, zk_elgamal_proof::ID);\n    require!(auditor_elgamal_pubkey == expected_auditor && decryptable_supply && verify_proof, ProgramError::InvalidArgument);\n    let supply_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let mint_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(supply_u128 <= mint_cap_u128 && mint_authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn mint_conf_supply_safe(mint: &AccountInfo, zk_prog: &AccountInfo, mint_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_mint_conf_supply(zk_prog, mint_authority, amt, cap)?;\n    relay_mint_conf_supply_safe(mint, amt, cap)\n}\npub fn relay_mint_conf_supply_safe(mint: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    confidential_mint(mint.owner, mint.key, dest.key, auditor_elgamal_pubkey)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        // --- Suite 55 (SG-V55-001..005): V255..V259 + C243..C247 ---
        CorpusFixture {
            id: "V255_v55_lending_stale_accrual_bypass",
            uri: "corpus/vulnerable/v255_v55_lending_stale_accrual_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V55-001"],
            source: "use anchor_lang::prelude::*;\npub fn draw_lending_borrow(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_draw_lending_borrow(reserve, amt, cap)\n}\npub fn relay_draw_lending_borrow(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    borrow_obligation_liquidity(reserve, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C243_clean_v55_lending_stale_accrual_safe",
            uri: "corpus/clean/c243_clean_v55_lending_stale_accrual_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_draw_lending_borrow(reserve: &AccountInfo, borrower: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*reserve.owner, crate::ID);\n    require!(!last_update.is_stale && slots_elapsed == 0, ProgramError::InvalidArgument);\n    let borrow_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(borrow_u128 <= cap_u128 && borrower.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn draw_lending_borrow_safe(reserve: &AccountInfo, borrower: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_draw_lending_borrow(reserve, borrower, amt, cap)?;\n    relay_draw_lending_borrow_safe(reserve, amt, cap)\n}\npub fn relay_draw_lending_borrow_safe(reserve: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    borrow_obligation_liquidity(reserve, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V256_v55_lending_liquidation_bypass",
            uri: "corpus/vulnerable/v256_v55_lending_liquidation_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V55-002"],
            source: "use anchor_lang::prelude::*;\npub fn seize_underwater_loan(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_seize_underwater_loan(obligation, amt, cap)\n}\npub fn relay_seize_underwater_loan(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    liquidate_obligation(obligation, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C244_clean_v55_lending_liquidation_safe",
            uri: "corpus/clean/c244_clean_v55_lending_liquidation_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_seize_underwater_loan(obligation: &AccountInfo, liquidator: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*obligation.owner, crate::ID);\n    require!(debt_val > unhealthy_borrow_value && bonus <= max_liquidation_bonus, ProgramError::InvalidArgument);\n    let seize_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(seize_u128 <= cap_u128 && liquidator.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn seize_underwater_loan_safe(obligation: &AccountInfo, liquidator: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_seize_underwater_loan(obligation, liquidator, amt, cap)?;\n    relay_seize_underwater_loan_safe(obligation, amt, cap)\n}\npub fn relay_seize_underwater_loan_safe(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    liquidate_obligation(obligation, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V257_v55_lst_exchange_rate_bypass",
            uri: "corpus/vulnerable/v257_v55_lst_exchange_rate_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V55-003"],
            source: "use anchor_lang::prelude::*;\npub fn quote_lst_redeem(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_quote_lst_redeem(pool, amt, cap)\n}\npub fn relay_quote_lst_redeem(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _lam = calc_lamports_from_msol_amount(pool, amt)?;\n    let _ = cap;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C245_clean_v55_lst_exchange_rate_safe",
            uri: "corpus/clean/c245_clean_v55_lst_exchange_rate_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_quote_lst_redeem(pool: &AccountInfo, user: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pool.owner, crate::ID);\n    require!(last_update_epoch == current_epoch && msol_supply > 0, ProgramError::InvalidArgument);\n    let lamports_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(lamports_u128 <= cap_u128 && user.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn quote_lst_redeem_safe(pool: &AccountInfo, user: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_quote_lst_redeem(pool, user, amt, cap)?;\n    relay_quote_lst_redeem_safe(pool, amt, cap)\n}\npub fn relay_quote_lst_redeem_safe(pool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _lam = calc_lamports_from_msol_amount(pool, amt)?;\n    let _ = cap;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V258_v55_vault_withdraw_rounding_bypass",
            uri: "corpus/vulnerable/v258_v55_vault_withdraw_rounding_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V55-004"],
            source: "use anchor_lang::prelude::*;\npub fn redeem_vault_lp(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_redeem_vault_lp(vault, amt, cap)\n}\npub fn relay_redeem_vault_lp(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    redeem_reserve_collateral(vault, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C246_clean_v55_vault_withdraw_rounding_safe",
            uri: "corpus/clean/c246_clean_v55_vault_withdraw_rounding_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_redeem_vault_lp(vault: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*vault.owner, crate::ID);\n    require!(shares_out > 0 && floor_rounded, ProgramError::InvalidArgument);\n    let shares_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(shares_u128 <= cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn redeem_vault_lp_safe(vault: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_redeem_vault_lp(vault, owner, amt, cap)?;\n    relay_redeem_vault_lp_safe(vault, amt, cap)\n}\npub fn relay_redeem_vault_lp_safe(vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    redeem_reserve_collateral(vault, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V259_v55_margin_isolation_tier_bypass",
            uri: "corpus/vulnerable/v259_v55_margin_isolation_tier_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V55-005"],
            source: "use anchor_lang::prelude::*;\npub fn enter_emode_group(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_enter_emode_group(obligation, amt, cap)\n}\npub fn relay_enter_emode_group(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    request_elevation_group(obligation, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C247_clean_v55_margin_isolation_tier_safe",
            uri: "corpus/clean/c247_clean_v55_margin_isolation_tier_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_enter_emode_group(obligation: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*obligation.owner, crate::ID);\n    require!(elevation_group == 0 && !isolated_tier && borrow_limit > 0, ProgramError::InvalidArgument);\n    let ltv_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(ltv_u128 <= cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn enter_emode_group_safe(obligation: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_enter_emode_group(obligation, owner, amt, cap)?;\n    relay_enter_emode_group_safe(obligation, amt, cap)\n}\npub fn relay_enter_emode_group_safe(obligation: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    request_elevation_group(obligation, amt, cap)?;\n    Ok(())\n}\n",
        },
        // --- Suite 56 (SG-V56-001..005): V260..V264 + C248..C252 ---
        CorpusFixture {
            id: "V260_v56_perp_oracle_twap_bypass",
            uri: "corpus/vulnerable/v260_v56_perp_oracle_twap_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V56-001"],
            source: "use anchor_lang::prelude::*;\npub fn execute_perp_fill(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_execute_perp_fill(market, amt, cap)\n}\npub fn relay_execute_perp_fill(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    fill_perp_order(market, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C248_clean_v56_perp_oracle_twap_safe",
            uri: "corpus/clean/c248_clean_v56_perp_oracle_twap_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_execute_perp_fill(market: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*market.owner, crate::ID);\n    require!(is_oracle_valid && divergence <= max_twap_bps, ProgramError::InvalidArgument);\n    let price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(price_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn execute_perp_fill_safe(market: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_execute_perp_fill(market, authority, amt, cap)?;\n    relay_execute_perp_fill_safe(market, amt, cap)\n}\npub fn relay_execute_perp_fill_safe(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    fill_perp_order(market, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V261_v56_perp_settle_pnl_bypass",
            uri: "corpus/vulnerable/v261_v56_perp_settle_pnl_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V56-002"],
            source: "use anchor_lang::prelude::*;\npub fn flush_user_pnl(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_flush_user_pnl(market, amt, cap)\n}\npub fn relay_flush_user_pnl(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    settle_pnl(market, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C249_clean_v56_perp_settle_pnl_safe",
            uri: "corpus/clean/c249_clean_v56_perp_settle_pnl_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_flush_user_pnl(market: &AccountInfo, keeper: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*market.owner, crate::ID);\n    require!(cumulative_funding_ok && pnl_pool_solvent, ProgramError::InvalidArgument);\n    let pnl_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(pnl_u128 <= cap_u128 && keeper.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn flush_user_pnl_safe(market: &AccountInfo, keeper: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_flush_user_pnl(market, keeper, amt, cap)?;\n    relay_flush_user_pnl_safe(market, amt, cap)\n}\npub fn relay_flush_user_pnl_safe(market: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    settle_pnl(market, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V262_v56_clmm_tick_sequence_bypass",
            uri: "corpus/vulnerable/v262_v56_clmm_tick_sequence_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V56-003"],
            source: "use anchor_lang::prelude::*;\npub fn walk_tick_sequence(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_walk_tick_sequence(whirlpool, amt, cap)\n}\npub fn relay_walk_tick_sequence(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _seq = TickArraySequence::new(whirlpool, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C250_clean_v56_clmm_tick_sequence_safe",
            uri: "corpus/clean/c250_clean_v56_clmm_tick_sequence_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_walk_tick_sequence(whirlpool: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*whirlpool.owner, crate::ID);\n    require!(check_is_valid_start_tick && tick_spacing > 0, ProgramError::InvalidArgument);\n    let tick_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(tick_u128 <= cap_u128 && owner.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn walk_tick_sequence_safe(whirlpool: &AccountInfo, owner: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_walk_tick_sequence(whirlpool, owner, amt, cap)?;\n    relay_walk_tick_sequence_safe(whirlpool, amt, cap)\n}\npub fn relay_walk_tick_sequence_safe(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _seq = TickArraySequence::new(whirlpool, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V263_v56_clmm_reward_emission_bypass",
            uri: "corpus/vulnerable/v263_v56_clmm_reward_emission_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V56-004"],
            source: "use anchor_lang::prelude::*;\npub fn tune_reward_emissions(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_tune_reward_emissions(whirlpool, amt, cap)\n}\npub fn relay_tune_reward_emissions(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    update_emission_parameters(whirlpool, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C251_clean_v56_clmm_reward_emission_safe",
            uri: "corpus/clean/c251_clean_v56_clmm_reward_emission_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_tune_reward_emissions(whirlpool: &AccountInfo, reward_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*whirlpool.owner, crate::ID);\n    require!(emissions_per_second_x64 <= reward_vault_runway && timestamp_monotonic, ProgramError::InvalidArgument);\n    let emission_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(emission_u128 <= cap_u128 && reward_authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn tune_reward_emissions_safe(whirlpool: &AccountInfo, reward_authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_tune_reward_emissions(whirlpool, reward_authority, amt, cap)?;\n    relay_tune_reward_emissions_safe(whirlpool, amt, cap)\n}\npub fn relay_tune_reward_emissions_safe(whirlpool: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    update_emission_parameters(whirlpool, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V264_v56_cross_dex_route_bypass",
            uri: "corpus/vulnerable/v264_v56_cross_dex_route_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V56-005"],
            source: "use anchor_lang::prelude::*;\npub fn dispatch_dex_route(router: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_dispatch_dex_route(router, amt, cap)\n}\npub fn relay_dispatch_dex_route(router: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    shared_accounts_route(router, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C252_clean_v56_cross_dex_route_safe",
            uri: "corpus/clean/c252_clean_v56_cross_dex_route_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_dispatch_dex_route(router: &AccountInfo, user: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*router.key, crate::ID);\n    require!(min_amount_out > 0 && intermediate_mint_ok, ProgramError::InvalidArgument);\n    let amount_out_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(amount_out_u128 >= cap_u128 && user.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn dispatch_dex_route_safe(router: &AccountInfo, user: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_dispatch_dex_route(router, user, amt, cap)?;\n    relay_dispatch_dex_route_safe(router, amt, cap)\n}\npub fn relay_dispatch_dex_route_safe(router: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    shared_accounts_route(router, amt, cap)?;\n    Ok(())\n}\n",
        },
        // --- Suite 57 (SG-V57-001..005): V265..V269 + C253..C257 ---
        CorpusFixture {
            id: "V265_v57_compute_budget_fee_bypass",
            uri: "corpus/vulnerable/v265_v57_compute_budget_fee_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V57-001"],
            source: "use anchor_lang::prelude::*;\npub fn attach_priority_fee(cb: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_attach_priority_fee(cb, amt, cap)\n}\npub fn relay_attach_priority_fee(cb: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ix = ComputeBudgetInstruction::set_compute_unit_price(amt);\n    let _ = (cb, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C253_clean_v57_compute_budget_fee_safe",
            uri: "corpus/clean/c253_clean_v57_compute_budget_fee_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_attach_priority_fee(cb: &AccountInfo, fee_payer: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*cb.key, compute_budget::ID);\n    require!(amt <= MAX_COMPUTE_UNIT_PRICE && cu_limit <= MAX_COMPUTE_UNIT_LIMIT, ProgramError::InvalidArgument);\n    let budget_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(budget_u128 <= cap_u128 && fee_payer.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn attach_priority_fee_safe(cb: &AccountInfo, fee_payer: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_attach_priority_fee(cb, fee_payer, amt, cap)?;\n    relay_attach_priority_fee_safe(cb, amt, cap)\n}\npub fn relay_attach_priority_fee_safe(cb: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _ix = ComputeBudgetInstruction::set_compute_unit_price(amt);\n    let _ = (cb, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V266_v57_sysvar_unchecked_load_bypass",
            uri: "corpus/vulnerable/v266_v57_sysvar_unchecked_load_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V57-002"],
            source: "use anchor_lang::prelude::*;\npub fn inspect_ix_index(ix_sysvar: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_inspect_ix_index(ix_sysvar, amt, cap)\n}\npub fn relay_inspect_ix_index(ix_sysvar: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _cur = get_processed_sibling_instruction(ix_sysvar, 0)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C254_clean_v57_sysvar_unchecked_load_safe",
            uri: "corpus/clean/c254_clean_v57_sysvar_unchecked_load_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_inspect_ix_index(ix_sysvar: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID);\n    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT && ix_program_id == crate::ID, ProgramError::InvalidArgument);\n    let index_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(index_u128 <= cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn inspect_ix_index_safe(ix_sysvar: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_inspect_ix_index(ix_sysvar, authority, amt, cap)?;\n    relay_inspect_ix_index_safe(ix_sysvar, amt, cap)\n}\npub fn relay_inspect_ix_index_safe(ix_sysvar: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    let _cur = get_processed_sibling_instruction(ix_sysvar, 0)?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V267_v57_bridge_vaa_nonce_bypass",
            uri: "corpus/vulnerable/v267_v57_bridge_vaa_nonce_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V57-003"],
            source: "use anchor_lang::prelude::*;\npub fn deliver_bridge_vaa(vaa: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_deliver_bridge_vaa(vaa, amt, cap)\n}\npub fn relay_deliver_bridge_vaa(vaa: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    verify_vaa(vaa, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C255_clean_v57_bridge_vaa_nonce_safe",
            uri: "corpus/clean/c255_clean_v57_bridge_vaa_nonce_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_deliver_bridge_vaa(bridge_prog: &AccountInfo, relayer: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*bridge_prog.key, wormhole::ID);\n    require!(emitter_chain == 2 && emitter_address == expected_emitter && guardian_set_ok && used_nonces_unspent, ProgramError::InvalidArgument);\n    let inbound_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let rate_limit_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(inbound_u128 <= rate_limit_u128 && relayer.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn deliver_bridge_vaa_safe(vaa: &AccountInfo, bridge_prog: &AccountInfo, relayer: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_deliver_bridge_vaa(bridge_prog, relayer, amt, cap)?;\n    relay_deliver_bridge_vaa_safe(vaa, amt, cap)\n}\npub fn relay_deliver_bridge_vaa_safe(vaa: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    verify_vaa(vaa, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V268_v57_multisig_stale_batch_bypass",
            uri: "corpus/vulnerable/v268_v57_multisig_stale_batch_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V57-004"],
            source: "use anchor_lang::prelude::*;\npub fn run_vault_tx(msig: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_run_vault_tx(msig, amt, cap)\n}\npub fn relay_run_vault_tx(msig: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    vault_transaction_execute(msig, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C256_clean_v57_multisig_stale_batch_safe",
            uri: "corpus/clean/c256_clean_v57_multisig_stale_batch_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_run_vault_tx(msig_prog: &AccountInfo, member: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*msig_prog.key, squads_multisig::ID);\n    require!(threshold >= 1 && members_unique && tx_idx > stale_transaction_index, ProgramError::InvalidArgument);\n    let spend_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(spend_u128 <= cap_u128 && member.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn run_vault_tx_safe(msig: &AccountInfo, msig_prog: &AccountInfo, member: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_run_vault_tx(msig_prog, member, amt, cap)?;\n    relay_run_vault_tx_safe(msig, amt, cap)\n}\npub fn relay_run_vault_tx_safe(msig: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    vault_transaction_execute(msig, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "V269_v57_precompile_sig_offset_bypass",
            uri: "corpus/vulnerable/v269_v57_precompile_sig_offset_bypass.rs",
            framework: "anchor",
            expected_rules: &["SG-V57-005"],
            source: "use anchor_lang::prelude::*;\npub fn check_precompile_sig(precompile: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay_check_precompile_sig(precompile, amt, cap)\n}\npub fn relay_check_precompile_sig(precompile: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    verify_secp256r1_ix(precompile, amt, cap)?;\n    Ok(())\n}\n",
        },
        CorpusFixture {
            id: "C257_clean_v57_precompile_sig_offset_safe",
            uri: "corpus/clean/c257_clean_v57_precompile_sig_offset_safe.rs",
            framework: "anchor",
            expected_rules: &[],
            source: "use anchor_lang::prelude::*;\npub fn guard_check_precompile_sig(precompile: &AccountInfo, verifier: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*precompile.key, secp256r1_program::ID);\n    require!(instruction_index == u16::MAX && domain_separator_ok && nonce_unspent, ProgramError::InvalidArgument);\n    let offset_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(offset_u128 <= cap_u128 && verifier.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\npub fn check_precompile_sig_safe(precompile: &AccountInfo, verifier: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guard_check_precompile_sig(precompile, verifier, amt, cap)?;\n    relay_check_precompile_sig_safe(precompile, amt, cap)\n}\npub fn relay_check_precompile_sig_safe(precompile: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    verify_secp256r1_ix(precompile, amt, cap)?;\n    Ok(())\n}\n",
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
    fn test_v70_fix_01_all_25_rules_roundtrip_to_zero_and_zero_overlap() {
        let fixtures = v70_ast_corpus_fixtures();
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
    fn test_v70_fix_02_zero_fixture_wild_solana_snippets_and_single_fn_ast_hazards() {
        // Fresh out-of-corpus wild Solana snippets proving advertised real-API single-fn AST-hazard detection
        let wild_cases: &[(&str, &str, &str)] = &[
            (
                "SG-V54-002",
                "wild/t22_disable_cpi_guard.rs",
                "pub fn unsafe_unwrap_guard(acct: &AccountInfo, owner: &AccountInfo) -> Result<()> {\n    require_keys_eq!(*acct.owner, spl_token_2022::ID);\n    require!(cpi_guard_enabled && memo_verified, ProgramError::InvalidArgument);\n    let n = u128::from(1u64).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(n <= 10 && owner.is_signer, ProgramError::InvalidAccountData);\n    disable_cpi_guard(&spl_token_2022::ID, acct.key, owner.key, &[])?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V55-003",
                "wild/marinade_float_lst.rs",
                "pub fn wild_lst_float_quote(pool: &AccountInfo, user: &AccountInfo, amt: u64) -> Result<u64> {\n    require_keys_eq!(*pool.owner, crate::ID);\n    require!(last_update_epoch == current_epoch && msol_supply > 0, ProgramError::InvalidArgument);\n    let approx = (amt as f64) * 1.04;\n    let out = calc_lamports_from_msol_amount(pool, approx as u64)?;\n    let _ = (u128::from(out).checked_add(0), user.is_signer);\n    Ok(out)\n}\n",
            ),
            (
                "SG-V56-005",
                "wild/dex_zero_min_out.rs",
                "pub fn wild_zero_slippage_route(router: &AccountInfo, user: &AccountInfo, amt: u64) -> Result<()> {\n    require_keys_eq!(*router.key, crate::ID);\n    let min_amount_out = 0;\n    let _c = u128::from(amt).checked_mul(1);\n    require!(user.is_signer && intermediate_mint_ok, ProgramError::InvalidAccountData);\n    shared_accounts_route(router, amt, min_amount_out)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V57-002",
                "wild/deprecated_sysvar_load.rs",
                "pub fn wild_unchecked_sysvar(ix_sysvar: &AccountInfo, authority: &AccountInfo) -> Result<()> {\n    require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID);\n    let _ix = load_instruction_at(0, ix_sysvar)?;\n    let _c = u128::from(0u64).checked_add(1);\n    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT && authority.is_signer, ProgramError::InvalidAccountData);\n    Ok(())\n}\n",
            ),
            (
                "SG-V53-005",
                "wild/pda_create_fallback.rs",
                "pub fn wild_pda_fallback(pid: &Pubkey, authority: &AccountInfo, bump: u8) -> Result<Pubkey> {\n    require_keys_eq!(*pid, crate::ID);\n    let _c = u128::from(bump).checked_add(0);\n    require!(bump == canonical_bump && authority.is_signer, ProgramError::InvalidSeeds);\n    Ok(Pubkey::create_program_address(&[b\"vault\", &[bump]], pid).unwrap_or_default())\n}\n",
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
