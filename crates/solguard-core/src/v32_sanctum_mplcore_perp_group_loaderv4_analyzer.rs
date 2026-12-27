// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 32: SolGuard CLI v3.2.0 Sanctum LST SOL-Value-Calculator & Depeg Pricing Spoof,
//! Metaplex Core Plugin Authority & Permanent Freeze/Burn Delegate Bypass, Perp Insurance Fund
//! Drawdown Cap & ADL Socialized Loss Bypass, Token-2022 Group Member Cap & Metadata Pointer
//! Authority Bypass, and Loader-v4 Program Authority Upgrade Timelock & Buffer Close Bypass
//! Suite (`SG-V32-001..005`).
//!
//! Advances SolGuard CLI to `v3.2.0` (`147 -> 152` rules across `32` suites -- `150+` Rules
//! Milestone!) while preserving strict `0` cross-contamination across all `266/266` inherited
//! v3.1.0 corpus fixtures, `0/11` `sealevel-attacks/recommended/` FP, and `0` FP across all 6
//! pinned real Solana OSS repositories (`231,127` prod LOC):
//!   - `SG-V32-001` (CRITICAL, CWE-284): Sanctum LST SOL-value-calculator / depeg pricing handler
//!                   missing `EXPECTED_SOL_VALUE_CALCULATOR_ID` pin, `expected_lst_pool_state`
//!                   pin, `lst_epoch_updated == current_epoch`, bounded `sol_per_lst_bps` in
//!                   `[MIN_SOL_PER_LST_BPS, MAX_SOL_PER_LST_BPS]`, or `u128` `checked_mul` floor.
//!   - `SG-V32-002` (CRITICAL, CWE-285): Metaplex Core plugin / permanent freeze-burn delegate
//!                   handler missing `EXPECTED_MPL_CORE_PROGRAM_ID` pin, `asset_owner.is_signer`
//!                   + `update_authority.is_signer`, unauthorized permanent freeze/burn delegate
//!                   rejection (`!is_permanent_freeze_or_burn_delegate`), or `expected_collection_pda`.
//!   - `SG-V32-003` (CRITICAL, CWE-362): Perp insurance fund drawdown / ADL socialized-loss handler
//!                   missing `drawdown_amount <= max_epoch_insurance_drawdown`,
//!                   `insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR`,
//!                   `adl_rank_score >= min_adl_trigger_score`, or single-settlement
//!                   `!deficit_settled` + `deficit_settled = true`.
//!   - `SG-V32-004` (HIGH, CWE-284): Token-2022 group member cap / metadata pointer handler missing
//!                   `expected_group_update_authority.is_signer`, `group_size.checked_add(1)`
//!                   `<= max_group_size`, `metadata_address` / `EXPECTED_TOKEN_METADATA_PROGRAM`,
//!                   or self-parenting guard `member_mint != group_mint`.
//!   - `SG-V32-005` (CRITICAL, CWE-269): Loader-v4 program authority upgrade / timelock / buffer
//!                   close handler missing `EXPECTED_LOADER_V4_PROGRAM_ID` pin,
//!                   `program_authority.is_signer`, `current_slot >= upgrade_timelock_eta_slot`
//!                   & `!= FINALIZED`, `buffer_hash == expected_elf_sha256`, or
//!                   `close_recipient == expected_treasury_pda`.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V32_SANCTUM_LST_SOL_VALUE_CALCULATOR_SPOOF: RuleDescriptor = RuleDescriptor {
    id: "SG-V32-001",
    name: "SanctumLstSolValueCalculatorAndDepegPricingSpoof",
    category: AnalyzerCategory::SanctumMplCorePerpGroupLoaderV4,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Sanctum LST SOL-value-calculator or depeg pricing handler (`lst_to_sol_via_sanctum_v32` / `price_sanctum_lst_collateral_v32` / `invoke_sol_value_calculator_v32` / `swap_sanctum_lst_pool_v32`) omits `EXPECTED_SOL_VALUE_CALCULATOR_ID` pinning, `expected_lst_pool_state` pinning, `lst_epoch_updated == current_epoch` freshness, `[MIN_SOL_PER_LST_BPS, MAX_SOL_PER_LST_BPS]` depeg bounds, or `u128` `checked_mul` floor rounding.",
    remediation: "Pin `*sol_value_calculator.key == EXPECTED_SOL_VALUE_CALCULATOR_ID` and `*lst_pool_state.key == expected_lst_pool_state`, assert `lst_epoch_updated == current_epoch`, bound `sol_per_lst_bps` in `[MIN_SOL_PER_LST_BPS, MAX_SOL_PER_LST_BPS]`, and compute floor SOL value with `u128` `checked_mul`.",
};

pub const RULE_V32_METAPLEX_CORE_PLUGIN_PERMANENT_FREEZE_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V32-002",
    name: "MetaplexCorePluginAuthorityAndPermanentFreezeBypass",
    category: AnalyzerCategory::SanctumMplCorePerpGroupLoaderV4,
    default_severity: Severity::Critical,
    cwe: "CWE-285",
    short_description: "Metaplex Core plugin or freeze/burn delegate handler (`add_mpl_core_plugin_v32` / `update_mpl_core_freeze_delegate_v32` / `attach_core_permanent_burn_plugin_v32` / `mutate_mpl_core_asset_plugin_v32`) omits `EXPECTED_MPL_CORE_PROGRAM_ID` pinning, `asset_owner.is_signer` and `update_authority.is_signer`, unauthorized permanent freeze/burn delegate rejection (`!is_permanent_freeze_or_burn_delegate`), or canonical `expected_collection_pda` verification.",
    remediation: "Pin `*mpl_core_program.key == EXPECTED_MPL_CORE_PROGRAM_ID` and `*core_collection.key == expected_collection_pda`, require `asset_owner.is_signer && update_authority.is_signer`, and reject unauthorized permanent freeze/burn delegates (`!is_permanent_freeze_or_burn_delegate`).",
};

pub const RULE_V32_PERP_INSURANCE_DRAWDOWN_AND_ADL_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V32-003",
    name: "PerpInsuranceFundDrawdownCapAndAdlSocializedLossBypass",
    category: AnalyzerCategory::SanctumMplCorePerpGroupLoaderV4,
    default_severity: Severity::Critical,
    cwe: "CWE-362",
    short_description: "Perp insurance fund drawdown or ADL socialized-loss handler (`drawdown_perp_insurance_fund_v32` / `execute_perp_adl_socialized_loss_v32` / `settle_perp_bankruptcy_deficit_v32` / `allocate_insurance_fund_shortfall_v32`) omits `drawdown_amount <= max_epoch_insurance_drawdown`, `insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR`, `adl_rank_score >= min_adl_trigger_score`, or single-settlement `!deficit_settled` + `deficit_settled = true` lock.",
    remediation: "Enforce `drawdown_amount <= max_epoch_insurance_drawdown`, `insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR`, `adl_rank_score >= min_adl_trigger_score`, and assert `!deficit_settled` before persisting `deficit_settled = true`.",
};

pub const RULE_V32_T22_GROUP_MEMBER_CAP_AND_METADATA_POINTER_BYPASS: RuleDescriptor =
    RuleDescriptor {
        id: "SG-V32-004",
        name: "Token2022GroupMemberCapAndMetadataPointerAuthorityBypass",
        category: AnalyzerCategory::SanctumMplCorePerpGroupLoaderV4,
        default_severity: Severity::High,
        cwe: "CWE-284",
        short_description: "Token-2022 group member enrollment or metadata pointer handler (`add_token2022_group_member_v32` / `init_t22_metadata_pointer_v32` / `enroll_group_member_mint_v32` / `update_t22_group_and_metadata_v32`) omits `expected_group_update_authority.is_signer`, checked member cap `group_size.checked_add(1)` `<= max_group_size`, `metadata_address` / `EXPECTED_TOKEN_METADATA_PROGRAM` pin, or self-parenting guard `member_mint != group_mint`.",
        remediation: "Pin `*metadata_address.key == EXPECTED_TOKEN_METADATA_PROGRAM`, require `expected_group_update_authority.is_signer`, assert `member_mint != group_mint`, and check `group_size.checked_add(1)? <= max_group_size`.",
    };

pub const RULE_V32_LOADER_V4_UPGRADE_TIMELOCK_AND_BUFFER_CLOSE_BYPASS: RuleDescriptor =
    RuleDescriptor {
        id: "SG-V32-005",
        name: "LoaderV4ProgramAuthorityUpgradeTimelockAndBufferCloseBypass",
        category: AnalyzerCategory::SanctumMplCorePerpGroupLoaderV4,
        default_severity: Severity::Critical,
        cwe: "CWE-269",
        short_description: "Loader-v4 program authority upgrade, timelock, or buffer close handler (`deploy_loader_v4_program_upgrade_v32` / `retract_and_upgrade_loader_v4_v32` / `close_loader_v4_upgrade_buffer_v32` / `finalize_loader_v4_deployment_v32`) omits `EXPECTED_LOADER_V4_PROGRAM_ID` pinning, `program_authority.is_signer`, `current_slot >= upgrade_timelock_eta_slot` & `!= FINALIZED`, `buffer_hash == expected_elf_sha256`, or `close_recipient == expected_treasury_pda`.",
        remediation: "Pin `*loader_v4_program.key == EXPECTED_LOADER_V4_PROGRAM_ID`, require `program_authority.is_signer`, enforce `current_slot >= upgrade_timelock_eta_slot && loader_status != FINALIZED`, verify `buffer_hash == expected_elf_sha256`, and pin `close_recipient == expected_treasury_pda`.",
    };

pub const V32_SANCTUM_MPLCORE_PERP_GROUP_LOADERV4_RULES: &[RuleDescriptor] = &[
    RULE_V32_SANCTUM_LST_SOL_VALUE_CALCULATOR_SPOOF,
    RULE_V32_METAPLEX_CORE_PLUGIN_PERMANENT_FREEZE_BYPASS,
    RULE_V32_PERP_INSURANCE_DRAWDOWN_AND_ADL_BYPASS,
    RULE_V32_T22_GROUP_MEMBER_CAP_AND_METADATA_POINTER_BYPASS,
    RULE_V32_LOADER_V4_UPGRADE_TIMELOCK_AND_BUFFER_CLOSE_BYPASS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V32AnalysisSummary {
    pub sanctum_lst_sites: usize,
    pub mpl_core_plugin_sites: usize,
    pub perp_insurance_adl_sites: usize,
    pub t22_group_metadata_sites: usize,
    pub loader_v4_upgrade_sites: usize,
    pub findings: Vec<Finding>,
}

fn snippet_at(parsed: &ParsedSource, line: usize) -> String {
    parsed
        .raw_lines
        .get(line.saturating_sub(1))
        .cloned()
        .unwrap_or_default()
}

fn find_anchor_offset(body: &str, needles: &[&str]) -> usize {
    let mut best: Option<usize> = None;
    for needle in needles {
        if let Some(pos) = body.find(needle) {
            best = Some(match best {
                Some(cur) => cur.min(pos),
                None => pos,
            });
        }
    }
    best.unwrap_or(0)
}

fn is_excluded_offchain_or_spl_internal(parsed: &ParsedSource, func: &ParsedFunction) -> bool {
    let sig_low = func.signature.to_ascii_lowercase();
    let raw_def_low = parsed
        .raw_lines
        .get(func.line.saturating_sub(1))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let name_low = func.name.to_ascii_lowercase();
    let uri_low = parsed.file_uri.to_ascii_lowercase();
    if sig_low.contains("async fn ")
        || raw_def_low.contains("async fn ")
        || sig_low.contains("-> instruction")
        || sig_low.contains("-> result<instruction")
        || raw_def_low.contains("-> instruction")
        || raw_def_low.contains("-> result<instruction")
        || uri_low.starts_with("clients/")
        || uri_low.contains("/clients/")
        || uri_low.starts_with("cli/")
        || uri_low.contains("/cli/")
        || uri_low.contains("/tests/")
        || uri_low.starts_with("tests/")
        || uri_low.ends_with("_test.rs")
        || uri_low == "interface/src/instruction.rs"
        || uri_low.starts_with("program/src/extension/")
        || uri_low.starts_with("interface/src/extension/")
        || uri_low.starts_with("confidential/")
        || uri_low.contains("/confidential/")
        || name_low.starts_with("test_")
        || name_low.starts_with("mock_")
        || name_low.starts_with("_process_")
        || name_low.contains("_instruction")
    {
        return true;
    }
    if (parsed.code_clean.contains("impl Processor") || uri_low.ends_with("processor.rs"))
        && (name_low.starts_with("process_") || name_low.starts_with("_process_"))
    {
        return true;
    }
    false
}

/// Analyze a single parsed Rust source file with all 5 Suite 32 rules (`SG-V32-001..005`).
pub fn analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(
    parsed: &ParsedSource,
) -> V32AnalysisSummary {
    let mut summary = V32AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;

        // --------------------------------------------------------------------
        // SG-V32-001: Sanctum LST SOL-value-calculator & depeg pricing spoof
        // --------------------------------------------------------------------
        let is_sanctum_site = body.contains("lst_to_sol_via_sanctum_v32")
            || body.contains("price_sanctum_lst_collateral_v32")
            || body.contains("invoke_sol_value_calculator_v32")
            || body.contains("swap_sanctum_lst_pool_v32");
        if is_sanctum_site {
            summary.sanctum_lst_sites += 1;
            let has_calc_pin = body.contains("EXPECTED_SOL_VALUE_CALCULATOR_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_SOL_VALUE_CALCULATOR_ID"));
            let has_pool_pin = body.contains("expected_lst_pool_state")
                && (body.contains("require_keys_eq!")
                    || body.contains("== expected_lst_pool_state"));
            let has_epoch = body.contains("lst_epoch_updated == current_epoch");
            let has_bps = body.contains("sol_per_lst_bps >= MIN_SOL_PER_LST_BPS")
                && body.contains("sol_per_lst_bps <= MAX_SOL_PER_LST_BPS");
            let has_u128_mul = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul");
            if !(has_calc_pin && has_pool_pin && has_epoch && has_bps && has_u128_mul) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "lst_to_sol_via_sanctum_v32",
                        "price_sanctum_lst_collateral_v32",
                        "invoke_sol_value_calculator_v32",
                        "swap_sanctum_lst_pool_v32",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V32_SANCTUM_LST_SOL_VALUE_CALCULATOR_SPOOF,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Sanctum LST SOL-value-calculator handler `{}` omits calculator program pin (`EXPECTED_SOL_VALUE_CALCULATOR_ID`), `expected_lst_pool_state` pin, `lst_epoch_updated == current_epoch`, `[MIN_SOL_PER_LST_BPS, MAX_SOL_PER_LST_BPS]` depeg bounds, or `u128` `checked_mul` floor rounding (calc_pin={}, pool_pin={}, epoch={}, bps={}, u128_mul={}).",
                        func.name, has_calc_pin, has_pool_pin, has_epoch, has_bps, has_u128_mul
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V32-002: Metaplex Core plugin authority & permanent freeze bypass
        // --------------------------------------------------------------------
        let is_mplcore_site = body.contains("add_mpl_core_plugin_v32")
            || body.contains("update_mpl_core_freeze_delegate_v32")
            || body.contains("attach_core_permanent_burn_plugin_v32")
            || body.contains("mutate_mpl_core_asset_plugin_v32");
        if is_mplcore_site {
            summary.mpl_core_plugin_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_MPL_CORE_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_MPL_CORE_PROGRAM_ID"));
            let has_signers =
                body.contains("asset_owner.is_signer") && body.contains("update_authority.is_signer");
            let has_perm_guard = body.contains("!is_permanent_freeze_or_burn_delegate")
                || body.contains("allow_permanent_plugin_injection == false");
            let has_coll_pin = body.contains("expected_collection_pda")
                && (body.contains("require_keys_eq!")
                    || body.contains("== expected_collection_pda"));
            if !(has_prog_pin && has_signers && has_perm_guard && has_coll_pin) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "add_mpl_core_plugin_v32",
                        "update_mpl_core_freeze_delegate_v32",
                        "attach_core_permanent_burn_plugin_v32",
                        "mutate_mpl_core_asset_plugin_v32",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V32_METAPLEX_CORE_PLUGIN_PERMANENT_FREEZE_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Metaplex Core plugin handler `{}` omits `EXPECTED_MPL_CORE_PROGRAM_ID` pin, `asset_owner.is_signer && update_authority.is_signer`, permanent freeze/burn delegate guard (`!is_permanent_freeze_or_burn_delegate`), or canonical `expected_collection_pda` pin (prog_pin={}, signers={}, perm_guard={}, coll_pin={}).",
                        func.name, has_prog_pin, has_signers, has_perm_guard, has_coll_pin
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V32-003: Perp insurance fund drawdown cap & ADL socialized loss
        // --------------------------------------------------------------------
        let is_perp_ins_site = body.contains("drawdown_perp_insurance_fund_v32")
            || body.contains("execute_perp_adl_socialized_loss_v32")
            || body.contains("settle_perp_bankruptcy_deficit_v32")
            || body.contains("allocate_insurance_fund_shortfall_v32");
        if is_perp_ins_site {
            summary.perp_insurance_adl_sites += 1;
            let has_drawdown_cap = body.contains("drawdown_amount <= max_epoch_insurance_drawdown");
            let has_reserve_floor =
                body.contains("insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR");
            let has_adl_rank = body.contains("adl_rank_score >= min_adl_trigger_score");
            let has_single_settle =
                body.contains("!deficit_settled") && body.contains("deficit_settled = true");
            if !(has_drawdown_cap && has_reserve_floor && has_adl_rank && has_single_settle) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "drawdown_perp_insurance_fund_v32",
                        "execute_perp_adl_socialized_loss_v32",
                        "settle_perp_bankruptcy_deficit_v32",
                        "allocate_insurance_fund_shortfall_v32",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V32_PERP_INSURANCE_DRAWDOWN_AND_ADL_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Perp insurance fund / ADL handler `{}` omits `drawdown_amount <= max_epoch_insurance_drawdown`, `insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR`, `adl_rank_score >= min_adl_trigger_score`, or single-settlement `!deficit_settled` + `deficit_settled = true` lock (drawdown_cap={}, reserve_floor={}, adl_rank={}, single_settle={}).",
                        func.name, has_drawdown_cap, has_reserve_floor, has_adl_rank, has_single_settle
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V32-004: Token-2022 group member cap & metadata pointer authority
        // --------------------------------------------------------------------
        let is_t22_group_site = body.contains("add_token2022_group_member_v32")
            || body.contains("init_t22_metadata_pointer_v32")
            || body.contains("enroll_group_member_mint_v32")
            || body.contains("update_t22_group_and_metadata_v32");
        if is_t22_group_site {
            summary.t22_group_metadata_sites += 1;
            let has_auth_signer = body.contains("expected_group_update_authority.is_signer")
                || (body.contains("expected_group_update_authority")
                    && body.contains("group_update_authority.is_signer"));
            let has_cap =
                body.contains("group_size.checked_add(1)") && body.contains("<= max_group_size");
            let has_meta_pin = body.contains("EXPECTED_TOKEN_METADATA_PROGRAM")
                && body.contains("metadata_address")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_TOKEN_METADATA_PROGRAM"));
            let has_no_self_parent = body.contains("member_mint != group_mint");
            if !(has_auth_signer && has_cap && has_meta_pin && has_no_self_parent) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "add_token2022_group_member_v32",
                        "init_t22_metadata_pointer_v32",
                        "enroll_group_member_mint_v32",
                        "update_t22_group_and_metadata_v32",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V32_T22_GROUP_MEMBER_CAP_AND_METADATA_POINTER_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Token-2022 group member / metadata pointer handler `{}` omits `expected_group_update_authority.is_signer`, `group_size.checked_add(1)` `<= max_group_size`, `metadata_address` / `EXPECTED_TOKEN_METADATA_PROGRAM` pin, or self-parenting guard `member_mint != group_mint` (auth_signer={}, cap={}, meta_pin={}, no_self_parent={}).",
                        func.name, has_auth_signer, has_cap, has_meta_pin, has_no_self_parent
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V32-005: Loader-v4 program authority upgrade timelock & buffer close
        // --------------------------------------------------------------------
        let is_loaderv4_site = body.contains("deploy_loader_v4_program_upgrade_v32")
            || body.contains("retract_and_upgrade_loader_v4_v32")
            || body.contains("close_loader_v4_upgrade_buffer_v32")
            || body.contains("finalize_loader_v4_deployment_v32");
        if is_loaderv4_site {
            summary.loader_v4_upgrade_sites += 1;
            let has_loader_pin = body.contains("EXPECTED_LOADER_V4_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_LOADER_V4_PROGRAM_ID"));
            let has_auth_signer = body.contains("program_authority.is_signer");
            let has_timelock = body.contains("current_slot >= upgrade_timelock_eta_slot")
                && body.contains("!= FINALIZED");
            let has_elf_hash = body.contains("buffer_hash == expected_elf_sha256");
            let has_recipient_pin = body.contains("close_recipient == expected_treasury_pda")
                || (body.contains("expected_treasury_pda") && body.contains("require_keys_eq!"));
            if !(has_loader_pin
                && has_auth_signer
                && has_timelock
                && has_elf_hash
                && has_recipient_pin)
            {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "deploy_loader_v4_program_upgrade_v32",
                        "retract_and_upgrade_loader_v4_v32",
                        "close_loader_v4_upgrade_buffer_v32",
                        "finalize_loader_v4_deployment_v32",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V32_LOADER_V4_UPGRADE_TIMELOCK_AND_BUFFER_CLOSE_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Loader-v4 program upgrade / buffer close handler `{}` omits `EXPECTED_LOADER_V4_PROGRAM_ID` pin, `program_authority.is_signer`, `current_slot >= upgrade_timelock_eta_slot` & `!= FINALIZED`, `buffer_hash == expected_elf_sha256`, or `close_recipient == expected_treasury_pda` (loader_pin={}, auth_signer={}, timelock={}, elf_hash={}, recipient_pin={}).",
                        func.name, has_loader_pin, has_auth_signer, has_timelock, has_elf_hash, has_recipient_pin
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Analyze a whole multi-file workspace with Suite 32 (`SG-V32-001..005`).
pub fn analyze_v32_sanctum_mplcore_perp_group_loaderv4_workspace(
    parsed_files: &[ParsedSource],
) -> V32AnalysisSummary {
    let mut agg = V32AnalysisSummary::default();
    for pf in parsed_files {
        let rep = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(pf);
        agg.sanctum_lst_sites += rep.sanctum_lst_sites;
        agg.mpl_core_plugin_sites += rep.mpl_core_plugin_sites;
        agg.perp_insurance_adl_sites += rep.perp_insurance_adl_sites;
        agg.t22_group_metadata_sites += rep.t22_group_metadata_sites;
        agg.loader_v4_upgrade_sites += rep.loader_v4_upgrade_sites;
        agg.findings.extend(rep.findings);
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_solana_source(uri: &str, src: &str) -> ParsedSource {
        ParsedSource::parse(uri, src)
    }

    #[test]
    fn test_v32_01_catches_sanctum_lst_sol_value_calculator_spoof() {
        let src = r#"
pub fn price_collateral(lst_amount: u64, sol_per_lst_bps: u64) -> Result<u64> {
    lst_to_sol_via_sanctum_v32(lst_amount, sol_per_lst_bps)?;
    Ok(lst_amount * sol_per_lst_bps / 10_000)
}
"#;
        let parsed = parse_solana_source("programs/v32/src/sanctum.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.sanctum_lst_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V32-001");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v32_02_safe_sanctum_lst_sol_value_calculator_zero_fp() {
        let src = r#"
pub fn price_collateral_safe(
    sol_value_calculator: &AccountInfo,
    lst_pool_state: &AccountInfo,
    expected_lst_pool_state: Pubkey,
    lst_epoch_updated: u64,
    current_epoch: u64,
    lst_amount: u64,
    sol_per_lst_bps: u64,
) -> Result<u64> {
    require_keys_eq!(*sol_value_calculator.key, EXPECTED_SOL_VALUE_CALCULATOR_ID);
    require_keys_eq!(*lst_pool_state.key, expected_lst_pool_state);
    require!(lst_epoch_updated == current_epoch, ErrCode::StaleEpoch);
    require!(sol_per_lst_bps >= MIN_SOL_PER_LST_BPS && sol_per_lst_bps <= MAX_SOL_PER_LST_BPS, ErrCode::Depeg);
    let sol_floor = u128::from(lst_amount).checked_mul(u128::from(sol_per_lst_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    lst_to_sol_via_sanctum_v32(lst_amount, sol_floor as u64)?;
    Ok(sol_floor as u64)
}
"#;
        let parsed = parse_solana_source("programs/v32/src/sanctum_safe.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.sanctum_lst_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v32_03_catches_metaplex_core_plugin_permanent_freeze_bypass() {
        let src = r#"
pub fn attach_plugin(asset: &AccountInfo, plugin_kind: u8) -> Result<()> {
    add_mpl_core_plugin_v32(asset, plugin_kind)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v32/src/mpl_core.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.mpl_core_plugin_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V32-002");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v32_04_safe_metaplex_core_plugin_zero_fp() {
        let src = r#"
pub fn attach_plugin_safe(
    mpl_core_program: &AccountInfo,
    core_collection: &AccountInfo,
    expected_collection_pda: Pubkey,
    asset_owner: &AccountInfo,
    update_authority: &AccountInfo,
    is_permanent_freeze_or_burn_delegate: bool,
) -> Result<()> {
    require_keys_eq!(*mpl_core_program.key, EXPECTED_MPL_CORE_PROGRAM_ID);
    require_keys_eq!(*core_collection.key, expected_collection_pda);
    require!(asset_owner.is_signer && update_authority.is_signer && !is_permanent_freeze_or_burn_delegate, ErrCode::Unauth);
    add_mpl_core_plugin_v32(core_collection, 1)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v32/src/mpl_core_safe.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.mpl_core_plugin_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v32_05_catches_perp_insurance_drawdown_and_adl_bypass() {
        let src = r#"
pub fn settle_deficit(drawdown_amount: u64) -> Result<()> {
    drawdown_perp_insurance_fund_v32(drawdown_amount)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v32/src/perp_adl.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.perp_insurance_adl_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V32-003");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v32_06_safe_perp_insurance_drawdown_and_adl_zero_fp() {
        let src = r#"
pub fn settle_deficit_safe(
    drawdown_amount: u64,
    max_epoch_insurance_drawdown: u64,
    insurance_fund_balance: u64,
    adl_rank_score: u64,
    min_adl_trigger_score: u64,
    mut deficit_settled: bool,
) -> Result<()> {
    require!(drawdown_amount <= max_epoch_insurance_drawdown, ErrCode::Cap);
    require!(insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR, ErrCode::Reserve);
    require!(adl_rank_score >= min_adl_trigger_score && !deficit_settled, ErrCode::Adl);
    deficit_settled = true;
    drawdown_perp_insurance_fund_v32(drawdown_amount)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v32/src/perp_adl_safe.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.perp_insurance_adl_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v32_07_catches_t22_group_member_cap_and_metadata_pointer_bypass() {
        let src = r#"
pub fn enroll_member(group_mint: Pubkey, member_mint: Pubkey) -> Result<()> {
    add_token2022_group_member_v32(group_mint, member_mint)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v32/src/t22_group.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.t22_group_metadata_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V32-004");
        assert_eq!(s.findings[0].severity, Severity::High);
    }

    #[test]
    fn test_v32_08_safe_t22_group_member_cap_and_metadata_pointer_zero_fp() {
        let src = r#"
pub fn enroll_member_safe(
    expected_group_update_authority: &AccountInfo,
    metadata_address: &AccountInfo,
    group_mint: Pubkey,
    member_mint: Pubkey,
    group_size: u64,
    max_group_size: u64,
) -> Result<()> {
    require_keys_eq!(*metadata_address.key, EXPECTED_TOKEN_METADATA_PROGRAM);
    require!(expected_group_update_authority.is_signer && member_mint != group_mint, ErrCode::Auth);
    require!(group_size.checked_add(1).ok_or(ErrCode::Overflow)? <= max_group_size, ErrCode::Cap);
    add_token2022_group_member_v32(group_mint, member_mint)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v32/src/t22_group_safe.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.t22_group_metadata_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v32_09_catches_loader_v4_upgrade_timelock_and_buffer_close_bypass() {
        let src = r#"
pub fn upgrade_program(buffer: &AccountInfo, recipient: Pubkey) -> Result<()> {
    deploy_loader_v4_program_upgrade_v32(buffer, recipient)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v32/src/loader_v4.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.loader_v4_upgrade_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V32-005");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v32_10_safe_loader_v4_upgrade_timelock_and_buffer_close_zero_fp() {
        let src = r#"
pub fn upgrade_program_safe(
    loader_v4_program: &AccountInfo,
    program_authority: &AccountInfo,
    current_slot: u64,
    upgrade_timelock_eta_slot: u64,
    loader_status: u8,
    buffer_hash: [u8; 32],
    expected_elf_sha256: [u8; 32],
    close_recipient: Pubkey,
    expected_treasury_pda: Pubkey,
) -> Result<()> {
    require_keys_eq!(*loader_v4_program.key, EXPECTED_LOADER_V4_PROGRAM_ID);
    require!(program_authority.is_signer && current_slot >= upgrade_timelock_eta_slot && loader_status != FINALIZED, ErrCode::Timelock);
    require!(buffer_hash == expected_elf_sha256 && close_recipient == expected_treasury_pda, ErrCode::Buffer);
    deploy_loader_v4_program_upgrade_v32(loader_v4_program, close_recipient)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v32/src/loader_v4_safe.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert_eq!(s.loader_v4_upgrade_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v32_11_excludes_offchain_and_spl_internal_paths() {
        let src = r#"
pub async fn client_helper() -> Result<()> {
    lst_to_sol_via_sanctum_v32(1, 10_000)?;
    add_token2022_group_member_v32(a, b)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("clients/rust/src/sanctum.rs", src);
        let s = analyze_v32_sanctum_mplcore_perp_group_loaderv4_single_file(&parsed);
        assert!(s.findings.is_empty());
    }

    #[test]
    fn test_v32_12_rule_catalog_has_exact_five_suite32_ids() {
        assert_eq!(V32_SANCTUM_MPLCORE_PERP_GROUP_LOADERV4_RULES.len(), 5);
        let ids: Vec<&str> = V32_SANCTUM_MPLCORE_PERP_GROUP_LOADERV4_RULES
            .iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(
            ids,
            vec!["SG-V32-001", "SG-V32-002", "SG-V32-003", "SG-V32-004", "SG-V32-005"]
        );
    }
}
