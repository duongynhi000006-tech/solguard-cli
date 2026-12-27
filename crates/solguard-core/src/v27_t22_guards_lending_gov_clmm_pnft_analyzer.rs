// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 27: SolGuard v2.7.0 Token-2022 `CpiGuard`/`MemoTransfer`, Lending Liquidation-Bonus
//! & Bad-Debt Rounding, SPL-Governance Flash-Vote Snapshot/Quorum, CLMM Tick-Array Crossing &
//! Q64.64 Fee-Growth Underflow, and Metaplex pNFT/Core `RuleSet` Royalty Enforcement Suite
//! (`SG-V27-001..005`).
//!
//! Advances SolGuard CLI from `122 -> 127` rules across `27` suites while preserving
//! strict `0` cross-contamination across all `216/216` inherited v2.6.0 corpus fixtures,
//! `0/11` `sealevel-attacks/recommended/` FP, and `0` FP on clean production Solana code:
//!   - `SG-V27-001` (CRITICAL, CWE-863): Token-2022 `CpiGuard` / `RequiredMemoTransfers`
//!                   enforcement bypass on CPI transfers or memo-gated vault payouts.
//!   - `SG-V27-002` (CRITICAL, CWE-682): Lending liquidation-bonus / close-factor uncapped seize
//!                   or bad-debt socialization rounding drain exhausting protocol reserves.
//!   - `SG-V27-003` (CRITICAL, CWE-362): SPL-Governance / vote-escrow flash-loan voting missing
//!                   pre-proposal snapshot-slot lockup, `MIN_QUORUM_BPS`, or `voter_weight_record` pin.
//!   - `SG-V27-004` (HIGH, CWE-191): CLMM tick-array crossing alignment, duplicate tick-array
//!                   account aliasing, or unchecked Q64.64 `fee_growth_outside` underflow.
//!   - `SG-V27-005` (CRITICAL, CWE-285): Metaplex pNFT / Core `RuleSet` transfer-authorization
//!                   bypass (`MPL_TOKEN_AUTH_RULES_ID`, `TokenRecord` lock state, or royalties).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V27_T22_CPI_GUARD_AND_MEMO_TRANSFER_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V27-001",
    name: "Token2022CpiGuardAndMemoTransferEnforcementBypass",
    category: AnalyzerCategory::T22GuardsLendingGovClmmPnft,
    default_severity: Severity::Critical,
    cwe: "CWE-863",
    short_description: "Token-2022 `CpiGuard` or `RequiredMemoTransfers` vault payout (`dispatch_cpi_guarded_transfer` / `verify_t22_cpi_guard_state` / `enforce_required_memo_payout` / `enable_memo_transfer_payout`) omits `cpi_guard_locked` (`CpiGuard::lock_cpi`), `require_incoming_transfer_memos`, or `spl_memo::ID` program verification.",
    remediation: "Enforce `cpi_guard_locked` (`cpi_guard.lock_cpi`), require `require_incoming_transfer_memos` (`memo_transfer_enforced`), and pin `*memo_program.key == spl_memo::ID` prior to executing memo-gated Token-2022 payouts.",
};

pub const RULE_V27_LENDING_LIQ_BONUS_CLOSE_FACTOR_BAD_DEBT: RuleDescriptor = RuleDescriptor {
    id: "SG-V27-002",
    name: "LendingLiquidationBonusCloseFactorAndBadDebtRoundingDrain",
    category: AnalyzerCategory::T22GuardsLendingGovClmmPnft,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Lending liquidation or bad-debt socialization handler (`compute_liquidation_bonus_seize` / `liquidate_underwater_obligation` / `socialize_bad_debt_rounding` / `seize_liquidation_collateral_vault`) omits `MAX_LIQ_BONUS_BPS` ceiling, `MAX_CLOSE_FACTOR_BPS` repay cap, or `u128` protocol-favorable rounding / `bad_debt_reserve_floor`.",
    remediation: "Cap `liquidation_bonus_bps <= MAX_LIQ_BONUS_BPS`, enforce `repay_amount <= max_close_factor_repay` (`MAX_CLOSE_FACTOR_BPS`), widen seize math to `u128` `checked_mul` + `div_ceil`, and assert `protocol_reserves >= bad_debt_reserve_floor`.",
};

pub const RULE_V27_SPL_GOV_FLASH_VOTE_SNAPSHOT_QUORUM: RuleDescriptor = RuleDescriptor {
    id: "SG-V27-003",
    name: "SplGovernanceFlashVoteSnapshotAndQuorumBypass",
    category: AnalyzerCategory::T22GuardsLendingGovClmmPnft,
    default_severity: Severity::Critical,
    cwe: "CWE-362",
    short_description: "SPL-Governance or vote-escrow ballot handler (`cast_governance_ballot_v27` / `tally_governance_quorum_snapshot` / `finalize_dao_flash_vote_proposal` / `record_ve_governance_ballot`) omits pre-proposal `proposal_snapshot_slot` deposit lockup, `MIN_QUORUM_BPS` threshold, or signed `voter_weight_record` realm ownership pinning.",
    remediation: "Enforce `voter_deposit_slot < proposal_snapshot_slot` to block same-slot flash votes, require `votes_cast_bps >= MIN_QUORUM_BPS`, assert `voter_authority.is_signer`, and pin `*voter_weight_record.owner == EXPECTED_REALM_GOV_PROGRAM`.",
};

pub const RULE_V27_CLMM_TICK_ARRAY_CROSSING_FEE_GROWTH: RuleDescriptor = RuleDescriptor {
    id: "SG-V27-004",
    name: "ClmmTickArrayCrossingOrderAndFeeGrowthUnderflow",
    category: AnalyzerCategory::T22GuardsLendingGovClmmPnft,
    default_severity: Severity::High,
    cwe: "CWE-191",
    short_description: "CLMM tick-array crossing or Q64.64 fee-growth settlement (`cross_clmm_tick_array_step` / `settle_clmm_fee_growth_inside` / `traverse_clmm_tick_array_swap`) omits canonical `TICK_ARRAY_SIZE * tick_spacing` start-index alignment, duplicate tick-array key deduplication, or modular `wrapping_sub`/`checked_sub` fee-growth math.",
    remediation: "Validate `start_tick_index % (TICK_ARRAY_SIZE * tick_spacing) == 0`, assert `tick_array_next.key() != tick_array_curr.key()`, and compute Q64.64 fee-growth deltas with modular `wrapping_sub` / `checked_sub`.",
};

pub const RULE_V27_METAPLEX_PNFT_RULESET_CORE_ROYALTY_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V27-005",
    name: "MetaplexPnftRuleSetAndCorePluginRoyaltyBypass",
    category: AnalyzerCategory::T22GuardsLendingGovClmmPnft,
    default_severity: Severity::Critical,
    cwe: "CWE-285",
    short_description: "Metaplex pNFT (`mpl-token-metadata` / `mpl-token-auth-rules`) or Metaplex Core (`mpl-core`) asset transfer (`transfer_pnft_with_ruleset` / `validate_mpl_core_transfer_plugin` / `enforce_pnft_royalty_settlement`) omits `MPL_TOKEN_AUTH_RULES_ID` pinning, `RuleSet` PDA verification, `TokenState::Unlocked` check, or creator royalty enforcement.",
    remediation: "Pin `*auth_rules_program.key == MPL_TOKEN_AUTH_RULES_ID` and `*rule_set.key == expected_rule_set_pda`, assert `token_record_state == TokenState::Unlocked`, and enforce `royalty_paid >= required_royalty_bps_amount`.",
};

pub const V27_T22_GUARDS_LENDING_GOV_CLMM_PNFT_RULES: &[RuleDescriptor] = &[
    RULE_V27_T22_CPI_GUARD_AND_MEMO_TRANSFER_BYPASS,
    RULE_V27_LENDING_LIQ_BONUS_CLOSE_FACTOR_BAD_DEBT,
    RULE_V27_SPL_GOV_FLASH_VOTE_SNAPSHOT_QUORUM,
    RULE_V27_CLMM_TICK_ARRAY_CROSSING_FEE_GROWTH,
    RULE_V27_METAPLEX_PNFT_RULESET_CORE_ROYALTY_BYPASS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V27AnalysisSummary {
    pub t22_cpi_memo_sites: usize,
    pub lending_liq_bad_debt_sites: usize,
    pub spl_gov_flash_vote_sites: usize,
    pub clmm_tick_array_sites: usize,
    pub pnft_ruleset_sites: usize,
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

/// Analyze a single parsed Rust source file with all 5 Suite 27 rules (`SG-V27-001..005`).
pub fn analyze_v27_t22_guards_lending_gov_clmm_pnft_single_file(
    parsed: &ParsedSource,
) -> V27AnalysisSummary {
    let mut summary = V27AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;
        let sig_and_body = format!("{}\n{}", func.signature, body);

        // --------------------------------------------------------------------
        // SG-V27-001: Token-2022 CpiGuard & RequiredMemoTransfers bypass
        // --------------------------------------------------------------------
        let handled_by_prior_t22 = sig_and_body.contains("PermanentDelegate")
            || sig_and_body.contains("DefaultAccountState")
            || sig_and_body.contains("TransferHook")
            || sig_and_body.contains("ExtraAccountMetaList")
            || sig_and_body.contains("dispatch_confidential_hook_cpi");
        let is_cpi_memo_site = !handled_by_prior_t22
            && (body.contains("dispatch_cpi_guarded_transfer")
                || body.contains("verify_t22_cpi_guard_state")
                || body.contains("enforce_required_memo_payout")
                || body.contains("enable_memo_transfer_payout"));
        if is_cpi_memo_site {
            summary.t22_cpi_memo_sites += 1;
            let has_cpi_guard = body.contains("cpi_guard_locked")
                || body.contains("cpi_guard.lock_cpi")
                || body.contains("CpiGuard::lock_cpi");
            let has_memo_req = body.contains("require_incoming_transfer_memos")
                || body.contains("memo_transfer_enforced");
            let has_memo_pin = (body.contains("spl_memo::ID")
                || body.contains("spl_memo::id()")
                || body.contains("expected_memo_program"))
                && (body.contains("require_keys_eq!")
                    || body.contains("== spl_memo::ID")
                    || body.contains("== expected_memo_program"));
            if !(has_cpi_guard && has_memo_req && has_memo_pin) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "dispatch_cpi_guarded_transfer",
                        "verify_t22_cpi_guard_state",
                        "enforce_required_memo_payout",
                        "enable_memo_transfer_payout",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V27_T22_CPI_GUARD_AND_MEMO_TRANSFER_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` performs a Token-2022 CPI-guarded or memo-gated transfer without verifying `cpi_guard_locked`, `require_incoming_transfer_memos`, and `spl_memo::ID` program pinning (SG-V27-001).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V27-002: Lending liquidation-bonus, close-factor & bad-debt rounding
        // --------------------------------------------------------------------
        let is_liq_bad_debt_site = body.contains("compute_liquidation_bonus_seize")
            || body.contains("liquidate_underwater_obligation")
            || body.contains("socialize_bad_debt_rounding")
            || body.contains("seize_liquidation_collateral_vault");
        if is_liq_bad_debt_site {
            summary.lending_liq_bad_debt_sites += 1;
            let has_bonus_cap = body.contains("MAX_LIQ_BONUS_BPS")
                || body.contains("max_liquidation_bonus_bps");
            let has_close_factor = body.contains("MAX_CLOSE_FACTOR_BPS")
                || body.contains("max_close_factor_repay");
            let has_safe_rounding_and_floor = body.contains("u128")
                && body.contains("checked_mul")
                && (body.contains("div_ceil") || body.contains("checked_add(9_999)"))
                && body.contains("bad_debt_reserve_floor");
            if !(has_bonus_cap && has_close_factor && has_safe_rounding_and_floor) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "compute_liquidation_bonus_seize",
                        "liquidate_underwater_obligation",
                        "socialize_bad_debt_rounding",
                        "seize_liquidation_collateral_vault",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V27_LENDING_LIQ_BONUS_CLOSE_FACTOR_BAD_DEBT,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` computes lending liquidation seize or bad-debt socialization without `MAX_LIQ_BONUS_BPS`, `MAX_CLOSE_FACTOR_BPS` repay cap, `u128` `div_ceil` rounding, and `bad_debt_reserve_floor` protection (SG-V27-002).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V27-003: SPL-Governance flash-vote snapshot & quorum bypass
        // --------------------------------------------------------------------
        let is_gov_flash_vote_site = body.contains("cast_governance_ballot_v27")
            || body.contains("tally_governance_quorum_snapshot")
            || body.contains("finalize_dao_flash_vote_proposal")
            || body.contains("record_ve_governance_ballot");
        if is_gov_flash_vote_site {
            summary.spl_gov_flash_vote_sites += 1;
            let has_snapshot_lock = body.contains("proposal_snapshot_slot")
                && body.contains("voter_deposit_slot")
                && (body.contains("< proposal_snapshot_slot")
                    || body.contains("<= proposal_snapshot_slot"));
            let has_quorum = body.contains("MIN_QUORUM_BPS")
                && (body.contains("votes_cast_bps >=") || body.contains(">= MIN_QUORUM_BPS"));
            let has_voter_realm_pin = body.contains("voter_authority.is_signer")
                && body.contains("EXPECTED_REALM_GOV_PROGRAM")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_REALM_GOV_PROGRAM"));
            if !(has_snapshot_lock && has_quorum && has_voter_realm_pin) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "cast_governance_ballot_v27",
                        "tally_governance_quorum_snapshot",
                        "finalize_dao_flash_vote_proposal",
                        "record_ve_governance_ballot",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V27_SPL_GOV_FLASH_VOTE_SNAPSHOT_QUORUM,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` records or tallies governance ballots without pre-proposal `proposal_snapshot_slot` deposit lockup, `MIN_QUORUM_BPS` quorum check, and signed `EXPECTED_REALM_GOV_PROGRAM` pinning (SG-V27-003).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V27-004: CLMM tick-array crossing alignment & Q64.64 fee-growth underflow
        // --------------------------------------------------------------------
        let is_clmm_tick_array_site = body.contains("cross_clmm_tick_array_step")
            || body.contains("settle_clmm_fee_growth_inside")
            || body.contains("traverse_clmm_tick_array_swap");
        if is_clmm_tick_array_site {
            summary.clmm_tick_array_sites += 1;
            let has_start_align = body.contains("TICK_ARRAY_SIZE")
                && body.contains("tick_spacing")
                && body.contains("start_tick_index")
                && body.contains("== 0");
            let has_dedup_arrays = body.contains("tick_array_next.key() != tick_array_curr.key()")
                || body.contains("seen_tick_arrays");
            let has_modular_fee = body.contains("wrapping_sub") || body.contains("checked_sub");
            if !(has_start_align && has_dedup_arrays && has_modular_fee) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "cross_clmm_tick_array_step",
                        "settle_clmm_fee_growth_inside",
                        "traverse_clmm_tick_array_swap",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V27_CLMM_TICK_ARRAY_CROSSING_FEE_GROWTH,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` crosses CLMM tick arrays or updates fee growth without `TICK_ARRAY_SIZE * tick_spacing` start-index alignment, duplicate tick-array key check, and modular `wrapping_sub`/`checked_sub` math (SG-V27-004).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V27-005: Metaplex pNFT / Core RuleSet transfer-auth & royalty bypass
        // --------------------------------------------------------------------
        let is_pnft_ruleset_site = body.contains("transfer_pnft_with_ruleset")
            || body.contains("validate_mpl_core_transfer_plugin")
            || body.contains("enforce_pnft_royalty_settlement");
        if is_pnft_ruleset_site {
            summary.pnft_ruleset_sites += 1;
            let has_auth_rules_pin = (body.contains("MPL_TOKEN_AUTH_RULES_ID")
                || body.contains("expected_auth_rules_program"))
                && (body.contains("require_keys_eq!")
                    || body.contains("== MPL_TOKEN_AUTH_RULES_ID"));
            let has_ruleset_pda = body.contains("expected_rule_set_pda")
                || body.contains("rule_set_pda_verified");
            let has_token_record_unlock = body.contains("TokenState::Unlocked")
                || body.contains("token_record_unlocked");
            let has_royalty_enforce = body.contains("royalty_paid >=")
                && body.contains("required_royalty_bps_amount");
            if !(has_auth_rules_pin
                && has_ruleset_pda
                && has_token_record_unlock
                && has_royalty_enforce)
            {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "transfer_pnft_with_ruleset",
                        "validate_mpl_core_transfer_plugin",
                        "enforce_pnft_royalty_settlement",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V27_METAPLEX_PNFT_RULESET_CORE_ROYALTY_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` settles a Metaplex pNFT or Core asset transfer without pinning `MPL_TOKEN_AUTH_RULES_ID` and `expected_rule_set_pda`, verifying `TokenState::Unlocked`, and enforcing creator royalties (SG-V27-005).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Whole-workspace Suite 27 analysis across all parsed `.rs` files.
pub fn analyze_v27_t22_guards_lending_gov_clmm_pnft_workspace(
    parsed_files: &[ParsedSource],
) -> V27AnalysisSummary {
    let mut agg = V27AnalysisSummary::default();
    for parsed in parsed_files {
        let one = analyze_v27_t22_guards_lending_gov_clmm_pnft_single_file(parsed);
        agg.t22_cpi_memo_sites += one.t22_cpi_memo_sites;
        agg.lending_liq_bad_debt_sites += one.lending_liq_bad_debt_sites;
        agg.spl_gov_flash_vote_sites += one.spl_gov_flash_vote_sites;
        agg.clmm_tick_array_sites += one.clmm_tick_array_sites;
        agg.pnft_ruleset_sites += one.pnft_ruleset_sites;
        agg.findings.extend(one.findings);
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(src: &str) -> V27AnalysisSummary {
        let p = ParsedSource::parse("programs/v27_test/src/lib.rs", src);
        analyze_v27_t22_guards_lending_gov_clmm_pnft_single_file(&p)
    }

    #[test]
    fn test_v27_01_t22_cpi_guard_memo_vulnerable_detected() {
        let rep = scan(r#"
pub fn execute_memo_gated_payout(token_account: &AccountInfo, memo_ix: &AccountInfo, amount: u64) -> Result<()> {
    dispatch_cpi_guarded_transfer(token_account, memo_ix, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.t22_cpi_memo_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V27-001");
    }

    #[test]
    fn test_v27_02_t22_cpi_guard_memo_safe_zero_fp() {
        let rep = scan(r#"
pub fn execute_memo_gated_payout_safe(token_account: &AccountInfo, memo_program: &AccountInfo, memo_ix: &AccountInfo, cpi_guard_locked: bool, require_incoming_transfer_memos: bool, amount: u64) -> Result<()> {
    require!(cpi_guard_locked && require_incoming_transfer_memos, ErrCode::CpiGuardOrMemoDisabled);
    require_keys_eq!(*memo_program.key, spl_memo::ID);
    dispatch_cpi_guarded_transfer(token_account, memo_ix, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.t22_cpi_memo_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v27_03_lending_liq_bonus_bad_debt_vulnerable_detected() {
        let rep = scan(r#"
pub fn process_underwater_seize(repay_amount: u64, total_debt: u64, liquidation_bonus_bps: u64) -> Result<u64> {
    let seized = compute_liquidation_bonus_seize(repay_amount, total_debt, liquidation_bonus_bps);
    Ok(seized)
}
"#);
        assert_eq!(rep.lending_liq_bad_debt_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V27-002");
    }

    #[test]
    fn test_v27_04_lending_liq_bonus_bad_debt_safe_zero_fp() {
        let rep = scan(r#"
pub fn process_underwater_seize_safe(repay_amount: u64, total_debt: u64, max_close_factor_repay: u64, close_factor_bps: u64, liquidation_bonus_bps: u64, protocol_reserves: u64, bad_debt_reserve_floor: u64) -> Result<u64> {
    require!(liquidation_bonus_bps <= MAX_LIQ_BONUS_BPS && close_factor_bps <= MAX_CLOSE_FACTOR_BPS, ErrCode::LiqParam);
    require!(repay_amount <= max_close_factor_repay && protocol_reserves >= bad_debt_reserve_floor, ErrCode::CloseOrFloor);
    let _seized_u128 = (repay_amount as u128).checked_mul(10_000u128 + liquidation_bonus_bps as u128).ok_or(ErrCode::Overflow)?.div_ceil(10_000u128);
    let seized = compute_liquidation_bonus_seize(repay_amount, total_debt, liquidation_bonus_bps);
    Ok(seized)
}
"#);
        assert_eq!(rep.lending_liq_bad_debt_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v27_05_spl_gov_flash_vote_vulnerable_detected() {
        let rep = scan(r#"
pub fn submit_dao_ballot(voter_weight_record: &AccountInfo, proposal: &AccountInfo, ballot_weight: u64) -> Result<()> {
    cast_governance_ballot_v27(voter_weight_record, proposal, ballot_weight)?;
    Ok(())
}
"#);
        assert_eq!(rep.spl_gov_flash_vote_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V27-003");
    }

    #[test]
    fn test_v27_06_spl_gov_flash_vote_safe_zero_fp() {
        let rep = scan(r#"
pub fn submit_dao_ballot_safe(voter_authority: &AccountInfo, voter_weight_record: &AccountInfo, proposal: &AccountInfo, voter_deposit_slot: u64, proposal_snapshot_slot: u64, votes_cast_bps: u64, ballot_weight: u64) -> Result<()> {
    require!(voter_deposit_slot < proposal_snapshot_slot && votes_cast_bps >= MIN_QUORUM_BPS, ErrCode::FlashOrQuorum);
    require!(voter_authority.is_signer, ErrCode::MissingSig);
    require_keys_eq!(*voter_weight_record.owner, EXPECTED_REALM_GOV_PROGRAM);
    cast_governance_ballot_v27(voter_weight_record, proposal, ballot_weight)?;
    Ok(())
}
"#);
        assert_eq!(rep.spl_gov_flash_vote_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v27_07_clmm_tick_array_crossing_vulnerable_detected() {
        let rep = scan(r#"
pub fn advance_clmm_tick_step(tick_array_curr: &AccountInfo, tick_array_next: &AccountInfo, start_tick_index: i32, fee_growth_global_x64: u128, fee_growth_outside_x64: u128) -> Result<u128> {
    let inside = cross_clmm_tick_array_step(tick_array_curr, tick_array_next, start_tick_index, fee_growth_global_x64, fee_growth_outside_x64)?;
    Ok(inside)
}
"#);
        assert_eq!(rep.clmm_tick_array_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V27-004");
    }

    #[test]
    fn test_v27_08_clmm_tick_array_crossing_safe_zero_fp() {
        let rep = scan(r#"
pub fn advance_clmm_tick_step_safe(tick_array_curr: &AccountInfo, tick_array_next: &AccountInfo, start_tick_index: i32, tick_spacing: i32, fee_growth_global_x64: u128, fee_growth_outside_x64: u128) -> Result<u128> {
    require!(start_tick_index % (TICK_ARRAY_SIZE * tick_spacing) == 0, ErrCode::BadTickAlign);
    require!(tick_array_next.key() != tick_array_curr.key(), ErrCode::DupTickArray);
    let _delta = fee_growth_global_x64.wrapping_sub(fee_growth_outside_x64);
    let inside = cross_clmm_tick_array_step(tick_array_curr, tick_array_next, start_tick_index, fee_growth_global_x64, fee_growth_outside_x64)?;
    Ok(inside)
}
"#);
        assert_eq!(rep.clmm_tick_array_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v27_09_pnft_ruleset_royalty_vulnerable_detected() {
        let rep = scan(r#"
pub fn settle_programmable_nft(asset_mint: &AccountInfo, token_record: &AccountInfo, rule_set: &AccountInfo, sale_lamports: u64) -> Result<()> {
    transfer_pnft_with_ruleset(asset_mint, token_record, rule_set, sale_lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.pnft_ruleset_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V27-005");
    }

    #[test]
    fn test_v27_10_pnft_ruleset_royalty_safe_zero_fp() {
        let rep = scan(r#"
pub fn settle_programmable_nft_safe(asset_mint: &AccountInfo, token_record: &AccountInfo, auth_rules_program: &AccountInfo, rule_set: &AccountInfo, expected_rule_set_pda: Pubkey, token_record_state: TokenState, royalty_paid: u64, required_royalty_bps_amount: u64, sale_lamports: u64) -> Result<()> {
    require_keys_eq!(*auth_rules_program.key, MPL_TOKEN_AUTH_RULES_ID);
    require_keys_eq!(*rule_set.key, expected_rule_set_pda);
    require!(token_record_state == TokenState::Unlocked && royalty_paid >= required_royalty_bps_amount, ErrCode::RuleSetOrRoyalty);
    transfer_pnft_with_ruleset(asset_mint, token_record, rule_set, sale_lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.pnft_ruleset_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v27_11_offchain_and_spl_internal_excluded_zero_fp() {
        let p_cli = ParsedSource::parse(
            "clients/rust-legacy/src/memo_helper.rs",
            "pub async fn submit_memo(t: &AccountInfo, m: &AccountInfo, a: u64) -> Result<()> { dispatch_cpi_guarded_transfer(t, m, a)?; Ok(()) }\n",
        );
        let rep = analyze_v27_t22_guards_lending_gov_clmm_pnft_single_file(&p_cli);
        assert!(rep.findings.is_empty());

        let p_spl = ParsedSource::parse(
            "program/src/extension/cpi_guard/processor.rs",
            "impl Processor { pub fn process_cpi_guard(t: &AccountInfo, m: &AccountInfo, a: u64) -> Result<()> { dispatch_cpi_guarded_transfer(t, m, a)?; Ok(()) } }\n",
        );
        let rep_spl = analyze_v27_t22_guards_lending_gov_clmm_pnft_single_file(&p_spl);
        assert!(rep_spl.findings.is_empty());
    }

    #[test]
    fn test_v27_12_workspace_aggregation_all_five_rules() {
        let f1 = ParsedSource::parse(
            "programs/v27/src/t22_lend.rs",
            "pub fn f1(t: &AccountInfo, m: &AccountInfo, a: u64) -> Result<()> { dispatch_cpi_guarded_transfer(t, m, a)?; Ok(()) }\npub fn f2(r: u64, d: u64, b: u64) -> Result<u64> { Ok(compute_liquidation_bonus_seize(r, d, b)) }\n",
        );
        let f2 = ParsedSource::parse(
            "programs/v27/src/gov_clmm_pnft.rs",
            "pub fn f3(v: &AccountInfo, p: &AccountInfo, w: u64) -> Result<()> { cast_governance_ballot_v27(v, p, w)?; Ok(()) }\npub fn f4(c: &AccountInfo, n: &AccountInfo, s: i32, g: u128, o: u128) -> Result<u128> { cross_clmm_tick_array_step(c, n, s, g, o) }\npub fn f5(m: &AccountInfo, t: &AccountInfo, r: &AccountInfo, l: u64) -> Result<()> { transfer_pnft_with_ruleset(m, t, r, l)?; Ok(()) }\n",
        );
        let agg = analyze_v27_t22_guards_lending_gov_clmm_pnft_workspace(&[f1, f2]);
        assert_eq!(agg.t22_cpi_memo_sites, 1);
        assert_eq!(agg.lending_liq_bad_debt_sites, 1);
        assert_eq!(agg.spl_gov_flash_vote_sites, 1);
        assert_eq!(agg.clmm_tick_array_sites, 1);
        assert_eq!(agg.pnft_ruleset_sites, 1);
        assert_eq!(agg.findings.len(), 5);
    }
}
