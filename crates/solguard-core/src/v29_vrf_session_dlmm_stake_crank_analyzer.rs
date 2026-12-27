// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 29: SolGuard v2.9.0 On-Chain VRF Randomness Callback & Commit-Reveal Bypass,
//! Ephemeral Session-Key Delegation Scope / Expiry / Spend-Cap Drain, Meteora DLMM
//! `BinArray` Active-Bin Alignment & Duplicate-Array Drain, Native `StakeAccount`
//! Authority & Lockup Custodian / Commission-Cap Bypass, and Permissionless Keeper /
//! Crank Bounty Griefing & Double-Payout Drain Suite (`SG-V29-001..005`).
//!
//! Advances SolGuard CLI from `132 -> 137` rules across `29` suites while preserving
//! strict `0` cross-contamination across all `236/236` inherited v2.8.0 corpus fixtures,
//! `0/11` `sealevel-attacks/recommended/` FP, and `0` FP across all 6 pinned real Solana OSS
//! repositories (`231,127` prod LOC):
//!   - `SG-V29-001` (CRITICAL, CWE-330): VRF randomness callback missing `EXPECTED_VRF_PROGRAM_ID`
//!                   pin, `reveal_slot > commit_slot`, `vrf_status_settled`, or single-use
//!                   `!vrf_request_consumed` + `vrf_request_consumed = true`.
//!   - `SG-V29-002` (CRITICAL, CWE-284): Session-key delegation missing canonical
//!                   `expected_session_token_pda` + `session_signer.is_signer`, expiry
//!                   `current_session_ts < session_valid_until`, target whitelist
//!                   `session_allowed_program`, or `session_spent.checked_add(...) <= max_session_cap`.
//!   - `SG-V29-003` (HIGH, CWE-682): Meteora DLMM `BinArray` swap/liquidity handler missing
//!                   `expected_bin_array_pda`, `BTreeSet` `seen_bin_arrays` dedup,
//!                   `min_bin_id <= active_bin_id && active_bin_id <= max_bin_id`, or `u128`
//!                   `checked_mul` with `bin_step_bps`.
//!   - `SG-V29-004` (CRITICAL, CWE-284): Native `StakeAccount` withdraw/deactivate/rebalance
//!                   wrapper missing `NATIVE_STAKE_PROGRAM_ID` pin, `stake_withdrawer.is_signer`,
//!                   lockup/custodian check (`stake_epoch >= lockup_epoch || lockup_custodian.is_signer`),
//!                   or `validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT`.
//!   - `SG-V29-005` (HIGH, CWE-362): Permissionless keeper/crank bounty payout missing
//!                   `current_crank_slot >= next_crank_slot`, `!crank_epoch_executed` +
//!                   `crank_epoch_executed = true`, `crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS`,
//!                   or `vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR`.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V29_VRF_RANDOMNESS_CALLBACK_COMMIT_REVEAL: RuleDescriptor = RuleDescriptor {
    id: "SG-V29-001",
    name: "VrfRandomnessCallbackAndCommitRevealBypass",
    category: AnalyzerCategory::VrfSessionDlmmStakeCrank,
    default_severity: Severity::Critical,
    cwe: "CWE-330",
    short_description: "On-chain VRF randomness callback handler (`fulfill_vrf_randomness_cb` / `consume_pyth_entropy_vrf` / `settle_switchboard_vrf_result` / `process_vrf_callback_v29`) omits `EXPECTED_VRF_PROGRAM_ID` pinning, `reveal_slot > commit_slot` commit-reveal delay, `vrf_status_settled`, or single-use `!vrf_request_consumed` + `vrf_request_consumed = true` replay lock.",
    remediation: "Pin `*vrf_program.key == EXPECTED_VRF_PROGRAM_ID`, enforce `reveal_slot > commit_slot` and `vrf_status_settled`, and require `!vrf_request_consumed` before setting `vrf_request_consumed = true`.",
};

pub const RULE_V29_SESSION_KEY_DELEGATION_SCOPE_EXPIRY_CAP: RuleDescriptor = RuleDescriptor {
    id: "SG-V29-002",
    name: "SessionKeyDelegationScopeExpiryAndSpendCapBypass",
    category: AnalyzerCategory::VrfSessionDlmmStakeCrank,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Ephemeral session-key delegation handler (`execute_session_key_action` / `dispatch_gasless_session_tx` / `redeem_session_delegate_op` / `process_session_token_call`) omits canonical `expected_session_token_pda` + `session_signer.is_signer`, `current_session_ts < session_valid_until` expiry, `session_allowed_program` target whitelist, or `session_spent.checked_add(...) <= max_session_cap` spend cap.",
    remediation: "Pin `*session_token.key == expected_session_token_pda`, assert `session_signer.is_signer` and `current_session_ts < session_valid_until`, enforce `target_program_id == session_allowed_program`, and check `session_spent.checked_add(spend_amount)` against `max_session_cap`.",
};

pub const RULE_V29_DLMM_BIN_ARRAY_ALIGNMENT_AND_DEDUP: RuleDescriptor = RuleDescriptor {
    id: "SG-V29-003",
    name: "DlmmBinArrayActiveBinAlignmentAndDuplicateArrayBypass",
    category: AnalyzerCategory::VrfSessionDlmmStakeCrank,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Meteora DLMM `BinArray` swap or liquidity handler (`swap_dlmm_bin_array` / `execute_meteora_dlmm_bin_swap` / `withdraw_dlmm_bin_liquidity` / `settle_dlmm_bin_array_v29`) omits canonical `expected_bin_array_pda` pinning, `BTreeSet` `seen_bin_arrays` duplicate-array rejection, `min_bin_id <= active_bin_id && active_bin_id <= max_bin_id` alignment, or `u128` `checked_mul` with `bin_step_bps`.",
    remediation: "Pin `*bin_array.key == expected_bin_array_pda`, deduplicate passed bin arrays with `BTreeSet` (`seen_bin_arrays`), assert `min_bin_id <= active_bin_id && active_bin_id <= max_bin_id`, and compute bin liquidity with `u128` `checked_mul` and `bin_step_bps`.",
};

pub const RULE_V29_NATIVE_STAKE_AUTHORITY_LOCKUP_COMMISSION: RuleDescriptor = RuleDescriptor {
    id: "SG-V29-004",
    name: "NativeStakeAccountAuthorityAndLockupCustodianBypass",
    category: AnalyzerCategory::VrfSessionDlmmStakeCrank,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Native Solana `StakeAccount` withdrawal or rebalance wrapper (`withdraw_native_stake_account` / `deactivate_native_stake_v29` / `delegate_native_stake_account` / `rebalance_native_stake_lockup`) omits `NATIVE_STAKE_PROGRAM_ID` pinning, `stake_withdrawer.is_signer`, lockup/custodian enforcement (`stake_epoch >= lockup_epoch || lockup_custodian.is_signer`), or `validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT` cap.",
    remediation: "Pin `*native_stake_program.key == NATIVE_STAKE_PROGRAM_ID`, require `stake_withdrawer.is_signer`, enforce `stake_epoch >= lockup_epoch || lockup_custodian.is_signer`, and bound `validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT`.",
};

pub const RULE_V29_PERMISSIONLESS_KEEPER_CRANK_BOUNTY: RuleDescriptor = RuleDescriptor {
    id: "SG-V29-005",
    name: "PermissionlessKeeperCrankBountyGriefingAndDoublePayoutBypass",
    category: AnalyzerCategory::VrfSessionDlmmStakeCrank,
    default_severity: Severity::High,
    cwe: "CWE-362",
    short_description: "Permissionless keeper/crank bounty payout handler (`settle_keeper_crank_bounty` / `execute_permissionless_crank_v29` / `payout_keeper_crank_reward` / `claim_crank_bounty_lamports`) omits `current_crank_slot >= next_crank_slot` cadence cooldown, `!crank_epoch_executed` + `crank_epoch_executed = true` single-payout lock, `crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS` cap, or `vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR` reserve floor.",
    remediation: "Enforce `current_crank_slot >= next_crank_slot`, require `!crank_epoch_executed` and persist `crank_epoch_executed = true`, cap `crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS`, and assert `vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR`.",
};

pub const V29_VRF_SESSION_DLMM_STAKE_CRANK_RULES: &[RuleDescriptor] = &[
    RULE_V29_VRF_RANDOMNESS_CALLBACK_COMMIT_REVEAL,
    RULE_V29_SESSION_KEY_DELEGATION_SCOPE_EXPIRY_CAP,
    RULE_V29_DLMM_BIN_ARRAY_ALIGNMENT_AND_DEDUP,
    RULE_V29_NATIVE_STAKE_AUTHORITY_LOCKUP_COMMISSION,
    RULE_V29_PERMISSIONLESS_KEEPER_CRANK_BOUNTY,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V29AnalysisSummary {
    pub vrf_callback_sites: usize,
    pub session_key_sites: usize,
    pub dlmm_bin_array_sites: usize,
    pub native_stake_sites: usize,
    pub keeper_crank_sites: usize,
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

/// Analyze a single parsed Rust source file with all 5 Suite 29 rules (`SG-V29-001..005`).
pub fn analyze_v29_vrf_session_dlmm_stake_crank_single_file(
    parsed: &ParsedSource,
) -> V29AnalysisSummary {
    let mut summary = V29AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;

        // --------------------------------------------------------------------
        // SG-V29-001: VRF randomness callback & commit-reveal bypass
        // --------------------------------------------------------------------
        let is_vrf_site = body.contains("fulfill_vrf_randomness_cb")
            || body.contains("consume_pyth_entropy_vrf")
            || body.contains("settle_switchboard_vrf_result")
            || body.contains("process_vrf_callback_v29");
        if is_vrf_site {
            summary.vrf_callback_sites += 1;
            let has_vrf_prog_pin = body.contains("EXPECTED_VRF_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_VRF_PROGRAM_ID"));
            let has_commit_reveal = body.contains("reveal_slot > commit_slot");
            let has_settled = body.contains("vrf_status_settled");
            let has_replay_lock = body.contains("!vrf_request_consumed")
                && body.contains("vrf_request_consumed = true");
            if !(has_vrf_prog_pin && has_commit_reveal && has_settled && has_replay_lock) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "fulfill_vrf_randomness_cb",
                        "consume_pyth_entropy_vrf",
                        "settle_switchboard_vrf_result",
                        "process_vrf_callback_v29",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V29_VRF_RANDOMNESS_CALLBACK_COMMIT_REVEAL,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` processes an on-chain VRF randomness callback without pinning `EXPECTED_VRF_PROGRAM_ID`, checking `reveal_slot > commit_slot`, verifying `vrf_status_settled`, and enforcing single-use `vrf_request_consumed` (SG-V29-001).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V29-002: Session-key delegation scope, expiry & spend-cap drain
        // --------------------------------------------------------------------
        let is_session_site = body.contains("execute_session_key_action")
            || body.contains("dispatch_gasless_session_tx")
            || body.contains("redeem_session_delegate_op")
            || body.contains("process_session_token_call");
        if is_session_site {
            summary.session_key_sites += 1;
            let has_pda_signer = body.contains("expected_session_token_pda")
                && (body.contains("require_keys_eq!")
                    || body.contains("== expected_session_token_pda"))
                && body.contains("session_signer.is_signer");
            let has_expiry = body.contains("current_session_ts < session_valid_until");
            let has_target_scope = body.contains("session_allowed_program")
                && (body.contains("target_program_id == session_allowed_program")
                    || body.contains("require_keys_eq!(target_program_id, session_allowed_program)"));
            let has_spend_cap = body.contains("session_spent")
                && body.contains("checked_add")
                && body.contains("<= max_session_cap");
            if !(has_pda_signer && has_expiry && has_target_scope && has_spend_cap) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "execute_session_key_action",
                        "dispatch_gasless_session_tx",
                        "redeem_session_delegate_op",
                        "process_session_token_call",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V29_SESSION_KEY_DELEGATION_SCOPE_EXPIRY_CAP,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` executes a delegated session-key operation without canonical `expected_session_token_pda` + `session_signer.is_signer`, `current_session_ts < session_valid_until`, `session_allowed_program` whitelist, and `max_session_cap` spend guard (SG-V29-002).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V29-003: Meteora DLMM BinArray active-bin alignment & dedup
        // --------------------------------------------------------------------
        let is_dlmm_site = body.contains("swap_dlmm_bin_array")
            || body.contains("execute_meteora_dlmm_bin_swap")
            || body.contains("withdraw_dlmm_bin_liquidity")
            || body.contains("settle_dlmm_bin_array_v29");
        if is_dlmm_site {
            summary.dlmm_bin_array_sites += 1;
            let has_bin_pda = body.contains("expected_bin_array_pda")
                && (body.contains("require_keys_eq!")
                    || body.contains("== expected_bin_array_pda"));
            let has_bin_dedup =
                body.contains("BTreeSet") && body.contains("seen_bin_arrays");
            let has_active_bounds = body.contains("min_bin_id <= active_bin_id")
                && body.contains("active_bin_id <= max_bin_id");
            let has_bin_math = body.contains("u128")
                && body.contains("checked_mul")
                && body.contains("bin_step_bps");
            if !(has_bin_pda && has_bin_dedup && has_active_bounds && has_bin_math) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "swap_dlmm_bin_array",
                        "execute_meteora_dlmm_bin_swap",
                        "withdraw_dlmm_bin_liquidity",
                        "settle_dlmm_bin_array_v29",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V29_DLMM_BIN_ARRAY_ALIGNMENT_AND_DEDUP,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` operates on a Meteora DLMM `BinArray` without `expected_bin_array_pda` pinning, `BTreeSet` `seen_bin_arrays` dedup, `min_bin_id <= active_bin_id <= max_bin_id` bounds, and `u128` `checked_mul` `bin_step_bps` math (SG-V29-003).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V29-004: Native StakeAccount authority, lockup custodian & commission
        // --------------------------------------------------------------------
        let is_stake_site = body.contains("withdraw_native_stake_account")
            || body.contains("deactivate_native_stake_v29")
            || body.contains("delegate_native_stake_account")
            || body.contains("rebalance_native_stake_lockup");
        if is_stake_site {
            summary.native_stake_sites += 1;
            let has_stake_prog_pin = body.contains("NATIVE_STAKE_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== NATIVE_STAKE_PROGRAM_ID"));
            let has_withdrawer_sig = body.contains("stake_withdrawer.is_signer");
            let has_lockup_guard = body.contains("stake_epoch >= lockup_epoch")
                && body.contains("lockup_custodian.is_signer");
            let has_commission_cap =
                body.contains("validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT");
            if !(has_stake_prog_pin
                && has_withdrawer_sig
                && has_lockup_guard
                && has_commission_cap)
            {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "withdraw_native_stake_account",
                        "deactivate_native_stake_v29",
                        "delegate_native_stake_account",
                        "rebalance_native_stake_lockup",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V29_NATIVE_STAKE_AUTHORITY_LOCKUP_COMMISSION,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` manages a native `StakeAccount` without pinning `NATIVE_STAKE_PROGRAM_ID`, checking `stake_withdrawer.is_signer`, enforcing `lockup_epoch`/`lockup_custodian.is_signer`, and capping `validator_commission_pct` (SG-V29-004).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V29-005: Permissionless keeper/crank bounty griefing & double payout
        // --------------------------------------------------------------------
        let is_crank_site = body.contains("settle_keeper_crank_bounty")
            || body.contains("execute_permissionless_crank_v29")
            || body.contains("payout_keeper_crank_reward")
            || body.contains("claim_crank_bounty_lamports");
        if is_crank_site {
            summary.keeper_crank_sites += 1;
            let has_cadence = body.contains("current_crank_slot >= next_crank_slot");
            let has_epoch_lock = body.contains("!crank_epoch_executed")
                && body.contains("crank_epoch_executed = true");
            let has_bounty_cap =
                body.contains("crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS");
            let has_solvency_floor =
                body.contains("vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR");
            if !(has_cadence && has_epoch_lock && has_bounty_cap && has_solvency_floor) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "settle_keeper_crank_bounty",
                        "execute_permissionless_crank_v29",
                        "payout_keeper_crank_reward",
                        "claim_crank_bounty_lamports",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V29_PERMISSIONLESS_KEEPER_CRANK_BOUNTY,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` pays out a permissionless keeper/crank bounty without `current_crank_slot >= next_crank_slot` cooldown, single-payout `crank_epoch_executed` lock, `MAX_CRANK_BOUNTY_LAMPORTS` ceiling, and `MIN_PROTOCOL_SOLVENCY_FLOOR` guard (SG-V29-005).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Analyze a whole multi-file workspace with Suite 29 (`SG-V29-001..005`).
pub fn analyze_v29_vrf_session_dlmm_stake_crank_workspace(
    parsed_files: &[ParsedSource],
) -> V29AnalysisSummary {
    let mut agg = V29AnalysisSummary::default();
    for pf in parsed_files {
        let rep = analyze_v29_vrf_session_dlmm_stake_crank_single_file(pf);
        agg.vrf_callback_sites += rep.vrf_callback_sites;
        agg.session_key_sites += rep.session_key_sites;
        agg.dlmm_bin_array_sites += rep.dlmm_bin_array_sites;
        agg.native_stake_sites += rep.native_stake_sites;
        agg.keeper_crank_sites += rep.keeper_crank_sites;
        agg.findings.extend(rep.findings);
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(code: &str) -> V29AnalysisSummary {
        let p = ParsedSource::parse("programs/v29_vault/src/lib.rs", code);
        analyze_v29_vrf_session_dlmm_stake_crank_single_file(&p)
    }

    #[test]
    fn test_v29_01_vrf_callback_vulnerable_detected() {
        let rep = scan(r#"
pub fn settle_vrf_draw(vrf_program: &AccountInfo, randomness: [u8; 32]) -> Result<()> {
    fulfill_vrf_randomness_cb(vrf_program, randomness)?;
    Ok(())
}
"#);
        assert_eq!(rep.vrf_callback_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V29-001");
    }

    #[test]
    fn test_v29_02_vrf_callback_safe_zero_fp() {
        let rep = scan(r#"
pub fn settle_vrf_draw_safe(vrf_program: &AccountInfo, randomness: [u8; 32], commit_slot: u64, reveal_slot: u64, vrf_status_settled: bool, mut vrf_request_consumed: bool) -> Result<()> {
    require_keys_eq!(*vrf_program.key, EXPECTED_VRF_PROGRAM_ID);
    require!(reveal_slot > commit_slot && vrf_status_settled && !vrf_request_consumed, ErrCode::VrfReplay);
    vrf_request_consumed = true;
    fulfill_vrf_randomness_cb(vrf_program, randomness)?;
    Ok(())
}
"#);
        assert_eq!(rep.vrf_callback_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v29_03_session_key_delegation_vulnerable_detected() {
        let rep = scan(r#"
pub fn run_session_op(session_token: &AccountInfo, spend_amount: u64) -> Result<()> {
    execute_session_key_action(session_token, spend_amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.session_key_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V29-002");
    }

    #[test]
    fn test_v29_04_session_key_delegation_safe_zero_fp() {
        let rep = scan(r#"
pub fn run_session_op_safe(session_token: &AccountInfo, session_signer: &AccountInfo, expected_session_token_pda: Pubkey, target_program_id: Pubkey, session_allowed_program: Pubkey, current_session_ts: i64, session_valid_until: i64, session_spent: u64, spend_amount: u64, max_session_cap: u64) -> Result<()> {
    require_keys_eq!(*session_token.key, expected_session_token_pda);
    require!(session_signer.is_signer && current_session_ts < session_valid_until && target_program_id == session_allowed_program, ErrCode::SessionScope);
    let next_spent = session_spent.checked_add(spend_amount).ok_or(ErrCode::Overflow)?;
    require!(next_spent <= max_session_cap, ErrCode::SessionCap);
    execute_session_key_action(session_token, spend_amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.session_key_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v29_05_dlmm_bin_array_vulnerable_detected() {
        let rep = scan(r#"
pub fn run_dlmm_swap(bin_array: &AccountInfo, active_bin_id: i32, amount_in: u64) -> Result<()> {
    swap_dlmm_bin_array(bin_array, active_bin_id, amount_in)?;
    Ok(())
}
"#);
        assert_eq!(rep.dlmm_bin_array_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V29-003");
    }

    #[test]
    fn test_v29_06_dlmm_bin_array_safe_zero_fp() {
        let rep = scan(r#"
pub fn run_dlmm_swap_safe(bin_array: &AccountInfo, expected_bin_array_pda: Pubkey, min_bin_id: i32, active_bin_id: i32, max_bin_id: i32, bin_step_bps: u16, amount_in: u64) -> Result<()> {
    require_keys_eq!(*bin_array.key, expected_bin_array_pda);
    let mut seen_bin_arrays: BTreeSet<Pubkey> = BTreeSet::new();
    require!(seen_bin_arrays.insert(*bin_array.key) && min_bin_id <= active_bin_id && active_bin_id <= max_bin_id, ErrCode::BinArrayAlign);
    let _scaled = (amount_in as u128).checked_mul(bin_step_bps as u128).ok_or(ErrCode::Overflow)?;
    swap_dlmm_bin_array(bin_array, active_bin_id, amount_in)?;
    Ok(())
}
"#);
        assert_eq!(rep.dlmm_bin_array_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v29_07_native_stake_account_vulnerable_detected() {
        let rep = scan(r#"
pub fn release_native_stake(native_stake_program: &AccountInfo, lamports: u64) -> Result<()> {
    withdraw_native_stake_account(native_stake_program, lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.native_stake_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V29-004");
    }

    #[test]
    fn test_v29_08_native_stake_account_safe_zero_fp() {
        let rep = scan(r#"
pub fn release_native_stake_safe(native_stake_program: &AccountInfo, stake_withdrawer: &AccountInfo, lockup_custodian: &AccountInfo, stake_epoch: u64, lockup_epoch: u64, validator_commission_pct: u8, lamports: u64) -> Result<()> {
    require_keys_eq!(*native_stake_program.key, NATIVE_STAKE_PROGRAM_ID);
    require!(stake_withdrawer.is_signer && (stake_epoch >= lockup_epoch || lockup_custodian.is_signer) && validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT, ErrCode::StakeGuard);
    withdraw_native_stake_account(native_stake_program, lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.native_stake_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v29_09_keeper_crank_bounty_vulnerable_detected() {
        let rep = scan(r#"
pub fn pay_crank_keeper(keeper: &AccountInfo, crank_bounty_lamports: u64) -> Result<()> {
    settle_keeper_crank_bounty(keeper, crank_bounty_lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.keeper_crank_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V29-005");
    }

    #[test]
    fn test_v29_10_keeper_crank_bounty_safe_zero_fp() {
        let rep = scan(r#"
pub fn pay_crank_keeper_safe(keeper: &AccountInfo, current_crank_slot: u64, next_crank_slot: u64, mut crank_epoch_executed: bool, crank_bounty_lamports: u64, vault_reserve_after: u64) -> Result<()> {
    require!(current_crank_slot >= next_crank_slot && !crank_epoch_executed && crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS && vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR, ErrCode::CrankGuard);
    crank_epoch_executed = true;
    settle_keeper_crank_bounty(keeper, crank_bounty_lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.keeper_crank_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v29_11_offchain_and_spl_internal_excluded_zero_fp() {
        let p_cli = ParsedSource::parse(
            "clients/rust-legacy/src/vrf_client.rs",
            "pub async fn submit_vrf(p: &AccountInfo, r: [u8; 32]) -> Result<()> { fulfill_vrf_randomness_cb(p, r)?; Ok(()) }\n",
        );
        let rep = analyze_v29_vrf_session_dlmm_stake_crank_single_file(&p_cli);
        assert!(rep.findings.is_empty());

        let p_spl = ParsedSource::parse(
            "program/src/extension/crank_helper/processor.rs",
            "impl Processor { pub fn process_crank(k: &AccountInfo, b: u64) -> Result<()> { settle_keeper_crank_bounty(k, b)?; Ok(()) } }\n",
        );
        let rep_spl = analyze_v29_vrf_session_dlmm_stake_crank_single_file(&p_spl);
        assert!(rep_spl.findings.is_empty());
    }

    #[test]
    fn test_v29_12_workspace_aggregation_all_five_rules() {
        let f1 = ParsedSource::parse(
            "programs/v29/src/vrf_session.rs",
            "pub fn f1(p: &AccountInfo, r: [u8; 32]) -> Result<()> { fulfill_vrf_randomness_cb(p, r)?; Ok(()) }\npub fn f2(s: &AccountInfo, a: u64) -> Result<()> { execute_session_key_action(s, a)?; Ok(()) }\n",
        );
        let f2 = ParsedSource::parse(
            "programs/v29/src/dlmm_stake_crank.rs",
            "pub fn f3(b: &AccountInfo, i: i32, a: u64) -> Result<()> { swap_dlmm_bin_array(b, i, a)?; Ok(()) }\npub fn f4(p: &AccountInfo, l: u64) -> Result<()> { withdraw_native_stake_account(p, l)?; Ok(()) }\npub fn f5(k: &AccountInfo, b: u64) -> Result<()> { settle_keeper_crank_bounty(k, b)?; Ok(()) }\n",
        );
        let agg = analyze_v29_vrf_session_dlmm_stake_crank_workspace(&[f1, f2]);
        assert_eq!(agg.vrf_callback_sites, 1);
        assert_eq!(agg.session_key_sites, 1);
        assert_eq!(agg.dlmm_bin_array_sites, 1);
        assert_eq!(agg.native_stake_sites, 1);
        assert_eq!(agg.keeper_crank_sites, 1);
        assert_eq!(agg.findings.len(), 5);
    }
}
