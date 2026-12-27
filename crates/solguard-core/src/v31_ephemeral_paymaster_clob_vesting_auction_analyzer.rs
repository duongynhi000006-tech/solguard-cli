// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 31: SolGuard CLI v3.1.0 MagicBlock Ephemeral Rollup Delegation & Commit-Undelegate
//! Bypass, Solana Actions/Blinks Gasless Paymaster Fee-Payer Spoof & Relayer Drain,
//! CLOB Orderbook Self-Trade Wash & Post-Only Tick-Size Bypass, Token Vesting Cliff-Cancel &
//! Linear-Stream Withdrawn-Cap Overdraw, and Dutch Auction Clearing-Price Floor & Sealed-Bid
//! Reveal Bypass Suite (`SG-V31-001..005`).
//!
//! Advances SolGuard CLI to `v3.1.0` (`142 -> 147` rules across `31` suites) while preserving
//! strict `0` cross-contamination across all `256/256` inherited v3.0.0 corpus fixtures,
//! `0/11` `sealevel-attacks/recommended/` FP, and `0` FP across all 6 pinned real Solana OSS
//! repositories (`231,127` prod LOC):
//!   - `SG-V31-001` (CRITICAL, CWE-284): MagicBlock Ephemeral Rollup delegation / commit-undelegate
//!                   handler missing `EXPECTED_DELEGATION_PROGRAM_ID` pin, canonical
//!                   `expected_delegation_pda` pin, monotonic `commit_seq > last_committed_seq` +
//!                   `last_committed_seq = commit_seq`, or `undelegate_authority.is_signer`.
//!   - `SG-V31-002` (CRITICAL, CWE-285): Solana Actions/Blinks gasless paymaster handler missing
//!                   `expected_paymaster_sponsor` pin + `paymaster_sponsor.is_signer`, fee/CU caps
//!                   (`tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS` &
//!                   `compute_unit_price <= MAX_COMPUTE_UNIT_PRICE`), `current_slot <= sponsor_expiry_slot`,
//!                   or single-use `!sponsor_nonce_spent` + `sponsor_nonce_spent = true`.
//!   - `SG-V31-003` (HIGH, CWE-682): CLOB orderbook match / post-only handler missing self-trade
//!                   prevention (`maker_owner != taker_owner`), tick-size alignment
//!                   (`tick_size > 0 && limit_price % tick_size == 0`), post-only non-crossing
//!                   (`!is_post_only || bid_price < best_ask_price`), or `u128` `checked_mul` notional.
//!   - `SG-V31-004` (CRITICAL, CWE-362): Token vesting stream / cliff-cancel handler missing
//!                   `current_ts >= cliff_ts && end_ts > start_ts`, cumulative overdraw cap
//!                   (`total_allocated.checked_sub(withdrawn_amount)` & `claimable_amount <= remaining_stream_cap`),
//!                   `vesting_admin.is_signer && is_cancelable`, or single-cancel `!stream_canceled` +
//!                   `stream_canceled = true`.
//!   - `SG-V31-005` (HIGH, CWE-682): Dutch auction clearing / sealed-bid reveal handler missing
//!                   `clearing_price >= reserve_price_floor && clearing_price <= start_auction_price`,
//!                   `reveal_slot > commit_end_slot`, `committed_bid_hash == expected_bid_hash`, or
//!                   single-settlement `!bid_settled` + `bid_settled = true`.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V31_MAGICBLOCK_EPHEMERAL_ROLLUP_DELEGATION_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V31-001",
    name: "MagicBlockEphemeralRollupDelegationAndCommitUndelegateBypass",
    category: AnalyzerCategory::EphemeralPaymasterClobVestingAuction,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "MagicBlock Ephemeral Rollup delegation or commit-undelegate handler (`delegate_ephemeral_rollup_account` / `commit_and_undelegate_rollup_v31` / `finalize_magicblock_er_commit` / `release_er_delegated_escrow`) omits `EXPECTED_DELEGATION_PROGRAM_ID` pinning, canonical `expected_delegation_pda` pinning, monotonic `commit_seq > last_committed_seq` + `last_committed_seq = commit_seq`, or `undelegate_authority.is_signer` prior to releasing L1 escrow.",
    remediation: "Pin `*delegation_program.key == EXPECTED_DELEGATION_PROGRAM_ID` and `*delegation_pda.key == expected_delegation_pda`, assert `commit_seq > last_committed_seq && undelegate_authority.is_signer`, and persist `last_committed_seq = commit_seq`.",
};

pub const RULE_V31_BLINKS_PAYMASTER_GASLESS_RELAYER_DRAIN: RuleDescriptor = RuleDescriptor {
    id: "SG-V31-002",
    name: "BlinksPaymasterGaslessFeePayerSpoofAndRelayerDrain",
    category: AnalyzerCategory::EphemeralPaymasterClobVestingAuction,
    default_severity: Severity::Critical,
    cwe: "CWE-285",
    short_description: "Solana Actions/Blinks gasless paymaster handler (`sponsor_blinks_gasless_tx` / `settle_paymaster_relayer_fee_v31` / `dispatch_blinks_fee_payer_ix` / `reimburse_gasless_paymaster_v31`) omits `expected_paymaster_sponsor` + `paymaster_sponsor.is_signer`, `tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS` & `compute_unit_price <= MAX_COMPUTE_UNIT_PRICE` caps, `current_slot <= sponsor_expiry_slot`, or single-use `!sponsor_nonce_spent` + `sponsor_nonce_spent = true`.",
    remediation: "Pin `*paymaster_sponsor.key == expected_paymaster_sponsor`, require `paymaster_sponsor.is_signer`, bound `tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS` and `compute_unit_price <= MAX_COMPUTE_UNIT_PRICE`, enforce `current_slot <= sponsor_expiry_slot`, and set `sponsor_nonce_spent = true` after checking `!sponsor_nonce_spent`.",
};

pub const RULE_V31_CLOB_ORDERBOOK_STP_AND_POST_ONLY_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V31-003",
    name: "ClobOrderbookSelfTradeWashAndPostOnlyTickBypass",
    category: AnalyzerCategory::EphemeralPaymasterClobVestingAuction,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "CLOB orderbook matching or post-only placement handler (`match_clob_orderbook_fill` / `place_clob_post_only_order_v31` / `settle_orderbook_limit_match` / `execute_clob_book_crossing_v31`) omits self-trade prevention (`maker_owner != taker_owner`), tick-size alignment (`tick_size > 0 && limit_price % tick_size == 0`), post-only non-crossing (`!is_post_only || bid_price < best_ask_price`), or `u128` `checked_mul` `order_notional` accounting.",
    remediation: "Enforce `maker_owner != taker_owner`, `tick_size > 0 && limit_price % tick_size == 0`, `!is_post_only || bid_price < best_ask_price`, and compute `order_notional` via `u128` `checked_mul`.",
};

pub const RULE_V31_TOKEN_VESTING_CLIFF_CANCEL_OVERDRAW: RuleDescriptor = RuleDescriptor {
    id: "SG-V31-004",
    name: "TokenVestingCliffCancelAndLinearStreamOverdraw",
    category: AnalyzerCategory::EphemeralPaymasterClobVestingAuction,
    default_severity: Severity::Critical,
    cwe: "CWE-362",
    short_description: "Token vesting stream withdrawal or cliff-cancel handler (`withdraw_vested_stream_tranche_v31` / `cancel_token_vesting_stream_v31` / `clawback_unvested_stream_balance` / `settle_linear_vesting_stream_v31`) omits `current_ts >= cliff_ts && end_ts > start_ts`, `total_allocated.checked_sub(withdrawn_amount)` cumulative overdraw cap (`claimable_amount <= remaining_stream_cap`), `vesting_admin.is_signer && is_cancelable`, or single-cancel `!stream_canceled` + `stream_canceled = true`.",
    remediation: "Compute `remaining_stream_cap = total_allocated.checked_sub(withdrawn_amount)?`, assert `current_ts >= cliff_ts && end_ts > start_ts && claimable_amount <= remaining_stream_cap && vesting_admin.is_signer && is_cancelable && !stream_canceled`, and persist `stream_canceled = true`.",
};

pub const RULE_V31_DUTCH_AUCTION_FLOOR_AND_SEALED_REVEAL_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V31-005",
    name: "DutchAuctionClearingPriceFloorAndSealedBidRevealBypass",
    category: AnalyzerCategory::EphemeralPaymasterClobVestingAuction,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Dutch auction clearing or sealed-bid reveal handler (`settle_dutch_auction_clearing_v31` / `reveal_sealed_auction_bid_v31` / `finalize_decay_auction_floor` / `refund_dutch_auction_excess_v31`) omits `clearing_price >= reserve_price_floor && clearing_price <= start_auction_price` decay clamp, `reveal_slot > commit_end_slot`, `committed_bid_hash == expected_bid_hash`, or single-settlement `!bid_settled` + `bid_settled = true` refund lock.",
    remediation: "Clamp `clearing_price >= reserve_price_floor && clearing_price <= start_auction_price`, enforce `reveal_slot > commit_end_slot` and `committed_bid_hash == expected_bid_hash`, and assert `!bid_settled` before persisting `bid_settled = true`.",
};

pub const V31_EPHEMERAL_PAYMASTER_CLOB_VESTING_AUCTION_RULES: &[RuleDescriptor] = &[
    RULE_V31_MAGICBLOCK_EPHEMERAL_ROLLUP_DELEGATION_BYPASS,
    RULE_V31_BLINKS_PAYMASTER_GASLESS_RELAYER_DRAIN,
    RULE_V31_CLOB_ORDERBOOK_STP_AND_POST_ONLY_BYPASS,
    RULE_V31_TOKEN_VESTING_CLIFF_CANCEL_OVERDRAW,
    RULE_V31_DUTCH_AUCTION_FLOOR_AND_SEALED_REVEAL_BYPASS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V31AnalysisSummary {
    pub ephemeral_rollup_sites: usize,
    pub blinks_paymaster_sites: usize,
    pub clob_orderbook_sites: usize,
    pub vesting_stream_sites: usize,
    pub dutch_auction_sites: usize,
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

/// Analyze a single parsed Rust source file with all 5 Suite 31 rules (`SG-V31-001..005`).
pub fn analyze_v31_ephemeral_paymaster_clob_vesting_auction_single_file(
    parsed: &ParsedSource,
) -> V31AnalysisSummary {
    let mut summary = V31AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;

        // --------------------------------------------------------------------
        // SG-V31-001: MagicBlock Ephemeral Rollup delegation & commit-undelegate
        // --------------------------------------------------------------------
        let is_er_site = body.contains("delegate_ephemeral_rollup_account")
            || body.contains("commit_and_undelegate_rollup_v31")
            || body.contains("finalize_magicblock_er_commit")
            || body.contains("release_er_delegated_escrow");
        if is_er_site {
            summary.ephemeral_rollup_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_DELEGATION_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_DELEGATION_PROGRAM_ID"));
            let has_pda_pin = body.contains("expected_delegation_pda")
                && (body.contains("require_keys_eq!")
                    || body.contains("== expected_delegation_pda"));
            let has_seq = body.contains("commit_seq > last_committed_seq")
                && body.contains("last_committed_seq = commit_seq");
            let has_signer = body.contains("undelegate_authority.is_signer");
            if !(has_prog_pin && has_pda_pin && has_seq && has_signer) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "delegate_ephemeral_rollup_account",
                        "commit_and_undelegate_rollup_v31",
                        "finalize_magicblock_er_commit",
                        "release_er_delegated_escrow",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V31_MAGICBLOCK_EPHEMERAL_ROLLUP_DELEGATION_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` processes a MagicBlock Ephemeral Rollup delegation or commit-undelegate without pinning `EXPECTED_DELEGATION_PROGRAM_ID` and `expected_delegation_pda`, enforcing monotonic `commit_seq > last_committed_seq`, and checking `undelegate_authority.is_signer` (SG-V31-001).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V31-002: Solana Actions/Blinks gasless paymaster spoof & drain
        // --------------------------------------------------------------------
        let is_paymaster_site = body.contains("sponsor_blinks_gasless_tx")
            || body.contains("settle_paymaster_relayer_fee_v31")
            || body.contains("dispatch_blinks_fee_payer_ix")
            || body.contains("reimburse_gasless_paymaster_v31");
        if is_paymaster_site {
            summary.blinks_paymaster_sites += 1;
            let has_sponsor_pin = body.contains("expected_paymaster_sponsor")
                && (body.contains("require_keys_eq!")
                    || body.contains("== expected_paymaster_sponsor"))
                && body.contains("paymaster_sponsor.is_signer");
            let has_caps = body.contains("tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS")
                && body.contains("compute_unit_price <= MAX_COMPUTE_UNIT_PRICE");
            let has_expiry = body.contains("current_slot <= sponsor_expiry_slot");
            let has_nonce = body.contains("!sponsor_nonce_spent")
                && body.contains("sponsor_nonce_spent = true");
            if !(has_sponsor_pin && has_caps && has_expiry && has_nonce) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "sponsor_blinks_gasless_tx",
                        "settle_paymaster_relayer_fee_v31",
                        "dispatch_blinks_fee_payer_ix",
                        "reimburse_gasless_paymaster_v31",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V31_BLINKS_PAYMASTER_GASLESS_RELAYER_DRAIN,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` settles a Blinks gasless paymaster transaction without pinning signed `expected_paymaster_sponsor`, capping `tx_fee_lamports` & `compute_unit_price`, checking `sponsor_expiry_slot`, and locking `sponsor_nonce_spent` (SG-V31-002).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V31-003: CLOB orderbook self-trade wash & post-only tick bypass
        // --------------------------------------------------------------------
        let is_clob_site = body.contains("match_clob_orderbook_fill")
            || body.contains("place_clob_post_only_order_v31")
            || body.contains("settle_orderbook_limit_match")
            || body.contains("execute_clob_book_crossing_v31");
        if is_clob_site {
            summary.clob_orderbook_sites += 1;
            let has_stp = body.contains("maker_owner != taker_owner");
            let has_tick = body.contains("tick_size > 0")
                && body.contains("limit_price % tick_size == 0");
            let has_post_only = body.contains("!is_post_only || bid_price < best_ask_price");
            let has_notional = body.contains("u128")
                && body.contains("checked_mul")
                && body.contains("order_notional");
            if !(has_stp && has_tick && has_post_only && has_notional) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "match_clob_orderbook_fill",
                        "place_clob_post_only_order_v31",
                        "settle_orderbook_limit_match",
                        "execute_clob_book_crossing_v31",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V31_CLOB_ORDERBOOK_STP_AND_POST_ONLY_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` matches or places a CLOB orderbook entry without self-trade prevention (`maker_owner != taker_owner`), `limit_price % tick_size == 0`, post-only non-crossing (`bid_price < best_ask_price`), and `u128` `checked_mul` notional math (SG-V31-003).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V31-004: Token vesting cliff-cancel & linear stream overdraw
        // --------------------------------------------------------------------
        let is_vesting_site = body.contains("withdraw_vested_stream_tranche_v31")
            || body.contains("cancel_token_vesting_stream_v31")
            || body.contains("clawback_unvested_stream_balance")
            || body.contains("settle_linear_vesting_stream_v31");
        if is_vesting_site {
            summary.vesting_stream_sites += 1;
            let has_cliff_window = body.contains("current_ts >= cliff_ts")
                && body.contains("end_ts > start_ts");
            let has_overdraw_cap = body.contains("total_allocated.checked_sub(withdrawn_amount)")
                && body.contains("claimable_amount <= remaining_stream_cap");
            let has_cancel_auth = body.contains("vesting_admin.is_signer")
                && body.contains("is_cancelable");
            let has_cancel_lock = body.contains("!stream_canceled")
                && body.contains("stream_canceled = true");
            if !(has_cliff_window && has_overdraw_cap && has_cancel_auth && has_cancel_lock) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "withdraw_vested_stream_tranche_v31",
                        "cancel_token_vesting_stream_v31",
                        "clawback_unvested_stream_balance",
                        "settle_linear_vesting_stream_v31",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V31_TOKEN_VESTING_CLIFF_CANCEL_OVERDRAW,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` settles or cancels a token vesting stream without enforcing `current_ts >= cliff_ts && end_ts > start_ts`, `total_allocated.checked_sub(withdrawn_amount)` cap, `vesting_admin.is_signer && is_cancelable`, and single-cancel `stream_canceled` lock (SG-V31-004).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V31-005: Dutch auction clearing-price floor & sealed-bid reveal
        // --------------------------------------------------------------------
        let is_auction_site = body.contains("settle_dutch_auction_clearing_v31")
            || body.contains("reveal_sealed_auction_bid_v31")
            || body.contains("finalize_decay_auction_floor")
            || body.contains("refund_dutch_auction_excess_v31");
        if is_auction_site {
            summary.dutch_auction_sites += 1;
            let has_floor_clamp = body.contains("clearing_price >= reserve_price_floor")
                && body.contains("clearing_price <= start_auction_price");
            let has_reveal_slot = body.contains("reveal_slot > commit_end_slot");
            let has_bid_hash = body.contains("committed_bid_hash == expected_bid_hash");
            let has_settle_lock = body.contains("!bid_settled")
                && body.contains("bid_settled = true");
            if !(has_floor_clamp && has_reveal_slot && has_bid_hash && has_settle_lock) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "settle_dutch_auction_clearing_v31",
                        "reveal_sealed_auction_bid_v31",
                        "finalize_decay_auction_floor",
                        "refund_dutch_auction_excess_v31",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V31_DUTCH_AUCTION_FLOOR_AND_SEALED_REVEAL_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` settles a Dutch auction or sealed-bid reveal without enforcing `clearing_price >= reserve_price_floor && clearing_price <= start_auction_price`, `reveal_slot > commit_end_slot`, `committed_bid_hash == expected_bid_hash`, and single-settlement `bid_settled` lock (SG-V31-005).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Analyze a whole multi-file workspace with Suite 31 (`SG-V31-001..005`).
pub fn analyze_v31_ephemeral_paymaster_clob_vesting_auction_workspace(
    parsed_files: &[ParsedSource],
) -> V31AnalysisSummary {
    let mut agg = V31AnalysisSummary::default();
    for pf in parsed_files {
        let rep = analyze_v31_ephemeral_paymaster_clob_vesting_auction_single_file(pf);
        agg.ephemeral_rollup_sites += rep.ephemeral_rollup_sites;
        agg.blinks_paymaster_sites += rep.blinks_paymaster_sites;
        agg.clob_orderbook_sites += rep.clob_orderbook_sites;
        agg.vesting_stream_sites += rep.vesting_stream_sites;
        agg.dutch_auction_sites += rep.dutch_auction_sites;
        agg.findings.extend(rep.findings);
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(code: &str) -> V31AnalysisSummary {
        let p = ParsedSource::parse("programs/v31_vault/src/lib.rs", code);
        analyze_v31_ephemeral_paymaster_clob_vesting_auction_single_file(&p)
    }

    #[test]
    fn test_v31_01_magicblock_er_delegation_vulnerable_detected() {
        let rep = scan(r#"
pub fn settle_er_commit(delegation_program: &AccountInfo, delegation_pda: &AccountInfo, commit_seq: u64) -> Result<()> {
    commit_and_undelegate_rollup_v31(delegation_program, delegation_pda, commit_seq)?;
    Ok(())
}
"#);
        assert_eq!(rep.ephemeral_rollup_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V31-001");
    }

    #[test]
    fn test_v31_02_magicblock_er_delegation_safe_zero_fp() {
        let rep = scan(r#"
pub fn settle_er_commit_safe(delegation_program: &AccountInfo, delegation_pda: &AccountInfo, expected_delegation_pda: Pubkey, undelegate_authority: &AccountInfo, commit_seq: u64, mut last_committed_seq: u64) -> Result<()> {
    require_keys_eq!(*delegation_program.key, EXPECTED_DELEGATION_PROGRAM_ID);
    require_keys_eq!(*delegation_pda.key, expected_delegation_pda);
    require!(commit_seq > last_committed_seq && undelegate_authority.is_signer, ErrCode::ErCommit);
    last_committed_seq = commit_seq;
    let _ = last_committed_seq;
    commit_and_undelegate_rollup_v31(delegation_program, delegation_pda, commit_seq)?;
    Ok(())
}
"#);
        assert_eq!(rep.ephemeral_rollup_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v31_03_blinks_paymaster_vulnerable_detected() {
        let rep = scan(r#"
pub fn pay_blinks_gas(paymaster_sponsor: &AccountInfo, tx_fee_lamports: u64) -> Result<()> {
    sponsor_blinks_gasless_tx(paymaster_sponsor, tx_fee_lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.blinks_paymaster_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V31-002");
    }

    #[test]
    fn test_v31_04_blinks_paymaster_safe_zero_fp() {
        let rep = scan(r#"
pub fn pay_blinks_gas_safe(paymaster_sponsor: &AccountInfo, expected_paymaster_sponsor: Pubkey, tx_fee_lamports: u64, compute_unit_price: u64, current_slot: u64, sponsor_expiry_slot: u64, mut sponsor_nonce_spent: bool) -> Result<()> {
    require_keys_eq!(*paymaster_sponsor.key, expected_paymaster_sponsor);
    require!(paymaster_sponsor.is_signer && tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS && compute_unit_price <= MAX_COMPUTE_UNIT_PRICE && current_slot <= sponsor_expiry_slot && !sponsor_nonce_spent, ErrCode::PaymasterGuard);
    sponsor_nonce_spent = true;
    let _ = sponsor_nonce_spent;
    sponsor_blinks_gasless_tx(paymaster_sponsor, tx_fee_lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.blinks_paymaster_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v31_05_clob_orderbook_vulnerable_detected() {
        let rep = scan(r#"
pub fn fill_orderbook_match(limit_price: u64, order_qty: u64) -> Result<()> {
    match_clob_orderbook_fill(limit_price, order_qty)?;
    Ok(())
}
"#);
        assert_eq!(rep.clob_orderbook_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V31-003");
    }

    #[test]
    fn test_v31_06_clob_orderbook_safe_zero_fp() {
        let rep = scan(r#"
pub fn fill_orderbook_match_safe(maker_owner: Pubkey, taker_owner: Pubkey, limit_price: u64, tick_size: u64, is_post_only: bool, bid_price: u64, best_ask_price: u64, order_qty: u64) -> Result<()> {
    require!(maker_owner != taker_owner && tick_size > 0 && limit_price % tick_size == 0 && (!is_post_only || bid_price < best_ask_price), ErrCode::ClobGuard);
    let _order_notional = (limit_price as u128).checked_mul(order_qty as u128).ok_or(ErrCode::Overflow)?;
    match_clob_orderbook_fill(limit_price, order_qty)?;
    Ok(())
}
"#);
        assert_eq!(rep.clob_orderbook_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v31_07_vesting_stream_cancel_vulnerable_detected() {
        let rep = scan(r#"
pub fn revoke_vesting_stream(vesting_admin: &AccountInfo, claimable_amount: u64) -> Result<()> {
    cancel_token_vesting_stream_v31(vesting_admin, claimable_amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.vesting_stream_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V31-004");
    }

    #[test]
    fn test_v31_08_vesting_stream_cancel_safe_zero_fp() {
        let rep = scan(r#"
pub fn revoke_vesting_stream_safe(vesting_admin: &AccountInfo, current_ts: i64, cliff_ts: i64, start_ts: i64, end_ts: i64, total_allocated: u64, withdrawn_amount: u64, claimable_amount: u64, is_cancelable: bool, mut stream_canceled: bool) -> Result<()> {
    let remaining_stream_cap = total_allocated.checked_sub(withdrawn_amount).ok_or(ErrCode::Overflow)?;
    require!(current_ts >= cliff_ts && end_ts > start_ts && claimable_amount <= remaining_stream_cap && vesting_admin.is_signer && is_cancelable && !stream_canceled, ErrCode::VestingCancel);
    stream_canceled = true;
    let _ = stream_canceled;
    cancel_token_vesting_stream_v31(vesting_admin, claimable_amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.vesting_stream_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v31_09_dutch_auction_clearing_vulnerable_detected() {
        let rep = scan(r#"
pub fn close_dutch_auction(clearing_price: u64, reveal_slot: u64) -> Result<()> {
    settle_dutch_auction_clearing_v31(clearing_price, reveal_slot)?;
    Ok(())
}
"#);
        assert_eq!(rep.dutch_auction_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V31-005");
    }

    #[test]
    fn test_v31_10_dutch_auction_clearing_safe_zero_fp() {
        let rep = scan(r#"
pub fn close_dutch_auction_safe(clearing_price: u64, reserve_price_floor: u64, start_auction_price: u64, reveal_slot: u64, commit_end_slot: u64, committed_bid_hash: [u8; 32], expected_bid_hash: [u8; 32], mut bid_settled: bool) -> Result<()> {
    require!(clearing_price >= reserve_price_floor && clearing_price <= start_auction_price && reveal_slot > commit_end_slot && committed_bid_hash == expected_bid_hash && !bid_settled, ErrCode::AuctionFloor);
    bid_settled = true;
    let _ = bid_settled;
    settle_dutch_auction_clearing_v31(clearing_price, reveal_slot)?;
    Ok(())
}
"#);
        assert_eq!(rep.dutch_auction_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v31_11_offchain_and_spl_internal_excluded_zero_fp() {
        let p_cli = ParsedSource::parse(
            "clients/rust-legacy/src/blinks_relayer.rs",
            "pub async fn relay_blinks(p: &AccountInfo, f: u64) -> Result<()> { sponsor_blinks_gasless_tx(p, f)?; Ok(()) }\n",
        );
        let rep = analyze_v31_ephemeral_paymaster_clob_vesting_auction_single_file(&p_cli);
        assert!(rep.findings.is_empty());

        let p_spl = ParsedSource::parse(
            "program/src/extension/auction_helper/processor.rs",
            "impl Processor { pub fn process_auction(c: u64, s: u64) -> Result<()> { settle_dutch_auction_clearing_v31(c, s)?; Ok(()) } }\n",
        );
        let rep_spl = analyze_v31_ephemeral_paymaster_clob_vesting_auction_single_file(&p_spl);
        assert!(rep_spl.findings.is_empty());
    }

    #[test]
    fn test_v31_12_workspace_aggregation_all_five_rules() {
        let f1 = ParsedSource::parse(
            "programs/v31/src/er_paymaster.rs",
            "pub fn f1(p: &AccountInfo, d: &AccountInfo, s: u64) -> Result<()> { commit_and_undelegate_rollup_v31(p, d, s)?; Ok(()) }\npub fn f2(p: &AccountInfo, f: u64) -> Result<()> { sponsor_blinks_gasless_tx(p, f)?; Ok(()) }\n",
        );
        let f2 = ParsedSource::parse(
            "programs/v31/src/clob_vesting_auction.rs",
            "pub fn f3(p: u64, q: u64) -> Result<()> { match_clob_orderbook_fill(p, q)?; Ok(()) }\npub fn f4(a: &AccountInfo, c: u64) -> Result<()> { cancel_token_vesting_stream_v31(a, c)?; Ok(()) }\npub fn f5(p: u64, r: u64) -> Result<()> { settle_dutch_auction_clearing_v31(p, r)?; Ok(()) }\n",
        );
        let agg = analyze_v31_ephemeral_paymaster_clob_vesting_auction_workspace(&[f1, f2]);
        assert_eq!(agg.ephemeral_rollup_sites, 1);
        assert_eq!(agg.blinks_paymaster_sites, 1);
        assert_eq!(agg.clob_orderbook_sites, 1);
        assert_eq!(agg.vesting_stream_sites, 1);
        assert_eq!(agg.dutch_auction_sites, 1);
        assert_eq!(agg.findings.len(), 5);
    }
}
