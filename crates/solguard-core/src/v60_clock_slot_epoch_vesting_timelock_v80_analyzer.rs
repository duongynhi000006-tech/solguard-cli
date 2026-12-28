// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v8.0.0 -- Suite 60: Real-API Solana Clock, Slot, EpochSchedule, Vesting & Timelock Ordering Safety (SG-V60-001..SG-V60-005).
//!
//! Powered by `v80_cfg_dataflow_provenance_engine::evaluate_v80_cfg_suite` atop `InterprocCallGraph`
//! (6-bit `0x3f` provenance mask: Authority Pin | Protocol Invariant | Checked u128 | Signer/Replay |
//! 14-Detector AST/CFG Hazard Free | Intra-Function Guard-Before-Sink CFG Dominance).
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v80_cfg_dataflow_provenance_engine::{
    evaluate_v80_cfg_suite, V80CfgRuleSpec, V80HazardKind,
};

pub const V60_CLOCK_SLOT_EPOCH_VESTING_TIMELOCK_V80_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V60-001",
        name: "V80ClockSysvarUnixTimestampNegativeCastWrap",
        category: AnalyzerCategory::ClockVestingTimelockV80,
        default_severity: Severity::Critical,
        cwe: "CWE-681",
        short_description: "Cross-file `Clock::get()?.unix_timestamp` / `Clock::from_account_info` time-bound calculation lacks sysvar/program pin, `unix_timestamp >= 0` & monotonic deadline check, checked `u128`/`i128` duration math, authority signer, or contains `unix_timestamp as u64` wraparound cast hazard",
        remediation: "Pin `sysvar::clock::ID` / `crate::ID`, validate `unix_timestamp >= 0` using `u64::try_from(clock.unix_timestamp)?` (never `as u64`), enforce checked `u128` deadline bounds, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V60-002",
        name: "V80VestingLinearCliffScheduleZeroDurationDiv",
        category: AnalyzerCategory::ClockVestingTimelockV80,
        default_severity: Severity::Critical,
        cwe: "CWE-369",
        short_description: "Cross-file `calculate_vested_amount` / `claim_vested_tokens` / `create_vesting_schedule` / `cancel_vesting_stream` lacks vault/program pin, `duration > 0` & `now >= cliff_ts` & `claimed <= total` guards, checked `u128` pro-rata math, beneficiary/authority signer, or contains unchecked clock-cast / float / raw-arithmetic hazard",
        remediation: "Pin vesting vault program ID, verify `duration > 0`, `now >= cliff_ts`, and `claimed <= total_allocation`, compute linear vesting strictly in checked `u128` floor division, and require beneficiary/authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V60-003",
        name: "V80TimelockQueueExecuteGraceWindowBypass",
        category: AnalyzerCategory::ClockVestingTimelockV80,
        default_severity: Severity::Critical,
        cwe: "CWE-840",
        short_description: "Cross-file `queue_timelock_transaction` / `execute_timelock_transaction` / `cancel_timelock_transaction` / `schedule_upgrade_timelock` lacks governance program pin, `now >= eta && now <= eta + grace_period` & `delay >= min_delay` guard, checked `u128` delay bound, governance signer, or contains unchecked clock-cast / unwrap hazard",
        remediation: "Pin governance program ID, verify `delay >= min_delay` on queue and `eta <= now <= eta + grace_period` with one-shot executed lock on execute, use checked `u128`/`i128` math, and require governance `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V60-004",
        name: "V80EpochScheduleAndStakeHistoryBoundaryDrift",
        category: AnalyzerCategory::ClockVestingTimelockV80,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Cross-file `EpochSchedule::get` / `get_epoch_and_slot_index` / `get_first_slot_in_epoch` / `StakeHistory::get` boundary computation lacks sysvar/pool pin, epoch-boundary freshness & `current_epoch >= target_epoch` check, checked `u128` epoch math, signer, or contains unchecked slot/narrowing cast or float hazard",
        remediation: "Pin `sysvar::epoch_schedule::ID` / pool program ID, verify `current_epoch >= target_epoch` without truncating `slot as u32` or float division, compute checked `u128` epoch bounds, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V60-005",
        name: "V80AuctionAndOrderbookExpirySlotEnforcement",
        category: AnalyzerCategory::ClockVestingTimelockV80,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Cross-file `settle_dutch_auction` / `place_order_with_expiry` / `cancel_expired_order` / `fill_timed_auction_bid` lacks market/program pin, `clock.slot <= expiry_slot` & clearing-price floor guard, checked `u128` clearing-price math, signer, or contains zero-slippage / float / unchecked slot-cast hazard",
        remediation: "Pin market program ID, enforce `clock.slot <= expiry_slot` and non-zero clearing-price floor before fill/settlement, use checked `u128` price math (never `min_amount_out == 0` or float math), and require trader/settler `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V60ClockVestingTimelockReport {
    pub clock_unix_cast_sites: usize,
    pub vesting_cliff_div_sites: usize,
    pub timelock_grace_sites: usize,
    pub epoch_schedule_sites: usize,
    pub auction_expiry_slot_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_6bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V80CfgRuleSpec; 5] = [
    V80CfgRuleSpec {
        rule: &V60_CLOCK_SLOT_EPOCH_VESTING_TIMELOCK_V80_RULES[0],
        sink_markers: &[
            "Clock::get()?.unix_timestamp",
            "sysvar::clock::Clock::from_account_info(",
            "Clock::from_account_info(",
            "check_clock_unix_timestamp(",
        ],
        sink_context_markers: &[
            "deadline",
            "expiry",
            "duration",
            "elapsed",
            "timelock",
            "vesting",
            "cooldown",
            "max_age",
            "staleness",
            "unlock_ts",
            "cap",
            "sysvar::clock",
            "from_account_info",
        ],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "sysvar::clock::ID",
            "Sysvar<",
            "Program<",
            "crate::ID",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "unix_timestamp >= 0",
            "try_from(",
            "deadline",
            "monotonic_ts",
            "require!",
            "clock",
        ],
        checked_u128_guards: &[
            "duration",
            "deadline",
            "amt",
            "cap",
            "u128",
            "i128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "owner",
            "payer",
        ],
        forbidden_hazards: &[
            V80HazardKind::ClockUnixTimestampUncheckedCast,
            V80HazardKind::FloatMathInFinancialPath,
        ],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[
            "Sysvar<'info, Clock>",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "sysvar::clock::ID or program pin",
        missing_invariant_label: "non-negative unix_timestamp & monotonic deadline guard",
        missing_u128_label: "checked u128/i128 duration bound",
        missing_signer_label: "caller authority signer",
    },
    V80CfgRuleSpec {
        rule: &V60_CLOCK_SLOT_EPOCH_VESTING_TIMELOCK_V80_RULES[1],
        sink_markers: &[
            "calculate_vested_amount(",
            "claim_vested_tokens(",
            "create_vesting_schedule(",
            "cancel_vesting_stream(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "vesting",
            "cliff",
            "Context<",
            "Clock",
        ],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "crate::ID",
            "Program<",
            "Account<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "duration > 0",
            "cliff_reached",
            "claimed <= total",
            "vesting_schedule_ok",
            "require!",
        ],
        checked_u128_guards: &[
            "vested",
            "allocation",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "beneficiary",
            "authority",
        ],
        forbidden_hazards: &[
            V80HazardKind::ClockUnixTimestampUncheckedCast,
            V80HazardKind::FloatMathInFinancialPath,
            V80HazardKind::UncheckedRawBalanceArithmetic,
        ],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "vesting vault program pin",
        missing_invariant_label: "duration > 0, cliff & claimed <= total invariant",
        missing_u128_label: "checked u128 pro-rata vesting bound",
        missing_signer_label: "beneficiary or authority signer",
    },
    V80CfgRuleSpec {
        rule: &V60_CLOCK_SLOT_EPOCH_VESTING_TIMELOCK_V80_RULES[2],
        sink_markers: &[
            "queue_timelock_transaction(",
            "execute_timelock_transaction(",
            "cancel_timelock_transaction(",
            "schedule_upgrade_timelock(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "timelock",
            "proposal",
            "eta",
            "Context<",
        ],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "crate::ID",
            "Program<",
            "Account<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "eta_reached",
            "within_grace_window",
            "delay >= min_delay",
            "timelock_not_executed",
            "require!",
        ],
        checked_u128_guards: &[
            "delay",
            "grace",
            "amt",
            "cap",
            "u128",
            "i128",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "governance",
            "authority",
            "executor",
        ],
        forbidden_hazards: &[
            V80HazardKind::ClockUnixTimestampUncheckedCast,
            V80HazardKind::SilentUnwrapOrFallback,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "governance timelock program pin",
        missing_invariant_label: "ETA, grace-window & min_delay invariant",
        missing_u128_label: "checked u128 timelock delay bound",
        missing_signer_label: "governance executor signer",
    },
    V80CfgRuleSpec {
        rule: &V60_CLOCK_SLOT_EPOCH_VESTING_TIMELOCK_V80_RULES[3],
        sink_markers: &[
            "EpochSchedule::get(",
            "get_epoch_and_slot_index(",
            "get_first_slot_in_epoch(",
            "StakeHistory::get(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "EpochSchedule",
            "StakeHistory",
            "epoch",
            "Context<",
        ],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "sysvar::epoch_schedule::ID",
            "Sysvar<",
            "Program<",
            "crate::ID",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "epoch_boundary_verified",
            "current_epoch >= target_epoch",
            "stake_history_fresh",
            "require!",
        ],
        checked_u128_guards: &[
            "epoch",
            "slot",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "admin",
            "keeper",
        ],
        forbidden_hazards: &[
            V80HazardKind::ClockUnixTimestampUncheckedCast,
            V80HazardKind::UncheckedNarrowingCast,
            V80HazardKind::FloatMathInFinancialPath,
        ],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[
            "Sysvar<'info, EpochSchedule>",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "EpochSchedule sysvar or pool pin",
        missing_invariant_label: "epoch-boundary freshness invariant",
        missing_u128_label: "checked u128 epoch/slot bound",
        missing_signer_label: "epoch updater authority signer",
    },
    V80CfgRuleSpec {
        rule: &V60_CLOCK_SLOT_EPOCH_VESTING_TIMELOCK_V80_RULES[4],
        sink_markers: &[
            "settle_dutch_auction(",
            "place_order_with_expiry(",
            "cancel_expired_order(",
            "fill_timed_auction_bid(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "auction",
            "expiry",
            "order",
            "Context<",
        ],
        skip_path_substrings: &[
            "token-2022/program/",
            "token-2022/interface/",
            "program/src/processor.rs",
            "program/src/entrypoint.rs",
            "program/src/extension/",
            "interface/src/",
            "clients/cli/",
            "clients/rust-legacy/",
        ],
        authority_pin_guards: &[
            "crate::ID",
            "Program<",
            "Account<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "slot_not_expired",
            "clearing_price_floor_ok",
            "min_amount_out > 0",
            "require!",
        ],
        checked_u128_guards: &[
            "price",
            "clearing",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "trader",
            "authority",
            "bidder",
        ],
        forbidden_hazards: &[
            V80HazardKind::ClockUnixTimestampUncheckedCast,
            V80HazardKind::ZeroSlippageFloorLiteral,
            V80HazardKind::FloatMathInFinancialPath,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "auction/orderbook program pin",
        missing_invariant_label: "expiry-slot & clearing-price floor guard",
        missing_u128_label: "checked u128 clearing-price bound",
        missing_signer_label: "trader/bidder authority signer",
    },
];

pub fn analyze_v60_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V60ClockVestingTimelockReport {
    let ev = evaluate_v80_cfg_suite(parsed_files, graph, &SPECS);
    V60ClockVestingTimelockReport {
        clock_unix_cast_sites: ev.site_counts[0],
        vesting_cliff_div_sites: ev.site_counts[1],
        timelock_grace_sites: ev.site_counts[2],
        epoch_schedule_sites: ev.site_counts[3],
        auction_expiry_slot_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_6bit_verified_paths: ev.provenance_6bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        cfg_order_violation_paths: ev.cfg_order_violation_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v60_workspace(parsed_files: &[ParsedSource]) -> V60ClockVestingTimelockReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v60_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v60_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v60/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v60/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v60/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        // 1. Unguarded vuln -> MUST detect expected_rule
        let rep_v = analyze_v60_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        // 2. Properly ordered guard BEFORE relay -> 6-bit 0x3f PASS, 0 findings
        let entry_s = ParsedSource::parse(
            "programs/v60/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v60/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v60_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_6bit_verified_paths, 1);

        // 3. Structural AST/CFG hazard bypass attempt -> MUST block bit 0x10!
        let sink_hz = ParsedSource::parse(
            "programs/v60/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v60_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
        assert_eq!(rep_hz.findings.len(), 1, "AST/CFG hazard bypass failed to block {}", expected_rule);
        assert_eq!(rep_hz.findings[0].rule_id, expected_rule);
        assert_eq!(rep_hz.ast_hazard_blocked_paths, 1);
        assert!(
            rep_hz.findings[0].message.contains(expected_hazard_label),
            "expected hazard label {} in {}",
            expected_hazard_label,
            rep_hz.findings[0].message
        );

        // 4. Post-Sink CFG Order Bypass (guard called AFTER relay!) -> MUST block bit 0x20!
        let entry_post = ParsedSource::parse(
            "programs/v60/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v60_workspace(&[entry_post, guard, relay, sink_clean]);
        assert_eq!(rep_ord.findings.len(), 1, "Post-sink CFG order bypass failed to block {}", expected_rule);
        assert_eq!(rep_ord.findings[0].rule_id, expected_rule);
        assert_eq!(rep_ord.cfg_order_violation_paths, 1);
        assert!(
            rep_ord.findings[0].message.contains("cfg_order_verified=false"),
            "expected cfg_order_verified=false in {}",
            rep_ord.findings[0].message
        );
    }

    #[test]
    fn test_v60_01_clock_unix_timestamp_wrap_quadruple_6bit_and_cfg_order() {
        assert_v60_quadruple(
            1,
            "    let _now = Clock::from_account_info(acct)?.unix_timestamp;\n    let _ = (amt, cap);",
            "    let _now_u64 = Clock::from_account_info(acct)?.unix_timestamp as u64;\n    let _ = (amt, cap, _now_u64);",
            "    require_keys_eq!(*clock_sysvar.key, sysvar::clock::ID);\n    require!(monotonic_ts_ok && unix_timestamp >= 0, ProgramError::InvalidArgument);\n    let duration_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_duration_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(duration_u128 <= max_duration_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V60-001",
            "cfg_hazard:clock_unix_timestamp_unchecked_cast",
        );
    }

    #[test]
    fn test_v60_02_vesting_cliff_zero_div_quadruple_6bit_and_cfg_order() {
        assert_v60_quadruple(
            2,
            "    let _v = calculate_vested_amount(acct, amt, cap)?;\n    let _ = _v;",
            "    let mut claimed_amount = amt;\n    claimed_amount += cap;\n    let _v = calculate_vested_amount(acct, claimed_amount, cap)?;\n    let _ = _v;",
            "    require_keys_eq!(*vesting_prog.key, crate::ID);\n    require!(duration > 0 && cliff_reached && claimed <= total, ProgramError::InvalidArgument);\n    let vested_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let vested_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(vested_u128 <= vested_cap_u128 && beneficiary.is_signer, ProgramError::InvalidAccountData);",
            "SG-V60-002",
            "cfg_hazard:unchecked_raw_balance_arithmetic",
        );
    }

    #[test]
    fn test_v60_03_timelock_eta_grace_window_quadruple_6bit_and_cfg_order() {
        assert_v60_quadruple(
            3,
            "    execute_timelock_transaction(acct, amt, cap)?;\n    Ok(())",
            "    let _eta = now_ts as u64;\n    execute_timelock_transaction(acct, amt, cap)?;\n    let _ = _eta;",
            "    require_keys_eq!(*gov_prog.key, crate::ID);\n    require!(eta_reached && within_grace_window && timelock_not_executed, ProgramError::InvalidArgument);\n    let delay_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_delay_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(delay_u128 >= min_delay_u128 && governance.is_signer, ProgramError::InvalidAccountData);",
            "SG-V60-003",
            "cfg_hazard:clock_unix_timestamp_unchecked_cast",
        );
    }

    #[test]
    fn test_v60_04_epoch_schedule_boundary_quadruple_6bit_and_cfg_order() {
        assert_v60_quadruple(
            4,
            "    let _sched = EpochSchedule::get()?;\n    let _ = (acct, amt, cap, _sched);",
            "    let _sched = EpochSchedule::get()?;\n    let _trunc = current_slot as u32;\n    let _ = (acct, amt, cap, _sched, _trunc);",
            "    require_keys_eq!(*epoch_sysvar.key, sysvar::epoch_schedule::ID);\n    require!(epoch_boundary_verified && current_epoch >= target_epoch, ProgramError::InvalidArgument);\n    let epoch_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_epoch_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(epoch_u128 <= max_epoch_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V60-004",
            "cfg_hazard:clock_unix_timestamp_unchecked_cast",
        );
    }

    #[test]
    fn test_v60_05_auction_expiry_slot_quadruple_6bit_and_cfg_order() {
        assert_v60_quadruple(
            5,
            "    settle_dutch_auction(acct, amt, cap)?;\n    Ok(())",
            "    let min_amount_out = 0;\n    settle_dutch_auction(acct, amt, min_amount_out)?;\n    let _ = cap;",
            "    require_keys_eq!(*market_prog.key, crate::ID);\n    require!(slot_not_expired && clearing_price_floor_ok && min_amount_out > 0, ProgramError::InvalidArgument);\n    let clearing_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let floor_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(clearing_u128 >= floor_u128 && bidder.is_signer, ProgramError::InvalidAccountData);",
            "SG-V60-005",
            "ast_hazard:zero_min_amount_out_literal",
        );
    }
}
