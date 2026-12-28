// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v8.0.0 -- Suite 62: Real-API Pyth v2/Switchboard Feed, Native Stake, Jito Bundle Tip, ALUT & SGATTEST Safety (SG-V62-001..SG-V62-005).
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

pub const V62_ORACLE_PYTH_V2_JITO_ALUT_AND_ATTEST_V80_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V62-001",
        name: "V80PythV2FeedIdAndSwitchboardQuoteFreshness",
        category: AnalyzerCategory::OracleStakeJitoAlutAttestV80,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file `get_feed_id_from_hex` / `PriceUpdateV2::get_price_no_older_than` / `PullFeedAccountData::parse` / `verify_oracle_feed_quote` lacks oracle receiver program pin, exact `feed_id` + `conf * MAX_CONF_BPS <= price` + staleness check, checked `u128`/`i128` exponent math, signer/market lock, or contains float / unchecked clock-cast hazard",
        remediation: "Pin Pyth/Switchboard receiver program ID, validate exact `feed_id`, `max_staleness`, and `conf / price` width ratio using checked `u128`/`i128` scaling (never `as f64` or `unix_timestamp as u64`), and enforce market authority lock.",
    },
    RuleDescriptor {
        id: "SG-V62-002",
        name: "V80NativeStakeProgramDelegateAndWithdrawLockup",
        category: AnalyzerCategory::OracleStakeJitoAlutAttestV80,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Cross-file `stake::instruction::delegate_stake` / `withdraw` / `deactivate_stake` / `split` lacks `stake::program::ID` pin, lockup-custodian & validator-vote verification, checked `u128` stake lamport bound, staker/withdrawer signer, or contains unchecked clock-cast / raw balance arithmetic hazard",
        remediation: "Pin `stake::program::ID`, verify `lockup.is_in_force` / custodian & whitelisted validator vote account before delegating or withdrawing, use checked `u128` lamport bounds, and require staker/withdrawer `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V62-003",
        name: "V80JitoBundleTipFloorAndMevSlippageEnforcement",
        category: AnalyzerCategory::OracleStakeJitoAlutAttestV80,
        default_severity: Severity::Critical,
        cwe: "CWE-840",
        short_description: "Cross-file `submit_jito_bundle_tip` / `distribute_jito_mev_tip` / `claim_tip_distribution` / `execute_protected_mev_swap` lacks whitelisted tip-program pin, `tip_lamports <= max_tip_cap` & `min_amount_out > 0` & deadline guard, checked `u128` tip/slippage bound, signer, or contains `min_amount_out == 0` / float hazard",
        remediation: "Pin whitelisted Jito tip-payment/distribution program ID, enforce `tip_lamports <= max_tip_cap` and `min_amount_out > 0` with monotonic deadline, use checked `u128` bounds (never `min_amount_out = 0` or float math), and require user/keeper `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V62-004",
        name: "V80AddressLookupTableFreezeAndCloseDeactivation",
        category: AnalyzerCategory::OracleStakeJitoAlutAttestV80,
        default_severity: Severity::High,
        cwe: "CWE-284",
        short_description: "Cross-file `freeze_lookup_table` / `close_lookup_table` / `create_lookup_table` lacks `address_lookup_table::ID` pin, `deactivation_slot == u64::MAX` / cooldown-slot & authority check, checked `u128` index bound, authority signer, or contains unchecked slot/narrowing cast or unwrap hazard",
        remediation: "Pin `address_lookup_table::ID`, verify ALUT `authority` freeze/deactivation cooldown slot cleanly without truncating casts or silent unwraps, enforce checked `u128` slot/index bounds, and require ALUT authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V62-005",
        name: "V80SolguardAttestRecordAndRevokePdaEnforcement",
        category: AnalyzerCategory::OracleStakeJitoAlutAttestV80,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file `SolguardAttestation::from_bytes` / `AttestInstruction::RecordAttestation` / `RevokeAttestation` / `verify_sgattest_pda_gate` lacks `solguard_attest` program pin, `!is_revoked() && clean_critical_gate_passed() && rule_count >= 302 && pda_verified` check, checked `u128` slot freshness bound, authority signer, or contains unwrap/narrowing/clock-cast hazard",
        remediation: "Pin `solguard_attest::ID`, validate canonical PDA + `!rec.is_revoked() && rec.clean_critical_gate_passed() && rec.rule_count >= 302`, enforce checked `u128` slot freshness bounds without silent unwraps or narrowing casts, and require authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V62OracleStakeJitoAlutAttestReport {
    pub oracle_feed_freshness_sites: usize,
    pub native_stake_lockup_sites: usize,
    pub jito_bundle_tip_sites: usize,
    pub alut_freeze_close_sites: usize,
    pub sgattest_pda_gate_sites: usize,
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
        rule: &V62_ORACLE_PYTH_V2_JITO_ALUT_AND_ATTEST_V80_RULES[0],
        sink_markers: &[
            "get_feed_id_from_hex(",
            "PriceUpdateV2::get_price_no_older_than(",
            "PullFeedAccountData::parse(",
            "verify_oracle_feed_quote(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "PriceUpdateV2",
            "PullFeed",
            "oracle",
            "feed_id",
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
            "pyth_solana_receiver::ID",
            "switchboard_on_demand::ID",
            "Program<",
            "crate::ID",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "feed_id_matched",
            "conf_ratio_ok",
            "max_staleness_ok",
            "require!",
        ],
        checked_u128_guards: &[
            "price",
            "conf",
            "amt",
            "cap",
            "u128",
            "i128",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "market_authority",
            "keeper",
        ],
        forbidden_hazards: &[
            V80HazardKind::FloatMathInFinancialPath,
            V80HazardKind::ClockUnixTimestampUncheckedCast,
            V80HazardKind::SilentUnwrapOrFallback,
        ],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "oracle receiver program pin",
        missing_invariant_label: "feed_id, conf/price ratio & staleness guard",
        missing_u128_label: "checked u128/i128 oracle scaling bound",
        missing_signer_label: "market authority or keeper lock",
    },
    V80CfgRuleSpec {
        rule: &V62_ORACLE_PYTH_V2_JITO_ALUT_AND_ATTEST_V80_RULES[1],
        sink_markers: &[
            "stake::instruction::delegate_stake(",
            "stake::instruction::withdraw(",
            "stake::instruction::deactivate_stake(",
            "stake::instruction::split(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "stake",
            "vote",
            "lockup",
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
            "stake::program::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "lockup_verified",
            "validator_vote_whitelisted",
            "commission_capped",
            "require!",
        ],
        checked_u128_guards: &[
            "lamports",
            "stake",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "staker",
            "withdrawer",
            "authority",
        ],
        forbidden_hazards: &[
            V80HazardKind::ClockUnixTimestampUncheckedCast,
            V80HazardKind::UncheckedRawBalanceArithmetic,
            V80HazardKind::SilentUnwrapOrFallback,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "stake::program::ID pin",
        missing_invariant_label: "lockup & whitelisted validator vote guard",
        missing_u128_label: "checked u128 stake lamport bound",
        missing_signer_label: "staker/withdrawer authority signer",
    },
    V80CfgRuleSpec {
        rule: &V62_ORACLE_PYTH_V2_JITO_ALUT_AND_ATTEST_V80_RULES[2],
        sink_markers: &[
            "submit_jito_bundle_tip(",
            "distribute_jito_mev_tip(",
            "claim_tip_distribution(",
            "execute_protected_mev_swap(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "jito",
            "tip",
            "mev",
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
            "jito_tip_payment::ID",
            "crate::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "tip_within_cap",
            "min_amount_out > 0",
            "bundle_deadline_ok",
            "require!",
        ],
        checked_u128_guards: &[
            "tip",
            "lamports",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "user",
            "authority",
            "payer",
        ],
        forbidden_hazards: &[
            V80HazardKind::ZeroSlippageFloorLiteral,
            V80HazardKind::FloatMathInFinancialPath,
            V80HazardKind::UncheckedRawBalanceArithmetic,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "whitelisted Jito tip-program pin",
        missing_invariant_label: "max-tip cap, non-zero min_amount_out & deadline guard",
        missing_u128_label: "checked u128 tip & slippage bound",
        missing_signer_label: "user/payer signer",
    },
    V80CfgRuleSpec {
        rule: &V62_ORACLE_PYTH_V2_JITO_ALUT_AND_ATTEST_V80_RULES[3],
        sink_markers: &[
            "freeze_lookup_table(",
            "close_lookup_table(",
            "create_lookup_table(",
            "solana_address_lookup_table_program::instruction::",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "lookup_table",
            "alut",
            "Context<",
            "slot",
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
            "address_lookup_table::ID",
            "Program<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "alut_cooldown_elapsed",
            "authority_pinned",
            "deactivation_slot",
            "require!",
        ],
        checked_u128_guards: &[
            "slot",
            "index",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "payer",
        ],
        forbidden_hazards: &[
            V80HazardKind::ClockUnixTimestampUncheckedCast,
            V80HazardKind::UncheckedNarrowingCast,
            V80HazardKind::SilentUnwrapOrFallback,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "address_lookup_table::ID pin",
        missing_invariant_label: "ALUT authority & deactivation-cooldown guard",
        missing_u128_label: "checked u128 slot/index bound",
        missing_signer_label: "ALUT authority signer",
    },
    V80CfgRuleSpec {
        rule: &V62_ORACLE_PYTH_V2_JITO_ALUT_AND_ATTEST_V80_RULES[4],
        sink_markers: &[
            "SolguardAttestation::from_bytes(",
            "AttestInstruction::RecordAttestation",
            "AttestInstruction::RevokeAttestation",
            "verify_sgattest_pda_gate(",
        ],
        sink_context_markers: &[
            "AccountInfo",
            "SolguardAttestation",
            "SGATTEST",
            "attest",
            "Context<",
        ],
        skip_path_substrings: &[
            "crates/solguard-attest/",
            "solguard-attest/src/",
            "week2_artifact.rs",
            "week2_v70_artifact.rs",
            "week2_v80_artifact.rs",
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
            "solguard_attest::ID",
            "Program<",
            "crate::ID",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "clean_critical_gate_passed",
            "not_revoked",
            "pda_verified",
            "rule_count >= 302",
            "require!",
        ],
        checked_u128_guards: &[
            "slot",
            "rule",
            "amt",
            "cap",
            "u128",
            "u64",
        ],
        signer_replay_guards: &[
            "Signer<",
            "is_signer",
            "authority",
            "publisher",
        ],
        forbidden_hazards: &[
            V80HazardKind::SilentUnwrapOrFallback,
            V80HazardKind::UncheckedNarrowingCast,
            V80HazardKind::ClockUnixTimestampUncheckedCast,
        ],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        catch_single_fn_hazard: true,
        missing_authority_label: "solguard_attest::ID program pin",
        missing_invariant_label: "!revoked, clean_critical_gate_passed, rule_count>=302 & PDA check",
        missing_u128_label: "checked u128 slot freshness bound",
        missing_signer_label: "attestation authority signer",
    },
];

pub fn analyze_v62_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V62OracleStakeJitoAlutAttestReport {
    let ev = evaluate_v80_cfg_suite(parsed_files, graph, &SPECS);
    V62OracleStakeJitoAlutAttestReport {
        oracle_feed_freshness_sites: ev.site_counts[0],
        native_stake_lockup_sites: ev.site_counts[1],
        jito_bundle_tip_sites: ev.site_counts[2],
        alut_freeze_close_sites: ev.site_counts[3],
        sgattest_pda_gate_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_6bit_verified_paths: ev.provenance_6bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        cfg_order_violation_paths: ev.cfg_order_violation_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v62_workspace(parsed_files: &[ParsedSource]) -> V62OracleStakeJitoAlutAttestReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v62_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_v62_quadruple(
        idx: usize,
        sink_clean_body: &str,
        sink_hazard_body: &str,
        guard_body: &str,
        expected_rule: &str,
        expected_hazard_label: &str,
    ) {
        let entry_v = ParsedSource::parse(
            "programs/v62/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let relay = ParsedSource::parse(
            "programs/v62/src/helpers/relay.rs",
            &format!(
                "pub fn hop_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, cap)\n}}\n",
                idx, idx
            ),
        );
        let sink_clean = ParsedSource::parse(
            "programs/v62/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_clean_body
            ),
        );
        // 1. Unguarded vuln -> MUST detect expected_rule
        let rep_v = analyze_v62_workspace(&[entry_v, relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch for {}: {:?}", expected_rule, rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        // 2. Properly ordered guard BEFORE relay -> 6-bit 0x3f PASS, 0 findings
        let entry_s = ParsedSource::parse(
            "programs/v62/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, cap)?;\n    relay::hop_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let guard = ParsedSource::parse(
            "programs/v62/src/guards/guards.rs",
            &format!(
                "pub fn guard_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, guard_body
            ),
        );
        let rep_s = analyze_v62_workspace(&[entry_s.clone(), guard.clone(), relay.clone(), sink_clean.clone()]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP for {}: {:?}", expected_rule, rep_s.findings);
        assert_eq!(rep_s.provenance_6bit_verified_paths, 1);

        // 3. Structural AST/CFG hazard bypass attempt -> MUST block bit 0x10!
        let sink_hz = ParsedSource::parse(
            "programs/v62/src/sinks/sinks.rs",
            &format!(
                "pub fn sink_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n",
                idx, sink_hazard_body
            ),
        );
        let rep_hz = analyze_v62_workspace(&[entry_s, guard.clone(), relay.clone(), sink_hz]);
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
            "programs/v62/src/instructions/entry.rs",
            &format!(
                "pub fn entry_{}(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, cap)?;\n    guards::guard_{}(acct, amt, cap)\n}}\n",
                idx, idx, idx
            ),
        );
        let rep_ord = analyze_v62_workspace(&[entry_post, guard, relay, sink_clean]);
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
    fn test_v62_01_pyth_v2_feed_freshness_quadruple_6bit_and_cfg_order() {
        assert_v62_quadruple(
            1,
            "    let _fid = get_feed_id_from_hex(\"0xef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d\")?;\n    let _ = (acct, amt, cap, _fid);",
            "    let _fid = get_feed_id_from_hex(\"0xef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d\")?;\n    let _scaled = (amt as f64) * 1.02;\n    let _ = (acct, cap, _fid, _scaled);",
            "    require_keys_eq!(*oracle_prog.key, pyth_solana_receiver::ID);\n    require!(feed_id_matched && conf_ratio_ok && max_staleness_ok, ProgramError::InvalidArgument);\n    let price_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let price_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(price_u128 <= price_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V62-001",
            "ast_hazard:float_math_as_f64_f32",
        );
    }

    #[test]
    fn test_v62_02_native_stake_lockup_quadruple_6bit_and_cfg_order() {
        assert_v62_quadruple(
            2,
            "    let _ix = stake::instruction::delegate_stake(acct.key, acct.key, acct.key);\n    let _ = (amt, cap, _ix);",
            "    let mut stake_lamports = amt;\n    stake_lamports -= cap;\n    let _ix = stake::instruction::delegate_stake(acct.key, acct.key, acct.key);\n    let _ = (stake_lamports, _ix);",
            "    require_keys_eq!(*stake_prog.key, stake::program::ID);\n    require!(lockup_verified && validator_vote_whitelisted, ProgramError::InvalidArgument);\n    let stake_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let stake_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(stake_u128 <= stake_cap_u128 && staker.is_signer, ProgramError::InvalidAccountData);",
            "SG-V62-002",
            "cfg_hazard:unchecked_raw_balance_arithmetic",
        );
    }

    #[test]
    fn test_v62_03_jito_bundle_tip_mev_quadruple_6bit_and_cfg_order() {
        assert_v62_quadruple(
            3,
            "    submit_jito_bundle_tip(acct, amt, cap)?;\n    Ok(())",
            "    let min_amount_out = 0;\n    submit_jito_bundle_tip(acct, amt, min_amount_out)?;\n    let _ = cap;",
            "    require_keys_eq!(*tip_prog.key, jito_tip_payment::ID);\n    require!(tip_within_cap && min_amount_out > 0 && bundle_deadline_ok, ProgramError::InvalidArgument);\n    let tip_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_tip_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(tip_u128 <= max_tip_u128 && user.is_signer, ProgramError::InvalidAccountData);",
            "SG-V62-003",
            "ast_hazard:zero_min_amount_out_literal",
        );
    }

    #[test]
    fn test_v62_04_alut_freeze_close_quadruple_6bit_and_cfg_order() {
        assert_v62_quadruple(
            4,
            "    let _ix = close_lookup_table(*acct.key, *acct.key, *acct.key);\n    let _ = (amt, cap, _ix);",
            "    let _slot_small = expiry_slot as u32;\n    let _ix = close_lookup_table(*acct.key, *acct.key, *acct.key);\n    let _ = (amt, cap, _ix, _slot_small);",
            "    require_keys_eq!(*alut_prog.key, address_lookup_table::ID);\n    require!(alut_cooldown_elapsed && authority_pinned, ProgramError::InvalidArgument);\n    let alut_slot_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let alut_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(alut_slot_u128 <= alut_cap_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V62-004",
            "cfg_hazard:clock_unix_timestamp_unchecked_cast",
        );
    }

    #[test]
    fn test_v62_05_sgattest_pda_gate_quadruple_6bit_and_cfg_order() {
        assert_v62_quadruple(
            5,
            "    verify_sgattest_pda_gate(acct, amt, cap)?;\n    Ok(())",
            "    let _ok = verify_sgattest_pda_gate(acct, amt, cap).unwrap_or_default();\n    let _ = _ok;",
            "    require_keys_eq!(*attest_prog.key, solguard_attest::ID);\n    require!(clean_critical_gate_passed && not_revoked && pda_verified && rule_count >= 302, ProgramError::InvalidArgument);\n    let attest_slot_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let min_slot_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(attest_slot_u128 >= min_slot_u128 && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V62-005",
            "ast_hazard:silent_unwrap_or_default_or_zero",
        );
    }
}
