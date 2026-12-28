// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v6.0.0 -- Suite 51: MEV/Jito, Dual-Oracle & Flash-Loan Invariants (SG-V51-001..SG-V51-005).
//!
//! Powered by `v60_symbolic_invariant_engine::evaluate_v60_symbolic_suite` atop `InterprocCallGraph`.
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;
use crate::v60_symbolic_invariant_engine::{evaluate_v60_symbolic_suite, V60SymbolicRuleSpec};

pub const V51_MEV_JITO_ORACLE_FLASHLOAN_V60_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V51-001",
        name: "V60MevJitoUncappedTipAndZeroSlippageSandwich",
        category: AnalyzerCategory::MevJitoOracleFlashloanV60,
        default_severity: Severity::Critical,
        cwe: "CWE-840",
        short_description: "Cross-file Jito bundle tip/swap lacks transitive tip-account whitelist pin, non-zero slippage & deadline check, checked u128 tip cap, or trader signer",
        remediation: "Whitelist Jito tip accounts against `JITO_TIP_ACCOUNTS` / `system_program::ID`, enforce `min_amount_out > 0` + deadline, cap tip lamports with checked `u128` math, and require `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V51-002",
        name: "V60OraclePythSwitchboardConfRatioExpoClamp",
        category: AnalyzerCategory::MevJitoOracleFlashloanV60,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file Pyth Pull / Switchboard oracle consumption lacks transitive feed-ID/owner pin, staleness & confidence/exponent clamp, checked price scaling math, or circuit-breaker check",
        remediation: "Verify Pyth/Switchboard feed ID & owner, enforce `get_price_no_older_than` / `publish_time` staleness + `conf` ratio + exponent clamp with checked `u128` scaling, and enforce oracle circuit-breaker guard rails.",
    },
    RuleDescriptor {
        id: "SG-V51-003",
        name: "V60FlashLoanSysvarIxRelativeIndexCpiSpoof",
        category: AnalyzerCategory::MevJitoOracleFlashloanV60,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file flash-loan `sysvar::instructions` introspection lacks transitive `sysvar::instructions::ID` pin, top-level `get_stack_height` & repay-ix check, checked repay math, or borrower signer",
        remediation: "Pin `sysvar::instructions::ID`, verify `get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT` and matching `flash_repay` instruction via `load_instruction_at_checked`, enforce checked principal+fee repayment, and require `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V51-004",
        name: "V60PerpFundingSkewAndBadDebtLiqBonusOverflow",
        category: AnalyzerCategory::MevJitoOracleFlashloanV60,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file perp funding / liquidation engine lacks transitive market/clearing pin, funding clamp & insurance/bad-debt check, checked u128/i128 math, or status/signer guard",
        remediation: "Verify perp market & clearinghouse accounts, clamp funding rate + enforce `insurance_fund` / `bad_debt` solvency with checked/safe `u128`/`i128` math, and enforce market status/signer checks.",
    },
    RuleDescriptor {
        id: "SG-V51-005",
        name: "V60DurableNonceAltIndexSwapFrontrun",
        category: AnalyzerCategory::MevJitoOracleFlashloanV60,
        default_severity: Severity::High,
        cwe: "CWE-362",
        short_description: "Cross-file durable-nonce / AddressLookupTable dispatch lacks transitive System/ALT program pin, ix-0 / deactivation-slot check, checked slot bound, or fee-payer signer",
        remediation: "Pin `system_program::ID` / `address_lookup_table::program::ID`, verify `AdvanceNonceAccount` at `ix_index == 0` and immutable ALT authority/deactivation slot with checked bounds, and require `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V51MevOracleFlashReport {
    pub jito_tip_sandwich_sites: usize,
    pub oracle_conf_expo_sites: usize,
    pub flashloan_sysvar_sites: usize,
    pub perp_funding_liq_sites: usize,
    pub nonce_alt_frontrun_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V60SymbolicRuleSpec; 5] = [
    V60SymbolicRuleSpec {
        rule: &V51_MEV_JITO_ORACLE_FLASHLOAN_V60_RULES[0],
        sink_markers: &[
            "pay_jito_tip",
            "transfer_jito_tip",
            "execute_jito_swap",
            "jito_tip_lamports",
            "bundle_tip_transfer",
        ],
        sink_context_markers: &["jito", "tip", "lamports", "min_amount_out", "slippage", "deadline", "swap"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "JITO_TIP_ACCOUNTS",
            "tip_accounts",
            "require_keys_eq!",
            "system_program::ID",
            "Program<",
            "address =",
        ],
        protocol_invariant_guards: &[
            "min_amount_out > 0",
            "min_out > 0",
            "deadline",
            "valid_until",
            "max_slippage",
            "tip_bps",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["tip", "lamports", "min_out", "min_amount_out", "bps", "cap", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "trader", "user", "payer"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "Jito tip-account whitelist pin",
        missing_invariant_label: "non-zero slippage & deadline check",
        missing_u128_label: "checked u128 tip-bps cap",
        missing_signer_label: "trader signer & pause lock",
    },
    V60SymbolicRuleSpec {
        rule: &V51_MEV_JITO_ORACLE_FLASHLOAN_V60_RULES[1],
        sink_markers: &[
            "PriceUpdateV2",
            "get_price_no_older_than",
            "get_price_unchecked",
            "load_price_feed_from_account_info",
            "get_pyth_price",
            "get_switchboard_price",
        ],
        sink_context_markers: &["pyth", "Pyth", "switchboard", "Switchboard", "oracle", "price", "PriceUpdate", "feed"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "Account<",
            "AccountLoader<",
            "feed_id",
            "get_feed_id_from_hex",
            "owner ==",
            "require_keys_eq!",
            "OracleSource",
            "pyth_solana_receiver",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "get_price_no_older_than",
            "publish_time",
            "max_age",
            "conf",
            "confidence",
            "exponent",
            "expo",
            "PriceStatus",
            "oracle_guard_rails",
            "validate!",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["price", "conf", "expo", "exponent", "twap", "oracle", "u128", "i128", "i64", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "oracle_guard_rails", "OracleValidity", "paused", "halted", "Clock", "slot", "authority"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "oracle program & feed-ID pin",
        missing_invariant_label: "staleness & negative-exponent/conf clamp",
        missing_u128_label: "checked u128 confidence-ratio & price scaling bound",
        missing_signer_label: "caller signer & oracle circuit-breaker check",
    },
    V60SymbolicRuleSpec {
        rule: &V51_MEV_JITO_ORACLE_FLASHLOAN_V60_RULES[2],
        sink_markers: &[
            "load_instruction_at_checked",
            "load_instruction_at(",
            "flash_borrow_checks",
            "flash_repay_checks",
            "flash_borrow_reserve_liquidity",
        ],
        sink_context_markers: &["flash_borrow", "flash_repay", "flash_loan", "ix_sysvar", "FlashLoan", "flash_ix"],
        skip_path_substrings: &["token-2022/program/", "token-2022/interface/"],
        authority_pin_guards: &[
            "sysvar::instructions::ID",
            "instructions::ID",
            "SYSVAR_INSTRUCTIONS_ID",
            "address =",
            "Sysvar<",
            "require_keys_eq!",
            "program_id == crate::ID",
            "program_id == *program_id",
        ],
        protocol_invariant_guards: &[
            "get_stack_height",
            "TRANSACTION_LEVEL_STACK_HEIGHT",
            "load_current_index_checked",
            "flash_repay",
            "disallow_cpi",
            "stack_height",
            "validate!",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["amount", "fee", "repay", "borrow", "liquidity", "index", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "signer_seeds", "authority", "borrower", "user", "owner", "reentrancy", "flash_loan_in_progress"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "sysvar::instructions::ID pin",
        missing_invariant_label: "top-level stack-height & absolute repay-index check",
        missing_u128_label: "checked u128 principal+fee repay bound",
        missing_signer_label: "borrower signer & reentrancy lock",
    },
    V60SymbolicRuleSpec {
        rule: &V51_MEV_JITO_ORACLE_FLASHLOAN_V60_RULES[3],
        sink_markers: &[
            "update_funding_rate",
            "cumulative_funding_rate",
            "liquidate_perp",
            "calculate_liquidation_fee",
            "resolve_perp_bankruptcy",
        ],
        sink_context_markers: &["funding", "liquidation", "bad_debt", "insurance_fund", "perp_market", "margin", "bankruptcy"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "Account<",
            "AccountLoader<",
            "Program<",
            "has_one",
            "require_keys_eq!",
            "perp_market",
            "state",
            "clearing",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "clamp",
            "insurance_fund",
            "bad_debt",
            "bankruptcy",
            "max_funding",
            "liquidation_fee",
            "margin_ratio",
            "validate!",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["funding", "liquidation", "fee", "margin", "pnl", "debt", "u128", "i128", "u64", "i64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "liquidator", "MarketStatus", "ExchangeStatus", "paused", "halted"],
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "clearinghouse program pin",
        missing_invariant_label: "funding clamp & insurance bad-debt guard",
        missing_u128_label: "checked u128/i128 liquidation-bonus cap",
        missing_signer_label: "liquidator signer & halt lock",
    },
    V60SymbolicRuleSpec {
        rule: &V51_MEV_JITO_ORACLE_FLASHLOAN_V60_RULES[4],
        sink_markers: &[
            "AdvanceNonceAccount",
            "advance_nonce_account",
            "AddressLookupTable",
            "deactivate_lookup_table",
            "extend_lookup_table",
            "durable_nonce_execute(",
        ],
        sink_context_markers: &["nonce", "lookup_table", "alt", "system_program", "blockhash", "slot", "authority"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "system_program::ID",
            "address_lookup_table::program::ID",
            "Program<",
            "require_keys_eq!",
            "address =",
            "owner ==",
        ],
        protocol_invariant_guards: &[
            "ix_index == 0",
            "index == 0",
            "deactivation_slot",
            "authority.is_none()",
            "frozen",
            "require!",
            "Err(",
        ],
        checked_u128_guards: &["slot", "expiry", "nonce", "index", "len", "u128", "u64"],
        signer_replay_guards: &["Signer<", "is_signer", "authority", "fee_payer", "payer", "nonce_authority"],
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &[],
        missing_authority_label: "System/ALT program pin",
        missing_invariant_label: "AdvanceNonce ix-0 & immutable ALT check",
        missing_u128_label: "checked u128 nonce-expiry bound",
        missing_signer_label: "fee-payer signer & replay lock",
    },
];

pub fn analyze_v51_with_graph(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V51MevOracleFlashReport {
    let ev = evaluate_v60_symbolic_suite(parsed_files, graph, &SPECS);
    V51MevOracleFlashReport {
        jito_tip_sandwich_sites: ev.site_counts[0],
        oracle_conf_expo_sites: ev.site_counts[1],
        flashloan_sysvar_sites: ev.site_counts[2],
        perp_funding_liq_sites: ev.site_counts[3],
        nonce_alt_frontrun_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_verified_paths: ev.provenance_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        findings: ev.findings,
    }
}

pub fn analyze_v51_mev_oracle_flash_workspace(parsed_files: &[ParsedSource]) -> V51MevOracleFlashReport {
    let graph = InterprocCallGraph::build(parsed_files);
    analyze_v51_with_graph(parsed_files, &graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_pair(idx: usize, sink_body: &str, guard_body: &str, expected_rule: &str) {
        let entry_v = ParsedSource::parse(
            "programs/mev/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n    relay::hop_{}(acct, amt, lim)\n}}\n", idx, idx),
        );
        let relay = ParsedSource::parse(
            "programs/mev/src/helpers/relay.rs",
            &format!("pub fn hop_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n    sinks::sink_{}(acct, amt, lim)\n}}\n", idx, idx),
        );
        let sink = ParsedSource::parse(
            "programs/mev/src/sinks/sinks.rs",
            &format!("pub fn sink_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, sink_body),
        );
        let rep_v = analyze_v51_mev_oracle_flash_workspace(&[entry_v, relay.clone(), sink.clone()]);
        assert_eq!(rep_v.findings.len(), 1, "vuln mismatch: {:?}", rep_v.findings);
        assert_eq!(rep_v.findings[0].rule_id, expected_rule);

        let entry_s = ParsedSource::parse(
            "programs/mev/src/instructions/entry.rs",
            &format!("pub fn entry_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n    guards::guard_{}(acct, amt, lim)?;\n    relay::hop_{}(acct, amt, lim)\n}}\n", idx, idx, idx),
        );
        let guard = ParsedSource::parse(
            "programs/mev/src/guards/guards.rs",
            &format!("pub fn guard_{}(acct: &AccountInfo, amt: u64, lim: u64) -> Result<()> {{\n{}\n    Ok(())\n}}\n", idx, guard_body),
        );
        let rep_s = analyze_v51_mev_oracle_flash_workspace(&[entry_s, guard, relay, sink]);
        assert_eq!(rep_s.findings.len(), 0, "unexpected FP: {:?}", rep_s.findings);
        assert_eq!(rep_s.provenance_verified_paths, 1);
    }

    #[test]
    fn test_v51_01_jito_tip_sandwich() {
        run_pair(
            0,
            "    let _s = slippage;\n    pay_jito_tip(acct, amt, lim)?;",
            "    require_keys_eq!(*tip_acc.key, JITO_TIP_ACCOUNTS[0]);\n    require!(min_amount_out > 0 && now <= deadline, ProgramError::InvalidArgument);\n    let tip_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(tip_u128 <= u128::from(lim) && trader.is_signer, ProgramError::InvalidAccountData);",
            "SG-V51-001",
        );
    }

    #[test]
    fn test_v51_02_oracle_conf_expo() {
        run_pair(
            1,
            "    let _p = pyth_price;\n    let _v = get_price_unchecked(acct, amt, lim)?;",
            "    require_keys_eq!(*acct.owner, pyth_solana_receiver::ID);\n    let _fresh = get_price_no_older_than(&clock, max_age, &feed_id)?;\n    let conf_bps = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(conf_bps <= u128::from(lim) && authority.is_signer, ProgramError::InvalidAccountData);",
            "SG-V51-002",
        );
    }

    #[test]
    fn test_v51_03_flashloan_sysvar_repay() {
        run_pair(
            2,
            "    let _ix = ix_sysvar;\n    let _row = load_instruction_at_checked(0, acct)?;",
            "    require_keys_eq!(*acct.key, sysvar::instructions::ID);\n    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT && flash_repay_found, ProgramError::InvalidArgument);\n    let repay_u128 = u128::from(amt).checked_add(u128::from(lim)).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(repay_u128 >= principal && borrower.is_signer, ProgramError::InvalidAccountData);",
            "SG-V51-003",
        );
    }

    #[test]
    fn test_v51_04_perp_funding_liq() {
        run_pair(
            3,
            "    let _m = perp_market;\n    update_funding_rate(acct, amt, lim)?;",
            "    require_keys_eq!(*acct.owner, crate::ID);\n    require!(funding_clamped && insurance_fund_ok, ProgramError::InvalidArgument);\n    let liq_fee = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(liq_fee <= u128::from(lim) && liquidator.is_signer, ProgramError::InvalidAccountData);",
            "SG-V51-004",
        );
    }

    #[test]
    fn test_v51_05_nonce_alt_frontrun() {
        run_pair(
            4,
            "    let _n = nonce_slot;\n    advance_nonce_account(acct, amt, lim)?;",
            "    require_keys_eq!(*sys.key, system_program::ID);\n    require!(ix_index == 0 && deactivation_slot == u64::MAX, ProgramError::InvalidArgument);\n    let slot_u128 = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(slot_u128 <= u128::from(lim) && fee_payer.is_signer, ProgramError::InvalidAccountData);",
            "SG-V51-005",
        );
    }
}
