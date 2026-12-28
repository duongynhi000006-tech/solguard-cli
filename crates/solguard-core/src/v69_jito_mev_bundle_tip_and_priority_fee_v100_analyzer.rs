// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v10.0.0 -- Suite 69: Jito MEV Bundle Tip Spoofing, Compute-Budget Priority Fee Drain,
//! Routed Swap MEV Slippage/Deadline, Dutch-Auction Slot Decay & Atomic Backrun Rebate Safety
//! (`SG-V69-001..SG-V69-005`).
//!
//! Powered by `v100_sbf_cpi_authority_invariant_engine::evaluate_v100_sbf_cpi_suite` atop `InterprocCallGraph`.
//! Actively covers live Solana OSS routing/auction paths (`orca-so/whirlpools` `update_and_swap_whirlpool` /
//! `swap_with_transfer_fee_extension` and `drift-labs/protocol-v2` `calculate_auction_price`).
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v100_sbf_cpi_authority_invariant_engine::{
    evaluate_v100_sbf_cpi_suite, V100HazardKind, V100SbfCpiRuleSpec,
};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;

pub const V69_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE_V100_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V69-001",
        name: "V100JitoBundleTipAccountSpoofAndDrain",
        category: AnalyzerCategory::JitoMevBundleTipPriorityFeeV100,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Cross-file Jito bundle tip settlement (`settle_jito_bundle_tip` / `pay_jito_tip_from_vault` / `route_mev_tip_lamports`) lacks `system_program::ID` pin, official `JITO_TIP_ACCOUNTS` allowlist & `max_tip_lamports` ceiling, checked `u128` lamport bound, authority signer, or contains `UnboundedJitoTipOrPriorityFeeLeak` / raw balance arithmetic hazard",
        remediation: "Pin `system_program::ID`, validate the recipient against official `JITO_TIP_ACCOUNTS`, enforce `tip_lamports <= max_tip_lamports` with checked `u128` arithmetic, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V69-002",
        name: "V100ComputeBudgetPriorityFeeVaultDrain",
        category: AnalyzerCategory::JitoMevBundleTipPriorityFeeV100,
        default_severity: Severity::High,
        cwe: "CWE-400",
        short_description: "Cross-file keeper priority-fee reimbursement (`reimburse_keeper_priority_fee` / `apply_compute_unit_price_rebate` / `settle_priority_fee_crank`) lacks ComputeBudget/program pin, bounded `micro_lamports <= MAX_PRIORITY_FEE` & keeper allowlist check, checked `u128` fee math, keeper signer, or contains `UnboundedJitoTipOrPriorityFeeLeak` / float hazard",
        remediation: "Pin `ComputeBudget` / protocol program ID, enforce keeper allowlist and `priority_fee_lamports <= max_priority_fee` with checked `u128` math, and require keeper `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V69-003",
        name: "V100MevSandwichZeroDeadlineAndSlippageBypass",
        category: AnalyzerCategory::JitoMevBundleTipPriorityFeeV100,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Cross-file MEV-sensitive routed swap (`execute_routed_swap_settlement` / `settle_aggregator_hop_swap` / `finalize_mev_protected_swap` / `update_and_swap_whirlpool` / `swap_with_transfer_fee_extension`) lacks pool/router program pin, `deadline` & non-zero `min_amount_out > 0` / `sqrt_price_limit` slippage guard, checked `u128` swap math, user signer, or contains zero-slippage literal / float hazard",
        remediation: "Pin pool/router program ID, enforce non-zero `min_amount_out > 0` / `sqrt_price_limit` and transaction deadline bounds, use checked `u128` arithmetic (no float or zero-slippage literal), and require trader `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V69-004",
        name: "V100KeeperAuctionStartPriceAndSlotDecayManipulation",
        category: AnalyzerCategory::JitoMevBundleTipPriorityFeeV100,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Cross-file keeper Dutch-auction price calculation (`fill_keeper_dutch_auction` / `settle_order_auction_decay` / `execute_jit_maker_auction` / `calculate_auction_price`) lacks protocol program pin, monotonic slot-duration & `[start_price, end_price]` clamp / oracle anchor check, checked `u128` interpolation math, authority signer, or contains float / narrowing cast hazard",
        remediation: "Clamp auction slot progress to `[0, auction_duration]`, anchor start/end prices against validated oracle prices with checked `u128`/`i128` interpolation, forbid float or unchecked narrowing casts, and require authority signer.",
    },
    RuleDescriptor {
        id: "SG-V69-005",
        name: "V100AtomicArbitrageAndBackrunRefundLeak",
        category: AnalyzerCategory::JitoMevBundleTipPriorityFeeV100,
        default_severity: Severity::High,
        cwe: "CWE-841",
        short_description: "Cross-file MEV backrun / surplus rebate distribution (`distribute_mev_surplus_rebate` / `settle_backrun_auction_proceeds` / `claim_keeper_surplus_lamports`) lacks protocol program pin, treasury-share floor & post-trade `vault_after >= vault_before` conservation check, checked `u128` surplus math, authority signer, or violates pre-CPI CEI ordering",
        remediation: "Pin protocol program ID, commit rebate accounting before CPI payout (CEI), verify `vault_after >= vault_before` and treasury-share floor using checked `u128` math, and require authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V69JitoMevBundleTipPriorityFeeReport {
    pub jito_tip_sites: usize,
    pub priority_fee_rebate_sites: usize,
    pub mev_routed_swap_sites: usize,
    pub keeper_auction_decay_sites: usize,
    pub backrun_rebate_sites: usize,
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_8bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub cei_lifecycle_violation_paths: usize,
    pub cpi_authority_pda_violation_paths: usize,
    pub findings: Vec<Finding>,
}

const SPECS: [V100SbfCpiRuleSpec; 5] = [
    V100SbfCpiRuleSpec {
        rule: &V69_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE_V100_RULES[0],
        sink_markers: &[
            "settle_jito_bundle_tip(",
            "pay_jito_tip_from_vault(",
            "route_mev_tip_lamports(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "tip", "lamports"],
        skip_path_substrings: &[],
        authority_pin_guards: &["system_program::ID", "Program<", "require_keys_eq!", "crate::ID"],
        protocol_invariant_guards: &[
            "tip_account_allowlisted",
            "JITO_TIP_ACCOUNTS",
            "is_official_jito_tip",
            "max_tip_lamports",
        ],
        checked_u128_guards: &["tip_u128", "tip_lamports", "max_tip_lamports", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnboundedJitoTipOrPriorityFeeLeak,
            V100HazardKind::UncheckedRawBalanceArithmetic,
            V100HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: true,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: true,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["tip_account_allowlisted"],
        catch_single_fn_hazard: true,
        missing_authority_label: "system_program::ID pin",
        missing_invariant_label: "JITO_TIP_ACCOUNTS allowlist & max_tip_lamports ceiling",
        missing_u128_label: "checked u128 tip lamport cap",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V69_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE_V100_RULES[1],
        sink_markers: &[
            "reimburse_keeper_priority_fee(",
            "apply_compute_unit_price_rebate(",
            "settle_priority_fee_crank(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "fee", "keeper"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "compute_budget::ID",
            "ComputeBudget",
            "system_program::ID",
            "require_keys_eq!",
            "crate::ID",
        ],
        protocol_invariant_guards: &[
            "keeper_allowlisted",
            "max_priority_fee",
            "MAX_PRIORITY_FEE",
            "rebate_recipient_verified",
        ],
        checked_u128_guards: &["fee_u128", "priority_fee", "max_priority_fee", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "keeper", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnboundedJitoTipOrPriorityFeeLeak,
            V100HazardKind::FloatMathInFinancialPath,
            V100HazardKind::UncheckedRawBalanceArithmetic,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["keeper_allowlisted"],
        catch_single_fn_hazard: true,
        missing_authority_label: "ComputeBudget / program pin",
        missing_invariant_label: "keeper allowlist & max_priority_fee bound",
        missing_u128_label: "checked u128 priority-fee cap",
        missing_signer_label: "keeper/authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V69_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE_V100_RULES[2],
        sink_markers: &[
            "execute_routed_swap_settlement(",
            "settle_aggregator_hop_swap(",
            "finalize_mev_protected_swap(",
            "update_and_swap_whirlpool(",
            "swap_with_transfer_fee_extension(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "whirlpool", "swap", "amount"],
        skip_path_substrings: &[],
        authority_pin_guards: &[
            "crate::ID",
            "spl_token::ID",
            "spl_token_2022::ID",
            "Program<",
            "Interface<",
            "Account<",
            "require_keys_eq!",
        ],
        protocol_invariant_guards: &[
            "deadline_verified",
            "min_amount_out",
            "other_amount_threshold",
            "sqrt_price_limit",
            "slippage_guard_ok",
        ],
        checked_u128_guards: &["swap_u128", "amount", "other_amount_threshold", "cap", "sqrt_price_limit"],
        signer_replay_guards: &["is_signer", "Signer<", "token_authority", "authority", "user"],
        forbidden_hazards: &[
            V100HazardKind::ZeroSlippageFloorLiteral,
            V100HazardKind::FloatMathInFinancialPath,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[
            "deadline_verified",
            "other_amount_threshold",
            "sqrt_price_limit",
            "Whirlpool",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "pool/router program pin",
        missing_invariant_label: "swap deadline & non-zero min_amount_out / sqrt_price_limit guard",
        missing_u128_label: "checked u128 swap output bound",
        missing_signer_label: "trader signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V69_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE_V100_RULES[3],
        sink_markers: &[
            "fill_keeper_dutch_auction(",
            "settle_order_auction_decay(",
            "execute_jit_maker_auction(",
            "calculate_auction_price(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "order", "auction", "slot"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "require_keys_eq!", "Order"],
        protocol_invariant_guards: &[
            "auction_bounds_clamped",
            "auction_duration",
            "auction_start_price",
            "oracle_price",
            "calculate_auction_price_for_",
        ],
        checked_u128_guards: &["auction_u128", "price", "slot", "auction_duration", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "authority", "keeper", "slot"],
        forbidden_hazards: &[
            V100HazardKind::FloatMathInFinancialPath,
            V100HazardKind::UncheckedOraclePriceResult,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[
            "auction_bounds_clamped",
            "calculate_auction_price_for_fixed_auction",
            "calculate_auction_price_for_oracle_offset_auction",
            "auction_duration",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "protocol program pin",
        missing_invariant_label: "monotonic auction slot-duration & price clamp",
        missing_u128_label: "checked u128 auction interpolation math",
        missing_signer_label: "authority/keeper signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V69_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE_V100_RULES[4],
        sink_markers: &[
            "distribute_mev_surplus_rebate(",
            "settle_backrun_auction_proceeds(",
            "claim_keeper_surplus_lamports(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "surplus", "rebate", "vault"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "system_program::ID", "Program<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "vault_conservation_verified",
            "treasury_share_floor_ok",
            "vault_after >= vault_before",
        ],
        checked_u128_guards: &["surplus_u128", "rebate", "treasury_share", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::StateMutationAfterExternalCpi,
            V100HazardKind::UncheckedRawBalanceArithmetic,
            V100HazardKind::FloatMathInFinancialPath,
        ],
        enforce_cei_reentrancy_order: true,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: true,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["vault_conservation_verified"],
        catch_single_fn_hazard: true,
        missing_authority_label: "protocol program pin",
        missing_invariant_label: "treasury-share floor & post-trade vault conservation check",
        missing_u128_label: "checked u128 surplus rebate bound",
        missing_signer_label: "authority signer lock",
    },
];

pub fn analyze_v69_jito_mev_bundle_tip_priority_fee_v100(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V69JitoMevBundleTipPriorityFeeReport {
    let ev = evaluate_v100_sbf_cpi_suite(parsed_files, graph, &SPECS);
    V69JitoMevBundleTipPriorityFeeReport {
        jito_tip_sites: ev.site_counts[0],
        priority_fee_rebate_sites: ev.site_counts[1],
        mev_routed_swap_sites: ev.site_counts[2],
        keeper_auction_decay_sites: ev.site_counts[3],
        backrun_rebate_sites: ev.site_counts[4],
        multi_hop_paths: ev.multi_hop_paths,
        cross_file_paths: ev.cross_file_paths,
        provenance_8bit_verified_paths: ev.provenance_8bit_verified_paths,
        checked_u128_verified_paths: ev.checked_u128_verified_paths,
        ast_hazard_blocked_paths: ev.ast_hazard_blocked_paths,
        cfg_order_violation_paths: ev.cfg_order_violation_paths,
        cei_lifecycle_violation_paths: ev.cei_lifecycle_violation_paths,
        cpi_authority_pda_violation_paths: ev.cpi_authority_pda_violation_paths,
        findings: ev.findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_pair(entry: &str, guard: &str, sink: &str) -> V69JitoMevBundleTipPriorityFeeReport {
        let files = vec![
            ParsedSource::parse("programs/v69/src/instructions/entry.rs", entry),
            ParsedSource::parse("programs/v69/src/guards/guards.rs", guard),
            ParsedSource::parse("programs/v69/src/sinks/sinks.rs", sink),
        ];
        let g = InterprocCallGraph::build(&files);
        analyze_v69_jito_mev_bundle_tip_priority_fee_v100(&files, &g)
    }

    #[test]
    fn test_v69_01_jito_tip_account_spoof_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_tip(vault: &AccountInfo, tip_lamports: u64) -> Result<()> {\n    settle_jito_bundle_tip(vault, tip_lamports)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_tip(sys: &AccountInfo, auth: &AccountInfo, tip_lamports: u64, max_tip_lamports: u64) -> Result<()> {\n    require_keys_eq!(*sys.key, system_program::ID);\n    require!(tip_account_allowlisted && tip_lamports <= max_tip_lamports);\n    let t = u128::from(tip_lamports).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let m = u128::from(max_tip_lamports).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(t <= m && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(vault: &AccountInfo, tip_lamports: u64) -> Result<()> { sinks::do_tip(vault, tip_lamports) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V69-001"));
        let r_s = run_pair(
            "pub fn run(sys: &AccountInfo, auth: &AccountInfo, vault: &AccountInfo, tip_lamports: u64, max_tip_lamports: u64) -> Result<()> {\n    guards::check_tip(sys, auth, tip_lamports, max_tip_lamports)?;\n    sinks::do_tip(vault, tip_lamports)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0, "{:?}", r_s.findings);
        let sink_hz = "pub fn do_tip(vault: &AccountInfo, tip_account: &AccountInfo, jito_tip: u64) -> Result<()> {\n    settle_jito_bundle_tip(vault, jito_tip)?;\n    let _t = tip_account;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(sys: &AccountInfo, auth: &AccountInfo, vault: &AccountInfo, tip_account: &AccountInfo, tip_lamports: u64, max_tip_lamports: u64) -> Result<()> {\n    guards::check_tip(sys, auth, tip_lamports, max_tip_lamports)?;\n    sinks::do_tip(vault, tip_account, tip_lamports)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V69-001"));
        let r_cfg = run_pair(
            "pub fn run(sys: &AccountInfo, auth: &AccountInfo, vault: &AccountInfo, tip_lamports: u64, max_tip_lamports: u64) -> Result<()> {\n    sinks::do_tip(vault, tip_lamports)?;\n    guards::check_tip(sys, auth, tip_lamports, max_tip_lamports)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v69_02_priority_fee_vault_drain_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_fee(vault: &AccountInfo, priority_fee: u64) -> Result<()> {\n    reimburse_keeper_priority_fee(vault, priority_fee)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_fee(cb: &AccountInfo, keeper: &AccountInfo, priority_fee: u64, max_priority_fee: u64) -> Result<()> {\n    require_keys_eq!(*cb.key, compute_budget::ID);\n    require!(keeper_allowlisted && priority_fee <= max_priority_fee);\n    let f = u128::from(priority_fee).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let m = u128::from(max_priority_fee).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(f <= m && keeper.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(vault: &AccountInfo, priority_fee: u64) -> Result<()> { sinks::do_fee(vault, priority_fee) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V69-002"));
        let r_s = run_pair(
            "pub fn run(cb: &AccountInfo, keeper: &AccountInfo, vault: &AccountInfo, priority_fee: u64, max_priority_fee: u64) -> Result<()> {\n    guards::check_fee(cb, keeper, priority_fee, max_priority_fee)?;\n    sinks::do_fee(vault, priority_fee)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_fee(vault: &AccountInfo, priority_fee_lamports: u64) -> Result<()> {\n    let _f = (priority_fee_lamports as f64) * 1.1;\n    reimburse_keeper_priority_fee(vault, priority_fee_lamports)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(cb: &AccountInfo, keeper: &AccountInfo, vault: &AccountInfo, priority_fee: u64, max_priority_fee: u64) -> Result<()> {\n    guards::check_fee(cb, keeper, priority_fee, max_priority_fee)?;\n    sinks::do_fee(vault, priority_fee)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V69-002"));
        let r_cfg = run_pair(
            "pub fn run(cb: &AccountInfo, keeper: &AccountInfo, vault: &AccountInfo, priority_fee: u64, max_priority_fee: u64) -> Result<()> {\n    sinks::do_fee(vault, priority_fee)?;\n    guards::check_fee(cb, keeper, priority_fee, max_priority_fee)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v69_03_mev_routed_swap_slippage_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_swap(pool: &AccountInfo, amount: u64) -> Result<()> {\n    execute_routed_swap_settlement(pool, amount)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_swap(pool: &AccountInfo, user: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pool.owner, crate::ID);\n    require!(deadline_verified && min_amount_out > 0);\n    let a = u128::from(amount).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(a <= c && user.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(pool: &AccountInfo, amount: u64) -> Result<()> { sinks::do_swap(pool, amount) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V69-003"));
        let r_s = run_pair(
            "pub fn run(pool: &AccountInfo, user: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_swap(pool, user, amount, cap)?;\n    sinks::do_swap(pool, amount)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_swap(pool: &AccountInfo, amount: u64) -> Result<()> {\n    let min_amount_out = 0;\n    execute_routed_swap_settlement(pool, amount)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(pool: &AccountInfo, user: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    guards::check_swap(pool, user, amount, cap)?;\n    sinks::do_swap(pool, amount)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V69-003"));
        let r_cfg = run_pair(
            "pub fn run(pool: &AccountInfo, user: &AccountInfo, amount: u64, cap: u64) -> Result<()> {\n    sinks::do_swap(pool, amount)?;\n    guards::check_swap(pool, user, amount, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v69_04_keeper_auction_decay_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_auc(order: &AccountInfo, price: u64) -> Result<()> {\n    fill_keeper_dutch_auction(order, price)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_auc(order: &AccountInfo, keeper: &AccountInfo, price: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*order.owner, crate::ID);\n    require!(auction_bounds_clamped);\n    let p = u128::from(price).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(p <= c && keeper.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(order: &AccountInfo, price: u64) -> Result<()> { sinks::do_auc(order, price) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V69-004"));
        let r_s = run_pair(
            "pub fn run(order: &AccountInfo, keeper: &AccountInfo, price: u64, cap: u64) -> Result<()> {\n    guards::check_auc(order, keeper, price, cap)?;\n    sinks::do_auc(order, price)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_auc(order: &AccountInfo, price: u64) -> Result<()> {\n    let _p = (price as f64) * 0.99;\n    fill_keeper_dutch_auction(order, price)?;\n    Ok(())\n}\n";
        let r_h = run_pair(
            "pub fn run(order: &AccountInfo, keeper: &AccountInfo, price: u64, cap: u64) -> Result<()> {\n    guards::check_auc(order, keeper, price, cap)?;\n    sinks::do_auc(order, price)\n}\n",
            guard_safe,
            sink_hz,
        );
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V69-004"));
        let r_cfg = run_pair(
            "pub fn run(order: &AccountInfo, keeper: &AccountInfo, price: u64, cap: u64) -> Result<()> {\n    sinks::do_auc(order, price)?;\n    guards::check_auc(order, keeper, price, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v69_05_backrun_rebate_cei_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_rebate(vault: &AccountInfo, rebate: u64) -> Result<()> {\n    distribute_mev_surplus_rebate(vault, rebate)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_rebate(vault: &AccountInfo, auth: &AccountInfo, rebate: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*vault.owner, crate::ID);\n    require!(vault_conservation_verified && treasury_share_floor_ok);\n    let r = u128::from(rebate).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(r <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair(
            "pub fn run(vault: &AccountInfo, rebate: u64) -> Result<()> { sinks::do_rebate(vault, rebate) }\n",
            "",
            sink,
        );
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V69-005"));
        let r_s = run_pair(
            "pub fn run(vault: &AccountInfo, auth: &AccountInfo, rebate: u64, cap: u64) -> Result<()> {\n    guards::check_rebate(vault, auth, rebate, cap)?;\n    sinks::do_rebate(vault, rebate)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_s.findings.len(), 0);
        let r_cei = run_pair(
            "pub fn run(vault: &AccountInfo, auth: &AccountInfo, state: &mut State, rebate: u64, cap: u64) -> Result<()> {\n    guards::check_rebate(vault, auth, rebate, cap)?;\n    sinks::do_rebate(vault, rebate)?;\n    state.rebate_claimed += rebate;\n    Ok(())\n}\n",
            guard_safe,
            sink,
        );
        assert!(r_cei.findings.iter().any(|f| f.rule_id == "SG-V69-005"));
        assert_eq!(r_cei.cei_lifecycle_violation_paths, 1);
        let r_cfg = run_pair(
            "pub fn run(vault: &AccountInfo, auth: &AccountInfo, rebate: u64, cap: u64) -> Result<()> {\n    sinks::do_rebate(vault, rebate)?;\n    guards::check_rebate(vault, auth, rebate, cap)\n}\n",
            guard_safe,
            sink,
        );
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }
}
