// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v10.0.0 -- Suite 72: Perp Funding-Rate Clamping, Lending E-Mode Health Factor,
//! LST Stake-Pool Epoch Cooldown, Governance Proposal Timelock & V10.0 `SGATTEST` (`rule_count >= 352`) Gate
//! (`SG-V72-001..SG-V72-005`).
//!
//! Powered by `v100_sbf_cpi_authority_invariant_engine::evaluate_v100_sbf_cpi_suite` atop `InterprocCallGraph`.
//! Actively covers live Solana OSS protocol paths across `drift-labs/protocol-v2` (`settle_funding_payment`,
//! `update_funding_rate`), `kamino-finance/klend` (`refresh_obligation`, `check_obligation_fully_refreshed_and_not_null`),
//! and `marinade-finance/liquid-staking-program` (`calc_msol_from_lamports`).
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{AnalyzerCategory, Finding, ParsedSource, RuleDescriptor, Severity};
use crate::v100_sbf_cpi_authority_invariant_engine::{
    evaluate_v100_sbf_cpi_suite, V100HazardKind, V100SbfCpiRuleSpec,
};
use crate::v50_interproc_callgraph_taint_engine::InterprocCallGraph;

pub const V72_PERP_LENDING_LST_GOV_ATTEST_V100_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V72-001",
        name: "V100PerpFundingRateClampAndOpenInterestCap",
        category: AnalyzerCategory::PerpLendingLstGovAttestV100,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file perp funding settlement (`settle_perp_funding_rate_v100` / `update_cumulative_funding_delta` / `apply_perp_funding_payment` / `settle_funding_payment` / `update_funding_rate`) lacks perp program pin, funding-rate clamp `[-MAX_FUNDING_RATE, MAX_FUNDING_RATE]` + interval + oracle TWAP check, checked `u128`/`i128` funding math, authority signer, or contains `UncheckedOraclePriceResult` / float hazard",
        remediation: "Pin perp program ID, clamp funding rates to `[-MAX_FUNDING_RATE, MAX_FUNDING_RATE]` against validated oracle TWAP and monotonic funding period, compute payments with checked `i128`/`u128` math, and enforce authority signer.",
    },
    RuleDescriptor {
        id: "SG-V72-002",
        name: "V100LendingEmodeHealthFactorAndOracleStalenessGate",
        category: AnalyzerCategory::PerpLendingLstGovAttestV100,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file lending E-Mode obligation refresh/withdraw (`verify_emode_borrow_health_factor` / `evaluate_lending_obligation_ltv` / `execute_emode_collateral_withdraw` / `refresh_obligation` / `check_obligation_fully_refreshed_and_not_null`) lacks lending program pin, `last_update_slot == clock.slot` freshness + E-Mode LTV cap + oracle confidence check, checked `u128` collateral math, owner signer, or contains `UncheckedOraclePriceResult` / float hazard",
        remediation: "Pin lending program ID, verify every reserve and obligation was refreshed in the current slot, enforce E-Mode category LTV caps and oracle confidence bounds with checked `u128` math, and require obligation owner `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V72-003",
        name: "V100LstStakePoolEpochExchangeRateAndCooldownGuard",
        category: AnalyzerCategory::PerpLendingLstGovAttestV100,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Cross-file LST stake-pool exchange-rate / delayed-unstake settlement (`compute_lst_mint_burn_rate` / `process_lst_delayed_unstake_ticket` / `rebalance_validator_stake_pool` / `calc_msol_from_lamports`) lacks stake-pool program pin, epoch cooldown & protocol-favorable floor/ceil exchange-rate check, checked `u128` proportional math, authority signer, or contains float / raw balance arithmetic hazard",
        remediation: "Pin stake-pool program ID, enforce delayed-unstake epoch cooldown and protocol-favorable rounding (`floor` on mint, `ceil` on burn) using checked `u128` proportional math, and require authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V72-004",
        name: "V100GovernanceProposalTimelockAndQuorumBypass",
        category: AnalyzerCategory::PerpLendingLstGovAttestV100,
        default_severity: Severity::Critical,
        cwe: "CWE-285",
        short_description: "Cross-file DAO governance proposal execution (`execute_governance_proposal_tx` / `finalize_dao_timelock_instruction` / `ratify_protocol_upgrade_proposal`) lacks governance program pin, `clock.unix_timestamp >= queued_at + min_timelock_secs` + quorum threshold + pre-CPI `executed = true` replay lock, checked `u128` vote-weight math, authority signer, or violates CEI/CPI ordering",
        remediation: "Pin governance program ID, verify quorum threshold and timelock expiry, set `proposal.executed = true` BEFORE invoking target CPI instructions, validate vote weights with checked `u128` math, and require proposal authority `Signer<'info>`.",
    },
    RuleDescriptor {
        id: "SG-V72-005",
        name: "V100SgattestWeek2V100RuleCount352AndRevocationGate",
        category: AnalyzerCategory::PerpLendingLstGovAttestV100,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Cross-file on-chain `SGATTEST` V10.0 consumer gate (`verify_sgattest_v100_onchain_pda` / `consume_solguard_v100_attestation` / `gate_deploy_on_v100_sgattest`) lacks `solguard_attest::ID` pin, `SGATTEST` magic + `rule_count >= 352` + `revoked == 0` + `critical_count == 0` + canonical PDA seed verification, checked `u128` slot freshness, authority signer, or violates Bit `0x80` PDA proof",
        remediation: "Pin `solguard_attest::ID`, verify `discriminator == *b\"SGATTEST\"`, canonical PDA seeds `[\"solguard-attest\", target_program, commit_sha]`, `rule_count >= 352`, `critical_count == 0`, `revoked == 0`, checked `u128` slot freshness, and require authority `Signer<'info>`.",
    },
];

#[derive(Clone, Debug, Default)]
pub struct V72PerpLendingLstGovAttestReport {
    pub perp_funding_sites: usize,
    pub lending_emode_sites: usize,
    pub lst_stake_pool_sites: usize,
    pub gov_timelock_sites: usize,
    pub sgattest_v100_sites: usize,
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
        rule: &V72_PERP_LENDING_LST_GOV_ATTEST_V100_RULES[0],
        sink_markers: &[
            "settle_perp_funding_rate_v100(",
            "update_cumulative_funding_delta(",
            "apply_perp_funding_payment(",
            "controller::funding::settle_funding_payment(",
            "controller::funding::update_funding_rate(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "market", "funding", "user"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "require_keys_eq!", "PerpMarket"],
        protocol_invariant_guards: &[
            "funding_rate_clamped",
            "funding_period",
            "cumulative_funding_rate",
            "last_funding_rate_ts",
            "oracle_twap",
        ],
        checked_u128_guards: &["funding_u128", "funding_rate", "market", "cap", "now"],
        signer_replay_guards: &["is_signer", "Signer<", "authority", "user_key", "now"],
        forbidden_hazards: &[
            V100HazardKind::UncheckedOraclePriceResult,
            V100HazardKind::FloatMathInFinancialPath,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[
            "funding_rate_clamped",
            "PerpMarket",
            "cumulative_funding_rate",
            "last_funding_rate_ts",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "perp program pin",
        missing_invariant_label: "funding-rate clamp & oracle TWAP / interval check",
        missing_u128_label: "checked u128/i128 funding math",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V72_PERP_LENDING_LST_GOV_ATTEST_V100_RULES[1],
        sink_markers: &[
            "verify_emode_borrow_health_factor(",
            "evaluate_lending_obligation_ltv(",
            "execute_emode_collateral_withdraw(",
            "lending_operations::refresh_obligation(",
            "check_obligation_fully_refreshed_and_not_null(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "obligation", "reserve", "emode"],
        skip_path_substrings: &["klend-interface/"],
        authority_pin_guards: &["crate::ID", "Program<", "AccountLoader<", "require_keys_eq!", "LendingMarket"],
        protocol_invariant_guards: &[
            "emode_ltv_verified",
            "obligation_refreshed_slot",
            "last_update",
            "check_not_stale",
            "LendingMarket",
        ],
        checked_u128_guards: &["ltv_u128", "collateral", "obligation", "slot", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "owner", "authority", "clock"],
        forbidden_hazards: &[
            V100HazardKind::UncheckedOraclePriceResult,
            V100HazardKind::FloatMathInFinancialPath,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[
            "emode_ltv_verified",
            "LendingMarket",
            "obligation.last_update",
            "check_obligation_fully_refreshed_and_not_null",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "lending program pin",
        missing_invariant_label: "current-slot obligation refresh & E-Mode LTV cap",
        missing_u128_label: "checked u128 collateral/LTV math",
        missing_signer_label: "owner signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V72_PERP_LENDING_LST_GOV_ATTEST_V100_RULES[2],
        sink_markers: &[
            "compute_lst_mint_burn_rate(",
            "process_lst_delayed_unstake_ticket(",
            "rebalance_validator_stake_pool(",
            "calc_msol_from_lamports(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "msol", "lamports", "stake", "lst"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "require_keys_eq!", "State"],
        protocol_invariant_guards: &[
            "lst_epoch_cooldown_ok",
            "total_virtual_staked_lamports",
            "msol_supply",
            "proportional(",
            "rounding_protocol_favor",
        ],
        checked_u128_guards: &["lst_u128", "lamports", "stake_lamports", "msol", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "authority", "transfer_from", "self.state"],
        forbidden_hazards: &[
            V100HazardKind::FloatMathInFinancialPath,
            V100HazardKind::UncheckedRawBalanceArithmetic,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: true,
        anchor_declarative_safe_markers: &[
            "lst_epoch_cooldown_ok",
            "total_virtual_staked_lamports",
            "msol_supply",
        ],
        catch_single_fn_hazard: true,
        missing_authority_label: "stake-pool program pin",
        missing_invariant_label: "LST epoch cooldown & protocol-favorable exchange-rate rounding",
        missing_u128_label: "checked u128 LST proportional math",
        missing_signer_label: "authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V72_PERP_LENDING_LST_GOV_ATTEST_V100_RULES[3],
        sink_markers: &[
            "execute_governance_proposal_tx(",
            "finalize_dao_timelock_instruction(",
            "ratify_protocol_upgrade_proposal(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "proposal", "timelock", "quorum"],
        skip_path_substrings: &[],
        authority_pin_guards: &["crate::ID", "Program<", "Account<", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "timelock_elapsed_verified",
            "quorum_threshold_met",
            "executed = true",
        ],
        checked_u128_guards: &["votes_u128", "yes_votes", "quorum", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "authority", "multisig"],
        forbidden_hazards: &[
            V100HazardKind::StateMutationAfterExternalCpi,
            V100HazardKind::ClockUnixTimestampUncheckedCast,
            V100HazardKind::UnpinnedCpiTargetProgramId,
        ],
        enforce_cei_reentrancy_order: true,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: true,
        enforce_pda_canonical_bump_and_domain: false,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["timelock_elapsed_verified"],
        catch_single_fn_hazard: true,
        missing_authority_label: "governance program pin",
        missing_invariant_label: "timelock expiry, quorum threshold & pre-CPI executed=true lock",
        missing_u128_label: "checked u128 vote-weight quorum math",
        missing_signer_label: "governance authority signer lock",
    },
    V100SbfCpiRuleSpec {
        rule: &V72_PERP_LENDING_LST_GOV_ATTEST_V100_RULES[4],
        sink_markers: &[
            "verify_sgattest_v100_onchain_pda(",
            "consume_solguard_v100_attestation(",
            "gate_deploy_on_v100_sgattest(",
        ],
        sink_context_markers: &["AccountInfo", "Context<", "sgattest", "attest", "pda"],
        skip_path_substrings: &["crates/solguard-attest/"],
        authority_pin_guards: &["solguard_attest::ID", "require_keys_eq!"],
        protocol_invariant_guards: &[
            "rule_count >= 352",
            "sgattest_v100_verified",
            "revoked == 0",
            "canonical_bump",
        ],
        checked_u128_guards: &["slot_u128", "slot", "rule_count", "cap"],
        signer_replay_guards: &["is_signer", "Signer<", "authority"],
        forbidden_hazards: &[
            V100HazardKind::UnvalidatedUserBumpSeedInPda,
            V100HazardKind::UncheckedZeroCopyRawAccess,
            V100HazardKind::SilentUnwrapOrFallback,
        ],
        enforce_cei_reentrancy_order: false,
        enforce_lifecycle_order: false,
        enforce_cpi_target_pinning: false,
        enforce_pda_canonical_bump_and_domain: true,
        enforce_lut_sysvar_pinning: false,
        allow_pure_helper_invariant_only: false,
        anchor_declarative_safe_markers: &["sgattest_v100_verified"],
        catch_single_fn_hazard: true,
        missing_authority_label: "solguard_attest::ID pin",
        missing_invariant_label: "SGATTEST magic, rule_count >= 352, revoked == 0 & canonical PDA check",
        missing_u128_label: "checked u128 slot freshness bound",
        missing_signer_label: "authority signer lock",
    },
];

pub fn analyze_v72_perp_lending_lst_gov_attest_v100(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
) -> V72PerpLendingLstGovAttestReport {
    let ev = evaluate_v100_sbf_cpi_suite(parsed_files, graph, &SPECS);
    V72PerpLendingLstGovAttestReport {
        perp_funding_sites: ev.site_counts[0],
        lending_emode_sites: ev.site_counts[1],
        lst_stake_pool_sites: ev.site_counts[2],
        gov_timelock_sites: ev.site_counts[3],
        sgattest_v100_sites: ev.site_counts[4],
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

    fn run_pair(entry: &str, guard: &str, sink: &str) -> V72PerpLendingLstGovAttestReport {
        let files = vec![
            ParsedSource::parse("programs/v72/src/instructions/entry.rs", entry),
            ParsedSource::parse("programs/v72/src/guards/guards.rs", guard),
            ParsedSource::parse("programs/v72/src/sinks/sinks.rs", sink),
        ];
        let g = InterprocCallGraph::build(&files);
        analyze_v72_perp_lending_lst_gov_attest_v100(&files, &g)
    }

    #[test]
    fn test_v72_01_perp_funding_clamp_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_fund(market: &AccountInfo, funding_rate: u64) -> Result<()> {\n    settle_perp_funding_rate_v100(market, funding_rate)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_fund(market: &AccountInfo, auth: &AccountInfo, funding_rate: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*market.owner, crate::ID);\n    require!(funding_rate_clamped);\n    let f = u128::from(funding_rate).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(f <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(market: &AccountInfo, funding_rate: u64) -> Result<()> { sinks::do_fund(market, funding_rate) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V72-001"));
        let r_s = run_pair("pub fn run(market: &AccountInfo, auth: &AccountInfo, funding_rate: u64, cap: u64) -> Result<()> {\n    guards::check_fund(market, auth, funding_rate, cap)?;\n    sinks::do_fund(market, funding_rate)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_fund(market: &AccountInfo, funding_rate: u64) -> Result<()> {\n    let px = oracle.get_price_unchecked(&id)?;\n    let _v = px.price;\n    settle_perp_funding_rate_v100(market, funding_rate)?;\n    Ok(())\n}\n";
        let r_h = run_pair("pub fn run(market: &AccountInfo, auth: &AccountInfo, funding_rate: u64, cap: u64) -> Result<()> {\n    guards::check_fund(market, auth, funding_rate, cap)?;\n    sinks::do_fund(market, funding_rate)\n}\n", guard_safe, sink_hz);
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V72-001"));
        let r_cfg = run_pair("pub fn run(market: &AccountInfo, auth: &AccountInfo, funding_rate: u64, cap: u64) -> Result<()> {\n    sinks::do_fund(market, funding_rate)?;\n    guards::check_fund(market, auth, funding_rate, cap)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v72_02_lending_emode_health_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_emode(obligation: &AccountInfo, collateral: u64) -> Result<()> {\n    verify_emode_borrow_health_factor(obligation, collateral)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_emode(obligation: &AccountInfo, owner: &AccountInfo, collateral: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*obligation.owner, crate::ID);\n    require!(emode_ltv_verified && obligation_refreshed_slot);\n    let col = u128::from(collateral).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(col <= c && owner.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(obligation: &AccountInfo, collateral: u64) -> Result<()> { sinks::do_emode(obligation, collateral) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V72-002"));
        let r_s = run_pair("pub fn run(obligation: &AccountInfo, owner: &AccountInfo, collateral: u64, cap: u64) -> Result<()> {\n    guards::check_emode(obligation, owner, collateral, cap)?;\n    sinks::do_emode(obligation, collateral)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_emode(obligation: &AccountInfo, collateral: u64) -> Result<()> {\n    let _hf = (collateral as f64) * 0.95;\n    verify_emode_borrow_health_factor(obligation, collateral)?;\n    Ok(())\n}\n";
        let r_h = run_pair("pub fn run(obligation: &AccountInfo, owner: &AccountInfo, collateral: u64, cap: u64) -> Result<()> {\n    guards::check_emode(obligation, owner, collateral, cap)?;\n    sinks::do_emode(obligation, collateral)\n}\n", guard_safe, sink_hz);
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V72-002"));
        let r_cfg = run_pair("pub fn run(obligation: &AccountInfo, owner: &AccountInfo, collateral: u64, cap: u64) -> Result<()> {\n    sinks::do_emode(obligation, collateral)?;\n    guards::check_emode(obligation, owner, collateral, cap)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v72_03_lst_stake_pool_cooldown_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_lst(pool: &AccountInfo, lamports: u64) -> Result<()> {\n    compute_lst_mint_burn_rate(pool, lamports)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_lst(pool: &AccountInfo, auth: &AccountInfo, lamports: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pool.owner, crate::ID);\n    require!(lst_epoch_cooldown_ok && rounding_protocol_favor);\n    let l = u128::from(lamports).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(l <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(pool: &AccountInfo, lamports: u64) -> Result<()> { sinks::do_lst(pool, lamports) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V72-003"));
        let r_s = run_pair("pub fn run(pool: &AccountInfo, auth: &AccountInfo, lamports: u64, cap: u64) -> Result<()> {\n    guards::check_lst(pool, auth, lamports, cap)?;\n    sinks::do_lst(pool, lamports)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_lst(pool: &AccountInfo, lamports: u64) -> Result<()> {\n    let _r = (lamports as f64) / 1.05;\n    compute_lst_mint_burn_rate(pool, lamports)?;\n    Ok(())\n}\n";
        let r_h = run_pair("pub fn run(pool: &AccountInfo, auth: &AccountInfo, lamports: u64, cap: u64) -> Result<()> {\n    guards::check_lst(pool, auth, lamports, cap)?;\n    sinks::do_lst(pool, lamports)\n}\n", guard_safe, sink_hz);
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V72-003"));
        let r_cfg = run_pair("pub fn run(pool: &AccountInfo, auth: &AccountInfo, lamports: u64, cap: u64) -> Result<()> {\n    sinks::do_lst(pool, lamports)?;\n    guards::check_lst(pool, auth, lamports, cap)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v72_04_gov_proposal_timelock_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_gov(proposal: &AccountInfo, yes_votes: u64) -> Result<()> {\n    execute_governance_proposal_tx(proposal, yes_votes)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_gov(proposal: &AccountInfo, auth: &AccountInfo, yes_votes: u64, quorum: u64) -> Result<()> {\n    require_keys_eq!(*proposal.owner, crate::ID);\n    require!(timelock_elapsed_verified && quorum_threshold_met);\n    let y = u128::from(yes_votes).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let q = u128::from(quorum).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(y >= q && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(proposal: &AccountInfo, yes_votes: u64) -> Result<()> { sinks::do_gov(proposal, yes_votes) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V72-004"));
        let r_s = run_pair("pub fn run(proposal: &AccountInfo, auth: &AccountInfo, yes_votes: u64, quorum: u64) -> Result<()> {\n    guards::check_gov(proposal, auth, yes_votes, quorum)?;\n    sinks::do_gov(proposal, yes_votes)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let r_cei = run_pair("pub fn run(proposal: &AccountInfo, auth: &AccountInfo, state: &mut Prop, yes_votes: u64, quorum: u64) -> Result<()> {\n    guards::check_gov(proposal, auth, yes_votes, quorum)?;\n    sinks::do_gov(proposal, yes_votes)?;\n    state.balance += 1;\n    Ok(())\n}\n", guard_safe, sink);
        assert!(r_cei.findings.iter().any(|f| f.rule_id == "SG-V72-004"));
        assert_eq!(r_cei.cei_lifecycle_violation_paths, 1);
        let r_cfg = run_pair("pub fn run(proposal: &AccountInfo, auth: &AccountInfo, yes_votes: u64, quorum: u64) -> Result<()> {\n    sinks::do_gov(proposal, yes_votes)?;\n    guards::check_gov(proposal, auth, yes_votes, quorum)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }

    #[test]
    fn test_v72_05_sgattest_v100_gate_vuln_safe_hazard_and_cfg_order() {
        let sink = "pub fn do_att(pda: &AccountInfo, slot: u64) -> Result<()> {\n    verify_sgattest_v100_onchain_pda(pda, slot)?;\n    Ok(())\n}\n";
        let guard_safe = "pub fn check_att(pda: &AccountInfo, auth: &AccountInfo, slot: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pda.owner, solguard_attest::ID);\n    require!(sgattest_v100_verified && rule_count >= 352 && revoked == 0 && canonical_bump > 0);\n    let s = u128::from(slot).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let c = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(s <= c && auth.is_signer);\n    Ok(())\n}\n";
        let r_v = run_pair("pub fn run(pda: &AccountInfo, slot: u64) -> Result<()> { sinks::do_att(pda, slot) }\n", "", sink);
        assert!(r_v.findings.iter().any(|f| f.rule_id == "SG-V72-005"));
        let r_s = run_pair("pub fn run(pda: &AccountInfo, auth: &AccountInfo, slot: u64, cap: u64) -> Result<()> {\n    guards::check_att(pda, auth, slot, cap)?;\n    sinks::do_att(pda, slot)\n}\n", guard_safe, sink);
        assert_eq!(r_s.findings.len(), 0);
        let sink_hz = "pub fn do_att(pda: &AccountInfo, slot: u64) -> Result<()> {\n    let _k = Pubkey::create_program_address(&[b\"sg\", &[args.bump]], program_id)?;\n    verify_sgattest_v100_onchain_pda(pda, slot)?;\n    Ok(())\n}\n";
        let r_h = run_pair("pub fn run(pda: &AccountInfo, auth: &AccountInfo, slot: u64, cap: u64) -> Result<()> {\n    guards::check_att(pda, auth, slot, cap)?;\n    sinks::do_att(pda, slot)\n}\n", guard_safe, sink_hz);
        assert!(r_h.findings.iter().any(|f| f.rule_id == "SG-V72-005"));
        let r_cfg = run_pair("pub fn run(pda: &AccountInfo, auth: &AccountInfo, slot: u64, cap: u64) -> Result<()> {\n    sinks::do_att(pda, slot)?;\n    guards::check_att(pda, auth, slot, cap)\n}\n", guard_safe, sink);
        assert_eq!(r_cfg.cfg_order_violation_paths, 1);
    }
}
