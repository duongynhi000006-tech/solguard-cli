// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v4.0.0 -- Suite 42: SVM Agave v2 Runtime, ALUT Freeze/Deactivation Lifecycle, Compute-Budget Priority Fee Cap, BPF Upgradeable Buffer Authority, Stake-Program v4 Lockup & Loaded-Account Data Size / CPI Conservation (SG-V42-001..SG-V42-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const V42_SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V42-001",
        name: "AgaveV2AlutMutableAuthorityDeactivationAndIndexSwapBypass",
        category: AnalyzerCategory::SvmAgaveV2AlutPriorityFeeBpf,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Agave v2 Address Lookup Table verifier omits ALUT program-ID pin, frozen authority/deactivation/slot-lag & target-key checks, checked u128 index bound, or signer check",
        remediation: "Pin `EXPECTED_ADDRESS_LOOKUP_TABLE_PROGRAM_ID`, enforce `alut_authority_is_none && alut_deactivation_slot == u64::MAX && alut_last_extended_slot < current_agave_slot && alut_resolved_key == EXPECTED_ALUT_TARGET_KEY`, verify checked `u128` `alut_index_u128 < alut_addresses_len_u128`, and enforce `alut_tx_signer.is_signer`.",
    },
    RuleDescriptor {
        id: "SG-V42-002",
        name: "ComputeBudgetPriorityFeeUncappedTipAndCuLimitGriefBypass",
        category: AnalyzerCategory::SvmAgaveV2AlutPriorityFeeBpf,
        default_severity: Severity::High,
        cwe: "CWE-400",
        short_description: "Agave v2 ComputeBudget priority-fee guard omits ComputeBudget program-ID pin, CU limit/price ceilings, checked u128 total priority-fee cap, or payer griefing guard",
        remediation: "Pin `EXPECTED_COMPUTE_BUDGET_PROGRAM_ID`, enforce `requested_cu_limit <= MAX_ALLOWED_CU_LIMIT && requested_cu_price <= MAX_CU_PRICE_MICRO_LAMPORTS`, verify checked `u128` `computed_priority_fee_u128 <= max_priority_fee_cap_u128`, and enforce `cu_budget_payer.is_signer && !priority_fee_grief_detected`.",
    },
    RuleDescriptor {
        id: "SG-V42-003",
        name: "BpfUpgradeableBufferAuthorityRetentionAndCloseDrainBypass",
        category: AnalyzerCategory::SvmAgaveV2AlutPriorityFeeBpf,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "BPF Loader Upgradeable guardian omits loader program-ID pin, multisig authority/treasury-close/timelock checks, checked u128 buffer-size cap, or multisig signer",
        remediation: "Pin `EXPECTED_BPF_UPGRADE_LOADER_V3_ID`, enforce `programdata_auth_key == EXPECTED_MULTISIG_UPGRADE_AUTH && buffer_close_dest == EXPECTED_TREASURY_VAULT && current_upgrade_slot >= upgrade_timelock_slot`, verify checked `u128` `upgrade_buffer_len_u128 <= max_upgrade_binary_bytes_u128`, and enforce `upgrade_multisig_signer.is_signer`.",
    },
    RuleDescriptor {
        id: "SG-V42-004",
        name: "StakeProgramV4LockupCustodianMergeAndEpochCooldownBypass",
        category: AnalyzerCategory::SvmAgaveV2AlutPriorityFeeBpf,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "StakeProgram v4 merge/split/withdraw handler omits Stake program-ID pin, merge compatibility, custodian signer & epoch cooldown, checked u128 lamport conservation, or replay lock",
        remediation: "Pin `EXPECTED_STAKE_PROGRAM_ID`, enforce `stake_merge_state_compatible && current_stake_epoch >= stake_cooldown_epoch && lockup_custodian_signer.is_signer`, verify checked `u128` `merged_stake_lamports_u128 == expected_merged_stake_u128`, and enforce `!stake_op_replayed` with `stake_op_replayed = true`.",
    },
    RuleDescriptor {
        id: "SG-V42-005",
        name: "SvmAgaveV2LoadedDataSizeCpiDepthAndLamportConservationBypass",
        category: AnalyzerCategory::SvmAgaveV2AlutPriorityFeeBpf,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "SVM Agave v2 deep-CPI router omits program-ID pin, loaded-account data size / CPI depth / return-data bounds, checked u128 lamport conservation across CPI, or caller signer",
        remediation: "Pin `EXPECTED_SVM_CPI_ROUTER_ID`, enforce `loaded_accounts_data_bytes <= MAX_SVM_LOADED_DATA_BYTES && svm_cpi_depth <= MAX_SVM_CPI_DEPTH && svm_return_data_len <= MAX_SVM_RETURN_DATA_BYTES`, verify checked `u128` `total_lamports_after_u128 == total_lamports_before_u128`, and enforce `svm_cpi_caller_signer.is_signer`.",
    },
];

pub fn v42_rule_descriptors() -> &'static [RuleDescriptor] {
    V42_SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF_RULES
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V42SuiteReport {
    pub agave_alut_freeze_sites: usize,
    pub compute_budget_fee_sites: usize,
    pub bpf_upgrade_buffer_sites: usize,
    pub stake_v4_lockup_sites: usize,
    pub svm_loaded_data_cpi_sites: usize,
    pub findings: Vec<Finding>,
}

const AGAVE_ALUT_FREEZE_MARKERS: &[&str] = &[
    "verify_agave_v2_alut_lookup_v42",
    "resolve_alut_cpi_targets_v42",
    "guard_versioned_tx_alut_v42",
];

const COMPUTE_BUDGET_FEE_MARKERS: &[&str] = &[
    "enforce_compute_budget_fee_v42",
    "validate_agave_priority_fee_v42",
    "settle_keeper_cu_budget_v42",
];

const BPF_UPGRADE_BUFFER_MARKERS: &[&str] = &[
    "authorize_bpf_upgrade_v42",
    "close_bpf_upgrade_buffer_v42",
    "verify_programdata_authority_v42",
];

const STAKE_V4_LOCKUP_MARKERS: &[&str] = &[
    "merge_stake_v4_accounts_v42",
    "split_stake_v4_lockup_v42",
    "withdraw_stake_v4_epoch_v42",
];

const SVM_LOADED_DATA_CPI_MARKERS: &[&str] = &[
    "dispatch_agave_v2_deep_cpi_v42",
    "verify_svm_loaded_data_limit_v42",
    "settle_svm_cpi_lamports_v42",
];

fn find_first_marker(body: &str, markers: &[&str]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for m in markers {
        if let Some(pos) = body.find(m) {
            best = Some(match best {
                Some(prev) => prev.min(pos),
                None => pos,
            });
        }
    }
    best
}

fn first_line_at(parsed: &ParsedSource, line_1idx: usize) -> String {
    parsed
        .raw_lines
        .get(line_1idx.saturating_sub(1))
        .cloned()
        .unwrap_or_default()
}

fn check_agave_alut_freeze_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, AGAVE_ALUT_FREEZE_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_ADDRESS_LOOKUP_TABLE_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("alut_authority_is_none")
        && b.contains("alut_deactivation_slot == u64::MAX")
        && b.contains("alut_last_extended_slot < current_agave_slot")
        && b.contains("alut_resolved_key == EXPECTED_ALUT_TARGET_KEY");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("alut_index_u128 < alut_addresses_len_u128");
    let has_tail = b.contains("alut_tx_signer.is_signer");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_ADDRESS_LOOKUP_TABLE_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (alut_index_u128 < alut_addresses_len_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V42_SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF_RULES[0],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes AgaveV2AlutMutableAuthorityDeactivationAndIndexSwapBypass without {}; attackers can mutate or deactivate a live Address Lookup Table to redirect versioned-tx CPI targets to attacker accounts.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_compute_budget_fee_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, COMPUTE_BUDGET_FEE_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_COMPUTE_BUDGET_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("requested_cu_limit <= MAX_ALLOWED_CU_LIMIT")
        && b.contains("requested_cu_price <= MAX_CU_PRICE_MICRO_LAMPORTS");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("computed_priority_fee_u128 <= max_priority_fee_cap_u128");
    let has_tail = b.contains("cu_budget_payer.is_signer")
        && b.contains("!priority_fee_grief_detected");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_COMPUTE_BUDGET_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (computed_priority_fee_u128 <= max_priority_fee_cap_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V42_SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF_RULES[1],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes ComputeBudgetPriorityFeeUncappedTipAndCuLimitGriefBypass without {}; attackers can drain vault fee-payers via uncapped micro-lamport priority fees or excessive CU budget requests.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_bpf_upgrade_buffer_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, BPF_UPGRADE_BUFFER_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_BPF_UPGRADE_LOADER_V3_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("programdata_auth_key == EXPECTED_MULTISIG_UPGRADE_AUTH")
        && b.contains("buffer_close_dest == EXPECTED_TREASURY_VAULT")
        && b.contains("current_upgrade_slot >= upgrade_timelock_slot");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("upgrade_buffer_len_u128 <= max_upgrade_binary_bytes_u128");
    let has_tail = b.contains("upgrade_multisig_signer.is_signer");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_BPF_UPGRADE_LOADER_V3_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (upgrade_buffer_len_u128 <= max_upgrade_binary_bytes_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V42_SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF_RULES[2],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes BpfUpgradeableBufferAuthorityRetentionAndCloseDrainBypass without {}; attackers can push unannounced malicious BPF program upgrades or siphon closed buffer rent lamports away from treasury.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_stake_v4_lockup_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, STAKE_V4_LOCKUP_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_STAKE_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("stake_merge_state_compatible")
        && b.contains("current_stake_epoch >= stake_cooldown_epoch")
        && b.contains("lockup_custodian_signer.is_signer");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("merged_stake_lamports_u128 == expected_merged_stake_u128");
    let has_tail = b.contains("!stake_op_replayed")
        && b.contains("stake_op_replayed = true");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_STAKE_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (merged_stake_lamports_u128 == expected_merged_stake_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V42_SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF_RULES[3],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes StakeProgramV4LockupCustodianMergeAndEpochCooldownBypass without {}; attackers can bypass StakeProgram v4 lockup custodians or desync lamport accounting during stake merge/split operations.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_svm_loaded_data_cpi_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, SVM_LOADED_DATA_CPI_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_SVM_CPI_ROUTER_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("loaded_accounts_data_bytes <= MAX_SVM_LOADED_DATA_BYTES")
        && b.contains("svm_cpi_depth <= MAX_SVM_CPI_DEPTH")
        && b.contains("svm_return_data_len <= MAX_SVM_RETURN_DATA_BYTES");
    let has_u128 = b.contains("u128")
        && b.contains("checked_add")
        && b.contains("total_lamports_after_u128 == total_lamports_before_u128");
    let has_tail = b.contains("svm_cpi_caller_signer.is_signer");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_SVM_CPI_ROUTER_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (total_lamports_after_u128 == total_lamports_before_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V42_SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF_RULES[4],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes SvmAgaveV2LoadedDataSizeCpiDepthAndLamportConservationBypass without {}; attackers can trigger Agave v2 loaded-account data DoS, CPI stack exhaustion, or silent lamport siphon across nested CPIs.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

pub fn analyze_v42_svm_agave_v2_alut_priority_fee_bpf_workspace(parsed_files: &[ParsedSource]) -> V42SuiteReport {
    let mut rep = V42SuiteReport::default();
    for parsed in parsed_files {
        for func in &parsed.functions {
            if find_first_marker(&func.body_clean, AGAVE_ALUT_FREEZE_MARKERS).is_some() {
                rep.agave_alut_freeze_sites += 1;
                if let Some(f) = check_agave_alut_freeze_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, COMPUTE_BUDGET_FEE_MARKERS).is_some() {
                rep.compute_budget_fee_sites += 1;
                if let Some(f) = check_compute_budget_fee_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, BPF_UPGRADE_BUFFER_MARKERS).is_some() {
                rep.bpf_upgrade_buffer_sites += 1;
                if let Some(f) = check_bpf_upgrade_buffer_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, STAKE_V4_LOCKUP_MARKERS).is_some() {
                rep.stake_v4_lockup_sites += 1;
                if let Some(f) = check_stake_v4_lockup_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, SVM_LOADED_DATA_CPI_MARKERS).is_some() {
                rep.svm_loaded_data_cpi_sites += 1;
                if let Some(f) = check_svm_loaded_data_cpi_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
        }
    }
    rep.findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.symbol.cmp(&b.symbol))
    });
    rep
}

pub fn analyze_v42_svm_agave_v2_alut_priority_fee_bpf(parsed: &ParsedSource) -> Vec<Finding> {
    analyze_v42_svm_agave_v2_alut_priority_fee_bpf_workspace(std::slice::from_ref(parsed)).findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v42_01_vuln_agave_alut_freeze() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_verify_alut_v42(alut_index: u64, alut_addresses_len: u64) -> Result<()> {
    verify_agave_v2_alut_lookup_v42(alut_index, alut_addresses_len)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/vuln_1.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V42-001");
    }

    #[test]
    fn test_v42_02_safe_agave_alut_freeze() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_verify_alut_v42(alut_index: u64, alut_addresses_len: u64) -> Result<()> {
    require_keys_eq!(*alut_program_ref.key, EXPECTED_ADDRESS_LOOKUP_TABLE_PROGRAM_ID);
    require!(alut_authority_is_none && alut_deactivation_slot == u64::MAX && alut_last_extended_slot < current_agave_slot && alut_resolved_key == EXPECTED_ALUT_TARGET_KEY, ProgramError::InvalidArgument);
    let alut_index_u128 = u128::from(alut_index).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let alut_addresses_len_u128 = u128::from(alut_addresses_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(alut_index_u128 < alut_addresses_len_u128 && alut_tx_signer.is_signer, ProgramError::InvalidAccountData);
    verify_agave_v2_alut_lookup_v42(alut_index, alut_addresses_len)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/safe_1.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v42_03_vuln_compute_budget_fee() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_guard_cu_fee_v42(requested_cu_limit: u64, requested_cu_price: u64) -> Result<()> {
    enforce_compute_budget_fee_v42(requested_cu_limit, requested_cu_price)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/vuln_2.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V42-002");
    }

    #[test]
    fn test_v42_04_safe_compute_budget_fee() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_guard_cu_fee_v42(requested_cu_limit: u64, requested_cu_price: u64) -> Result<()> {
    require_keys_eq!(*compute_budget_program.key, EXPECTED_COMPUTE_BUDGET_PROGRAM_ID);
    require!(requested_cu_limit <= MAX_ALLOWED_CU_LIMIT && requested_cu_price <= MAX_CU_PRICE_MICRO_LAMPORTS, ProgramError::InvalidArgument);
    let computed_priority_fee_u128 = u128::from(requested_cu_limit).checked_mul(u128::from(requested_cu_price)).ok_or(ProgramError::ArithmeticOverflow)? / 1_000_000;
    let max_priority_fee_cap_u128 = u128::from(max_priority_fee_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(computed_priority_fee_u128 <= max_priority_fee_cap_u128 && cu_budget_payer.is_signer && !priority_fee_grief_detected, ProgramError::InvalidAccountData);
    enforce_compute_budget_fee_v42(requested_cu_limit, requested_cu_price)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/safe_2.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v42_05_vuln_bpf_upgrade_buffer() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_auth_bpf_upg_v42(upgrade_buffer_len: u64, max_upgrade_binary_bytes: u64) -> Result<()> {
    authorize_bpf_upgrade_v42(upgrade_buffer_len, max_upgrade_binary_bytes)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/vuln_3.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V42-003");
    }

    #[test]
    fn test_v42_06_safe_bpf_upgrade_buffer() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_auth_bpf_upg_v42(upgrade_buffer_len: u64, max_upgrade_binary_bytes: u64) -> Result<()> {
    require_keys_eq!(*bpf_upgrade_loader_v3_program.key, EXPECTED_BPF_UPGRADE_LOADER_V3_ID);
    require!(programdata_auth_key == EXPECTED_MULTISIG_UPGRADE_AUTH && buffer_close_dest == EXPECTED_TREASURY_VAULT && current_upgrade_slot >= upgrade_timelock_slot, ProgramError::InvalidArgument);
    let upgrade_buffer_len_u128 = u128::from(upgrade_buffer_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_upgrade_binary_bytes_u128 = u128::from(max_upgrade_binary_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(upgrade_buffer_len_u128 <= max_upgrade_binary_bytes_u128 && upgrade_multisig_signer.is_signer, ProgramError::InvalidAccountData);
    authorize_bpf_upgrade_v42(upgrade_buffer_len, max_upgrade_binary_bytes)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/safe_3.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v42_07_vuln_stake_v4_lockup() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_merge_stake_v42(src_stake_lamports: u64, dst_stake_lamports: u64) -> Result<()> {
    merge_stake_v4_accounts_v42(src_stake_lamports, dst_stake_lamports)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/vuln_4.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V42-004");
    }

    #[test]
    fn test_v42_08_safe_stake_v4_lockup() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_merge_stake_v42(src_stake_lamports: u64, dst_stake_lamports: u64) -> Result<()> {
    require_keys_eq!(*stake_v4_program.key, EXPECTED_STAKE_PROGRAM_ID);
    require!(stake_merge_state_compatible && current_stake_epoch >= stake_cooldown_epoch && lockup_custodian_signer.is_signer, ProgramError::InvalidArgument);
    let merged_stake_lamports_u128 = u128::from(src_stake_lamports).checked_add(u128::from(dst_stake_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_merged_stake_u128 = u128::from(expected_merged_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(merged_stake_lamports_u128 == expected_merged_stake_u128 && !stake_op_replayed, ProgramError::InvalidAccountData);
    stake_op_replayed = true;
    let _ = stake_op_replayed;
    merge_stake_v4_accounts_v42(src_stake_lamports, dst_stake_lamports)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/safe_4.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v42_09_vuln_svm_loaded_data_cpi() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_dispatch_cpi_v42(vault_lamports_before: u64, vault_lamports_after: u64) -> Result<()> {
    dispatch_agave_v2_deep_cpi_v42(vault_lamports_before, vault_lamports_after)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/vuln_5.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V42-005");
    }

    #[test]
    fn test_v42_10_safe_svm_loaded_data_cpi() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_dispatch_cpi_v42(vault_lamports_before: u64, vault_lamports_after: u64) -> Result<()> {
    require_keys_eq!(*svm_cpi_router_program.key, EXPECTED_SVM_CPI_ROUTER_ID);
    require!(loaded_accounts_data_bytes <= MAX_SVM_LOADED_DATA_BYTES && svm_cpi_depth <= MAX_SVM_CPI_DEPTH && svm_return_data_len <= MAX_SVM_RETURN_DATA_BYTES, ProgramError::InvalidArgument);
    let total_lamports_after_u128 = u128::from(vault_lamports_after).checked_add(u128::from(fee_lamports_after)).ok_or(ProgramError::ArithmeticOverflow)?;
    let total_lamports_before_u128 = u128::from(vault_lamports_before).checked_add(u128::from(fee_lamports_before)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(total_lamports_after_u128 == total_lamports_before_u128 && svm_cpi_caller_signer.is_signer, ProgramError::InvalidAccountData);
    dispatch_agave_v2_deep_cpi_v42(vault_lamports_before, vault_lamports_after)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v42/src/safe_5.rs", src);
        let findings = analyze_v42_svm_agave_v2_alut_priority_fee_bpf(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v42_11_alternate_markers_and_workspace_counts() {
        let src = r#"
pub fn alt_1(a: u64, b: u64) -> Result<()> { resolve_alut_cpi_targets_v42(a, b)?; Ok(()) }
pub fn alt_2(a: u64, b: u64) -> Result<()> { validate_agave_priority_fee_v42(a, b)?; Ok(()) }
pub fn alt_3(a: u64, b: u64) -> Result<()> { close_bpf_upgrade_buffer_v42(a, b)?; Ok(()) }
pub fn alt_4(a: u64, b: u64) -> Result<()> { split_stake_v4_lockup_v42(a, b)?; Ok(()) }
pub fn alt_5(a: u64, b: u64) -> Result<()> { verify_svm_loaded_data_limit_v42(a, b)?; Ok(()) }
"#;
        let parsed = ParsedSource::parse("programs/v42/src/alts.rs", src);
        let rep = analyze_v42_svm_agave_v2_alut_priority_fee_bpf_workspace(&[parsed]);
        assert_eq!(rep.agave_alut_freeze_sites, 1);
        assert_eq!(rep.compute_budget_fee_sites, 1);
        assert_eq!(rep.bpf_upgrade_buffer_sites, 1);
        assert_eq!(rep.stake_v4_lockup_sites, 1);
        assert_eq!(rep.svm_loaded_data_cpi_sites, 1);
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V42-001", "SG-V42-002", "SG-V42-003", "SG-V42-004", "SG-V42-005"]);
    }

    #[test]
    fn test_v42_12_descriptors_exact_count_and_unique_ids() {
        let ds = v42_rule_descriptors();
        assert_eq!(ds.len(), 5);
        let ids: Vec<&str> = ds.iter().map(|d| d.id).collect();
        assert_eq!(ids, vec!["SG-V42-001", "SG-V42-002", "SG-V42-003", "SG-V42-004", "SG-V42-005"]);
    }
}
