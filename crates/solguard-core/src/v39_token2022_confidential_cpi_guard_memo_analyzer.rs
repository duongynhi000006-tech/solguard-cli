// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v4.0.0 -- Suite 39: Token-2022 Confidential Transfers v2, Confidential Mint/Burn, CPI Guard Lock, Required Memo + Scaled-UI Precision & Default-Frozen Group Member Pointer (SG-V39-001..SG-V39-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const V39_TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V39-001",
        name: "Token2022ConfidentialTransferZkRangeProofAndAuditorPinBypass",
        category: AnalyzerCategory::Token2022ConfidentialCpiGuardMemo,
        default_severity: Severity::Critical,
        cwe: "CWE-347",
        short_description: "Token-2022 ConfidentialTransfer handler omits Token-2022 program-ID pin, ElGamal range/validity proof verification, auditor pubkey pin, or checked u128 pending-credit counter cap",
        remediation: "Pin `EXPECTED_TOKEN_2022_PROGRAM_ID`, enforce `zk_elgamal_range_proof_verified && zk_ciphertext_validity_verified && ct_auditor_pubkey == EXPECTED_CT_AUDITOR_PUBKEY`, verify checked `u128` `pending_credit_count_u128 <= max_pending_credit_cap_u128`, and enforce `ct_owner_signer.is_signer && !ct_transfers_paused`.",
    },
    RuleDescriptor {
        id: "SG-V39-002",
        name: "Token2022ConfidentialMintBurnSupplyEquivalenceAndPauseBypass",
        category: AnalyzerCategory::Token2022ConfidentialCpiGuardMemo,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Token-2022 ConfidentialMintBurn handler omits Token-2022 program-ID pin, ElGamal supply-equality proof, checked u128 supply ceiling, or mint-authority pause lock",
        remediation: "Pin `EXPECTED_TOKEN_2022_PROGRAM_ID`, enforce `supply_elgamal_equality_proof_ok && ct_supply_pubkey == EXPECTED_CT_SUPPLY_PUBKEY`, verify checked `u128` `ct_new_supply_u128 <= ct_max_supply_cap_u128`, and enforce `ct_mint_authority.is_signer && !ct_mint_burn_paused`.",
    },
    RuleDescriptor {
        id: "SG-V39-003",
        name: "Token2022CpiGuardLockBypassAndDelegateCloseSweep",
        category: AnalyzerCategory::Token2022ConfidentialCpiGuardMemo,
        default_severity: Severity::Critical,
        cwe: "CWE-285",
        short_description: "Token-2022 CpiGuard transfer/close handler omits Token-2022 program-ID pin, cpi_guard lock enforcement, owner close-destination pin, checked u128 allowance cap, or owner signer",
        remediation: "Pin `EXPECTED_TOKEN_2022_PROGRAM_ID`, enforce `t22_cpi_guard_enabled && !t22_delegate_close_allowed && close_dest_key == expected_owner_close_dest`, verify checked `u128` `t22_cpi_transfer_amount_u128 <= t22_cpi_allowance_u128`, and enforce `t22_account_owner.is_signer`.",
    },
    RuleDescriptor {
        id: "SG-V39-004",
        name: "Token2022RequiredMemoAndScaledUiAmountPrecisionDriftBypass",
        category: AnalyzerCategory::Token2022ConfidentialCpiGuardMemo,
        default_severity: Severity::High,
        cwe: "CWE-20",
        short_description: "Token-2022 RequiredMemo + ScaledUiAmount handler omits spl_memo program-ID pin, preceding-instruction memo check, multiplier bounds, or checked u128 raw-amount conservation",
        remediation: "Pin `EXPECTED_SPL_MEMO_PROGRAM_ID`, enforce `preceding_ix_is_spl_memo && t22_ui_multiplier_bps >= MIN_SCALED_UI_BPS && t22_ui_multiplier_bps <= MAX_SCALED_UI_BPS`, verify checked `u128` `t22_raw_amount_u128 >= min_t22_raw_amount_u128`, and enforce `t22_memo_signer.is_signer`.",
    },
    RuleDescriptor {
        id: "SG-V39-005",
        name: "Token2022DefaultFrozenThawKycAndGroupMemberPointerBypass",
        category: AnalyzerCategory::Token2022ConfidentialCpiGuardMemo,
        default_severity: Severity::High,
        cwe: "CWE-284",
        short_description: "Token-2022 DefaultAccountState::Frozen & GroupMemberPointer handler omits Token-2022 program-ID pin, KYC allowlist & group-address pin, checked u128 member-size bound, or authority signer",
        remediation: "Pin `EXPECTED_TOKEN_2022_PROGRAM_ID`, enforce `t22_kyc_allowlist_verified && t22_group_address == EXPECTED_T22_GROUP_ADDRESS`, verify checked `u128` `t22_member_index_u128 <= t22_group_max_size_u128`, and enforce `t22_freeze_or_group_authority.is_signer && !t22_member_revoked`.",
    },
];

pub fn v39_rule_descriptors() -> &'static [RuleDescriptor] {
    V39_TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO_RULES
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V39SuiteReport {
    pub t22_conf_transfer_sites: usize,
    pub t22_conf_mint_burn_sites: usize,
    pub t22_cpi_guard_lock_sites: usize,
    pub t22_memo_scaled_ui_sites: usize,
    pub t22_default_frozen_group_sites: usize,
    pub findings: Vec<Finding>,
}

const T22_CONF_TRANSFER_MARKERS: &[&str] = &[
    "execute_t22_confidential_transfer_v39",
    "apply_t22_pending_balance_v39",
    "withdraw_t22_confidential_v39",
];

const T22_CONF_MINT_BURN_MARKERS: &[&str] = &[
    "execute_t22_confidential_mint_v39",
    "execute_t22_confidential_burn_v39",
    "reconcile_t22_ct_supply_v39",
];

const T22_CPI_GUARD_LOCK_MARKERS: &[&str] = &[
    "invoke_t22_cpi_guarded_transfer_v39",
    "close_t22_cpi_guarded_account_v39",
    "burn_t22_cpi_guarded_v39",
];

const T22_MEMO_SCALED_UI_MARKERS: &[&str] = &[
    "deposit_t22_scaled_ui_memo_v39",
    "withdraw_t22_scaled_ui_memo_v39",
    "settle_t22_required_memo_v39",
];

const T22_DEFAULT_FROZEN_GROUP_MARKERS: &[&str] = &[
    "thaw_t22_default_frozen_v39",
    "add_t22_group_member_ptr_v39",
    "verify_t22_group_pointer_v39",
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

fn check_t22_conf_transfer_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, T22_CONF_TRANSFER_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_TOKEN_2022_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("zk_elgamal_range_proof_verified")
        && b.contains("zk_ciphertext_validity_verified")
        && b.contains("ct_auditor_pubkey == EXPECTED_CT_AUDITOR_PUBKEY");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("pending_credit_count_u128 <= max_pending_credit_cap_u128");
    let has_tail = b.contains("ct_owner_signer.is_signer")
        && b.contains("!ct_transfers_paused");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_TOKEN_2022_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (pending_credit_count_u128 <= max_pending_credit_cap_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V39_TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO_RULES[0],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes Token2022ConfidentialTransferZkRangeProofAndAuditorPinBypass without {}; attackers can forge negative-amount confidential ciphertexts or grief recipient pending-balance counters without ElGamal proofs.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_t22_conf_mint_burn_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, T22_CONF_MINT_BURN_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_TOKEN_2022_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("supply_elgamal_equality_proof_ok")
        && b.contains("ct_supply_pubkey == EXPECTED_CT_SUPPLY_PUBKEY");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("ct_new_supply_u128 <= ct_max_supply_cap_u128");
    let has_tail = b.contains("ct_mint_authority.is_signer")
        && b.contains("!ct_mint_burn_paused");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_TOKEN_2022_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (ct_new_supply_u128 <= ct_max_supply_cap_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V39_TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO_RULES[1],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes Token2022ConfidentialMintBurnSupplyEquivalenceAndPauseBypass without {}; attackers can inflate encrypted Token-2022 supply out of sync with decryptable mint accounting.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_t22_cpi_guard_lock_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, T22_CPI_GUARD_LOCK_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_TOKEN_2022_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("t22_cpi_guard_enabled")
        && b.contains("!t22_delegate_close_allowed")
        && b.contains("close_dest_key == expected_owner_close_dest");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("t22_cpi_transfer_amount_u128 <= t22_cpi_allowance_u128");
    let has_tail = b.contains("t22_account_owner.is_signer");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_TOKEN_2022_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (t22_cpi_transfer_amount_u128 <= t22_cpi_allowance_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V39_TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO_RULES[2],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes Token2022CpiGuardLockBypassAndDelegateCloseSweep without {}; attackers can bypass Token-2022 CpiGuard via rogue CPI delegate close-account lamport sweeps or hidden transfers.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_t22_memo_scaled_ui_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, T22_MEMO_SCALED_UI_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_SPL_MEMO_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("preceding_ix_is_spl_memo")
        && b.contains("t22_ui_multiplier_bps >= MIN_SCALED_UI_BPS")
        && b.contains("t22_ui_multiplier_bps <= MAX_SCALED_UI_BPS");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("t22_raw_amount_u128 >= min_t22_raw_amount_u128");
    let has_tail = b.contains("t22_memo_signer.is_signer");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_SPL_MEMO_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (t22_raw_amount_u128 >= min_t22_raw_amount_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V39_TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO_RULES[3],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes Token2022RequiredMemoAndScaledUiAmountPrecisionDriftBypass without {}; attackers can exploit ScaledUiAmount multiplier mismatches or missing RequiredMemo checks to under-deposit raw vault tokens.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_t22_default_frozen_group_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, T22_DEFAULT_FROZEN_GROUP_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_TOKEN_2022_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("t22_kyc_allowlist_verified")
        && b.contains("t22_group_address == EXPECTED_T22_GROUP_ADDRESS");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("t22_member_index_u128 <= t22_group_max_size_u128");
    let has_tail = b.contains("t22_freeze_or_group_authority.is_signer")
        && b.contains("!t22_member_revoked");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_TOKEN_2022_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (t22_member_index_u128 <= t22_group_max_size_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V39_TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO_RULES[4],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes Token2022DefaultFrozenThawKycAndGroupMemberPointerBypass without {}; attackers can thaw sanctioned default-frozen RWA accounts or inject spoofed collection members beyond group caps.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

pub fn analyze_v39_token2022_confidential_cpi_guard_memo_workspace(parsed_files: &[ParsedSource]) -> V39SuiteReport {
    let mut rep = V39SuiteReport::default();
    for parsed in parsed_files {
        for func in &parsed.functions {
            if find_first_marker(&func.body_clean, T22_CONF_TRANSFER_MARKERS).is_some() {
                rep.t22_conf_transfer_sites += 1;
                if let Some(f) = check_t22_conf_transfer_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, T22_CONF_MINT_BURN_MARKERS).is_some() {
                rep.t22_conf_mint_burn_sites += 1;
                if let Some(f) = check_t22_conf_mint_burn_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, T22_CPI_GUARD_LOCK_MARKERS).is_some() {
                rep.t22_cpi_guard_lock_sites += 1;
                if let Some(f) = check_t22_cpi_guard_lock_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, T22_MEMO_SCALED_UI_MARKERS).is_some() {
                rep.t22_memo_scaled_ui_sites += 1;
                if let Some(f) = check_t22_memo_scaled_ui_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, T22_DEFAULT_FROZEN_GROUP_MARKERS).is_some() {
                rep.t22_default_frozen_group_sites += 1;
                if let Some(f) = check_t22_default_frozen_group_func(parsed, func) {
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

pub fn analyze_v39_token2022_confidential_cpi_guard_memo(parsed: &ParsedSource) -> Vec<Finding> {
    analyze_v39_token2022_confidential_cpi_guard_memo_workspace(std::slice::from_ref(parsed)).findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v39_01_vuln_t22_conf_transfer() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_exec_ct_transfer_v39(pending_credits_before: u64, max_pending_credits: u64) -> Result<()> {
    execute_t22_confidential_transfer_v39(pending_credits_before, max_pending_credits)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/vuln_1.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V39-001");
    }

    #[test]
    fn test_v39_02_safe_t22_conf_transfer() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_exec_ct_transfer_v39(pending_credits_before: u64, max_pending_credits: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(zk_elgamal_range_proof_verified && zk_ciphertext_validity_verified && ct_auditor_pubkey == EXPECTED_CT_AUDITOR_PUBKEY, ProgramError::InvalidArgument);
    let pending_credit_count_u128 = u128::from(pending_credits_before).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_pending_credit_cap_u128 = u128::from(max_pending_credits).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(pending_credit_count_u128 <= max_pending_credit_cap_u128 && ct_owner_signer.is_signer && !ct_transfers_paused, ProgramError::InvalidAccountData);
    execute_t22_confidential_transfer_v39(pending_credits_before, max_pending_credits)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/safe_1.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v39_03_vuln_t22_conf_mint_burn() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_exec_ct_mint_v39(ct_current_supply: u64, ct_mint_delta: u64) -> Result<()> {
    execute_t22_confidential_mint_v39(ct_current_supply, ct_mint_delta)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/vuln_2.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V39-002");
    }

    #[test]
    fn test_v39_04_safe_t22_conf_mint_burn() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_exec_ct_mint_v39(ct_current_supply: u64, ct_mint_delta: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(supply_elgamal_equality_proof_ok && ct_supply_pubkey == EXPECTED_CT_SUPPLY_PUBKEY, ProgramError::InvalidArgument);
    let ct_new_supply_u128 = u128::from(ct_current_supply).checked_add(u128::from(ct_mint_delta)).ok_or(ProgramError::ArithmeticOverflow)?;
    let ct_max_supply_cap_u128 = u128::from(ct_supply_cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ct_new_supply_u128 <= ct_max_supply_cap_u128 && ct_mint_authority.is_signer && !ct_mint_burn_paused, ProgramError::InvalidAccountData);
    execute_t22_confidential_mint_v39(ct_current_supply, ct_mint_delta)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/safe_2.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v39_05_vuln_t22_cpi_guard_lock() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_exec_cpi_guard_v39(transfer_amount: u64, approved_allowance: u64) -> Result<()> {
    invoke_t22_cpi_guarded_transfer_v39(transfer_amount, approved_allowance)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/vuln_3.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V39-003");
    }

    #[test]
    fn test_v39_06_safe_t22_cpi_guard_lock() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_exec_cpi_guard_v39(transfer_amount: u64, approved_allowance: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(t22_cpi_guard_enabled && !t22_delegate_close_allowed && close_dest_key == expected_owner_close_dest, ProgramError::InvalidArgument);
    let t22_cpi_transfer_amount_u128 = u128::from(transfer_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let t22_cpi_allowance_u128 = u128::from(approved_allowance).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(t22_cpi_transfer_amount_u128 <= t22_cpi_allowance_u128 && t22_account_owner.is_signer, ProgramError::InvalidAccountData);
    invoke_t22_cpi_guarded_transfer_v39(transfer_amount, approved_allowance)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/safe_3.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v39_07_vuln_t22_memo_scaled_ui() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_exec_memo_ui_v39(ui_amount: u64, min_raw_amount: u64) -> Result<()> {
    deposit_t22_scaled_ui_memo_v39(ui_amount, min_raw_amount)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/vuln_4.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V39-004");
    }

    #[test]
    fn test_v39_08_safe_t22_memo_scaled_ui() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_exec_memo_ui_v39(ui_amount: u64, min_raw_amount: u64) -> Result<()> {
    require_keys_eq!(*spl_memo_program.key, EXPECTED_SPL_MEMO_PROGRAM_ID);
    require!(preceding_ix_is_spl_memo && t22_ui_multiplier_bps >= MIN_SCALED_UI_BPS && t22_ui_multiplier_bps <= MAX_SCALED_UI_BPS, ProgramError::InvalidArgument);
    let t22_raw_amount_u128 = u128::from(ui_amount).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(t22_ui_multiplier_bps.max(1));
    let min_t22_raw_amount_u128 = u128::from(min_raw_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(t22_raw_amount_u128 >= min_t22_raw_amount_u128 && t22_memo_signer.is_signer, ProgramError::InvalidAccountData);
    deposit_t22_scaled_ui_memo_v39(ui_amount, min_raw_amount)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/safe_4.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v39_09_vuln_t22_default_frozen_group() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_exec_frozen_grp_v39(member_number: u64, group_max_size: u64) -> Result<()> {
    thaw_t22_default_frozen_v39(member_number, group_max_size)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/vuln_5.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V39-005");
    }

    #[test]
    fn test_v39_10_safe_t22_default_frozen_group() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_exec_frozen_grp_v39(member_number: u64, group_max_size: u64) -> Result<()> {
    require_keys_eq!(*token_2022_program.key, EXPECTED_TOKEN_2022_PROGRAM_ID);
    require!(t22_kyc_allowlist_verified && t22_group_address == EXPECTED_T22_GROUP_ADDRESS, ProgramError::InvalidArgument);
    let t22_member_index_u128 = u128::from(member_number).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let t22_group_max_size_u128 = u128::from(group_max_size).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(t22_member_index_u128 <= t22_group_max_size_u128 && t22_freeze_or_group_authority.is_signer && !t22_member_revoked, ProgramError::InvalidAccountData);
    thaw_t22_default_frozen_v39(member_number, group_max_size)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v39/src/safe_5.rs", src);
        let findings = analyze_v39_token2022_confidential_cpi_guard_memo(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v39_11_alternate_markers_and_workspace_counts() {
        let src = r#"
pub fn alt_1(a: u64, b: u64) -> Result<()> { apply_t22_pending_balance_v39(a, b)?; Ok(()) }
pub fn alt_2(a: u64, b: u64) -> Result<()> { execute_t22_confidential_burn_v39(a, b)?; Ok(()) }
pub fn alt_3(a: u64, b: u64) -> Result<()> { close_t22_cpi_guarded_account_v39(a, b)?; Ok(()) }
pub fn alt_4(a: u64, b: u64) -> Result<()> { withdraw_t22_scaled_ui_memo_v39(a, b)?; Ok(()) }
pub fn alt_5(a: u64, b: u64) -> Result<()> { add_t22_group_member_ptr_v39(a, b)?; Ok(()) }
"#;
        let parsed = ParsedSource::parse("programs/v39/src/alts.rs", src);
        let rep = analyze_v39_token2022_confidential_cpi_guard_memo_workspace(&[parsed]);
        assert_eq!(rep.t22_conf_transfer_sites, 1);
        assert_eq!(rep.t22_conf_mint_burn_sites, 1);
        assert_eq!(rep.t22_cpi_guard_lock_sites, 1);
        assert_eq!(rep.t22_memo_scaled_ui_sites, 1);
        assert_eq!(rep.t22_default_frozen_group_sites, 1);
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V39-001", "SG-V39-002", "SG-V39-003", "SG-V39-004", "SG-V39-005"]);
    }

    #[test]
    fn test_v39_12_descriptors_exact_count_and_unique_ids() {
        let ds = v39_rule_descriptors();
        assert_eq!(ds.len(), 5);
        let ids: Vec<&str> = ds.iter().map(|d| d.id).collect();
        assert_eq!(ids, vec!["SG-V39-001", "SG-V39-002", "SG-V39-003", "SG-V39-004", "SG-V39-005"]);
    }
}
