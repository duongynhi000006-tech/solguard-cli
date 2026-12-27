// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v4.0.0 -- Suite 41: Solana Actions/Blinks Dialect Domain & Durable Nonce Replay, Anchor v0.31 InitSpace/Realloc Zero-Init, Event-CPI Self-Program Authority & Remaining-Accounts Interface Cosplay (SG-V41-001..SG-V41-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const V41_BLINKS_ACTIONS_ANCHOR_V031_CPI_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V41-001",
        name: "SolanaActionsBlinkDialectDomainExpiryAndSlippageBypass",
        category: AnalyzerCategory::BlinksActionsAnchorV031Cpi,
        default_severity: Severity::Critical,
        cwe: "CWE-294",
        short_description: "Solana Actions/Blinks settlement handler omits Dialect domain-hash pin, quote expiry & chain-ID check, checked u128 slippage floor, or single-use Blink nonce lock",
        remediation: "Pin `EXPECTED_BLINK_DOMAIN_HASH`, enforce `current_blink_ts <= blink_quote_expiry_ts && blink_chain_id == EXPECTED_SOLANA_MAINNET_CHAIN`, verify checked `u128` `blink_amount_out_u128 >= min_blink_amount_out_u128`, and enforce `blink_user_signer.is_signer && !blink_nonce_used` with `blink_nonce_used = true`.",
    },
    RuleDescriptor {
        id: "SG-V41-002",
        name: "BlinkDurableNonceFirstIxPositionAndFeePayerSpoofBypass",
        category: AnalyzerCategory::BlinksActionsAnchorV031Cpi,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Durable-nonce Blink relayer omits System program-ID pin, index-0 AdvanceNonceAccount & fee-payer check, checked u128 tip cap, or nonce-authority replay lock",
        remediation: "Pin `EXPECTED_SYSTEM_PROGRAM_ID`, enforce `ix0_is_blink_nonce_advance && blink_fee_payer_key == EXPECTED_BLINK_FEE_PAYER`, verify checked `u128` `blink_relayer_tip_u128 <= max_blink_relayer_tip_u128`, and enforce `blink_nonce_authority.is_signer && !blink_tx_replayed` with `blink_tx_replayed = true`.",
    },
    RuleDescriptor {
        id: "SG-V41-003",
        name: "AnchorV031InitSpaceDiscriminatorAndReallocZeroInitBypass",
        category: AnalyzerCategory::BlinksActionsAnchorV031Cpi,
        default_severity: Severity::Critical,
        cwe: "CWE-131",
        short_description: "Anchor v0.31 InitSpace/realloc handler omits discriminator pin, exact 8+INIT_SPACE & zero-init guard, checked u128 rent-exemption top-up, or payer signer",
        remediation: "Pin `EXPECTED_ANCHOR_V031_DISC`, enforce `anchor_alloc_space >= expected_init_space_with_disc && realloc_zero_init_enabled`, verify checked `u128` `account_lamports_after_u128 >= required_rent_exempt_u128`, and enforce `anchor_payer_signer.is_signer`.",
    },
    RuleDescriptor {
        id: "SG-V41-004",
        name: "AnchorV031EventCpiAuthorityPdaAndSelfProgramSpoofBypass",
        category: AnalyzerCategory::BlinksActionsAnchorV031Cpi,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Anchor v0.31 emit_cpi! handler omits self-program ID pin, canonical __event_authority PDA check, checked u128 event payload cap, or event-authority signer",
        remediation: "Pin `EXPECTED_SELF_PROGRAM_ID`, enforce `event_authority_pda == expected_event_authority_pda && event_discriminator_valid`, verify checked `u128` `event_payload_len_u128 <= max_event_payload_bytes_u128`, and enforce `event_authority_account.is_signer`.",
    },
    RuleDescriptor {
        id: "SG-V41-005",
        name: "AnchorV031RemainingAccountsInterfaceTypeCosplayBypass",
        category: AnalyzerCategory::BlinksActionsAnchorV031Cpi,
        default_severity: Severity::Critical,
        cwe: "CWE-843",
        short_description: "Anchor v0.31 remaining_accounts InterfaceAccount batcher omits token-interface program-ID pin, owner/discriminator/dedup checks, checked u128 count bound, or batch authority signer",
        remediation: "Pin `EXPECTED_TOKEN_INTERFACE_PROGRAM_ID`, enforce `rem_acc_owner == EXPECTED_REMAINING_OWNER_ID && rem_acc_disc == EXPECTED_REMAINING_DISC && rem_accounts_deduped`, verify checked `u128` `rem_accounts_count_u128 <= max_remaining_accounts_u128`, and enforce `rem_batch_authority.is_signer`.",
    },
];

pub fn v41_rule_descriptors() -> &'static [RuleDescriptor] {
    V41_BLINKS_ACTIONS_ANCHOR_V031_CPI_RULES
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V41SuiteReport {
    pub blink_domain_expiry_sites: usize,
    pub blink_durable_nonce_sites: usize,
    pub anchor_init_space_sites: usize,
    pub anchor_event_cpi_sites: usize,
    pub anchor_rem_cosplay_sites: usize,
    pub findings: Vec<Finding>,
}

const BLINK_DOMAIN_EXPIRY_MARKERS: &[&str] = &[
    "execute_solana_blink_action_v41",
    "settle_dialect_blink_order_v41",
    "claim_blink_drop_v41",
];

const BLINK_DURABLE_NONCE_MARKERS: &[&str] = &[
    "execute_durable_nonce_blink_v41",
    "relay_gasless_blink_nonce_v41",
    "advance_blink_nonce_tx_v41",
];

const ANCHOR_INIT_SPACE_MARKERS: &[&str] = &[
    "init_anchor_v031_space_v41",
    "realloc_anchor_v031_account_v41",
    "migrate_anchor_v031_layout_v41",
];

const ANCHOR_EVENT_CPI_MARKERS: &[&str] = &[
    "emit_anchor_v031_event_cpi_v41",
    "verify_event_cpi_authority_v41",
    "record_self_cpi_event_v41",
];

const ANCHOR_REM_COSPLAY_MARKERS: &[&str] = &[
    "process_anchor_v031_remaining_v41",
    "batch_interface_remaining_v41",
    "settle_remaining_accounts_v41",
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

fn check_blink_domain_expiry_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, BLINK_DOMAIN_EXPIRY_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_BLINK_DOMAIN_HASH")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("current_blink_ts <= blink_quote_expiry_ts")
        && b.contains("blink_chain_id == EXPECTED_SOLANA_MAINNET_CHAIN");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("blink_amount_out_u128 >= min_blink_amount_out_u128");
    let has_tail = b.contains("blink_user_signer.is_signer")
        && b.contains("!blink_nonce_used")
        && b.contains("blink_nonce_used = true");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_BLINK_DOMAIN_HASH pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (blink_amount_out_u128 >= min_blink_amount_out_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V41_BLINKS_ACTIONS_ANCHOR_V031_CPI_RULES[0],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes SolanaActionsBlinkDialectDomainExpiryAndSlippageBypass without {}; attackers can replay expired Solana Blink payloads across domains or sandwich unquoted Blink swaps.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_blink_durable_nonce_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, BLINK_DURABLE_NONCE_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_SYSTEM_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("ix0_is_blink_nonce_advance")
        && b.contains("blink_fee_payer_key == EXPECTED_BLINK_FEE_PAYER");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("blink_relayer_tip_u128 <= max_blink_relayer_tip_u128");
    let has_tail = b.contains("blink_nonce_authority.is_signer")
        && b.contains("!blink_tx_replayed")
        && b.contains("blink_tx_replayed = true");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_SYSTEM_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (blink_relayer_tip_u128 <= max_blink_relayer_tip_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V41_BLINKS_ACTIONS_ANCHOR_V031_CPI_RULES[1],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes BlinkDurableNonceFirstIxPositionAndFeePayerSpoofBypass without {}; attackers can drain gasless Blink relayers via spoofed fee-payers, unbounded priority tips, or non-ix0 nonce injection.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_anchor_init_space_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, ANCHOR_INIT_SPACE_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_ANCHOR_V031_DISC")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("anchor_alloc_space >= expected_init_space_with_disc")
        && b.contains("realloc_zero_init_enabled");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("account_lamports_after_u128 >= required_rent_exempt_u128");
    let has_tail = b.contains("anchor_payer_signer.is_signer");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_ANCHOR_V031_DISC pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (account_lamports_after_u128 >= required_rent_exempt_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V41_BLINKS_ACTIONS_ANCHOR_V031_CPI_RULES[2],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes AnchorV031InitSpaceDiscriminatorAndReallocZeroInitBypass without {}; attackers can corrupt Anchor v0.31 account layouts with stale unzeroed realloc bytes or under-funded rent eviction.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_anchor_event_cpi_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, ANCHOR_EVENT_CPI_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_SELF_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("event_authority_pda == expected_event_authority_pda")
        && b.contains("event_discriminator_valid");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("event_payload_len_u128 <= max_event_payload_bytes_u128");
    let has_tail = b.contains("event_authority_account.is_signer");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_SELF_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (event_payload_len_u128 <= max_event_payload_bytes_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V41_BLINKS_ACTIONS_ANCHOR_V031_CPI_RULES[3],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes AnchorV031EventCpiAuthorityPdaAndSelfProgramSpoofBypass without {}; attackers can inject spoofed self-CPI Anchor events to poison off-chain indexers, bridges, and keeper bots.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_anchor_rem_cosplay_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, ANCHOR_REM_COSPLAY_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_TOKEN_INTERFACE_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("rem_acc_owner == EXPECTED_REMAINING_OWNER_ID")
        && b.contains("rem_acc_disc == EXPECTED_REMAINING_DISC")
        && b.contains("rem_accounts_deduped");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("rem_accounts_count_u128 <= max_remaining_accounts_u128");
    let has_tail = b.contains("rem_batch_authority.is_signer");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_TOKEN_INTERFACE_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (rem_accounts_count_u128 <= max_remaining_accounts_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V41_BLINKS_ACTIONS_ANCHOR_V031_CPI_RULES[4],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes AnchorV031RemainingAccountsInterfaceTypeCosplayBypass without {}; attackers can substitute attacker-owned or duplicate accounts in remaining_accounts to trigger Anchor type cosplay drains.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

pub fn analyze_v41_blinks_actions_anchor_v031_cpi_workspace(parsed_files: &[ParsedSource]) -> V41SuiteReport {
    let mut rep = V41SuiteReport::default();
    for parsed in parsed_files {
        for func in &parsed.functions {
            if find_first_marker(&func.body_clean, BLINK_DOMAIN_EXPIRY_MARKERS).is_some() {
                rep.blink_domain_expiry_sites += 1;
                if let Some(f) = check_blink_domain_expiry_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, BLINK_DURABLE_NONCE_MARKERS).is_some() {
                rep.blink_durable_nonce_sites += 1;
                if let Some(f) = check_blink_durable_nonce_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, ANCHOR_INIT_SPACE_MARKERS).is_some() {
                rep.anchor_init_space_sites += 1;
                if let Some(f) = check_anchor_init_space_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, ANCHOR_EVENT_CPI_MARKERS).is_some() {
                rep.anchor_event_cpi_sites += 1;
                if let Some(f) = check_anchor_event_cpi_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, ANCHOR_REM_COSPLAY_MARKERS).is_some() {
                rep.anchor_rem_cosplay_sites += 1;
                if let Some(f) = check_anchor_rem_cosplay_func(parsed, func) {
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

pub fn analyze_v41_blinks_actions_anchor_v031_cpi(parsed: &ParsedSource) -> Vec<Finding> {
    analyze_v41_blinks_actions_anchor_v031_cpi_workspace(std::slice::from_ref(parsed)).findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v41_01_vuln_blink_domain_expiry() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_exec_blink_v41(blink_amount_out: u64, min_blink_amount_out: u64) -> Result<()> {
    execute_solana_blink_action_v41(blink_amount_out, min_blink_amount_out)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/vuln_1.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V41-001");
    }

    #[test]
    fn test_v41_02_safe_blink_domain_expiry() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_exec_blink_v41(blink_amount_out: u64, min_blink_amount_out: u64) -> Result<()> {
    require_keys_eq!(*blink_router_program.key, EXPECTED_BLINK_DOMAIN_HASH);
    require!(current_blink_ts <= blink_quote_expiry_ts && blink_chain_id == EXPECTED_SOLANA_MAINNET_CHAIN, ProgramError::InvalidArgument);
    let blink_amount_out_u128 = u128::from(blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let min_blink_amount_out_u128 = u128::from(min_blink_amount_out).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(blink_amount_out_u128 >= min_blink_amount_out_u128 && blink_user_signer.is_signer && !blink_nonce_used, ProgramError::InvalidAccountData);
    blink_nonce_used = true;
    let _ = blink_nonce_used;
    execute_solana_blink_action_v41(blink_amount_out, min_blink_amount_out)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/safe_1.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v41_03_vuln_blink_durable_nonce() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_relay_blink_nonce_v41(relayer_tip_lamports: u64, max_relayer_tip_lamports: u64) -> Result<()> {
    execute_durable_nonce_blink_v41(relayer_tip_lamports, max_relayer_tip_lamports)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/vuln_2.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V41-002");
    }

    #[test]
    fn test_v41_04_safe_blink_durable_nonce() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_relay_blink_nonce_v41(relayer_tip_lamports: u64, max_relayer_tip_lamports: u64) -> Result<()> {
    require_keys_eq!(*system_program_ref.key, EXPECTED_SYSTEM_PROGRAM_ID);
    require!(ix0_is_blink_nonce_advance && blink_fee_payer_key == EXPECTED_BLINK_FEE_PAYER, ProgramError::InvalidArgument);
    let blink_relayer_tip_u128 = u128::from(relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_blink_relayer_tip_u128 = u128::from(max_relayer_tip_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(blink_relayer_tip_u128 <= max_blink_relayer_tip_u128 && blink_nonce_authority.is_signer && !blink_tx_replayed, ProgramError::InvalidAccountData);
    blink_tx_replayed = true;
    let _ = blink_tx_replayed;
    execute_durable_nonce_blink_v41(relayer_tip_lamports, max_relayer_tip_lamports)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/safe_2.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v41_05_vuln_anchor_init_space() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_realloc_v031_v41(lamports_before: u64, required_rent_exempt: u64) -> Result<()> {
    init_anchor_v031_space_v41(lamports_before, required_rent_exempt)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/vuln_3.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V41-003");
    }

    #[test]
    fn test_v41_06_safe_anchor_init_space() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_realloc_v031_v41(lamports_before: u64, required_rent_exempt: u64) -> Result<()> {
    require_keys_eq!(*anchor_disc_tag.key, EXPECTED_ANCHOR_V031_DISC);
    require!(anchor_alloc_space >= expected_init_space_with_disc && realloc_zero_init_enabled, ProgramError::InvalidArgument);
    let account_lamports_after_u128 = u128::from(lamports_before).checked_add(u128::from(rent_topup_lamports)).ok_or(ProgramError::ArithmeticOverflow)?;
    let required_rent_exempt_u128 = u128::from(required_rent_exempt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(account_lamports_after_u128 >= required_rent_exempt_u128 && anchor_payer_signer.is_signer, ProgramError::InvalidAccountData);
    init_anchor_v031_space_v41(lamports_before, required_rent_exempt)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/safe_3.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v41_07_vuln_anchor_event_cpi() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_emit_event_v41(event_payload_len: u64, max_event_payload_bytes: u64) -> Result<()> {
    emit_anchor_v031_event_cpi_v41(event_payload_len, max_event_payload_bytes)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/vuln_4.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V41-004");
    }

    #[test]
    fn test_v41_08_safe_anchor_event_cpi() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_emit_event_v41(event_payload_len: u64, max_event_payload_bytes: u64) -> Result<()> {
    require_keys_eq!(*event_cpi_program.key, EXPECTED_SELF_PROGRAM_ID);
    require!(event_authority_pda == expected_event_authority_pda && event_discriminator_valid, ProgramError::InvalidArgument);
    let event_payload_len_u128 = u128::from(event_payload_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_event_payload_bytes_u128 = u128::from(max_event_payload_bytes).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(event_payload_len_u128 <= max_event_payload_bytes_u128 && event_authority_account.is_signer, ProgramError::InvalidAccountData);
    emit_anchor_v031_event_cpi_v41(event_payload_len, max_event_payload_bytes)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/safe_4.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v41_09_vuln_anchor_rem_cosplay() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_batch_rem_v41(rem_accounts_len: u64, max_remaining_accounts: u64) -> Result<()> {
    process_anchor_v031_remaining_v41(rem_accounts_len, max_remaining_accounts)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/vuln_5.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V41-005");
    }

    #[test]
    fn test_v41_10_safe_anchor_rem_cosplay() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_batch_rem_v41(rem_accounts_len: u64, max_remaining_accounts: u64) -> Result<()> {
    require_keys_eq!(*token_interface_program.key, EXPECTED_TOKEN_INTERFACE_PROGRAM_ID);
    require!(rem_acc_owner == EXPECTED_REMAINING_OWNER_ID && rem_acc_disc == EXPECTED_REMAINING_DISC && rem_accounts_deduped, ProgramError::InvalidArgument);
    let rem_accounts_count_u128 = u128::from(rem_accounts_len).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_remaining_accounts_u128 = u128::from(max_remaining_accounts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(rem_accounts_count_u128 <= max_remaining_accounts_u128 && rem_batch_authority.is_signer, ProgramError::InvalidAccountData);
    process_anchor_v031_remaining_v41(rem_accounts_len, max_remaining_accounts)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v41/src/safe_5.rs", src);
        let findings = analyze_v41_blinks_actions_anchor_v031_cpi(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v41_11_alternate_markers_and_workspace_counts() {
        let src = r#"
pub fn alt_1(a: u64, b: u64) -> Result<()> { settle_dialect_blink_order_v41(a, b)?; Ok(()) }
pub fn alt_2(a: u64, b: u64) -> Result<()> { relay_gasless_blink_nonce_v41(a, b)?; Ok(()) }
pub fn alt_3(a: u64, b: u64) -> Result<()> { realloc_anchor_v031_account_v41(a, b)?; Ok(()) }
pub fn alt_4(a: u64, b: u64) -> Result<()> { verify_event_cpi_authority_v41(a, b)?; Ok(()) }
pub fn alt_5(a: u64, b: u64) -> Result<()> { batch_interface_remaining_v41(a, b)?; Ok(()) }
"#;
        let parsed = ParsedSource::parse("programs/v41/src/alts.rs", src);
        let rep = analyze_v41_blinks_actions_anchor_v031_cpi_workspace(&[parsed]);
        assert_eq!(rep.blink_domain_expiry_sites, 1);
        assert_eq!(rep.blink_durable_nonce_sites, 1);
        assert_eq!(rep.anchor_init_space_sites, 1);
        assert_eq!(rep.anchor_event_cpi_sites, 1);
        assert_eq!(rep.anchor_rem_cosplay_sites, 1);
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V41-001", "SG-V41-002", "SG-V41-003", "SG-V41-004", "SG-V41-005"]);
    }

    #[test]
    fn test_v41_12_descriptors_exact_count_and_unique_ids() {
        let ds = v41_rule_descriptors();
        assert_eq!(ds.len(), 5);
        let ids: Vec<&str> = ds.iter().map(|d| d.id).collect();
        assert_eq!(ids, vec!["SG-V41-001", "SG-V41-002", "SG-V41-003", "SG-V41-004", "SG-V41-005"]);
    }
}
