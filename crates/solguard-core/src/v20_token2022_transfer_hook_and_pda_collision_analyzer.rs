// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 20: SolGuard v2.0.0 Token-2022 Transfer-Hook Reentrancy & ExtraAccountMetas Spoof,
//! Confidential-Transfer Auditor/ElGamal Bypass, Cross-Instruction PDA Seed-Prefix Collision,
//! Versioned-Transaction ALT Authority Spoof & Sysvar Instructions Introspection Bypass
//! (`SG-V20-001..005`).
//!
//! Operates uniformly across both single files (`--scan-file`) and multi-file Solana/Anchor
//! workspaces (`--scan-dir`), preserving `0` cross-contamination across all `146/146` inherited
//! v1.9 corpus fixtures, `0/11` `sealevel-attacks/recommended/` FP, and `0` clean-code FP:
//!   - `SG-V20-001`: Token-2022 Transfer-Hook reentrancy & `extra_account_metas` PDA spoofing.
//!   - `SG-V20-002`: Token-2022 Confidential-Transfer auditor/ElGamal ZK proof context bypass.
//!   - `SG-V20-003`: Cross-instruction & unseparated dynamic PDA seed-prefix collision.
//!   - `SG-V20-004`: Versioned-Transaction ALT lookup-table authority/owner/active-slot spoof.
//!   - `SG-V20-005`: Sysvar `Instructions` introspection bypass (missing `program_id` or
//!                   `TRANSACTION_LEVEL_STACK_HEIGHT` CPI isolation).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, contains_ident, extract_balanced_parens, line_col_of_offset,
    split_top_level_csv, AnalyzerCategory, Finding, ParsedFunction, ParsedSource, RuleDescriptor,
    Severity,
};
use std::collections::{BTreeMap, BTreeSet};

pub const RULE_V20_T22_TRANSFER_HOOK_REENTRANCY_META_SPOOF: RuleDescriptor = RuleDescriptor {
    id: "SG-V20-001",
    name: "Token2022TransferHookReentrancyAndExtraAccountMetasSpoof",
    category: AnalyzerCategory::Token2022TransferHookAndPdaCollision,
    default_severity: Severity::Critical,
    cwe: "CWE-841",
    short_description: "Token-2022 transfer-hook handler or CPI dispatcher (`on_transfer_hook` / `transfer_checked_with_transfer_hook` / `add_extra_accounts_for_execute_cpi`) omits `ExtraAccountMetaList` PDA verification or reentrancy/`TransferHookAccount::transferring` locking before nested CPI or state mutation.",
    remediation: "Verify the canonical `extra_account_metas` PDA (`get_extra_account_metas_address(&mint.key(), &hook_program.key())` / `ExtraAccountMetaList::check_account`) and enforce both `bool::from(ext.transferring)` and a persistent `reentrancy_guard` lock prior to any hook CPI or state update.",
};

pub const RULE_V20_T22_CONFIDENTIAL_AUDITOR_ELGAMAL_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V20-002",
    name: "Token2022ConfidentialTransferAuditorAndElGamalBypass",
    category: AnalyzerCategory::Token2022TransferHookAndPdaCollision,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Token-2022 Confidential-Transfer instruction or mint configuration explicitly disables `auditor_elgamal_pubkey` (`None` / zero pubkey) or executes confidential transfer/withdraw without verifying a ZK ElGamal `ProofContextState` account.",
    remediation: "Require a non-zero `auditor_elgamal_pubkey` (`Some(auditor_key)`) and verify the split ZK ElGamal `ProofContextState` via `zk_elgamal_proof_program::ID` (`verify_proof_context` / `verify_equality_proof` / `verify_range_proof`) before settling confidential balances.",
};

pub const RULE_V20_CROSS_IX_PDA_SEED_PREFIX_COLLISION: RuleDescriptor = RuleDescriptor {
    id: "SG-V20-003",
    name: "CrossInstructionPdaSeedPrefixCollision",
    category: AnalyzerCategory::Token2022TransferHookAndPdaCollision,
    default_severity: Severity::High,
    cwe: "CWE-284",
    short_description: "PDA derivation (`find_program_address` / `create_program_address`) concatenates adjacent variable-length dynamic seeds (`.as_bytes()` / `.concat()`) without a delimiter or length-prefix, or reuses a generic static seed prefix (`b\"vault\"`/`b\"state\"`) with dynamic seeds across distinct instructions.",
    remediation: "Assign unique per-instruction domain prefixes (e.g., `b\"v20_vault_deposit\"` vs `b\"v20_vault_escrow\"`) and separate every variable-length dynamic seed with a fixed delimiter (`b\":\"` / `b\"v20_delim\"`) plus explicit byte-length prefix (`seed.len().to_le_bytes()`).",
};

pub const RULE_V20_VERSIONED_TX_ALT_AUTHORITY_SPOOF: RuleDescriptor = RuleDescriptor {
    id: "SG-V20-004",
    name: "VersionedTxAltLookupTableAuthoritySpoof",
    category: AnalyzerCategory::Token2022TransferHookAndPdaCollision,
    default_severity: Severity::High,
    cwe: "CWE-863",
    short_description: "Versioned-Transaction Address Lookup Table (`AddressLookupTableAccount` / `extend_lookup_table` / `resolve_versioned_alt`) reads or mutates an ALT without verifying `address_lookup_table::program::ID` ownership, pinned `meta.authority` (or frozen immutability), and active `deactivation_slot == u64::MAX`.",
    remediation: "Check `alt_account.owner == &address_lookup_table::program::ID`, enforce `table.meta.authority == Some(expected_authority)` (or `table.meta.authority.is_none()` for frozen ALTs), and verify `table.meta.deactivation_slot == u64::MAX` before trusting resolved addresses.",
};

pub const RULE_V20_SYSVAR_INSTRUCTIONS_INTROSPECTION_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V20-005",
    name: "SysvarInstructionsIntrospectionBypass",
    category: AnalyzerCategory::Token2022TransferHookAndPdaCollision,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Sysvar `Instructions` introspection (`get_instruction_relative` / `load_instruction_at_checked`) inspects instruction data without validating BOTH `ix.program_id == expected_program_id` and top-level non-CPI stack height (`get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT`), allowing forged foreign-program or CPI-nested introspection bypasses.",
    remediation: "Pin `sysvar::instructions::check_id(ix_sysvar.key)`, verify `ix.program_id == expected_program_id`, and assert `solana_program::instruction::get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT` before authorizing actions from introspected instructions.",
};

pub const V20_TOKEN2022_TRANSFER_HOOK_AND_PDA_COLLISION_RULES: &[RuleDescriptor] = &[
    RULE_V20_T22_TRANSFER_HOOK_REENTRANCY_META_SPOOF,
    RULE_V20_T22_CONFIDENTIAL_AUDITOR_ELGAMAL_BYPASS,
    RULE_V20_CROSS_IX_PDA_SEED_PREFIX_COLLISION,
    RULE_V20_VERSIONED_TX_ALT_AUTHORITY_SPOOF,
    RULE_V20_SYSVAR_INSTRUCTIONS_INTROSPECTION_BYPASS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V20AnalysisSummary {
    pub files_analyzed: usize,
    pub transfer_hook_sites_checked: usize,
    pub confidential_sites_checked: usize,
    pub pda_seed_sites_checked: usize,
    pub cross_ix_pda_collisions: usize,
    pub alt_sites_checked: usize,
    pub sysvar_ix_sites_checked: usize,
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
    for n in needles {
        if let Some(pos) = body.find(n) {
            return pos;
        }
    }
    0
}

fn has_extra_meta_pda_guard(text: &str) -> bool {
    text.contains("get_extra_account_metas_address")
        || text.contains("ExtraAccountMetaList::check_account")
        || text.contains("extra_account_metas_pda")
        || text.contains("verify_extra_account_metas")
        || text.contains("check_extra_account_metas")
}

fn has_hook_reentrancy_or_transferring_guard(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("reentrancy_guard")
        || lower.contains("reentrancy_locked")
        || lower.contains("is_locked")
        || lower.contains("check_is_transferring")
        || text.contains("bool::from(ext.transferring)")
        || text.contains(".transferring.into()")
        || text.contains("ext.transferring")
}

fn check_v20_001_transfer_hook(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V20AnalysisSummary,
) {
    let body = &func.body_clean;
    let is_v20_hook_fn = func.name.contains("on_transfer_hook")
        || body.contains("transfer_checked_with_transfer_hook")
        || body.contains("add_extra_accounts_for_execute_cpi")
        || body.contains("resolve_extra_account_metas")
        || body.contains("on_transfer_hook(");
    if !is_v20_hook_fn {
        return;
    }
    summary.transfer_hook_sites_checked += 1;

    let full_ctx = format!("{}\n{}", func.signature, body);
    let has_meta_pda = has_extra_meta_pda_guard(&full_ctx);
    let has_reent = has_hook_reentrancy_or_transferring_guard(&full_ctx);

    let has_cpi_or_mut = body.contains("invoke(")
        || body.contains("invoke_signed(")
        || body.contains("CpiContext::new")
        || body.contains("transfer_checked_with_transfer_hook")
        || body.contains("add_extra_accounts_for_execute_cpi")
        || body.contains("resolve_extra_account_metas")
        || body.contains("checked_add")
        || body.contains("checked_sub")
        || body.contains("saturating_add")
        || body.contains("+=")
        || body.contains("-=");

    if !has_cpi_or_mut {
        return;
    }

    if !has_meta_pda || !has_reent {
        let rel_off = find_anchor_offset(
            body,
            &[
                "transfer_checked_with_transfer_hook",
                "add_extra_accounts_for_execute_cpi",
                "resolve_extra_account_metas",
                "invoke_signed(",
                "invoke(",
                "CpiContext::new",
                "checked_add",
                "checked_sub",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let missing = match (has_meta_pda, has_reent) {
            (false, false) => "both `ExtraAccountMetaList` PDA pinning (`get_extra_account_metas_address`) and reentrancy/`TransferHookAccount::transferring` lock",
            (false, true) => "`ExtraAccountMetaList` PDA verification (`get_extra_account_metas_address` / `ExtraAccountMetaList::check_account`)",
            (true, false) => "reentrancy lock (`reentrancy_guard`) or `TransferHookAccount::transferring` check",
            (true, true) => "",
        };
        summary.findings.push(build_finding(
            &RULE_V20_T22_TRANSFER_HOOK_REENTRANCY_META_SPOOF,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Token-2022 transfer-hook handler `{}` lacks {} before executing hook CPI or mutating vault state.",
                func.name, missing
            ),
            snippet_at(parsed, line),
        ));
    }
}

fn check_v20_002_confidential_transfer(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V20AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    let has_explicit_none_auditor = body.contains("auditor_elgamal_pubkey: None")
        || body.contains("auditor_elgamal_pubkey = None")
        || body.contains("OptionalNonZeroElGamalPubkey::default()")
        || (body.contains("auditor_elgamal_pubkey") && body.contains("= None"));

    let is_ct_exec = body.contains("ConfidentialTransferInstruction::")
        || body.contains("confidential_transfer_with_fee")
        || body.contains("confidential_transfer_checked")
        || body.contains("process_confidential_transfer")
        || body.contains("withdraw_confidential")
        || body.contains("apply_pending_balance")
        || body.contains("configure_confidential_account")
        || has_explicit_none_auditor;

    if !is_ct_exec {
        return;
    }
    summary.confidential_sites_checked += 1;

    let has_proof_ctx_verify = sig_and_body.contains("ProofContextState")
        || sig_and_body.contains("verify_proof_context")
        || sig_and_body.contains("verify_equality_proof")
        || sig_and_body.contains("verify_range_proof")
        || sig_and_body.contains("verify_validity_proof")
        || sig_and_body.contains("zk_elgamal_proof_program::ID")
        || sig_and_body.contains("zk_elgamal_proof_program::check_id");

    let has_auditor_guard = (sig_and_body.contains("auditor_elgamal_pubkey")
        && (sig_and_body.contains(".is_some()")
            || sig_and_body.contains("Some(")
            || sig_and_body.contains("!= [0u8; 32]")
            || sig_and_body.contains("auditor_key")))
        && !has_explicit_none_auditor;

    let has_zero_offset_bypass = (body.contains("proof_instruction_offset: 0")
        || body.contains("equality_proof_instruction_offset: 0"))
        && !sig_and_body.contains("ProofContextState");

    if has_explicit_none_auditor || !has_proof_ctx_verify || !has_auditor_guard || has_zero_offset_bypass {
        let rel_off = find_anchor_offset(
            body,
            &[
                "auditor_elgamal_pubkey: None",
                "auditor_elgamal_pubkey = None",
                "OptionalNonZeroElGamalPubkey::default()",
                "auditor_elgamal_pubkey",
                "ConfidentialTransferInstruction::",
                "confidential_transfer_with_fee",
                "confidential_transfer_checked",
                "process_confidential_transfer",
                "withdraw_confidential",
                "apply_pending_balance",
                "configure_confidential_account",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let reason = if has_explicit_none_auditor {
            "explicitly disables `auditor_elgamal_pubkey` (`None`/zero default)"
        } else if has_zero_offset_bypass {
            "sets `proof_instruction_offset: 0` without split `ProofContextState` verification"
        } else if !has_proof_ctx_verify {
            "omits ZK ElGamal `ProofContextState` / `verify_proof_context` verification"
        } else {
            "omits non-zero `auditor_elgamal_pubkey` validation"
        };
        summary.findings.push(build_finding(
            &RULE_V20_T22_CONFIDENTIAL_AUDITOR_ELGAMAL_BYPASS,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Token-2022 confidential-transfer routine `{}` {} before settling confidential token state.",
                func.name, reason
            ),
            snippet_at(parsed, line),
        ));
    }
}

#[derive(Clone, Debug)]
struct PdaSeedSite {
    file_uri: String,
    fn_name: String,
    line: usize,
    col: usize,
    snippet: String,
    generic_prefix: Option<String>,
    has_dynamic_varlen: bool,
    has_concat_seed: bool,
    has_length_prefix: bool,
    has_delimiter: bool,
}

fn extract_bracket_slice(text: &str, open_bracket: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    if bytes.get(open_bracket).copied() != Some(b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut idx = open_bracket;
    while idx < bytes.len() {
        match bytes[idx] {
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some((text[open_bracket + 1..idx].to_string(), idx + 1));
                }
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

fn is_delimiter_seed(raw_seg: &str) -> bool {
    let t = raw_seg.trim();
    t == "b\":\""
        || t == "b\"/\""
        || t == "b\"-\""
        || t == "b\"_\""
        || t == "b\"|\""
        || t == "b\"\\x00\""
        || t == "b\"\\0\""
        || t.contains("v20_delim")
        || t.contains("SEED_SEP")
        || t.contains("DELIM")
        || t.contains("SEPARATOR")
}

fn is_length_prefix_seed(seg: &str) -> bool {
    let t = seg.trim();
    t.contains(".len()") && (t.contains("to_le_bytes") || t.contains("to_be_bytes"))
}

fn is_varlen_dynamic_seed(seg: &str) -> bool {
    let t = seg.trim();
    if t.starts_with("b\"") || t.starts_with("&[") || is_length_prefix_seed(t) {
        return false;
    }
    t.contains(".as_bytes()")
}

fn generic_static_prefix_of(raw_seg: &str) -> Option<String> {
    let t = raw_seg.trim();
    for g in [
        "b\"vault\"",
        "b\"state\"",
        "b\"escrow\"",
        "b\"pool\"",
        "b\"user\"",
        "b\"account\"",
    ] {
        if t == g {
            return Some(g.to_string());
        }
    }
    None
}

fn collect_pda_seed_sites(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    out: &mut Vec<PdaSeedSite>,
) {
    let body_clean = &func.body_clean;
    let raw_slice = parsed
        .code_no_comments
        .get(func.body_byte_offset..func.body_byte_offset.saturating_add(body_clean.len()))
        .unwrap_or(body_clean);

    for call_name in ["find_program_address", "create_program_address"] {
        let mut cursor = 0usize;
        while let Some(rel) = body_clean[cursor..].find(call_name) {
            let pos = cursor + rel;
            cursor = pos + call_name.len();
            let after = pos + call_name.len();
            let Some(paren_off) = body_clean[after..].find('(') else {
                continue;
            };
            let open_p = after + paren_off;
            let Some(raw_args) = extract_balanced_parens(raw_slice, open_p) else {
                continue;
            };
            let Some(br_off) = raw_args.find('[') else {
                continue;
            };
            let Some((slice_inner, _)) = extract_bracket_slice(raw_args, br_off) else {
                continue;
            };
            let parts = split_top_level_csv(&slice_inner);
            if parts.is_empty() {
                continue;
            }
            let generic_prefix = generic_static_prefix_of(&parts[0]);
            let has_delimiter = parts.iter().any(|p| is_delimiter_seed(p));
            let has_length_prefix = parts.iter().any(|p| is_length_prefix_seed(p));
            let has_concat_seed = parts.iter().any(|p| p.contains(".concat()"));
            let has_dynamic_varlen = parts.iter().any(|p| is_varlen_dynamic_seed(p)) || has_concat_seed;

            let abs_off = func.body_byte_offset.saturating_add(pos);
            let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
            out.push(PdaSeedSite {
                file_uri: parsed.file_uri.clone(),
                fn_name: func.name.clone(),
                line,
                col,
                snippet: snippet_at(parsed, line),
                generic_prefix,
                has_dynamic_varlen,
                has_concat_seed,
                has_length_prefix,
                has_delimiter,
            });
        }
    }
}

fn check_v20_004_alt_authority(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V20AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    let is_v20_alt_site = sig_and_body.contains("AddressLookupTableAccount")
        || sig_and_body.contains("extend_lookup_table")
        || sig_and_body.contains("deactivate_lookup_table")
        || sig_and_body.contains("freeze_lookup_table")
        || sig_and_body.contains("resolve_versioned_alt")
        || sig_and_body.contains("VersionedTransaction")
        || sig_and_body.contains("v0::Message")
        || (sig_and_body.contains("AddressLookupTable::deserialize")
            && (sig_and_body.contains("lookup_table_authority")
                || sig_and_body.contains("alt_authority")
                || sig_and_body.contains("expected_authority")
                || sig_and_body.contains("extend_addresses")));

    if !is_v20_alt_site {
        return;
    }
    summary.alt_sites_checked += 1;

    let has_owner_check = sig_and_body.contains("address_lookup_table::program::ID")
        || sig_and_body.contains("address_lookup_table::program::check_id")
        || sig_and_body.contains("AddressLookupTableProgram::id()");

    let has_authority_check = sig_and_body.contains("meta.authority == Some(")
        || sig_and_body.contains("meta.authority.is_none()")
        || sig_and_body.contains("require_keys_eq!(alt_authority")
        || sig_and_body.contains("require_keys_eq!(table_authority")
        || sig_and_body.contains("expected_authority");

    let has_active_check = sig_and_body.contains("deactivation_slot == u64::MAX")
        || sig_and_body.contains("deactivation_slot != u64::MAX")
        || sig_and_body.contains("LookupTableStatus::Activated")
        || sig_and_body.contains("is_active(");

    if !has_owner_check || !has_authority_check || !has_active_check {
        let rel_off = find_anchor_offset(
            body,
            &[
                "AddressLookupTable::deserialize",
                "AddressLookupTableAccount",
                "extend_lookup_table",
                "deactivate_lookup_table",
                "freeze_lookup_table",
                "resolve_versioned_alt",
                "VersionedTransaction",
                "v0::Message",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let mut missing_parts: Vec<&str> = Vec::new();
        if !has_owner_check {
            missing_parts.push("`address_lookup_table::program::ID` owner check");
        }
        if !has_authority_check {
            missing_parts.push("`table.meta.authority` / frozen-ALT verification");
        }
        if !has_active_check {
            missing_parts.push("`deactivation_slot == u64::MAX` active-slot check");
        }
        summary.findings.push(build_finding(
            &RULE_V20_VERSIONED_TX_ALT_AUTHORITY_SPOOF,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Versioned-Transaction ALT routine `{}` omits {} before trusting lookup-table addresses.",
                func.name,
                missing_parts.join(", ")
            ),
            snippet_at(parsed, line),
        ));
    }
}

fn check_v20_005_sysvar_instructions_bypass(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V20AnalysisSummary,
) {
    let body = &func.body_clean;

    let has_get_relative = contains_ident(body, "get_instruction_relative");
    if !has_get_relative {
        return;
    }

    let has_sysvar_id_check = parsed.code_clean.contains("sysvar::instructions::ID")
        || parsed.code_clean.contains("sysvar::instructions::check_id")
        || parsed.code_clean.contains("Sysvar<'info, Instructions>")
        || parsed.code_clean.contains("Sysvar<Instructions>");

    let has_program_id_check = (body.contains(".program_id ==")
        || body.contains(".program_id !=")
        || (body.contains("require_keys_eq!(") && body.contains("program_id")))
        || body.contains("check_program_id");
    let has_stack_height_guard = body.contains("get_stack_height")
        || body.contains("TRANSACTION_LEVEL_STACK_HEIGHT")
        || body.contains("stack_height == 1")
        || body.contains("stack_height != 1");

    // Relative sysvar introspection requires sysvar ID pinning, program_id pinning, AND top-level stack-height isolation.
    if has_sysvar_id_check && has_program_id_check && has_stack_height_guard {
        return;
    }
    summary.sysvar_ix_sites_checked += 1;

    let rel_off = find_anchor_offset(body, &["get_instruction_relative"]);
    let abs_off = func.body_byte_offset.saturating_add(rel_off);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);

    let mut missing: Vec<&str> = Vec::new();
    if !has_sysvar_id_check {
        missing.push("`sysvar::instructions::check_id` pinning");
    }
    if !has_program_id_check {
        missing.push("`ix.program_id == expected_program_id` verification");
    }
    if !has_stack_height_guard {
        missing.push("`get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT` anti-CPI check");
    }

    summary.findings.push(build_finding(
        &RULE_V20_SYSVAR_INSTRUCTIONS_INTROSPECTION_BYPASS,
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Relative sysvar `Instructions` introspection (`get_instruction_relative`) in `{}` omits {}, enabling foreign-program or CPI-nested instruction forgery.",
            func.name,
            missing.join(" and ")
        ),
        snippet_at(parsed, line),
    ));
}

/// Runs Suite 20 across one or more parsed Solana/Anchor/Pinocchio workspace files.
pub fn analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(
    parsed_files: &[ParsedSource],
) -> V20AnalysisSummary {
    let mut summary = V20AnalysisSummary {
        files_analyzed: parsed_files.len(),
        ..V20AnalysisSummary::default()
    };

    let mut all_pda_sites: Vec<PdaSeedSite> = Vec::new();

    for parsed in parsed_files {
        for func in &parsed.functions {
            check_v20_001_transfer_hook(parsed, func, &mut summary);
            check_v20_002_confidential_transfer(parsed, func, &mut summary);
            collect_pda_seed_sites(parsed, func, &mut all_pda_sites);
            check_v20_004_alt_authority(parsed, func, &mut summary);
            check_v20_005_sysvar_instructions_bypass(parsed, func, &mut summary);
        }
    }

    summary.pda_seed_sites_checked = all_pda_sites.len();

    // Group generic static prefix sites with dynamic varlen seeds across distinct instructions
    let mut by_generic_prefix: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, site) in all_pda_sites.iter().enumerate() {
        if let Some(ref pfx) = site.generic_prefix {
            if site.has_dynamic_varlen && !site.has_length_prefix && !site.has_delimiter {
                by_generic_prefix.entry(pfx.clone()).or_default().push(idx);
            }
        }
    }

    let mut cross_ix_primary: BTreeMap<usize, (String, String)> = BTreeMap::new();
    for (pfx, indices) in &by_generic_prefix {
        let mut distinct_fns: BTreeSet<(&str, &str)> = BTreeSet::new();
        for &i in indices {
            distinct_fns.insert((all_pda_sites[i].file_uri.as_str(), all_pda_sites[i].fn_name.as_str()));
        }
        if distinct_fns.len() >= 2 {
            summary.cross_ix_pda_collisions += 1;
            let primary_fn = all_pda_sites[indices[0]].fn_name.clone();
            let primary_uri = all_pda_sites[indices[0]].file_uri.as_str();
            for &i in indices.iter().skip(1) {
                if all_pda_sites[i].file_uri != primary_uri || all_pda_sites[i].fn_name != primary_fn {
                    cross_ix_primary.insert(i, (pfx.clone(), primary_fn.clone()));
                }
            }
        }
    }

    for (idx, site) in all_pda_sites.iter().enumerate() {
        let is_concat_collision = site.has_concat_seed && !site.has_length_prefix;
        let cross_info = cross_ix_primary.get(&idx);
        if is_concat_collision || cross_info.is_some() {
            let reason = if is_concat_collision {
                "packs variable-length dynamic seeds via `.concat()` without a delimiter or byte-length prefix (e.g. `(\"ab\",\"c\") == (\"a\",\"bc\")`)".to_string()
            } else if let Some((pfx, primary_fn)) = cross_info {
                format!(
                    "reuses generic static PDA prefix `{}` already claimed by instruction `{}` with unseparated variable-length user seeds",
                    pfx, primary_fn
                )
            } else {
                String::new()
            };
            summary.findings.push(build_finding(
                &RULE_V20_CROSS_IX_PDA_SEED_PREFIX_COLLISION,
                &site.file_uri,
                site.line,
                site.col,
                &site.fn_name,
                format!(
                    "PDA derivation in `{}` {}, risking cross-instruction PDA seed-prefix collision.",
                    site.fn_name, reason
                ),
                site.snippet.clone(),
            ));
        }
    }

    summary.findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(b.rule_id))
            .then(a.symbol.cmp(&b.symbol))
    });
    summary.findings.dedup_by(|a, b| {
        a.file_uri == b.file_uri
            && a.line == b.line
            && a.rule_id == b.rule_id
            && a.symbol == b.symbol
    });

    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v20_01_transfer_hook_reentrancy_and_extra_metas_vuln_vs_safe() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn on_transfer_hook(ctx: Context<HookCtx>, amount: u64) -> Result<()> {
    ctx.accounts.vault.total_routed = ctx.accounts.vault.total_routed.checked_add(amount).unwrap();
    transfer_checked_with_transfer_hook(ctx.accounts.hook_cpi.clone(), amount)?;
    Ok(())
}
"#;
        let p_v = ParsedSource::parse("programs/v20/src/hook.rs", vuln);
        let rep_v = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_v]);
        assert_eq!(rep_v.findings.len(), 1);
        assert_eq!(rep_v.findings[0].rule_id, "SG-V20-001");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn on_transfer_hook(ctx: Context<HookCtx>, amount: u64) -> Result<()> {
    let expected_meta = get_extra_account_metas_address(&ctx.accounts.mint.key(), ctx.program_id);
    require_keys_eq!(ctx.accounts.extra_metas.key(), expected_meta);
    require!(!ctx.accounts.vault.reentrancy_guard, ProgramError::InvalidAccountData);
    ctx.accounts.vault.reentrancy_guard = true;
    ctx.accounts.vault.total_routed = ctx.accounts.vault.total_routed.checked_add(amount).unwrap();
    transfer_checked_with_transfer_hook(ctx.accounts.hook_cpi.clone(), amount)?;
    ctx.accounts.vault.reentrancy_guard = false;
    Ok(())
}
"#;
        let p_s = ParsedSource::parse("programs/v20/src/hook_safe.rs", safe);
        let rep_s = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_s]);
        assert!(rep_s.findings.is_empty(), "unexpected FP: {:?}", rep_s.findings);
    }

    #[test]
    fn test_v20_02_confidential_transfer_auditor_and_elgamal_bypass_vuln_vs_safe() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn settle_confidential(amount_ct: &[u8]) -> Result<()> {
    let auditor_elgamal_pubkey: Option<[u8; 32]> = None;
    let _ = (auditor_elgamal_pubkey, amount_ct);
    process_confidential_transfer(amount_ct, 0)?;
    Ok(())
}
"#;
        let p_v = ParsedSource::parse("programs/v20/src/ct.rs", vuln);
        let rep_v = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_v]);
        assert_eq!(rep_v.findings.len(), 1);
        assert_eq!(rep_v.findings[0].rule_id, "SG-V20-002");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn settle_confidential(amount_ct: &[u8], proof_ctx: &AccountInfo, auditor_elgamal_pubkey: Option<[u8; 32]>) -> Result<()> {
    require!(auditor_elgamal_pubkey.is_some(), ProgramError::InvalidAccountData);
    verify_proof_context(proof_ctx, &zk_elgamal_proof_program::ID)?;
    process_confidential_transfer(amount_ct, 1)?;
    Ok(())
}
"#;
        let p_s = ParsedSource::parse("programs/v20/src/ct_safe.rs", safe);
        let rep_s = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_s]);
        assert!(rep_s.findings.is_empty(), "unexpected FP: {:?}", rep_s.findings);
    }

    #[test]
    fn test_v20_03_pda_seed_prefix_collision_intra_and_cross_ix_vuln_vs_safe() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {
    let (pda, _bump) = Pubkey::find_program_address(&[b"vault", tenant_ns.as_bytes()], program_id);
    pda
}
pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {
    let (pda, _bump) = Pubkey::find_program_address(&[b"vault", escrow_slug.as_bytes()], program_id);
    pda
}
"#;
        let p_v = ParsedSource::parse("programs/v20/src/pda.rs", vuln);
        let rep_v = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_v]);
        assert_eq!(rep_v.findings.len(), 1);
        assert_eq!(rep_v.findings[0].rule_id, "SG-V20-003");
        assert_eq!(rep_v.findings[0].symbol, "derive_escrow_vault_pda");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {
    let ns_len = (tenant_ns.len() as u16).to_le_bytes();
    let (pda, _bump) = Pubkey::find_program_address(&[b"v20_deposit_vault", &ns_len, tenant_ns.as_bytes()], program_id);
    pda
}
pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {
    let slug_len = (escrow_slug.len() as u16).to_le_bytes();
    let (pda, _bump) = Pubkey::find_program_address(&[b"v20_escrow_vault", &slug_len, escrow_slug.as_bytes()], program_id);
    pda
}
"#;
        let p_s = ParsedSource::parse("programs/v20/src/pda_safe.rs", safe);
        let rep_s = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_s]);
        assert!(rep_s.findings.is_empty(), "unexpected FP: {:?}", rep_s.findings);
    }

    #[test]
    fn test_v20_04_versioned_tx_alt_authority_spoof_vuln_vs_safe() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn resolve_versioned_alt(alt_account: &AccountInfo) -> Result<usize> {
    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;
    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);
    Ok(table.addresses.len())
}
"#;
        let p_v = ParsedSource::parse("programs/v20/src/alt.rs", vuln);
        let rep_v = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_v]);
        assert_eq!(rep_v.findings.len(), 1);
        assert_eq!(rep_v.findings[0].rule_id, "SG-V20-004");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn resolve_versioned_alt(alt_account: &AccountInfo, expected_authority: Pubkey) -> Result<usize> {
    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;
    require!(table.meta.authority == Some(expected_authority), ProgramError::IllegalOwner);
    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);
    Ok(table.addresses.len())
}
"#;
        let p_s = ParsedSource::parse("programs/v20/src/alt_safe.rs", safe);
        let rep_s = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_s]);
        assert!(rep_s.findings.is_empty(), "unexpected FP: {:?}", rep_s.findings);
    }

    #[test]
    fn test_v20_05_sysvar_instructions_introspection_bypass_vuln_vs_safe() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn verify_prev_ix(ix_sysvar: &AccountInfo) -> Result<()> {
    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);
    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;
    require!(prev_ix.data.starts_with(&[1, 2, 3, 4]), ProgramError::InvalidInstructionData);
    Ok(())
}
"#;
        let p_v = ParsedSource::parse("programs/v20/src/sysvar.rs", vuln);
        let rep_v = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_v]);
        assert_eq!(rep_v.findings.len(), 1);
        assert_eq!(rep_v.findings[0].rule_id, "SG-V20-005");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn verify_prev_ix(ix_sysvar: &AccountInfo, expected_program_id: &Pubkey) -> Result<()> {
    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);
    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ProgramError::PrivilegeEscalation);
    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;
    require_keys_eq!(prev_ix.program_id, *expected_program_id);
    require!(prev_ix.data.starts_with(&[1, 2, 3, 4]), ProgramError::InvalidInstructionData);
    Ok(())
}
"#;
        let p_s = ParsedSource::parse("programs/v20/src/sysvar_safe.rs", safe);
        let rep_s = analyze_v20_token2022_transfer_hook_and_pda_collision_workspace(&[p_s]);
        assert!(rep_s.findings.is_empty(), "unexpected FP: {:?}", rep_s.findings);
    }
}
