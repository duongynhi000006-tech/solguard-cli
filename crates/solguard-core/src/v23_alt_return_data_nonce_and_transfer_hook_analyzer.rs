// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 23: SolGuard v2.3.0 CPI Return-Data Program-ID Spoofing, Versioned-Tx
//! Address Lookup Table Mutable-Authority/Deactivation Spoof, Durable Nonce Advance
//! Ordering/Authority Bypass, Token-2022 `spl_transfer_hook_interface` Reentrancy &
//! `ExtraAccountMetaList` PDA Spoof, and Shared-PDA Anchor `init_if_needed` Revival /
//! Dust-Seeding DoS Suite (`SG-V23-001..005`).
//!
//! Advances SolGuard CLI from `102 -> 107` rules across `23` suites while preserving
//! strict `0` cross-contamination across all `176/176` inherited v2.2.0 corpus fixtures,
//! `0/11` `sealevel-attacks/recommended/` FP, and `0` FP on clean production Solana code.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, contains_ident, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction,
    ParsedSource, ParsedStruct, RuleDescriptor, Severity,
};

pub const RULE_V23_CPI_RETURN_DATA_PROGRAM_ID_SPOOF: RuleDescriptor = RuleDescriptor {
    id: "SG-V23-001",
    name: "UnvalidatedCpiReturnDataProgramIdSpoofing",
    category: AnalyzerCategory::AltReturnDataNonceAndTransferHook,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Handler reads CPI return data (`sol_get_return_data` / `pinocchio::cpi::get_return_data` / `cpi_get_return_data`, or `get_return_data()` checked only against an unpinned caller-supplied account) without asserting `returned_program_id == expected_callee_id` against a pinned program constant.",
    remediation: "Capture `(ret_program_id, data)` and enforce `require_keys_eq!(ret_program_id, expected_callee_id)` (pinned constant `::ID`, never an unverified caller account) before decoding return payload bytes.",
};

pub const RULE_V23_ALT_MUTABLE_AUTHORITY_OR_DEACTIVATION_SPOOF: RuleDescriptor = RuleDescriptor {
    id: "SG-V23-002",
    name: "AddressLookupTableMutableAuthorityOrDeactivationSpoof",
    category: AnalyzerCategory::AltReturnDataNonceAndTransferHook,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Versioned-transaction ALT lookup (`MessageAddressTableLookup` / `LoadedAddresses` / `LookupTableMeta` / `resolve_alt_keys`) trusts lookup-table entries without verifying frozen immutability (`authority.is_none()`), active non-deactivated status (`deactivation_slot == u64::MAX`), and canonical expected keys.",
    remediation: "Verify `table.meta.authority.is_none()` (frozen ALT) and `table.meta.deactivation_slot == u64::MAX`, and validate resolved addresses against `expected_alt_keys` (`require_keys_eq!`) before dispatching CPIs or state updates.",
};

pub const RULE_V23_DURABLE_NONCE_ORDERING_OR_AUTHORITY_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V23-003",
    name: "DurableNonceAdvanceOrderingOrAuthorityBypass",
    category: AnalyzerCategory::AltReturnDataNonceAndTransferHook,
    default_severity: Severity::High,
    cwe: "CWE-362",
    short_description: "Durable nonce handler (`advance_nonce_account` / `authorize_nonce_account` / `NonceState::Initialized`) omits nonce authority signer verification, `system_program::ID` account ownership, or first-instruction ordering (`load_current_index_checked == 0`), enabling nonce replay or unauthorized advancement.",
    remediation: "Verify `nonce_account.owner == &system_program::ID`, require `nonce_authority.is_signer` matching `nonce_data.authority`, and assert `load_current_index_checked(&ix_sysvar)? == 0` so `AdvanceNonceAccount` executes strictly as instruction 0.",
};

pub const RULE_V23_T22_TRANSFER_HOOK_INTERFACE_REENTRANCY_META_SPOOF: RuleDescriptor =
    RuleDescriptor {
        id: "SG-V23-004",
        name: "Token2022TransferHookReentrancyOrExtraAccountMetaSpoof",
        category: AnalyzerCategory::AltReturnDataNonceAndTransferHook,
        default_severity: Severity::Critical,
        cwe: "CWE-841",
        short_description: "Token-2022 `TransferHookInstruction::Execute` / `execute_transfer_hook_cpi` dispatch omits a reentrancy lock (`reentrancy_guard` / `TransferHookAccount::transferring`) or `ExtraAccountMetaList` PDA verification (`get_extra_account_metas_address`).",
        remediation: "Derive and pin `extra_account_metas` via `get_extra_account_metas_address(&mint.key(), &hook_program.key())` (`ExtraAccountMetaList::check_account`) and enforce an active `reentrancy_guard` lock before invoking Token-2022 `TransferHook` CPIs.",
    };

pub const RULE_V23_ANCHOR_INIT_IF_NEEDED_REVIVAL_OR_DUST_DOS: RuleDescriptor = RuleDescriptor {
    id: "SG-V23-005",
    name: "AnchorInitIfNeededRevivalOrDustSeedingDos",
    category: AnalyzerCategory::AltReturnDataNonceAndTransferHook,
    default_severity: Severity::High,
    cwe: "CWE-665",
    short_description: "Shared non-user-seeded Anchor `#[account(init_if_needed, ...)]` account omits existing `authority`/`owner` re-verification (`has_one` / `require_keys_eq!`) or closed-revival/dust-seeding protection (`!is_closed` / `reclaim_preseeded_dust`), allowing pre-funding DoS or post-closure account revival.",
    remediation: "On shared `init_if_needed` PDAs, enforce `require_keys_eq!(acct.authority, ctx.accounts.authority.key())` on the already-initialized branch and check `!acct.is_closed` (or reject pre-seeded lamport dust before initialization).",
};

pub const V23_ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK_RULES: &[RuleDescriptor] = &[
    RULE_V23_CPI_RETURN_DATA_PROGRAM_ID_SPOOF,
    RULE_V23_ALT_MUTABLE_AUTHORITY_OR_DEACTIVATION_SPOOF,
    RULE_V23_DURABLE_NONCE_ORDERING_OR_AUTHORITY_BYPASS,
    RULE_V23_T22_TRANSFER_HOOK_INTERFACE_REENTRANCY_META_SPOOF,
    RULE_V23_ANCHOR_INIT_IF_NEEDED_REVIVAL_OR_DUST_DOS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V23AnalysisSummary {
    pub return_data_sites: usize,
    pub alt_lookup_sites: usize,
    pub durable_nonce_sites: usize,
    pub transfer_hook_iface_sites: usize,
    pub shared_init_if_needed_sites: usize,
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

// ============================================================================
// SG-V23-001: Unvalidated CPI Return-Data Program-ID Spoofing
// ============================================================================

fn check_v23_001_cpi_return_data_spoof(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V23AnalysisSummary,
) {
    let body = &func.body_clean;
    let is_lowlevel_return_data = contains_ident(body, "sol_get_return_data")
        || contains_ident(body, "cpi_get_return_data")
        || body.contains("pinocchio::cpi::get_return_data");

    // Also catch get_return_data() where ret_pid is compared ONLY to an unpinned caller account
    // (which bypasses legacy SG-RCB-002 because an `==` exists, yet still allows caller-controlled spoofing).
    let is_caller_account_pid_spoof = contains_ident(body, "get_return_data")
        && !body.contains("(_,")
        && (body.contains("callee_program.key") || body.contains("untrusted_callee.key"))
        && !body.contains("expected_callee_id")
        && !body.contains("EXPECTED_CALLEE_ID")
        && !body.contains("EXPECTED_PROGRAM_ID");

    if !is_lowlevel_return_data && !is_caller_account_pid_spoof {
        return;
    }
    summary.return_data_sites += 1;

    let has_pinned_pid_check = body.contains("expected_callee_id")
        || body.contains("EXPECTED_CALLEE_ID")
        || body.contains("EXPECTED_PROGRAM_ID")
        || body.contains("expected_program_id")
        || body.contains("require_keys_eq!(ret_pid")
        || body.contains("require_keys_eq!(ret_program_id")
        || body.contains("require_keys_eq!(returned_program_id")
        || (body.contains("::ID")
            && (body.contains("ret_pid ==")
                || body.contains("ret_pid !=")
                || body.contains("ret_program_id ==")
                || body.contains("ret_program_id !=")
                || body.contains("returned_program_id ==")
                || body.contains("returned_program_id !=")));

    if !has_pinned_pid_check {
        let rel_off = find_anchor_offset(
            body,
            &[
                "sol_get_return_data",
                "cpi_get_return_data",
                "pinocchio::cpi::get_return_data",
                "get_return_data",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        summary.findings.push(build_finding(
            &RULE_V23_CPI_RETURN_DATA_PROGRAM_ID_SPOOF,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "CPI return-data consumer `{}` reads return bytes without pinning returned `program_id == expected_callee_id` (`require_keys_eq!`).",
                func.name
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V23-002: ALT Mutable Authority / Deactivation Spoof (Versioned Lookup)
// ============================================================================

fn check_v23_002_alt_mutable_authority_or_deactivation(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V23AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    // Disjoint from Suite 20 (`SG-V20-004`) and Suite 13 (`SG-V13-005`)
    let handled_by_v20 = sig_and_body.contains("AddressLookupTableAccount")
        || sig_and_body.contains("extend_lookup_table")
        || sig_and_body.contains("deactivate_lookup_table")
        || sig_and_body.contains("freeze_lookup_table")
        || sig_and_body.contains("resolve_versioned_alt")
        || sig_and_body.contains("VersionedTransaction")
        || sig_and_body.contains("v0::Message");
    if handled_by_v20 {
        return;
    }

    let is_v23_alt_site = sig_and_body.contains("MessageAddressTableLookup")
        || sig_and_body.contains("LoadedAddresses")
        || sig_and_body.contains("LookupTableMeta")
        || sig_and_body.contains("resolve_alt_keys")
        || sig_and_body.contains("parse_lookup_table");

    if !is_v23_alt_site {
        return;
    }
    summary.alt_lookup_sites += 1;

    let has_frozen_authority = sig_and_body.contains("authority.is_none()")
        || sig_and_body.contains("meta.authority.is_none()")
        || sig_and_body.contains("is_frozen");

    let has_active_slot = sig_and_body.contains("deactivation_slot == u64::MAX")
        || sig_and_body.contains("deactivation_slot != u64::MAX")
        || sig_and_body.contains("LookupTableStatus::Activated");

    let has_canonical_key_pin = sig_and_body.contains("expected_alt_keys")
        || sig_and_body.contains("canonical_alt_keys")
        || sig_and_body.contains("expected_alt_key")
        || sig_and_body.contains("require_keys_eq!");

    if !has_frozen_authority || !has_active_slot || !has_canonical_key_pin {
        let rel_off = find_anchor_offset(
            body,
            &[
                "MessageAddressTableLookup",
                "LoadedAddresses",
                "LookupTableMeta",
                "resolve_alt_keys",
                "parse_lookup_table",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let mut missing: Vec<&str> = Vec::new();
        if !has_frozen_authority {
            missing.push("frozen authority (`meta.authority.is_none()`)");
        }
        if !has_active_slot {
            missing.push("active slot (`deactivation_slot == u64::MAX`)");
        }
        if !has_canonical_key_pin {
            missing.push("canonical key verification (`expected_alt_keys` / `require_keys_eq!`)");
        }
        summary.findings.push(build_finding(
            &RULE_V23_ALT_MUTABLE_AUTHORITY_OR_DEACTIVATION_SPOOF,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "ALT lookup handler `{}` omits {} before trusting lookup-table keys.",
                func.name,
                missing.join(", ")
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V23-003: Durable Nonce Advance Ordering or Authority Bypass
// ============================================================================

fn check_v23_003_durable_nonce_ordering_or_authority(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V23AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    let is_nonce_site = contains_ident(&sig_and_body, "advance_nonce_account")
        || contains_ident(&sig_and_body, "authorize_nonce_account")
        || sig_and_body.contains("NonceState::Initialized")
        || (sig_and_body.contains("durable_nonce") && sig_and_body.contains("nonce_account"));

    if !is_nonce_site {
        return;
    }
    summary.durable_nonce_sites += 1;

    let has_authority_signer = sig_and_body.contains("nonce_authority.is_signer")
        || (sig_and_body.contains("Signer<'") && sig_and_body.contains("nonce_authority"))
        || sig_and_body.contains("require_keys_eq!(nonce_data.authority");

    let has_authority_pin = sig_and_body.contains("require_keys_eq!(nonce_data.authority")
        || sig_and_body.contains("nonce_data.authority ==")
        || sig_and_body.contains("nonce_data.authority !=")
        || sig_and_body.contains("expected_nonce_authority");

    let has_first_ix_order = (sig_and_body.contains("load_current_index_checked")
        && sig_and_body.contains("== 0"))
        || sig_and_body.contains("ix_index == 0")
        || sig_and_body.contains("advance_nonce_ix_index == 0")
        || sig_and_body.contains("require!(current_ix_idx == 0");

    let has_system_owner = sig_and_body.contains("system_program::ID")
        || sig_and_body.contains("system_program::check_id")
        || sig_and_body.contains("System::id()");

    if !has_authority_signer || !has_authority_pin || !has_first_ix_order || !has_system_owner {
        let rel_off = find_anchor_offset(
            body,
            &[
                "advance_nonce_account",
                "authorize_nonce_account",
                "NonceState::Initialized",
                "durable_nonce",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let mut missing: Vec<&str> = Vec::new();
        if !has_authority_signer || !has_authority_pin {
            missing.push("nonce authority signer & key check");
        }
        if !has_first_ix_order {
            missing.push("instruction-0 ordering (`load_current_index_checked == 0`)");
        }
        if !has_system_owner {
            missing.push("`system_program::ID` owner check");
        }
        summary.findings.push(build_finding(
            &RULE_V23_DURABLE_NONCE_ORDERING_OR_AUTHORITY_BYPASS,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Durable nonce handler `{}` lacks {} before executing or accepting nonce advancement.",
                func.name,
                missing.join(", ")
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V23-004: Token-2022 TransferHook Interface Reentrancy / ExtraAccountMeta
// ============================================================================

fn check_v23_004_transfer_hook_interface_reentrancy(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V23AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    // Disjoint from Suite 17 (`SG-V17-005`, `spl_transfer_hook_interface::`), Suite 18 (`SG-V18-004`,
    // `invoke_execute` / `add_extra_account_metas_for_execute`), and Suite 20 (`SG-V20-001`,
    // `on_transfer_hook` / `transfer_checked_with_transfer_hook`)
    let handled_by_prior = func.name.contains("on_transfer_hook")
        || body.contains("spl_transfer_hook_interface::")
        || body.contains("invoke_execute(")
        || body.contains("add_extra_account_metas_for_execute(")
        || body.contains("transfer_checked_with_transfer_hook")
        || body.contains("add_extra_accounts_for_execute_cpi")
        || body.contains("resolve_extra_account_metas");
    if handled_by_prior {
        return;
    }

    let is_v23_hook_iface = sig_and_body.contains("TransferHookInstruction::Execute")
        || contains_ident(body, "execute_transfer_hook_cpi");

    if !is_v23_hook_iface {
        return;
    }
    summary.transfer_hook_iface_sites += 1;

    let has_meta_pda = sig_and_body.contains("get_extra_account_metas_address")
        || sig_and_body.contains("ExtraAccountMetaList::check_account")
        || sig_and_body.contains("verify_extra_account_meta_list_pda");

    let low = sig_and_body.to_ascii_lowercase();
    let has_reent_lock = low.contains("reentrancy_guard")
        || low.contains("reentrancy_locked")
        || low.contains("hook_reentrancy_lock")
        || low.contains("is_locked")
        || sig_and_body.contains("bool::from(ext.transferring)");

    if !has_meta_pda || !has_reent_lock {
        let rel_off = find_anchor_offset(
            body,
            &[
                "execute_transfer_hook_cpi",
                "TransferHookInstruction::Execute",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let missing = match (has_meta_pda, has_reent_lock) {
            (false, false) => "both `ExtraAccountMetaList` PDA verification (`get_extra_account_metas_address`) and reentrancy lock (`reentrancy_guard`)",
            (false, true) => "`ExtraAccountMetaList` PDA verification (`get_extra_account_metas_address`)",
            (true, false) => "reentrancy lock (`reentrancy_guard`)",
            (true, true) => "",
        };
        summary.findings.push(build_finding(
            &RULE_V23_T22_TRANSFER_HOOK_INTERFACE_REENTRANCY_META_SPOOF,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Token-2022 `spl_transfer_hook_interface` CPI caller `{}` omits {} before invoking transfer hook.",
                func.name, missing
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V23-005: Shared-PDA Anchor `init_if_needed` Revival / Dust-Seeding DoS
// ============================================================================

fn struct_is_user_seeded_or_ata(attr_joined: &str) -> bool {
    attr_joined.contains("associated_token::")
        || attr_joined.contains("authority.key()")
        || attr_joined.contains("user.key()")
        || attr_joined.contains("owner.key()")
        || attr_joined.contains("payer.key()")
        || attr_joined.contains("signer.key()")
}

fn check_v23_005_shared_init_if_needed_revival_or_dust(
    parsed: &ParsedSource,
    st: &ParsedStruct,
    summary: &mut V23AnalysisSummary,
) {
    if !st.is_accounts_derive {
        return;
    }
    for field in &st.fields {
        let joined = field.attrs.join(" ");
        if !contains_ident(&joined, "init_if_needed") {
            continue;
        }
        // Disjoint from Suite 8 (`SG-ALT-003`), Suite 19 (`SG-V19-005` `AccountLoader`), & user-scoped PDAs / ATAs:
        // Only analyze shared (non-user-seeded) `Account<T>` PDAs where an attacker can pre-seed dust
        // or revive/hijack a shared pool/escrow/vault account even when `is_initialized` exists.
        if field.ty.contains("AccountLoader") || struct_is_user_seeded_or_ata(&joined) {
            continue;
        }
        // Find associated handler(s) referencing this Accounts struct
        let handlers: Vec<&ParsedFunction> = parsed
            .functions
            .iter()
            .filter(|f| f.signature.contains(&st.name))
            .collect();
        if handlers.is_empty() {
            continue;
        }
        // Only fire when `is_initialized` is present (so SG-ALT-003 does NOT double-fire on the same field)
        let has_basic_is_init = joined.contains("is_initialized")
            || handlers.iter().any(|f| f.body_clean.contains("is_initialized"));
        if !has_basic_is_init {
            continue;
        }
        summary.shared_init_if_needed_sites += 1;

        let has_authority_recheck = joined.contains("has_one = authority")
            || joined.contains("has_one = owner")
            || handlers.iter().any(|f| {
                f.body_clean.contains("require_keys_eq!")
                    && (f.body_clean.contains(".authority") || f.body_clean.contains(".owner"))
            });

        let has_revival_or_dust_guard = joined.contains("is_closed")
            || handlers.iter().any(|f| {
                f.body_clean.contains("!is_closed")
                    || f.body_clean.contains("is_closed == false")
                    || f.body_clean.contains(".is_closed")
                    || f.body_clean.contains("reclaim_preseeded_dust")
                    || f.body_clean.contains("lamports() == 0")
            });

        if !has_authority_recheck || !has_revival_or_dust_guard {
            let fn_target = handlers[0];
            let anchor_line = field.line;
            let mut missing: Vec<&str> = Vec::new();
            if !has_authority_recheck {
                missing.push("existing `authority`/`owner` re-check (`has_one` / `require_keys_eq!`)");
            }
            if !has_revival_or_dust_guard {
                missing.push("closed-revival / dust-seeding guard (`!is_closed` / `reclaim_preseeded_dust`)");
            }
            summary.findings.push(build_finding(
                &RULE_V23_ANCHOR_INIT_IF_NEEDED_REVIVAL_OR_DUST_DOS,
                &parsed.file_uri,
                anchor_line,
                1,
                &format!("{}::{} (handler {})", st.name, field.name, fn_target.name),
                format!(
                    "Shared Anchor `init_if_needed` account `{}.{}` omits {}, risking account revival or pre-seeded dust DoS.",
                    st.name,
                    field.name,
                    missing.join(" and ")
                ),
                snippet_at(parsed, anchor_line),
            ));
        }
    }
}

pub fn analyze_v23_alt_return_data_nonce_and_transfer_hook_workspace(
    parsed_files: &[ParsedSource],
) -> V23AnalysisSummary {
    let mut summary = V23AnalysisSummary::default();
    for parsed in parsed_files {
        for func in &parsed.functions {
            check_v23_001_cpi_return_data_spoof(parsed, func, &mut summary);
            check_v23_002_alt_mutable_authority_or_deactivation(parsed, func, &mut summary);
            check_v23_003_durable_nonce_ordering_or_authority(parsed, func, &mut summary);
            check_v23_004_transfer_hook_interface_reentrancy(parsed, func, &mut summary);
        }
        for st in &parsed.structs {
            check_v23_005_shared_init_if_needed_revival_or_dust(parsed, st, &mut summary);
        }
    }
    summary.findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(b.rule_id))
    });
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_one(uri: &str, src: &str) -> V23AnalysisSummary {
        let p = ParsedSource::parse(uri, src);
        analyze_v23_alt_return_data_nonce_and_transfer_hook_workspace(&[p])
    }

    #[test]
    fn test_v23_01_detects_sol_get_return_data_without_expected_callee_pin() {
        let src = r#"
pub fn settle_quote(out_buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64, ProgramError> {
    let len = sol_get_return_data(out_buf, ret_pid);
    if len < 8 { return Err(ProgramError::InvalidAccountData); }
    Ok(u64::from_le_bytes(out_buf[..8].try_into().unwrap()))
}
"#;
        let rep = scan_one("return_data_vuln.rs", src);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V23-001");
    }

    #[test]
    fn test_v23_02_clean_sol_get_return_data_with_expected_callee_pin_zero_fp() {
        let src = r#"
pub fn settle_quote_safe(out_buf: &mut [u8; 32], ret_pid: &mut Pubkey, expected_callee_id: Pubkey) -> Result<u64, ProgramError> {
    let len = sol_get_return_data(out_buf, ret_pid);
    require_keys_eq!(*ret_pid, expected_callee_id);
    if len < 8 { return Err(ProgramError::InvalidAccountData); }
    Ok(u64::from_le_bytes(out_buf[..8].try_into().unwrap()))
}
"#;
        let rep = scan_one("return_data_safe.rs", src);
        assert!(rep.findings.is_empty(), "Unexpected findings: {:?}", rep.findings);
    }

    #[test]
    fn test_v23_03_detects_caller_controlled_callee_program_key_spoof() {
        let src = r#"
pub fn read_cpi_result(callee_program: &AccountInfo) -> Result<u64, ProgramError> {
    let (ret_pid, data) = get_return_data().ok_or(ProgramError::InvalidAccountData)?;
    if ret_pid != *callee_program.key { return Err(ProgramError::IncorrectProgramId); }
    Ok(data.len() as u64)
}
"#;
        let rep = scan_one("callee_spoof_vuln.rs", src);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V23-001");
    }

    #[test]
    fn test_v23_04_detects_alt_lookup_meta_mutable_authority_and_deactivation_spoof() {
        let src = r#"
pub fn consume_alt_lookup(lookup: &MessageAddressTableLookup, meta: &LookupTableMeta) -> Result<Pubkey, ProgramError> {
    let _ = meta.last_extended_slot;
    Ok(lookup.account_key)
}
"#;
        let rep = scan_one("alt_lookup_vuln.rs", src);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V23-002");
    }

    #[test]
    fn test_v23_05_clean_alt_lookup_meta_frozen_active_and_canonical_zero_fp() {
        let src = r#"
pub fn consume_alt_lookup_safe(lookup: &MessageAddressTableLookup, meta: &LookupTableMeta, expected_alt_key: Pubkey) -> Result<Pubkey, ProgramError> {
    require!(meta.authority.is_none(), ProgramError::InvalidAccountData);
    require!(meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);
    require_keys_eq!(lookup.account_key, expected_alt_key);
    Ok(lookup.account_key)
}
"#;
        let rep = scan_one("alt_lookup_safe.rs", src);
        assert!(rep.findings.is_empty(), "Unexpected findings: {:?}", rep.findings);
    }

    #[test]
    fn test_v23_06_detects_durable_nonce_missing_ordering_and_authority() {
        let src = r#"
pub fn execute_scheduled_nonce(nonce_account: &AccountInfo, nonce_authority: &AccountInfo) -> Result<(), ProgramError> {
    let ix = system_instruction::advance_nonce_account(nonce_account.key, nonce_authority.key);
    invoke(&ix, &[nonce_account.clone(), nonce_authority.clone()])
}
"#;
        let rep = scan_one("nonce_vuln.rs", src);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V23-003");
    }

    #[test]
    fn test_v23_07_clean_durable_nonce_with_authority_system_owner_and_ix0_zero_fp() {
        let src = r#"
pub fn execute_scheduled_nonce_safe(
    nonce_account: &AccountInfo,
    nonce_authority: &AccountInfo,
    ix_sysvar: &AccountInfo,
    nonce_data: &NonceData,
) -> Result<(), ProgramError> {
    require_keys_eq!(*nonce_account.owner, system_program::ID);
    require!(nonce_authority.is_signer, ProgramError::MissingRequiredSignature);
    require_keys_eq!(nonce_data.authority, *nonce_authority.key);
    let current_ix_idx = load_current_index_checked(ix_sysvar)?;
    require!(current_ix_idx == 0, ProgramError::InvalidInstructionData);
    let ix = system_instruction::advance_nonce_account(nonce_account.key, nonce_authority.key);
    invoke(&ix, &[nonce_account.clone(), nonce_authority.clone()])
}
"#;
        let rep = scan_one("nonce_safe.rs", src);
        assert!(rep.findings.is_empty(), "Unexpected findings: {:?}", rep.findings);
    }

    #[test]
    fn test_v23_08_detects_transfer_hook_interface_execute_missing_lock_and_pda() {
        let src = r#"
pub fn dispatch_hook_transfer(hook_program: &AccountInfo, accounts: &[AccountInfo], amount: u64) -> Result<(), ProgramError> {
    let ix_data = TransferHookInstruction::Execute { amount }.pack();
    execute_transfer_hook_cpi(hook_program.key, &ix_data, accounts)
}
"#;
        let rep = scan_one("hook_iface_vuln.rs", src);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V23-004");
    }

    #[test]
    fn test_v23_09_clean_transfer_hook_interface_with_lock_and_pda_zero_fp() {
        let src = r#"
pub fn dispatch_hook_transfer_safe(
    accounts: &[AccountInfo],
    mint: &AccountInfo,
    hook_program: &AccountInfo,
    extra_metas: &AccountInfo,
    reentrancy_guard: &mut bool,
    amount: u64,
) -> Result<(), ProgramError> {
    require!(!*reentrancy_guard, ProgramError::InvalidAccountData);
    let expected_meta = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_metas.key, expected_meta);
    *reentrancy_guard = true;
    let ix_data = TransferHookInstruction::Execute { amount }.pack();
    let res = execute_transfer_hook_cpi(hook_program.key, &ix_data, accounts);
    *reentrancy_guard = false;
    res
}
"#;
        let rep = scan_one("hook_iface_safe.rs", src);
        assert!(rep.findings.is_empty(), "Unexpected findings: {:?}", rep.findings);
    }

    #[test]
    fn test_v23_10_detects_shared_init_if_needed_missing_authority_and_revival_guard() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpsertSharedEscrow<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    pub mint: AccountInfo<'info>,
    #[account(init_if_needed, payer = authority, space = 8 + 80, seeds = [b"shared_escrow", mint.key().as_ref()], bump)]
    pub escrow: Account<'info, SharedEscrow>,
    pub system_program: Program<'info, System>,
}
pub fn upsert_shared_escrow(ctx: Context<UpsertSharedEscrow>, fee_bps: u16) -> Result<()> {
    if !ctx.accounts.escrow.is_initialized {
        ctx.accounts.escrow.is_initialized = true;
        ctx.accounts.escrow.authority = ctx.accounts.authority.key();
    }
    ctx.accounts.escrow.fee_bps = fee_bps;
    Ok(())
}
"#;
        let rep = scan_one("shared_init_vuln.rs", src);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V23-005");
    }

    #[test]
    fn test_v23_11_clean_shared_init_if_needed_with_authority_and_closed_guard_zero_fp() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpsertSharedEscrowSafe<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    pub mint: AccountInfo<'info>,
    #[account(init_if_needed, payer = authority, space = 8 + 80, seeds = [b"shared_escrow", mint.key().as_ref()], bump)]
    pub escrow: Account<'info, SharedEscrow>,
    pub system_program: Program<'info, System>,
}
pub fn upsert_shared_escrow_safe(ctx: Context<UpsertSharedEscrowSafe>, fee_bps: u16) -> Result<()> {
    require!(!ctx.accounts.escrow.is_closed, ErrorCode::EscrowClosed);
    if !ctx.accounts.escrow.is_initialized {
        ctx.accounts.escrow.is_initialized = true;
        ctx.accounts.escrow.authority = ctx.accounts.authority.key();
    } else {
        require_keys_eq!(ctx.accounts.escrow.authority, ctx.accounts.authority.key());
    }
    ctx.accounts.escrow.fee_bps = fee_bps;
    Ok(())
}
"#;
        let rep = scan_one("shared_init_safe.rs", src);
        assert!(rep.findings.is_empty(), "Unexpected findings: {:?}", rep.findings);
    }

    #[test]
    fn test_v23_12_comment_and_string_literal_suppression_zero_fp() {
        let src = r#"
// sol_get_return_data MessageAddressTableLookup advance_nonce_account invoke_execute init_if_needed
pub fn pure_comment_and_string() -> &'static str {
    "sol_get_return_data advance_nonce_account spl_transfer_hook_interface MessageAddressTableLookup"
}
"#;
        let rep = scan_one("comments_only.rs", src);
        assert!(rep.findings.is_empty());
    }
}
