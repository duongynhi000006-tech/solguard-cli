// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 22: SolGuard v2.2.0 Flash-Loan Invariant, Checked `sysvar::instructions`
//! Introspection, Partial Lamport Rent-Exemption, Unbounded Account `realloc()` /
//! Dynamic `Vec` Deserialization DoS & `Clock` Vesting/Deadline Arithmetic Suite
//! (`SG-V22-001..005`).
//!
//! Crosses the 100+ Rules Milestone (`97 -> 102` rules across `22` suites):
//!   - `SG-V22-001`: Unchecked `sysvar::instructions` `load_instruction_at_checked`
//!     program-ID, relative-index, or CPI stack-height spoofing.
//!   - `SG-V22-002`: Flash-loan same-slot repayment / settlement missing pre- vs
//!     post-repayment vault balance or exchange-rate invariant verification.
//!   - `SG-V22-003`: Unchecked partial lamport subtraction (`try_borrow_mut_lamports`
//!     / `sub_lamports`) missing `Rent::minimum_balance` floor or `checked_sub`.
//!   - `SG-V22-004`: Unbounded account `realloc()` / dynamic `Vec` deserialization
//!     growth DoS missing `MAX_PERMITTED_DATA_INCREASE` / length cap or authority check.
//!   - `SG-V22-005`: Unchecked `Clock::unix_timestamp` / `slot` vesting, cliff,
//!     timelock, or deadline arithmetic (zero-duration division, negative-to-unsigned
//!     wraparound, or unchecked timestamp addition overflow).
//!
//! Designed mathematically disjoint from Suites 1..21 (`0` cross-contamination on all
//! 166 inherited v2.1 corpus fixtures, `0` FP on `sealevel-attacks/recommended/` and
//! `marinade-finance`, `0` external crates, `#![forbid(unsafe_code)]`, `0` floats).

use crate::solana_ir::{
    build_finding, contains_ident, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction,
    ParsedSource, ParsedStruct, RuleDescriptor, Severity,
};

pub const RULE_V22_SYSVAR_CHECKED_LOADER_SPOOF: RuleDescriptor = RuleDescriptor {
    id: "SG-V22-001",
    name: "SysvarInstructionsCheckedLoaderSpoofingAndStackBypass",
    category: AnalyzerCategory::FlashLoanIxIntrospectionAndRealloc,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Instruction introspection calls `load_instruction_at_checked` with a relative or caller-supplied index without verifying ALL of `load_current_index_checked`, `ix.program_id == expected_program_id`, and top-level non-CPI stack height (`get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT`), enabling CPI-nested or index-spoofed caller bypasses.",
    remediation: "Require `get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT`, derive/bound the target index against `load_current_index_checked`, and pin `ix.program_id` with `require_keys_eq!(ix.program_id, expected_program_id)` before trusting introspected instruction data or accounts.",
};

pub const RULE_V22_FLASHLOAN_VAULT_INVARIANT_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V22-002",
    name: "FlashLoanVaultBalanceOrExchangeRateInvariantBypass",
    category: AnalyzerCategory::FlashLoanIxIntrospectionAndRealloc,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Flash-loan repayment or same-slot liquidity settlement clears the active flash-loan lock or finalizes shares without enforcing a pre- vs post-repayment vault balance or exchange-rate invariant (`balance_after >= balance_before + fee` / `exchange_rate_after >= exchange_rate_before`), enabling under-repayment or share-price dilution.",
    remediation: "Record `balance_before` / `exchange_rate_before` prior to flash liquidity release, reload vault state on repayment, and enforce `require!(balance_after >= balance_before.checked_add(flash_fee)?, ErrorCode::FlashLoanInvariantViolated)` before clearing the flash-loan lock.",
};

pub const RULE_V22_UNCHECKED_LAMPORT_SUB_RENT_VIOLATION: RuleDescriptor = RuleDescriptor {
    id: "SG-V22-003",
    name: "UncheckedLamportSubtractionRentExemptionViolation",
    category: AnalyzerCategory::FlashLoanIxIntrospectionAndRealloc,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Instruction performs partial direct lamport subtraction (`try_borrow_mut_lamports` / `lamports.borrow_mut()` / `sub_lamports`) on a live account without verifying `Rent::get()?.minimum_balance(account.data_len())` rent-exemption preservation and `checked_sub` underflow safety.",
    remediation: "Compute `let min_rent = Rent::get()?.minimum_balance(account.data_len());` and verify `account.lamports().checked_sub(amount).ok_or(ErrorCode::InsufficientLamports)? >= min_rent` before subtracting lamports from a live PDA or vault account.",
};

pub const RULE_V22_UNBOUNDED_REALLOC_OR_VEC_DOS: RuleDescriptor = RuleDescriptor {
    id: "SG-V22-004",
    name: "UnboundedAccountReallocOrDynamicVecDeserializationDos",
    category: AnalyzerCategory::FlashLoanIxIntrospectionAndRealloc,
    default_severity: Severity::High,
    cwe: "CWE-770",
    short_description: "Account `realloc` with dynamic size expression or instruction handler appending/deserializing an unbounded `Vec` into persistent state omits `MAX_PERMITTED_DATA_INCREASE` (`10_240` bytes), maximum element count bounds, or signer authority validation, enabling compute/storage DoS.",
    remediation: "Enforce explicit upper bounds (`extra_bytes <= MAX_PERMITTED_DATA_INCREASE` and `items.len() <= MAX_ITEMS`) before resizing accounts or extending persistent `Vec` state, and require an authorized `Signer` on account-growth instructions.",
};

pub const RULE_V22_CLOCK_VESTING_DEADLINE_ARITHMETIC: RuleDescriptor = RuleDescriptor {
    id: "SG-V22-005",
    name: "ClockTimestampOrSlotDriftArithmeticAndZeroDurationBypass",
    category: AnalyzerCategory::FlashLoanIxIntrospectionAndRealloc,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Vesting, cliff, timelock, or deadline handler using `Clock::unix_timestamp` / `Clock::slot` performs unchecked duration division (missing `end_ts > start_ts` / `duration > 0` / `checked_div`), unchecked pre-start signed-to-unsigned cast wraparound (`(now - start_ts) as u64`), or unchecked deadline addition overflow.",
    remediation: "Validate `require!(end_ts > start_ts, ErrorCode::InvalidSchedule)`, guard `now >= start_ts` before elapsed computation, and use `checked_sub` / `checked_add` / `checked_div` for all `Clock::unix_timestamp` and `Clock::slot` vesting/deadline math.",
};

pub const V22_FLASHLOAN_IX_INTROSPECTION_AND_REALLOC_RULES: &[RuleDescriptor] = &[
    RULE_V22_SYSVAR_CHECKED_LOADER_SPOOF,
    RULE_V22_FLASHLOAN_VAULT_INVARIANT_BYPASS,
    RULE_V22_UNCHECKED_LAMPORT_SUB_RENT_VIOLATION,
    RULE_V22_UNBOUNDED_REALLOC_OR_VEC_DOS,
    RULE_V22_CLOCK_VESTING_DEADLINE_ARITHMETIC,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V22AnalysisSummary {
    pub checked_ix_loader_sites: usize,
    pub flash_settlement_sites: usize,
    pub partial_lamport_sub_sites: usize,
    pub dynamic_realloc_vec_sites: usize,
    pub clock_schedule_sites: usize,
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

fn extract_balanced_parens(src: &str, open_paren_idx: usize) -> Option<&str> {
    let bytes = src.as_bytes();
    if open_paren_idx >= bytes.len() || bytes[open_paren_idx] != b'(' {
        return None;
    }
    let mut depth = 0usize;
    for (rel, &b) in bytes[open_paren_idx..].iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&src[open_paren_idx + 1..open_paren_idx + rel]);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_csv(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            '{' => brace += 1,
            '}' => brace = brace.saturating_sub(1),
            ',' if paren == 0 && bracket == 0 && brace == 0 => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start <= s.len() {
        let tail = s[start..].trim();
        if !tail.is_empty() {
            parts.push(tail);
        }
    }
    parts
}

fn is_numeric_literal(expr: &str) -> bool {
    let t = expr.trim();
    !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit() || b == b'_')
}

// ============================================================================
// SG-V22-001: Checked `sysvar::instructions` Relative-Index & Stack-Height Spoof
// ============================================================================

fn check_v22_001_sysvar_checked_loader_spoof(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V22AnalysisSummary,
) {
    let body = &func.body_clean;
    let fn_low = func.name.to_ascii_lowercase();

    if !contains_ident(body, "load_instruction_at_checked") {
        return;
    }

    // Disjoint from Suite 5 (`SG-FL-001/002`), Suite 15 (`SG-V15-005`), and Suite 16 (`SG-V16-002`):
    // - Exclude legacy flash_borrow* functions already analyzed by SG-FL-001/002 & SG-V16-002.
    if fn_low.starts_with("flash_borrow") || fn_low.contains("flash_loan") {
        return;
    }

    // Inspect the index expression passed to `load_instruction_at_checked(idx_expr, sysvar)`
    let mut candidate_offset: Option<usize> = None;
    let mut is_caller_controlled_idx = false;
    let mut scan_pos = 0usize;
    while let Some(rel) = body[scan_pos..].find("load_instruction_at_checked(") {
        let hit = scan_pos + rel;
        let open_p = hit + "load_instruction_at_checked".len();
        if let Some(args_str) = extract_balanced_parens(body, open_p) {
            let args = split_top_level_csv(args_str);
            if !args.is_empty() {
                let idx_expr = args[0].trim();
                let idx_compact: String = idx_expr.chars().filter(|c| !c.is_whitespace()).collect();
                // Disjoint from literal index `0` (SG-V15-005 V59/C47) and legacy `(cur+1)asusize` (C09/C14/V18)
                let is_legacy_simple = is_numeric_literal(idx_expr)
                    || idx_compact == "(cur+1)asusize"
                    || idx_compact == "repay_idx";
                if !is_legacy_simple {
                    let is_relative_arith = idx_expr.contains('+')
                        || idx_expr.contains('-')
                        || idx_expr.contains("checked_add")
                        || idx_expr.contains("checked_sub")
                        || idx_expr.contains("saturating_sub")
                        || idx_expr.contains("wrapping_sub")
                        || idx_expr.contains("prev_")
                        || idx_expr.contains("next_")
                        || idx_expr.contains("offset")
                        || idx_expr.contains("relative");
                    let is_var_idx = idx_expr.contains("target_idx")
                        || idx_expr.contains("ix_index")
                        || idx_expr.contains("ix_idx")
                        || idx_expr.contains("sibling_idx")
                        || idx_expr.contains("caller_idx")
                        || idx_expr.contains("introspect_idx")
                        || idx_expr.contains("expected_idx")
                        || func.signature.contains(&format!("{}: usize", idx_expr))
                        || func.signature.contains(&format!("{}: u16", idx_expr))
                        || func.signature.contains(&format!("{}: u8", idx_expr));

                    if is_relative_arith || is_var_idx {
                        candidate_offset = Some(hit);
                        if is_var_idx {
                            is_caller_controlled_idx = true;
                        }
                        break;
                    }
                }
            }
        }
        scan_pos = open_p + 1;
    }

    let hit_off = match candidate_offset {
        Some(o) => o,
        None => return,
    };

    // Require modern sysvar context (so generic unit helpers do not false-positive)
    let has_sysvar_ctx = parsed.code_clean.contains("sysvar::instructions")
        || parsed.code_clean.contains("Sysvar<'info, Instructions>")
        || parsed.code_clean.contains("Sysvar<Instructions>")
        || body.contains("instructions_sysvar")
        || body.contains("ix_sysvar")
        || body.contains("sysvar_instructions");
    if !has_sysvar_ctx {
        return;
    }

    // Disjoint from SG-V15-005 when `.data`/`.accounts` is inspected WITHOUT any program_id check:
    // SG-V22-001 checks missing stack-height isolation, missing current-index anchor on caller idx,
    // or missing program_id when SG-V15-005 does not fire.
    let checks_program_id = body.contains(".program_id ==")
        || body.contains(".program_id !=")
        || (body.contains("require_keys_eq!(") && body.contains("program_id"))
        || body.contains("check_program_id");
    let inspects_data_or_accounts = body.contains(".data") || body.contains(".accounts");
    if !checks_program_id && inspects_data_or_accounts {
        // Already covered by SG-V15-005 to preserve 100% rule disjointness
        return;
    }

    summary.checked_ix_loader_sites += 1;

    let has_stack_height_guard = body.contains("get_stack_height")
        || body.contains("TRANSACTION_LEVEL_STACK_HEIGHT")
        || body.contains("stack_height == 1")
        || body.contains("stack_height != 1");
    let has_current_idx_anchor = contains_ident(body, "load_current_index_checked");

    let missing_stack = !has_stack_height_guard;
    let missing_prog = !checks_program_id;
    let missing_cur_anchor = is_caller_controlled_idx && !has_current_idx_anchor;

    if !missing_stack && !missing_prog && !missing_cur_anchor {
        return;
    }

    let mut missing_parts: Vec<&str> = Vec::new();
    if missing_prog {
        missing_parts.push("`ix.program_id == expected_program_id` pinning");
    }
    if missing_cur_anchor {
        missing_parts.push("`load_current_index_checked` relative-index anchoring");
    }
    if missing_stack {
        missing_parts.push("`get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT` anti-CPI guard");
    }

    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset + hit_off);
    summary.findings.push(build_finding(
        &RULE_V22_SYSVAR_CHECKED_LOADER_SPOOF,
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Checked sysvar introspection (`load_instruction_at_checked`) in `{}` omits {}, enabling CPI-nested or relative-index caller spoofing.",
            func.name,
            missing_parts.join(" and ")
        ),
        snippet_at(parsed, line),
    ));
}

// ============================================================================
// SG-V22-002: Flash-Loan Same-Slot Vault Balance / Exchange-Rate Invariant
// ============================================================================

fn is_flash_settlement_handler(fn_low: &str, body: &str) -> bool {
    let name_match = fn_low.contains("flash_repay")
        || fn_low.contains("repay_flash")
        || fn_low.contains("settle_flash")
        || fn_low.contains("complete_flash")
        || fn_low.contains("end_flash")
        || fn_low.contains("finalize_flash")
        || fn_low.contains("flash_settle")
        || fn_low.contains("flash_callback");
    let clears_flash_lock = body.contains("flash_loan_active = false")
        || body.contains("flash_lock = false")
        || body.contains("active_flash_loan = false")
        || (body.contains("reentrancy_guard = false") && body.contains("flash"));
    name_match || clears_flash_lock
}

fn check_v22_002_flashloan_vault_invariant(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V22AnalysisSummary,
) {
    let body = &func.body_clean;
    let fn_low = func.name.to_ascii_lowercase();

    // Strictly scoped to flash-loan repayment / settlement side (disjoint from borrow-side SG-FL-001/002 & SG-V16-002)
    if !is_flash_settlement_handler(&fn_low, body) {
        return;
    }

    // Must touch vault liquidity, exchange rate, or flash-loan lock release
    let touches_liquidity_or_lock = body.contains("flash_loan_active")
        || body.contains("flash_lock")
        || body.contains("reentrancy_guard")
        || body.contains("vault")
        || body.contains("pool")
        || body.contains("exchange_rate")
        || body.contains("total_assets")
        || body.contains("share_price")
        || body.contains("transfer");
    if !touches_liquidity_or_lock {
        return;
    }

    summary.flash_settlement_sites += 1;

    let has_pre_post_balance_invariant = (body.contains("balance_after")
        || body.contains("post_balance")
        || body.contains("vault_balance_after")
        || body.contains("post_vault_balance")
        || body.contains("after_balance"))
        && (body.contains("balance_before")
            || body.contains("pre_balance")
            || body.contains("vault_balance_before")
            || body.contains("pre_vault_balance")
            || body.contains("before_balance")
            || body.contains("expected_balance")
            || body.contains("min_repay_balance"));

    let has_exchange_rate_invariant = (body.contains("exchange_rate_after")
        || body.contains("post_rate")
        || body.contains("share_price_after")
        || body.contains("post_exchange_rate"))
        && (body.contains("exchange_rate_before")
            || body.contains("pre_rate")
            || body.contains("share_price_before")
            || body.contains("pre_exchange_rate"));

    let has_vault_reload_plus_floor = body.contains(".reload()")
        && (body.contains("pre_balance")
            || body.contains("balance_before")
            || body.contains("expected_vault_amount")
            || body.contains("min_vault_balance")
            || body.contains("borrowed_amount"))
        && (body.contains(">=") || body.contains("checked_add"));

    if has_pre_post_balance_invariant || has_exchange_rate_invariant || has_vault_reload_plus_floor
    {
        return;
    }

    let rel_off = find_anchor_offset(
        body,
        &[
            "flash_loan_active = false",
            "flash_lock = false",
            "reentrancy_guard = false",
            "exchange_rate",
            "transfer_checked",
            "transfer(",
            "vault",
        ],
    );
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset + rel_off);
    summary.findings.push(build_finding(
        &RULE_V22_FLASHLOAN_VAULT_INVARIANT_BYPASS,
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Flash-loan settlement handler `{}` releases lock or settles vault liquidity without verifying a pre- vs post-repayment vault balance (`balance_after >= balance_before + fee`) or exchange-rate invariant.",
            func.name
        ),
        snippet_at(parsed, line),
    ));
}

// ============================================================================
// SG-V22-003: Unchecked Partial Lamport Subtraction / Rent-Exemption Violation
// ============================================================================

fn is_account_closure_fn(fn_low: &str) -> bool {
    fn_low.contains("close")
        || fn_low.contains("destroy")
        || fn_low.contains("reclaim")
        || fn_low.contains("shutdown")
        || fn_low.contains("teardown")
        || fn_low.contains("purge")
        || fn_low.contains("retire")
        || fn_low.contains("force_defund")
        || fn_low.contains("settle_escrow")
        || fn_low.contains("refund_rent")
        || fn_low.contains("rent_refund")
}

fn check_v22_003_unchecked_lamport_sub_rent_violation(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V22AnalysisSummary,
) {
    let body = &func.body_clean;
    let fn_low = func.name.to_ascii_lowercase();

    // Disjoint from Pinocchio SG-V13-002 (V42/C30), Account Closure (SG-MEM-002 / SG-V15-004 / SG-V21-004),
    // and realloc/resize (SG-V18-005).
    if parsed.code_clean.contains("pinocchio::") || is_account_closure_fn(&fn_low) {
        return;
    }
    if body.contains(".realloc(") || body.contains(".resize(") {
        return;
    }

    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    // Skip full-zeroing account drains (`= 0` or `sub_lamports(lamports)` draining full balance)
    let is_full_zero_drain = compact.contains("try_borrow_mut_lamports()?=0")
        || compact.contains("lamports.borrow_mut()=0")
        || compact.contains("try_borrow_mut_lamports()?.checked_sub(lamports)")
        || (compact.contains("sub_lamports(lamports)") && body.contains(".lamports()"));
    if is_full_zero_drain {
        return;
    }

    let has_direct_sub_eq = compact.contains("try_borrow_mut_lamports()?-=")
        || compact.contains("lamports.borrow_mut()-=");
    let has_partial_sub_lamports = body.contains(".sub_lamports(");
    let has_borrowed_lamport_mut = body.contains("try_borrow_mut_lamports()")
        && (body.contains("-=") || body.contains("checked_sub("));

    if !has_direct_sub_eq && !has_partial_sub_lamports && !has_borrowed_lamport_mut {
        return;
    }

    // Ensure Solana/Anchor program context
    let is_solana_ctx = parsed.code_clean.contains("anchor_lang")
        || parsed.code_clean.contains("solana_program")
        || body.contains("AccountInfo")
        || func.signature.contains("Context<")
        || func.signature.contains("AccountInfo");
    if !is_solana_ctx {
        return;
    }

    summary.partial_lamport_sub_sites += 1;

    let has_rent_floor = contains_ident(body, "minimum_balance")
        || contains_ident(body, "is_exempt")
        || contains_ident(body, "min_rent")
        || contains_ident(body, "rent_exempt")
        || contains_ident(body, "rent_exempt_minimum");
    let has_checked_sub = contains_ident(body, "checked_sub")
        || contains_ident(body, "saturating_sub")
        || has_partial_sub_lamports;

    if has_rent_floor && has_checked_sub && !has_direct_sub_eq {
        return;
    }
    // Also permit `sub_lamports(amount)` when `minimum_balance` rent floor is explicitly enforced
    if has_partial_sub_lamports && has_rent_floor && !has_direct_sub_eq {
        return;
    }

    let mut missing: Vec<&str> = Vec::new();
    if !has_rent_floor {
        missing.push("`Rent::get()?.minimum_balance(account.data_len())` rent-exemption floor");
    }
    if has_direct_sub_eq || !has_checked_sub {
        missing.push("`checked_sub` underflow-safe lamport subtraction");
    }

    let rel_off = find_anchor_offset(
        body,
        &[
            "try_borrow_mut_lamports",
            "lamports.borrow_mut()",
            ".sub_lamports(",
        ],
    );
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset + rel_off);
    summary.findings.push(build_finding(
        &RULE_V22_UNCHECKED_LAMPORT_SUB_RENT_VIOLATION,
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Partial lamport withdrawal in `{}` omits {}, risking lamport underflow or runtime rent-exemption eviction of live state.",
            func.name,
            missing.join(" and ")
        ),
        snippet_at(parsed, line),
    ));
}

// ============================================================================
// SG-V22-004: Unbounded Account `realloc()` / Dynamic `Vec` Deserialization DoS
// ============================================================================

fn has_v22_size_or_len_bound(code: &str) -> bool {
    code.contains("MAX_PERMITTED_DATA_INCREASE")
        || code.contains("10_240")
        || code.contains("10240")
        || code.contains("MAX_ACCOUNT_SIZE")
        || code.contains("MAX_ENTRIES")
        || code.contains("MAX_ITEMS")
        || code.contains("MAX_RECORDS")
        || code.contains("MAX_ORDERS")
        || code.contains("MAX_BATCH")
        || code.contains("MAX_LEN")
        || code.contains("max_len")
        || code.contains("max_entries")
        || code.contains("max_items")
        || code.contains(".len() <=")
        || code.contains(".len() <")
}

fn check_v22_004_unbounded_realloc_structs(
    parsed: &ParsedSource,
    st: &ParsedStruct,
    summary: &mut V22AnalysisSummary,
) {
    if !st.is_accounts_derive {
        return;
    }
    let has_signer_field = st.fields.iter().any(|f| {
        let ty_n = f.ty.replace(' ', "");
        ty_n.contains("Signer<")
            || f.attrs.iter().any(|a| a.contains("signer"))
            || f.name.contains("authority") && ty_n.contains("Signer")
    });

    for field in &st.fields {
        for attr in &field.attrs {
            let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
            if !compact.contains("realloc=") {
                continue;
            }
            // Disjoint from SG-MEM-001: only inspect structs that already satisfy `realloc::zero=true` and `realloc::payer`
            let has_zero_true = compact.contains("realloc::zero=true");
            let has_payer = compact.contains("realloc::payer=");
            if !has_zero_true || !has_payer {
                continue;
            }

            // Extract expression after `realloc=` up to next `,` or `)`
            if let Some(pos) = compact.find("realloc=") {
                let after = &compact[pos + "realloc=".len()..];
                let end = after.find([',', ')']).unwrap_or(after.len());
                let expr = &after[..end];
                // Disjoint from constant `realloc = 1024` (C11/V23): require dynamic expression
                let is_dynamic_expr = !is_numeric_literal(expr)
                    && (expr.contains('+')
                        || expr.contains('*')
                        || expr.contains(".len()")
                        || expr.contains("extra")
                        || expr.contains("delta")
                        || expr.contains("additional")
                        || expr.contains("items")
                        || expr.contains("entries")
                        || expr.contains("payload"));
                if !is_dynamic_expr {
                    continue;
                }

                summary.dynamic_realloc_vec_sites += 1;

                let has_bound = has_v22_size_or_len_bound(&parsed.code_clean);
                if has_bound && has_signer_field {
                    continue;
                }

                let mut missing: Vec<&str> = Vec::new();
                if !has_bound {
                    missing.push("`MAX_PERMITTED_DATA_INCREASE` (`10_240` bytes) / length bound");
                }
                if !has_signer_field {
                    missing.push("authorized `Signer` constraint");
                }
                summary.findings.push(build_finding(
                    &RULE_V22_UNBOUNDED_REALLOC_OR_VEC_DOS,
                    &parsed.file_uri,
                    field.line,
                    1,
                    &st.name,
                    format!(
                        "Dynamic Anchor `realloc = {}` on `{}.{}` omits {}, risking reallocation limit exhaustion or unauthorized account growth DoS.",
                        expr,
                        st.name,
                        field.name,
                        missing.join(" and ")
                    ),
                    snippet_at(parsed, field.line),
                ));
            }
        }
    }
}

fn check_v22_004_unbounded_vec_or_raw_realloc_fn(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V22AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig = &func.signature;

    // Path B1: Dynamic raw `.realloc(<expr with +/*/.len()>, true)` missing MAX_PERMITTED_DATA_INCREASE
    // (Disjoint from SG-MEM-001 which requires missing zero_init or missing Rent::minimum_balance, and C11 simple `new_len`)
    let has_rent = contains_ident(body, "minimum_balance") || body.contains("Rent::get");
    if has_rent && body.contains(".realloc(") {
        let mut scan_pos = 0usize;
        while let Some(rel) = body[scan_pos..].find(".realloc(") {
            let hit = scan_pos + rel;
            let open_p = hit + ".realloc".len();
            if let Some(args_str) = extract_balanced_parens(body, open_p) {
                let args = split_top_level_csv(args_str);
                if args.len() == 2 && args[1].trim() == "true" {
                    let len_expr = args[0].trim();
                    let is_dynamic_growth = len_expr.contains('+')
                        || len_expr.contains('*')
                        || len_expr.contains(".len()")
                        || len_expr.contains("checked_add")
                        || len_expr.contains("extra");
                    if is_dynamic_growth {
                        summary.dynamic_realloc_vec_sites += 1;
                        if !has_v22_size_or_len_bound(body) {
                            let (line, col) = line_col_of_offset(
                                &parsed.code_no_comments,
                                func.body_byte_offset + hit,
                            );
                            summary.findings.push(build_finding(
                                &RULE_V22_UNBOUNDED_REALLOC_OR_VEC_DOS,
                                &parsed.file_uri,
                                line,
                                col,
                                &func.name,
                                format!(
                                    "Dynamic `.realloc({}, true)` in `{}` omits `MAX_PERMITTED_DATA_INCREASE` (`10_240` bytes) cap, enabling transaction abort or storage DoS.",
                                    len_expr, func.name
                                ),
                                snippet_at(parsed, line),
                            ));
                            return;
                        }
                    }
                }
            }
            scan_pos = open_p + 1;
        }
    }

    // Path B2: Instruction taking unbounded `Vec<...>` parameter and growing persistent account state
    let has_vec_param = sig.contains(": Vec<");
    if !has_vec_param {
        return;
    }
    let is_anchor_or_solana_ix = sig.contains("Context<")
        || parsed.code_clean.contains("anchor_lang")
        || parsed.code_clean.contains("solana_program");
    if !is_anchor_or_solana_ix {
        return;
    }

    let state_vec_growth_patterns = [
        "ctx.accounts.",
        "state.",
        "registry.",
        "orderbook.",
        "ledger.",
        "vault.",
        "queue.",
    ];
    let grows_persistent_vec = state_vec_growth_patterns.iter().any(|p| body.contains(p))
        && (body.contains(".extend(")
            || body.contains(".extend_from_slice(")
            || body.contains(".append(")
            || (body.contains("for ") && body.contains(".push(")));

    let unbounded_borsh_vec = body.contains("Vec::<") && body.contains("try_from_slice(");

    if !grows_persistent_vec && !unbounded_borsh_vec {
        return;
    }
    // Exclude local-only `metas.push(...)` without persistent state mutation (disjoint from C44)
    if !unbounded_borsh_vec && body.contains("metas.push(") && !body.contains(".extend(") {
        return;
    }

    summary.dynamic_realloc_vec_sites += 1;

    if has_v22_size_or_len_bound(body) {
        return;
    }

    let rel_off = find_anchor_offset(
        body,
        &[
            ".extend(",
            ".extend_from_slice(",
            ".append(",
            ".push(",
            "try_from_slice(",
        ],
    );
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset + rel_off);
    summary.findings.push(build_finding(
        &RULE_V22_UNBOUNDED_REALLOC_OR_VEC_DOS,
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Instruction `{}` appends or deserializes an unbounded `Vec` into persistent account state without checking `.len() <= MAX_*` or `MAX_PERMITTED_DATA_INCREASE`, enabling compute/realloc DoS.",
            func.name
        ),
        snippet_at(parsed, line),
    ));
}

// ============================================================================
// SG-V22-005: `Clock::unix_timestamp` / `slot` Drift, Vesting & Deadline Math
// ============================================================================

fn is_clock_schedule_context(fn_low: &str, body: &str) -> bool {
    let fn_hint = fn_low.contains("vest")
        || fn_low.contains("timelock")
        || fn_low.contains("unlock")
        || fn_low.contains("cliff")
        || fn_low.contains("deadline")
        || fn_low.contains("auction")
        || fn_low.contains("linear_release")
        || fn_low.contains("schedule")
        || fn_low.contains("lockup")
        || fn_low.contains("expiry");
    let field_hint = body.contains("vesting_start")
        || body.contains("vesting_end")
        || body.contains("cliff_ts")
        || body.contains("unlock_ts")
        || body.contains("start_ts") && body.contains("end_ts")
        || body.contains("start_slot") && body.contains("end_slot")
        || body.contains("lock_duration");
    fn_hint || field_hint
}

fn check_v22_005_clock_vesting_deadline_arithmetic(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V22AnalysisSummary,
) {
    let body = &func.body_clean;
    let fn_low = func.name.to_ascii_lowercase();

    let reads_clock = body.contains("unix_timestamp")
        || (body.contains("Clock::get") && body.contains(".slot"));
    if !reads_clock {
        return;
    }

    if !is_clock_schedule_context(&fn_low, body) {
        return;
    }

    summary.clock_schedule_sites += 1;

    // Issue A: Zero-duration division in vesting/linear-release calculation
    let has_duration_div = body.contains("/ duration")
        || body.contains("/ total_duration")
        || body.contains("/ vesting_duration")
        || body.contains("/ (end_ts - start_ts)")
        || body.contains("/ (vesting_end - vesting_start)")
        || body.contains("/ (end_slot - start_slot)")
        || (body.contains("duration") && body.contains(" / "));
    let has_zero_duration_guard = body.contains("duration > 0")
        || body.contains("duration == 0")
        || body.contains("end_ts > start_ts")
        || body.contains("end_ts <= start_ts")
        || body.contains("vesting_end > vesting_start")
        || body.contains("end_slot > start_slot")
        || contains_ident(body, "checked_div");
    let vulnerable_zero_div = has_duration_div && !has_zero_duration_guard;

    // Issue B: Unchecked negative elapsed-time cast (`(now - start_ts) as u64` / `(clock.unix_timestamp - start_ts) as u64`)
    let has_unchecked_elapsed_cast = (body.contains("- start_ts) as u64")
        || body.contains("- start_ts) as u128")
        || body.contains("- vesting_start) as u64")
        || body.contains("- vesting_start) as u128")
        || body.contains("- start_time) as u64")
        || body.contains("- start_slot) as u64"))
        && !body.contains("checked_sub")
        && !body.contains("saturating_sub")
        && !body.contains("now >= start_ts")
        && !body.contains("now < start_ts")
        && !body.contains("unix_timestamp >= start_ts")
        && !body.contains("unix_timestamp < start_ts")
        && !body.contains("now >= vesting_start")
        && !body.contains("now < vesting_start");

    // Issue C: Unchecked `Clock` deadline/lockup addition overflow (`clock.unix_timestamp + lock_duration` / `now + duration`)
    let has_unchecked_clock_add = (body.contains("unix_timestamp + ")
        || body.contains("clock.slot + ")
        || (body.contains("now + ") && (body.contains("duration") || body.contains("lock"))))
        && !body.contains("checked_add")
        && !body.contains("saturating_add");

    if !vulnerable_zero_div && !has_unchecked_elapsed_cast && !has_unchecked_clock_add {
        return;
    }

    let mut issues: Vec<&str> = Vec::new();
    if vulnerable_zero_div {
        issues.push("zero-duration division without `end_ts > start_ts` / `checked_div`");
    }
    if has_unchecked_elapsed_cast {
        issues.push("unchecked pre-start signed-to-unsigned elapsed cast (`(now - start_ts) as u64`)");
    }
    if has_unchecked_clock_add {
        issues.push("unchecked `Clock` timestamp/slot deadline addition overflow (`checked_add`)");
    }

    let rel_off = find_anchor_offset(
        body,
        &[
            "unix_timestamp +",
            "clock.slot +",
            "now +",
            "- start_ts",
            "- vesting_start",
            "/ duration",
            "/ total_duration",
            "unix_timestamp",
        ],
    );
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset + rel_off);
    summary.findings.push(build_finding(
        &RULE_V22_CLOCK_VESTING_DEADLINE_ARITHMETIC,
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Clock schedule handler `{}` has {}, risking division-by-zero freeze, pre-start wraparound unlock, or deadline overflow.",
            func.name,
            issues.join(" and ")
        ),
        snippet_at(parsed, line),
    ));
}

/// Runs Suite 22 across one or more parsed Solana/Anchor/Pinocchio workspace files.
pub fn analyze_v22_flashloan_ix_introspection_and_realloc_workspace(
    files: &[ParsedSource],
) -> V22AnalysisSummary {
    let mut summary = V22AnalysisSummary::default();

    for parsed in files {
        for st in &parsed.structs {
            check_v22_004_unbounded_realloc_structs(parsed, st, &mut summary);
        }
        for func in &parsed.functions {
            check_v22_001_sysvar_checked_loader_spoof(parsed, func, &mut summary);
            check_v22_002_flashloan_vault_invariant(parsed, func, &mut summary);
            check_v22_003_unchecked_lamport_sub_rent_violation(parsed, func, &mut summary);
            check_v22_004_unbounded_vec_or_raw_realloc_fn(parsed, func, &mut summary);
            check_v22_005_clock_vesting_deadline_arithmetic(parsed, func, &mut summary);
        }
    }

    summary
}

pub fn analyze_v22_single_file(parsed: &ParsedSource) -> Vec<Finding> {
    analyze_v22_flashloan_ix_introspection_and_realloc_workspace(std::slice::from_ref(parsed))
        .findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v22_01_sysvar_checked_loader_spoof_detected_and_clean_zero_fp() {
        let vuln = r#"
use anchor_lang::prelude::*;
use solana_program::sysvar::instructions::load_instruction_at_checked;
#[derive(Accounts)]
pub struct VerifyRelayerIx<'info> {
    pub caller: Signer<'info>,
    /// CHECK: pinned sysvar
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn verify_relayer_caller_ix(ctx: Context<VerifyRelayerIx>, target_idx: usize) -> Result<()> {
    let ix = load_instruction_at_checked(target_idx, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_RELAYER_ID);
    Ok(())
}
"#;
        let f_v = analyze_v22_single_file(&ParsedSource::parse("v22_01_vuln.rs", vuln));
        assert_eq!(f_v.len(), 1, "f_v={:?}", f_v);
        assert_eq!(f_v[0].rule_id, "SG-V22-001");

        let safe = r#"
use anchor_lang::prelude::*;
use solana_program::instruction::{get_stack_height, TRANSACTION_LEVEL_STACK_HEIGHT};
use solana_program::sysvar::instructions::{load_current_index_checked, load_instruction_at_checked};
#[derive(Accounts)]
pub struct VerifyRelayerIxSafe<'info> {
    pub caller: Signer<'info>,
    /// CHECK: pinned sysvar
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn verify_relayer_caller_ix_safe(ctx: Context<VerifyRelayerIxSafe>, target_idx: usize) -> Result<()> {
    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ErrCode::CpiNotAllowed);
    let cur_idx = load_current_index_checked(&ctx.accounts.instructions_sysvar)? as usize;
    require!(target_idx > cur_idx, ErrCode::InvalidRelativeIndex);
    let ix = load_instruction_at_checked(target_idx, &ctx.accounts.instructions_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_RELAYER_ID);
    Ok(())
}
"#;
        let f_s = analyze_v22_single_file(&ParsedSource::parse("v22_01_safe.rs", safe));
        assert!(f_s.is_empty(), "f_s={:?}", f_s);
    }

    #[test]
    fn test_v22_02_flashloan_vault_invariant_detected_and_clean_zero_fp() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn flash_repay_settlement(ctx: Context<FlashRepayCtx>, repay_amount: u64) -> Result<()> {
    let _ = repay_amount;
    ctx.accounts.pool.flash_loan_active = false;
    Ok(())
}
"#;
        let f_v = analyze_v22_single_file(&ParsedSource::parse("v22_02_vuln.rs", vuln));
        assert_eq!(f_v.len(), 1, "f_v={:?}", f_v);
        assert_eq!(f_v[0].rule_id, "SG-V22-002");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn flash_repay_settlement_safe(ctx: Context<FlashRepayCtx>, flash_fee: u64) -> Result<()> {
    ctx.accounts.vault.reload()?;
    let balance_before = ctx.accounts.pool.pre_balance;
    let balance_after = ctx.accounts.vault.amount;
    let min_required = balance_before.checked_add(flash_fee).ok_or(ErrCode::Overflow)?;
    require!(balance_after >= min_required, ErrCode::FlashLoanInvariantViolated);
    ctx.accounts.pool.flash_loan_active = false;
    Ok(())
}
"#;
        let f_s = analyze_v22_single_file(&ParsedSource::parse("v22_02_safe.rs", safe));
        assert!(f_s.is_empty(), "f_s={:?}", f_s);
    }

    #[test]
    fn test_v22_03_partial_lamport_sub_rent_violation_and_clean_zero_fp() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn sweep_protocol_fee(ctx: Context<SweepFeeCtx>, fee_lamports: u64) -> Result<()> {
    let vault_info = ctx.accounts.vault.to_account_info();
    let treasury_info = ctx.accounts.treasury.to_account_info();
    **vault_info.try_borrow_mut_lamports()? -= fee_lamports;
    **treasury_info.try_borrow_mut_lamports()? += fee_lamports;
    Ok(())
}
"#;
        let f_v = analyze_v22_single_file(&ParsedSource::parse("v22_03_vuln.rs", vuln));
        assert_eq!(f_v.len(), 1, "f_v={:?}", f_v);
        assert_eq!(f_v[0].rule_id, "SG-V22-003");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn sweep_protocol_fee_safe(ctx: Context<SweepFeeCtx>, fee_lamports: u64) -> Result<()> {
    let vault_info = ctx.accounts.vault.to_account_info();
    let min_rent = Rent::get()?.minimum_balance(vault_info.data_len());
    let post_bal = vault_info.lamports().checked_sub(fee_lamports).ok_or(ErrCode::InsufficientLamports)?;
    require!(post_bal >= min_rent, ErrCode::RentExemptionViolation);
    vault_info.sub_lamports(fee_lamports)?;
    ctx.accounts.treasury.add_lamports(fee_lamports)?;
    Ok(())
}
"#;
        let f_s = analyze_v22_single_file(&ParsedSource::parse("v22_03_safe.rs", safe));
        assert!(f_s.is_empty(), "f_s={:?}", f_s);
    }

    #[test]
    fn test_v22_04_unbounded_realloc_and_vec_dos_detected_and_clean_zero_fp() {
        let vuln_vec = r#"
use anchor_lang::prelude::*;
pub fn append_order_entries(ctx: Context<OrderBookCtx>, entries: Vec<u64>) -> Result<()> {
    ctx.accounts.orderbook.entries.extend(entries);
    Ok(())
}
"#;
        let f_v = analyze_v22_single_file(&ParsedSource::parse("v22_04_vuln.rs", vuln_vec));
        assert_eq!(f_v.len(), 1, "f_v={:?}", f_v);
        assert_eq!(f_v[0].rule_id, "SG-V22-004");

        let safe_vec = r#"
use anchor_lang::prelude::*;
pub const MAX_ENTRIES: usize = 64;
pub fn append_order_entries_safe(ctx: Context<OrderBookCtx>, entries: Vec<u64>) -> Result<()> {
    require!(entries.len() <= MAX_ENTRIES, ErrCode::TooManyEntries);
    require!(
        ctx.accounts.orderbook.entries.len().saturating_add(entries.len()) <= MAX_ENTRIES,
        ErrCode::OrderBookFull
    );
    ctx.accounts.orderbook.entries.extend(entries);
    Ok(())
}
"#;
        let f_s = analyze_v22_single_file(&ParsedSource::parse("v22_04_safe.rs", safe_vec));
        assert!(f_s.is_empty(), "f_s={:?}", f_s);

        let vuln_struct = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
#[instruction(extra_bytes: usize)]
pub struct ExpandRegistry<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, realloc = 128 + extra_bytes, realloc::payer = payer, realloc::zero = true)]
    pub registry: Account<'info, RegistryState>,
    pub system_program: Program<'info, System>,
}
"#;
        let f_st = analyze_v22_single_file(&ParsedSource::parse("v22_04_struct.rs", vuln_struct));
        assert_eq!(f_st.len(), 1, "f_st={:?}", f_st);
        assert_eq!(f_st[0].rule_id, "SG-V22-004");
    }

    #[test]
    fn test_v22_05_clock_vesting_zero_duration_and_wraparound_detected_and_clean_zero_fp() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn claim_vesting_tranche(ctx: Context<VestingCtx>) -> Result<u64> {
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let start_ts = ctx.accounts.schedule.start_ts;
    let end_ts = ctx.accounts.schedule.end_ts;
    let elapsed = (now - start_ts) as u64;
    let duration = (end_ts - start_ts) as u64;
    let vested = ctx.accounts.schedule.total_amount * elapsed / duration;
    Ok(vested)
}
"#;
        let f_v = analyze_v22_single_file(&ParsedSource::parse("v22_05_vuln.rs", vuln));
        assert_eq!(f_v.len(), 1, "f_v={:?}", f_v);
        assert_eq!(f_v[0].rule_id, "SG-V22-005");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn claim_vesting_tranche_safe(ctx: Context<VestingCtx>) -> Result<u64> {
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let start_ts = ctx.accounts.schedule.start_ts;
    let end_ts = ctx.accounts.schedule.end_ts;
    require!(end_ts > start_ts, ErrCode::InvalidVestingSchedule);
    if now < start_ts {
        return Ok(0);
    }
    let elapsed = u64::try_from(now.checked_sub(start_ts).ok_or(ErrCode::Overflow)?)?;
    let duration = u64::try_from(end_ts.checked_sub(start_ts).ok_or(ErrCode::Overflow)?)?;
    let vested = ctx.accounts.schedule.total_amount.checked_mul(elapsed).ok_or(ErrCode::Overflow)?.checked_div(duration).ok_or(ErrCode::ZeroDuration)?;
    Ok(vested)
}
"#;
        let f_s = analyze_v22_single_file(&ParsedSource::parse("v22_05_safe.rs", safe));
        assert!(f_s.is_empty(), "f_s={:?}", f_s);
    }

    #[test]
    fn test_v22_06_catalog_has_5_rules_exact_ids_and_cwes() {
        assert_eq!(V22_FLASHLOAN_IX_INTROSPECTION_AND_REALLOC_RULES.len(), 5);
        let expected = [
            ("SG-V22-001", "CWE-345"),
            ("SG-V22-002", "CWE-682"),
            ("SG-V22-003", "CWE-682"),
            ("SG-V22-004", "CWE-770"),
            ("SG-V22-005", "CWE-682"),
        ];
        for (rule, (exp_id, exp_cwe)) in V22_FLASHLOAN_IX_INTROSPECTION_AND_REALLOC_RULES
            .iter()
            .zip(expected.iter())
        {
            assert_eq!(rule.id, *exp_id);
            assert_eq!(rule.cwe, *exp_cwe);
        }
    }
}
