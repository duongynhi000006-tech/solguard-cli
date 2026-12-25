// SPDX-License-Identifier: Apache-2.0
//! Analyzer 8: Anchor `init_if_needed`/Zero-Copy Layout, Writable Account Aliasing (ALT),
//! Unverified `sysvar::instructions` Spoofing, and Token-2022 Transfer-Hook Reentrancy
//! (`SG-T22-005`, `SG-CPI-006`, `SG-ALT-001`, `SG-ANC-001`).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, contains_ident, line_col_of_offset, AnalyzerCategory, Finding, ParsedField,
    ParsedFunction, ParsedSource, ParsedStruct, RuleDescriptor, Severity,
};

pub const RULE_T22_HOOK_REENTRANCY: RuleDescriptor = RuleDescriptor {
    id: "SG-T22-005",
    name: "Token2022TransferHookReentrancy",
    category: AnalyzerCategory::AnchorAltAndInit,
    default_severity: Severity::Critical,
    cwe: "CWE-841",
    short_description: "Token-2022 transfer-hook CPI (`invoke_transfer_checked` / `invoke_execute`) mutates vault/user accounting state after CPI without a reentrancy lock (CEI violation).",
    remediation: "Apply Checks-Effects-Interactions (update accounting before transfer-hook CPI) and enforce an explicit reentrancy guard (`reentrancy_locked`) across hook execution.",
};

pub const RULE_CPI_SYSVAR_INSTRUCTIONS_SPOOF: RuleDescriptor = RuleDescriptor {
    id: "SG-CPI-006",
    name: "UnverifiedSysvarInstructionsSpoofing",
    category: AnalyzerCategory::AnchorAltAndInit,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Instruction introspection (`load_instruction_at_checked` / `load_current_index_checked`) reads from an `AccountInfo`/`UncheckedAccount` without verifying `sysvar::instructions::ID`.",
    remediation: "Bind the instructions account with `#[account(address = sysvar::instructions::ID)]` or `Sysvar<'info, Instructions>`, or assert `sysvar::instructions::check_id(acc.key())` before loading instructions.",
};

pub const RULE_ALT_DUPLICATE_WRITABLE_ALIASING: RuleDescriptor = RuleDescriptor {
    id: "SG-ALT-001",
    name: "DuplicateWritableAccountAliasing",
    category: AnalyzerCategory::AnchorAltAndInit,
    default_severity: Severity::High,
    cwe: "CWE-362",
    short_description: "Multiple mutable accounts of the same role/type (or ALT-resolved writable pairs) are mutated without a key-inequality check (`src.key() != dst.key()`), enabling self-transfer/aliasing corruption.",
    remediation: "Enforce `constraint = src.key() != dst.key() @ ErrCode::DuplicateAccountAliasing` or `require_keys_neq!(src.key(), dst.key())` before mutating paired writable accounts.",
};

pub const RULE_ANC_INIT_IF_NEEDED_OR_ZEROCOPY_PAD: RuleDescriptor = RuleDescriptor {
    id: "SG-ANC-001",
    name: "UnsafeInitIfNeededOrZeroCopyPadding",
    category: AnalyzerCategory::AnchorAltAndInit,
    default_severity: Severity::High,
    cwe: "CWE-665",
    short_description: "Anchor `init_if_needed` lacks an explicit re-initialization guard (`is_initialized`), or `#[account(zero_copy)]` struct lacks `#[repr(C)]`/explicit alignment padding.",
    remediation: "Guard `init_if_needed` accounts with an explicit `is_initialized` check before overwriting authority/state, and annotate zero-copy structs with `#[repr(C)]` plus explicit `_padding` fields.",
};

pub const ANCHOR_ALT_RULES: &[RuleDescriptor] = &[
    RULE_T22_HOOK_REENTRANCY,
    RULE_CPI_SYSVAR_INSTRUCTIONS_SPOOF,
    RULE_ALT_DUPLICATE_WRITABLE_ALIASING,
    RULE_ANC_INIT_IF_NEEDED_OR_ZEROCOPY_PAD,
];

fn has_reentrancy_guard(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("reentrancy")
        || lower.contains("is_locked")
        || lower.contains("in_flight")
        || contains_ident(body, "locked")
        || body.contains("ReentrancyGuardLocked")
        || body.contains("enter_guard")
}

fn find_transfer_hook_cpi_offset(body: &str) -> Option<usize> {
    if let Some(off) = body.find("invoke_transfer_checked") {
        return Some(off);
    }
    if let Some(off) = body.find("spl_transfer_hook_interface") {
        return Some(off);
    }
    if let Some(off) = body.find("invoke_execute") {
        return Some(off);
    }
    if let Some(off) = body.find("execute_transfer_hook") {
        return Some(off);
    }
    if let Some(off) = body.find("transfer_checked_with_hook") {
        return Some(off);
    }
    if let Some(off) = body.find("transfer_checked") {
        let has_hook_context = body.contains("extra_account_meta_list")
            || body.contains("hook_program")
            || body.contains("transfer_hook_program");
        if has_hook_context {
            return Some(off);
        }
    }
    None
}

fn has_post_cpi_state_mutation(after_cpi: &str) -> bool {
    let state_tokens = [
        ".total_deposited",
        ".total_withdrawn",
        ".total_shares",
        ".total_assets",
        ".balance",
        ".shares",
        ".deposited",
        ".withdrawn",
        ".debt",
        ".principal",
        ".collateral",
        ".owed",
        ".staked",
        ".rewards",
        ".nonce",
        ".ledger",
        ".vault.",
        ".position.",
    ];
    for line in after_cpi.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("let ") || trimmed.starts_with("Ok(") {
            continue;
        }
        let has_write_op = trimmed.contains("+=")
            || trimmed.contains("-=")
            || trimmed.contains("*=")
            || trimmed.contains("/=")
            || (trimmed.contains(" = ")
                && !trimmed.contains(" == ")
                && !trimmed.contains(" != ")
                && !trimmed.contains(" <= ")
                && !trimmed.contains(" >= "));
        if has_write_op && state_tokens.iter().any(|tok| trimmed.contains(tok)) {
            return true;
        }
    }
    false
}

fn check_t22_hook_reentrancy(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let cpi_off = match find_transfer_hook_cpi_offset(body) {
        Some(o) => o,
        None => return,
    };
    if has_reentrancy_guard(body) {
        return;
    }
    // Slice after the line/statement containing the transfer-hook CPI
    let after_stmt = match body[cpi_off..].find(';') {
        Some(semi) => &body[cpi_off + semi + 1..],
        None => "",
    };
    if has_post_cpi_state_mutation(after_stmt) {
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + cpi_off);
        findings.push(build_finding(
            &RULE_T22_HOOK_REENTRANCY,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Function `{}` mutates accounting state after Token-2022 transfer-hook CPI without a reentrancy lock (CEI violation).",
                func.name
            ),
            parsed.line_snippet(line),
        ));
    }
}

fn field_is_raw_account_info(f: &ParsedField) -> bool {
    let ty_norm = f.ty.replace(' ', "");
    ty_norm.contains("UncheckedAccount<")
        || ty_norm.contains("AccountInfo<")
        || ty_norm == "AccountInfo"
}

fn field_looks_like_instructions_sysvar(f: &ParsedField) -> bool {
    let lname = f.name.to_ascii_lowercase();
    lname.contains("instructions")
        || lname.contains("ix_sysvar")
        || lname.contains("sysvar_ix")
        || lname.contains("sysvar_inst")
}

fn attrs_pin_sysvar_instructions_id(attrs: &[String]) -> bool {
    let joined = attrs.join(" ");
    let compact: String = joined.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact.contains("address=sysvar::instructions::ID")
        || compact.contains("address=sysvar::instructions::id()")
        || compact.contains("address=instructions::ID")
        || compact.contains("address=instructions::id()")
        || compact.contains("address=SYSVAR_INSTRUCTIONS_ID")
        || compact.contains("sysvar::instructions::check_id")
}

fn body_verifies_sysvar_instructions_id(body: &str) -> bool {
    body.contains("sysvar::instructions::ID")
        || body.contains("sysvar::instructions::id()")
        || body.contains("sysvar::instructions::check_id")
        || body.contains("instructions::ID")
        || body.contains("instructions::check_id")
        || body.contains("SYSVAR_INSTRUCTIONS_ID")
}

fn find_ix_introspection_call_offset(body: &str) -> Option<usize> {
    body.find("load_instruction_at_checked")
        .or_else(|| body.find("load_current_index_checked"))
        .or_else(|| body.find("get_instruction_relative"))
        .or_else(|| body.find("load_instruction_at("))
}

fn check_sysvar_instructions_spoofing(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    ctx_struct: Option<&ParsedStruct>,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let call_off = match find_ix_introspection_call_offset(body) {
        Some(o) => o,
        None => return,
    };
    if body_verifies_sysvar_instructions_id(body) {
        return;
    }

    if let Some(st) = ctx_struct {
        // Anchor handler: only flag when the Accounts struct explicitly declares an
        // unverified AccountInfo/UncheckedAccount instructions sysvar field.
        let unverified_sysvar_field = st.fields.iter().find(|f| {
            field_is_raw_account_info(f)
                && field_looks_like_instructions_sysvar(f)
                && !attrs_pin_sysvar_instructions_id(&f.attrs)
        });
        if let Some(bad_field) = unverified_sysvar_field {
            let (line, col) =
                line_col_of_offset(&parsed.code_clean, func.body_byte_offset + call_off);
            findings.push(build_finding(
                &RULE_CPI_SYSVAR_INSTRUCTIONS_SPOOF,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Function `{}` introspects instructions via unverified account `{}.{}` ({}) without pinning `sysvar::instructions::ID`.",
                    func.name, st.name, bad_field.name, bad_field.ty
                ),
                parsed.line_snippet(line),
            ));
        }
        return;
    }

    // Native / Pinocchio handler taking raw AccountInfo without Context<...>
    let sig_has_raw_account = func.signature.contains("AccountInfo");
    let sig_is_typed_sysvar = func.signature.contains("Sysvar<") && func.signature.contains("Instructions");
    if sig_has_raw_account && !sig_is_typed_sysvar {
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + call_off);
        findings.push(build_finding(
            &RULE_CPI_SYSVAR_INSTRUCTIONS_SPOOF,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Native/Pinocchio handler `{}` loads instructions from raw `AccountInfo` without verifying `sysvar::instructions::ID`.",
                func.name
            ),
            parsed.line_snippet(line),
        ));
    }
}

fn extract_typed_account_inner(ty: &str) -> Option<String> {
    let compact: String = ty.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    for prefix in [
        "Account<'info,",
        "InterfaceAccount<'info,",
        "AccountLoader<'info,",
        "Box<Account<'info,",
        "Box<InterfaceAccount<'info,",
    ] {
        if let Some(rest) = compact.strip_prefix(prefix) {
            let inner = rest.trim_end_matches('>').to_string();
            if !inner.is_empty() {
                return Some(inner);
            }
        }
    }
    None
}

fn field_is_anchor_mut(f: &ParsedField) -> bool {
    f.attrs.iter().any(|a| {
        let compact: String = a.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        compact.contains("#[account(")
            && (compact.contains("(mut,")
                || compact.contains("(mut)")
                || compact.contains(",mut,")
                || compact.contains(",mut)"))
    })
}

fn has_key_inequality_guard(text: &str) -> bool {
    text.contains("require_keys_neq!")
        || text.contains("DuplicateAccountAliasing")
        || text.contains("same_account")
        || text.contains("distinct_keys")
        || text.contains("key() !=")
        || text.contains("key()!=")
        || text.contains(".key != ")
        || text.contains(".key!=")
        || text.contains("!= ")
            && (text.contains(".key()") || text.contains("key_a") || text.contains("key_b"))
}

fn check_duplicate_writable_aliasing(parsed: &ParsedSource, findings: &mut Vec<Finding>) {
    // Path A: Anchor `#[derive(Accounts)]` struct with >= 2 mutable accounts of identical inner type
    for st in &parsed.structs {
        if !st.is_accounts_derive {
            continue;
        }
        let mut mut_typed: Vec<(&ParsedField, String)> = Vec::new();
        for field in &st.fields {
            if field_is_anchor_mut(field) {
                if let Some(inner) = extract_typed_account_inner(&field.ty) {
                    mut_typed.push((field, inner));
                }
            }
        }

        // Find first pair sharing identical inner account type
        let mut dup_pair: Option<(&ParsedField, &ParsedField, &str)> = None;
        for i in 0..mut_typed.len() {
            for j in (i + 1)..mut_typed.len() {
                if mut_typed[i].1 == mut_typed[j].1 {
                    dup_pair = Some((mut_typed[i].0, mut_typed[j].0, mut_typed[i].1.as_str()));
                    break;
                }
            }
            if dup_pair.is_some() {
                break;
            }
        }

        if let Some((f1, f2, inner_ty)) = dup_pair {
            let all_struct_attrs = st
                .fields
                .iter()
                .flat_map(|f| f.attrs.iter().cloned())
                .collect::<Vec<_>>()
                .join(" ");
            let guarded_in_struct = has_key_inequality_guard(&all_struct_attrs);
            let guarded_in_fn = parsed.functions.iter().any(|func| {
                parsed
                    .context_struct_for_fn(func)
                    .map(|cs| cs.name == st.name)
                    .unwrap_or(false)
                    && has_key_inequality_guard(&func.body_clean)
            });
            if !guarded_in_struct && !guarded_in_fn {
                findings.push(build_finding(
                    &RULE_ALT_DUPLICATE_WRITABLE_ALIASING,
                    &parsed.file_uri,
                    f2.line,
                    1,
                    &format!("{}::{}|{}", st.name, f1.name, f2.name),
                    format!(
                        "Accounts struct `{}` declares duplicate mutable `{}` accounts `{}` and `{}` without a key-inequality constraint (`{}.key() != {}.key()`).",
                        st.name, inner_ty, f1.name, f2.name, f1.name, f2.name
                    ),
                    parsed.line_snippet(f2.line),
                ));
            }
        }
    }

    // Path B: Native / Pinocchio / ALT paired writable accounts mutated without key-inequality guard
    let paired_names: &[(&str, &str)] = &[
        ("src_account", "dst_account"),
        ("src_vault", "dst_vault"),
        ("from_account", "to_account"),
        ("from_vault", "to_vault"),
        ("source_account", "dest_account"),
        ("source_vault", "dest_vault"),
        ("account_a", "account_b"),
        ("vault_a", "vault_b"),
        ("pool_a", "pool_b"),
        ("user_a", "user_b"),
    ];
    for func in &parsed.functions {
        if parsed.context_struct_for_fn(func).is_some() {
            continue;
        }
        let sig_and_body = format!("{} {}", func.signature, func.body_clean);
        let has_alt_marker = contains_ident(&sig_and_body, "AddressLookupTableAccount")
            || contains_ident(&sig_and_body, "lookup_table")
            || contains_ident(&sig_and_body, "alt_accounts");
        let matched_pair = paired_names
            .iter()
            .find(|(a, b)| contains_ident(&sig_and_body, a) && contains_ident(&sig_and_body, b));

        let mutates_state = func.body_clean.contains("+=")
            || func.body_clean.contains("-=")
            || func.body_clean.contains("borrow_mut");

        if mutates_state && !has_key_inequality_guard(&func.body_clean) {
            if let Some((a, b)) = matched_pair {
                findings.push(build_finding(
                    &RULE_ALT_DUPLICATE_WRITABLE_ALIASING,
                    &parsed.file_uri,
                    func.line,
                    1,
                    &func.name,
                    format!(
                        "Function `{}` mutates paired writable accounts `{}` and `{}` without verifying distinct public keys (`{}.key() != {}.key()`).",
                        func.name, a, b, a, b
                    ),
                    parsed.line_snippet(func.line),
                ));
            } else if has_alt_marker && func.body_clean.contains("remaining_accounts") {
                findings.push(build_finding(
                    &RULE_ALT_DUPLICATE_WRITABLE_ALIASING,
                    &parsed.file_uri,
                    func.line,
                    1,
                    &func.name,
                    format!(
                        "Function `{}` mutates Address Lookup Table (`ALT`) accounts without enforcing duplicate writable key deduplication.",
                        func.name
                    ),
                    parsed.line_snippet(func.line),
                ));
            }
        }
    }
}

fn has_init_if_needed_guard(text: &str) -> bool {
    contains_ident(text, "is_initialized")
        || contains_ident(text, "initialized")
        || contains_ident(text, "already_initialized")
        || text.contains("AlreadyInitialized")
        || text.contains("== Pubkey::default()")
        || text.contains("!= Pubkey::default()")
}

fn field_type_alignment_bytes(ty: &str) -> Option<usize> {
    let t = ty.trim();
    match t {
        "u8" | "i8" | "bool" => Some(1),
        "u16" | "i16" => Some(2),
        "u32" | "i32" => Some(4),
        "u64" | "i64" => Some(8),
        "u128" | "i128" => Some(16),
        "Pubkey" => Some(1),
        _ => {
            if t.starts_with("[u8;") || t.starts_with("[i8;") {
                Some(1)
            } else if t.starts_with("[u16;") {
                Some(2)
            } else if t.starts_with("[u32;") {
                Some(4)
            } else if t.starts_with("[u64;") || t.starts_with("[i64;") {
                Some(8)
            } else if t.starts_with("[u128;") {
                Some(16)
            } else {
                None
            }
        }
    }
}

fn check_anchor_init_and_zero_copy(parsed: &ParsedSource, findings: &mut Vec<Finding>) {
    for st in &parsed.structs {
        // Case A: Anchor `#[account(init_if_needed, ...)]` without initialization guard
        if st.is_accounts_derive {
            for field in &st.fields {
                let joined = field.attrs.join(" ");
                if !contains_ident(&joined, "init_if_needed") {
                    continue;
                }
                let guarded_in_attr = has_init_if_needed_guard(&joined);
                let guarded_in_fn = parsed.functions.iter().any(|func| {
                    parsed
                        .context_struct_for_fn(func)
                        .map(|cs| cs.name == st.name)
                        .unwrap_or(false)
                        && has_init_if_needed_guard(&func.body_clean)
                });
                if !guarded_in_attr && !guarded_in_fn {
                    findings.push(build_finding(
                        &RULE_ANC_INIT_IF_NEEDED_OR_ZEROCOPY_PAD,
                        &parsed.file_uri,
                        field.line,
                        1,
                        &format!("{}::{}", st.name, field.name),
                        format!(
                            "Anchor account `{}.{}` uses `init_if_needed` without an `is_initialized` guard, risking re-initialization hijacking.",
                            st.name, field.name
                        ),
                        parsed.line_snippet(field.line),
                    ));
                }
            }
        }

        // Case B: `#[account(zero_copy)]` / `#[account(zero_copy(unsafe))]` missing `#[repr(C)]` or padding
        let struct_attrs_joined = st.attrs.join(" ");
        let compact_attrs: String = struct_attrs_joined
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let is_zero_copy = compact_attrs.contains("#[account(zero_copy")
            || compact_attrs.contains("zero_copy(unsafe)");
        if !is_zero_copy {
            continue;
        }
        let is_zero_copy_unsafe = compact_attrs.contains("zero_copy(unsafe)");
        let has_repr_c_or_packed = compact_attrs.contains("#[repr(C")
            || compact_attrs.contains("#[repr(packed")
            || compact_attrs.contains("#[repr(transparent");

        if !has_repr_c_or_packed {
            findings.push(build_finding(
                &RULE_ANC_INIT_IF_NEEDED_OR_ZEROCOPY_PAD,
                &parsed.file_uri,
                st.line,
                1,
                &st.name,
                format!(
                    "Zero-copy Anchor struct `{}` lacks explicit `#[repr(C)]` / `#[repr(packed)]` layout guarantee.",
                    st.name
                ),
                parsed.line_snippet(st.line),
            ));
            continue;
        }

        // Check for implicit alignment padding (narrow field immediately before wider aligned field without explicit pad)
        let has_explicit_padding_field = st.fields.iter().any(|f| {
            let ln = f.name.to_ascii_lowercase();
            ln.contains("pad") || ln.contains("reserved")
        });
        let mut saw_unpadded_narrow_before_wide = false;
        let mut prev_narrow = false;
        for f in &st.fields {
            if let Some(align) = field_type_alignment_bytes(&f.ty) {
                if align < 8 {
                    let ln = f.name.to_ascii_lowercase();
                    if ln.contains("pad") || ln.contains("reserved") {
                        prev_narrow = false;
                    } else {
                        prev_narrow = true;
                    }
                } else {
                    if prev_narrow {
                        saw_unpadded_narrow_before_wide = true;
                        break;
                    }
                    prev_narrow = false;
                }
            }
        }
        if saw_unpadded_narrow_before_wide && (!has_explicit_padding_field || is_zero_copy_unsafe) {
            findings.push(build_finding(
                &RULE_ANC_INIT_IF_NEEDED_OR_ZEROCOPY_PAD,
                &parsed.file_uri,
                st.line,
                1,
                &st.name,
                format!(
                    "Zero-copy Anchor struct `{}` orders narrow fields before 8/16-byte aligned fields without explicit padding, introducing uninitialized padding bytes.",
                    st.name
                ),
                parsed.line_snippet(st.line),
            ));
        }
    }
}

pub fn analyze_anchor_alt_and_hooks(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    for func in &parsed.functions {
        let ctx_struct = parsed.context_struct_for_fn(func);
        check_t22_hook_reentrancy(parsed, func, &mut findings);
        check_sysvar_instructions_spoofing(parsed, func, ctx_struct, &mut findings);
    }
    check_duplicate_writable_aliasing(parsed, &mut findings);
    check_anchor_init_and_zero_copy(parsed, &mut findings);
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v8_01_detects_t22_transfer_hook_post_cpi_state_mutation() {
        let src = "\
use anchor_lang::prelude::*;
pub fn withdraw_with_hook(ctx: Context<HookWithdraw>, amount: u64) -> Result<()> {
    spl_token_2022::onchain::invoke_transfer_checked(
        ctx.accounts.token_program.key,
        ctx.accounts.vault_ata.to_account_info(),
        ctx.accounts.mint.to_account_info(),
        ctx.accounts.user_ata.to_account_info(),
        ctx.accounts.vault_authority.to_account_info(),
        &[ctx.accounts.hook_program.to_account_info()],
        amount,
        6,
        &[seeds],
    )?;
    ctx.accounts.ledger.total_withdrawn += amount;
    Ok(())
}
";
        let p = ParsedSource::parse("t22_hook_reent.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-T22-005");
    }

    #[test]
    fn test_v8_02_clean_t22_transfer_hook_with_reentrancy_lock_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
pub fn withdraw_with_hook_locked(ctx: Context<HookWithdraw>, amount: u64) -> Result<()> {
    require!(!ctx.accounts.ledger.reentrancy_locked, ErrCode::ReentrancyGuardLocked);
    ctx.accounts.ledger.reentrancy_locked = true;
    spl_token_2022::onchain::invoke_transfer_checked(
        ctx.accounts.token_program.key,
        ctx.accounts.vault_ata.to_account_info(),
        ctx.accounts.mint.to_account_info(),
        ctx.accounts.user_ata.to_account_info(),
        ctx.accounts.vault_authority.to_account_info(),
        &[ctx.accounts.hook_program.to_account_info()],
        amount,
        6,
        &[seeds],
    )?;
    ctx.accounts.ledger.total_withdrawn += amount;
    ctx.accounts.ledger.reentrancy_locked = false;
    Ok(())
}
";
        let p = ParsedSource::parse("t22_hook_locked.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_03_clean_t22_transfer_hook_cei_ordered_before_cpi_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
pub fn withdraw_with_hook_cei(ctx: Context<HookWithdraw>, amount: u64) -> Result<()> {
    ctx.accounts.ledger.total_withdrawn += amount;
    spl_token_2022::onchain::invoke_transfer_checked(
        ctx.accounts.token_program.key,
        ctx.accounts.vault_ata.to_account_info(),
        ctx.accounts.mint.to_account_info(),
        ctx.accounts.user_ata.to_account_info(),
        ctx.accounts.vault_authority.to_account_info(),
        &[ctx.accounts.hook_program.to_account_info()],
        amount,
        6,
        &[seeds],
    )?;
    Ok(())
}
";
        let p = ParsedSource::parse("t22_hook_cei.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_04_detects_t22_invoke_execute_hook_reentrancy() {
        let src = "\
pub fn custom_hook_dispatch(ctx: Context<HookCtx>, shares: u64) -> Result<()> {
    spl_transfer_hook_interface::onchain::invoke_execute(&hook_prog, &metas, shares)?;
    ctx.accounts.vault.shares -= shares;
    Ok(())
}
";
        let p = ParsedSource::parse("t22_invoke_exec.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-T22-005");
    }

    #[test]
    fn test_v8_05_detects_transfer_checked_with_extra_account_meta_list_post_write() {
        let src = "\
pub fn settle_hook_transfer(ctx: Context<SettleCtx>, amount: u64) -> Result<()> {
    let _metas = &ctx.accounts.extra_account_meta_list;
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    ctx.accounts.position.debt -= amount;
    Ok(())
}
";
        let p = ParsedSource::parse("t22_extra_meta.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-T22-005");
    }

    #[test]
    fn test_v8_06_plain_transfer_checked_without_hook_not_flagged_by_sg_t22_005() {
        let src = "\
pub fn plain_deposit(ctx: Context<PlainCtx>, amount: u64) -> Result<()> {
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    ctx.accounts.vault.total_deposited += amount;
    Ok(())
}
";
        let p = ParsedSource::parse("plain_t22.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_07_detects_anchor_unverified_sysvar_instructions_spoofing() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SpoofableIntrospect<'info> {
    pub authority: Signer<'info>,
    /// CHECK: missing address = sysvar::instructions::ID
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn inspect_next_ix(ctx: Context<SpoofableIntrospect>) -> Result<()> {
    let idx = load_current_index_checked(&ctx.accounts.instructions_sysvar)?;
    let _ix = load_instruction_at_checked((idx + 1) as usize, &ctx.accounts.instructions_sysvar)?;
    Ok(())
}
";
        let p = ParsedSource::parse("sysvar_spoof.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-CPI-006");
    }

    #[test]
    fn test_v8_08_clean_anchor_sysvar_instructions_address_pin_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct PinnedIntrospect<'info> {
    pub authority: Signer<'info>,
    /// CHECK: pinned to sysvar instructions
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}
pub fn inspect_next_ix(ctx: Context<PinnedIntrospect>) -> Result<()> {
    let idx = load_current_index_checked(&ctx.accounts.instructions_sysvar)?;
    let _ix = load_instruction_at_checked((idx + 1) as usize, &ctx.accounts.instructions_sysvar)?;
    Ok(())
}
";
        let p = ParsedSource::parse("sysvar_pinned.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_09_clean_anchor_typed_sysvar_instructions_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct TypedIntrospect<'info> {
    pub authority: Signer<'info>,
    pub instructions_sysvar: Sysvar<'info, Instructions>,
}
pub fn inspect_next_ix(ctx: Context<TypedIntrospect>) -> Result<()> {
    let _ix = load_instruction_at_checked(0, &ctx.accounts.instructions_sysvar.to_account_info())?;
    Ok(())
}
";
        let p = ParsedSource::parse("sysvar_typed.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_10_detects_native_raw_account_info_sysvar_instructions_spoofing() {
        let src = "\
pub fn inspect_raw_ix(ix_sysvar: &AccountInfo) -> Result<(), u32> {
    let _ix = load_instruction_at_checked(0, ix_sysvar)?;
    Ok(())
}
";
        let p = ParsedSource::parse("native_sysvar_spoof.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-CPI-006");
    }

    #[test]
    fn test_v8_11_clean_native_sysvar_instructions_check_id_zero_fp() {
        let src = "\
pub fn inspect_raw_ix_safe(ix_sysvar: &AccountInfo) -> Result<(), u32> {
    if !sysvar::instructions::check_id(ix_sysvar.key()) {
        return Err(1);
    }
    let _ix = load_instruction_at_checked(0, ix_sysvar)?;
    Ok(())
}
";
        let p = ParsedSource::parse("native_sysvar_safe.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_12_detects_anchor_duplicate_writable_account_aliasing() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InternalTransfer<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub src_account: Account<'info, UserLedger>,
    #[account(mut)]
    pub dst_account: Account<'info, UserLedger>,
}
pub fn internal_transfer(ctx: Context<InternalTransfer>, amount: u64) -> Result<()> {
    ctx.accounts.src_account.balance -= amount;
    ctx.accounts.dst_account.balance += amount;
    Ok(())
}
";
        let p = ParsedSource::parse("dup_alias.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-ALT-001");
    }

    #[test]
    fn test_v8_13_clean_anchor_duplicate_writable_with_constraint_neq_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeInternalTransfer<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority, constraint = src_account.key() != dst_account.key() @ ErrCode::DuplicateAccountAliasing)]
    pub src_account: Account<'info, UserLedger>,
    #[account(mut)]
    pub dst_account: Account<'info, UserLedger>,
}
pub fn internal_transfer(ctx: Context<SafeInternalTransfer>, amount: u64) -> Result<()> {
    ctx.accounts.src_account.balance -= amount;
    ctx.accounts.dst_account.balance += amount;
    Ok(())
}
";
        let p = ParsedSource::parse("dup_alias_safe.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_14_clean_anchor_duplicate_writable_with_require_keys_neq_in_fn_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeTransferFn<'info> {
    pub authority: Signer<'info>,
    #[account(mut)]
    pub src_account: Account<'info, UserLedger>,
    #[account(mut)]
    pub dst_account: Account<'info, UserLedger>,
}
pub fn internal_transfer(ctx: Context<SafeTransferFn>, amount: u64) -> Result<()> {
    require_keys_neq!(ctx.accounts.src_account.key(), ctx.accounts.dst_account.key());
    ctx.accounts.src_account.balance -= amount;
    ctx.accounts.dst_account.balance += amount;
    Ok(())
}
";
        let p = ParsedSource::parse("dup_alias_fn_safe.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_15_detects_native_paired_writable_aliasing() {
        let src = "\
pub fn settle_pair(from_vault: &mut Vault, to_vault: &mut Vault, amount: u64) -> Result<(), u32> {
    from_vault.balance -= amount;
    to_vault.balance += amount;
    Ok(())
}
";
        let p = ParsedSource::parse("native_pair_alias.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-ALT-001");
    }

    #[test]
    fn test_v8_16_detects_alt_remaining_accounts_writable_aliasing() {
        let src = "\
pub fn settle_alt_batch(alt_accounts: &AddressLookupTableAccount, remaining_accounts: &[AccountInfo]) -> Result<(), u32> {
    let _ = alt_accounts;
    **remaining_accounts[0].lamports.borrow_mut() -= 10;
    **remaining_accounts[1].lamports.borrow_mut() += 10;
    Ok(())
}
";
        let p = ParsedSource::parse("alt_batch_alias.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-ALT-001");
    }

    #[test]
    fn test_v8_17_detects_anchor_init_if_needed_missing_is_initialized_guard() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitUserProfile<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(init_if_needed, payer = authority, space = 8 + 64, seeds = [b\"profile\", authority.key().as_ref()], bump)]
    pub profile: Account<'info, UserProfile>,
    pub system_program: Program<'info, System>,
}
pub fn upsert_profile(ctx: Context<InitUserProfile>, fee_bps: u16) -> Result<()> {
    ctx.accounts.profile.owner = ctx.accounts.authority.key();
    ctx.accounts.profile.fee_bps = fee_bps;
    Ok(())
}
";
        let p = ParsedSource::parse("init_if_needed_vuln.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-ANC-001");
    }

    #[test]
    fn test_v8_18_clean_anchor_init_if_needed_with_is_initialized_guard_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitUserProfileSafe<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(init_if_needed, payer = authority, space = 8 + 64, seeds = [b\"profile\", authority.key().as_ref()], bump)]
    pub profile: Account<'info, UserProfile>,
    pub system_program: Program<'info, System>,
}
pub fn upsert_profile_safe(ctx: Context<InitUserProfileSafe>, fee_bps: u16) -> Result<()> {
    if !ctx.accounts.profile.is_initialized {
        ctx.accounts.profile.is_initialized = true;
        ctx.accounts.profile.owner = ctx.accounts.authority.key();
    }
    ctx.accounts.profile.fee_bps = fee_bps;
    Ok(())
}
";
        let p = ParsedSource::parse("init_if_needed_safe.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_19_detects_zero_copy_missing_repr_c() {
        let src = "\
use anchor_lang::prelude::*;
#[account(zero_copy(unsafe))]
pub struct OrderBookHeader {
    pub version: u8,
    pub total_orders: u64,
}
";
        let p = ParsedSource::parse("zc_no_repr.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-ANC-001");
    }

    #[test]
    fn test_v8_20_detects_zero_copy_unsafe_unpadded_narrow_before_wide() {
        let src = "\
use anchor_lang::prelude::*;
#[account(zero_copy(unsafe))]
#[repr(C)]
pub struct UnpaddedBook {
    pub bump: u8,
    pub total_liquidity: u64,
}
";
        let p = ParsedSource::parse("zc_unpadded.rs", src);
        let f = analyze_anchor_alt_and_hooks(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-ANC-001");
    }

    #[test]
    fn test_v8_21_clean_zero_copy_repr_c_with_explicit_padding_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[account(zero_copy)]
#[repr(C)]
pub struct PaddedBook {
    pub bump: u8,
    pub _padding: [u8; 7],
    pub total_liquidity: u64,
}
";
        let p = ParsedSource::parse("zc_padded_safe.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_22_clean_zero_copy_descending_alignment_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[account(zero_copy)]
#[repr(C)]
pub struct DescendingAlignBook {
    pub total_liquidity: u64,
    pub active_orders: u64,
    pub bump: u8,
    pub _pad: [u8; 7],
}
";
        let p = ParsedSource::parse("zc_desc_safe.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_23_comments_and_strings_never_trigger_v8_rules() {
        let src = "\
// init_if_needed invoke_transfer_checked load_instruction_at_checked AddressLookupTableAccount
/* zero_copy(unsafe) src_account dst_account */
pub fn clean_doc_note() -> &'static str {
    \"invoke_transfer_checked init_if_needed load_instruction_at_checked\"
}
";
        let p = ParsedSource::parse("v8_comment_trap.rs", src);
        assert!(analyze_anchor_alt_and_hooks(&p).is_empty());
    }

    #[test]
    fn test_v8_24_all_four_rules_catalog_descriptors_unique_and_nonempty() {
        assert_eq!(ANCHOR_ALT_RULES.len(), 4);
        let mut ids: Vec<&str> = ANCHOR_ALT_RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids, vec!["SG-ALT-001", "SG-ANC-001", "SG-CPI-006", "SG-T22-005"]);
        for r in ANCHOR_ALT_RULES {
            assert_eq!(r.category, AnalyzerCategory::AnchorAltAndInit);
            assert!(!r.short_description.is_empty());
            assert!(!r.remediation.is_empty());
        }
    }
}
