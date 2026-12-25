// SPDX-License-Identifier: Apache-2.0
//! Analyzer 7: Zero-Copy / `realloc` & Account-Lifecycle Verifier (`SG-MEM-001..002`).
//!
//! Detects:
//! - `SG-MEM-001`: Unsafe `realloc` missing `zero_init = true` or missing rent-exemption minimum lamport verification/top-up.
//! - `SG-MEM-002`: Manual account `close` draining lamports without BOTH wiping discriminator/data AND reassigning owner to System Program (same-tx resurrection).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, contains_ident, extract_balanced_parens, line_col_of_offset,
    split_top_level_csv, AnalyzerCategory, Finding, ParsedFunction, ParsedSource, RuleDescriptor,
    Severity,
};

pub const RULE_MEM_UNSAFE_REALLOC: RuleDescriptor = RuleDescriptor {
    id: "SG-MEM-001",
    name: "UnsafeReallocMissingRentOrZeroInit",
    category: AnalyzerCategory::AccountLifecycle,
    default_severity: Severity::High,
    cwe: "CWE-908",
    short_description: "Account `realloc` disables zero-initialization (`zero_init = false`) or expands account data without enforcing `Rent::minimum_balance` lamport top-up.",
    remediation: "Set `realloc::zero = true` and `realloc::payer` in Anchor, or pass `true` to `AccountInfo::realloc(new_len, true)` and top up lamports to `Rent::get()?.minimum_balance(new_len)`.",
};

pub const RULE_MEM_CLOSE_RESURRECTION: RuleDescriptor = RuleDescriptor {
    id: "SG-MEM-002",
    name: "AccountCloseResurrectionRisk",
    category: AnalyzerCategory::AccountLifecycle,
    default_severity: Severity::Critical,
    cwe: "CWE-416",
    short_description: "Manual account close drains lamports to zero without BOTH writing `CLOSED_ACCOUNT_DISCRIMINATOR`/zeroing data AND reassigning owner to System Program, allowing same-tx refund resurrection.",
    remediation: "Use Anchor `#[account(mut, close = recipient)]`, or write `CLOSED_ACCOUNT_DISCRIMINATOR`, wipe data (`fill(0)` / `realloc(0, false)`), assign owner to `system_program::ID`, and drain lamports.",
};

pub const ACCOUNT_LIFECYCLE_RULES: &[RuleDescriptor] = &[
    RULE_MEM_UNSAFE_REALLOC,
    RULE_MEM_CLOSE_RESURRECTION,
];

fn analyze_realloc_in_structs(parsed: &ParsedSource, findings: &mut Vec<Finding>) {
    for st in &parsed.structs {
        if !st.is_accounts_derive {
            continue;
        }
        for field in &st.fields {
            let joined = field.attrs.join(" ");
            if !joined.contains("realloc") {
                continue;
            }
            let compact: String = joined.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let has_realloc_size = compact.contains("realloc=");
            if !has_realloc_size {
                continue;
            }
            let zero_false = compact.contains("realloc::zero=false");
            let missing_zero = !compact.contains("realloc::zero=");
            let missing_payer = !compact.contains("realloc::payer=");
            if zero_false || missing_zero || missing_payer {
                let snippet = parsed
                    .raw_lines
                    .get(field.line.saturating_sub(1))
                    .cloned()
                    .unwrap_or_default();
                let detail = if zero_false {
                    "sets `realloc::zero = false`, risking stale memory reuse"
                } else if missing_payer {
                    "omits `realloc::payer` for rent-exemption top-up"
                } else {
                    "omits explicit `realloc::zero = true`"
                };
                findings.push(build_finding(
                    &RULE_MEM_UNSAFE_REALLOC,
                    &parsed.file_uri,
                    field.line,
                    1,
                    &format!("{}::{}", st.name, field.name),
                    format!(
                        "Anchor account `{}.{}` uses `realloc` and {}.",
                        st.name, field.name, detail
                    ),
                    snippet,
                ));
            }
        }
    }
}

fn has_rent_exemption_guard(body: &str) -> bool {
    contains_ident(body, "minimum_balance")
        || contains_ident(body, "is_exempt")
        || body.contains("Rent::get")
        || contains_ident(body, "rent_exempt")
        || contains_ident(body, "rent_lamports")
}

fn is_close_lifecycle_fn(fn_lower: &str) -> bool {
    fn_lower.contains("close")
        || fn_lower.contains("destroy")
        || fn_lower.contains("reclaim")
        || fn_lower.contains("shutdown")
        || fn_lower.contains("teardown")
        || fn_lower.contains("purge")
}

fn drains_lamports_manually(body: &str) -> bool {
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact.contains("lamports.borrow_mut()=0")
        || compact.contains("try_borrow_mut_lamports()?=0")
        || compact.contains("set_lamports(0)")
        || compact.contains("sub_lamports(")
        || compact.contains("lamports_mut()=0")
}

fn has_data_or_discriminator_wipe(body: &str) -> bool {
    body.contains("CLOSED_ACCOUNT_DISCRIMINATOR")
        || body.contains(".fill(0)")
        || body.contains("realloc(0")
        || body.contains("resize(0")
        || body.contains("[255u8; 8]")
        || body.contains("[0xffu8; 8]")
        || body.contains("[0xff; 8]")
}

fn has_owner_reassignment(body: &str) -> bool {
    body.contains(".assign(")
        || contains_ident(body, "set_owner")
        || body.contains("system_program::ID")
        || body.contains("SYSTEM_PROGRAM_ID")
}

fn analyze_function(parsed: &ParsedSource, func: &ParsedFunction, findings: &mut Vec<Finding>) {
    let fn_lower = func.name.to_ascii_lowercase();
    let body = &func.body_clean;

    // SG-MEM-001: Native/Anchor raw `.realloc(new_len, zero_init)` check
    let mut scan_pos = 0usize;
    let mut flagged_realloc = false;
    while let Some(rel) = body[scan_pos..].find(".realloc(") {
        let hit = scan_pos + rel;
        let open_paren = hit + ".realloc".len();
        if let Some(args_str) = extract_balanced_parens(body, open_paren) {
            let args = split_top_level_csv(args_str);
            if args.len() == 2 {
                let is_shrink_to_zero = args[0].trim() == "0";
                let zero_init_arg = args[1].trim();
                let bad_zero_init = !is_shrink_to_zero && zero_init_arg == "false";
                let missing_rent = !is_shrink_to_zero && !has_rent_exemption_guard(body);
                if (bad_zero_init || missing_rent) && !flagged_realloc {
                    flagged_realloc = true;
                    let (line, col) =
                        line_col_of_offset(&parsed.code_clean, func.body_byte_offset + hit);
                    let snippet = parsed
                        .raw_lines
                        .get(line.saturating_sub(1))
                        .cloned()
                        .unwrap_or_default();
                    let reason = if bad_zero_init {
                        "passes `zero_init = false` to `.realloc()`, exposing stale account memory"
                    } else {
                        "calls `.realloc()` without verifying `Rent::get()?.minimum_balance(...)` rent-exemption top-up"
                    };
                    findings.push(build_finding(
                        &RULE_MEM_UNSAFE_REALLOC,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!("Function `{}` {}.", func.name, reason),
                        snippet,
                    ));
                }
            }
        }
        scan_pos = hit + 9;
    }

    // SG-MEM-002: Manual account close draining lamports without BOTH wipe & owner reassign
    // (or Anchor's legacy CLOSED_ACCOUNT_DISCRIMINATOR + companion `force_defund` handler)
    if is_close_lifecycle_fn(&fn_lower) && drains_lamports_manually(body) {
        let wiped = has_data_or_discriminator_wipe(body);
        let reassigned = has_owner_reassignment(body);
        let has_closed_disc_and_defund = body.contains("CLOSED_ACCOUNT_DISCRIMINATOR")
            && parsed.functions.iter().any(|f| {
                f.name.to_ascii_lowercase().contains("force_defund")
                    && f.body_clean.contains("CLOSED_ACCOUNT_DISCRIMINATOR")
            });
        if (!wiped || !reassigned) && !has_closed_disc_and_defund {
            let line = func.line;
            let snippet = parsed
                .raw_lines
                .get(line.saturating_sub(1))
                .cloned()
                .unwrap_or_default();
            findings.push(build_finding(
                &RULE_MEM_CLOSE_RESURRECTION,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Close handler `{}` drains lamports without both wiping account discriminator/data (`wiped={}`) and reassigning owner to System Program (`reassigned={}`).",
                    func.name, wiped, reassigned
                ),
                snippet,
            ));
        }
    }
}

pub fn analyze_account_lifecycle(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    analyze_realloc_in_structs(parsed, &mut findings);
    for func in &parsed.functions {
        analyze_function(parsed, func, &mut findings);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mem_01_detects_anchor_realloc_zero_false() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct ExpandVault<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, realloc = 512, realloc::payer = payer, realloc::zero = false)]
    pub vault: Account<'info, VaultState>,
    pub system_program: Program<'info, System>,
}
";
        let parsed = ParsedSource::parse("mem_anchor_zero.rs", src);
        let found = analyze_account_lifecycle(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-MEM-001"]);
    }

    #[test]
    fn test_mem_02_clean_anchor_realloc_zero_true_and_payer_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct ExpandVaultSafe<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, realloc = 512, realloc::payer = payer, realloc::zero = true)]
    pub vault: Account<'info, VaultState>,
    pub system_program: Program<'info, System>,
}
";
        let parsed = ParsedSource::parse("mem_anchor_clean.rs", src);
        assert!(analyze_account_lifecycle(&parsed).is_empty());
    }

    #[test]
    fn test_mem_03_detects_raw_realloc_missing_rent_top_up() {
        let src = "\
pub fn grow_zero_copy_account(acc: &AccountInfo, new_len: usize) -> Result<(), u32> {
    acc.realloc(new_len, true)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("mem_raw_rent.rs", src);
        let found = analyze_account_lifecycle(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-MEM-001"]);
    }

    #[test]
    fn test_mem_04_detects_raw_realloc_zero_init_false() {
        let src = "\
pub fn grow_stale_mem(acc: &AccountInfo, new_len: usize) -> Result<(), u32> {
    let min_bal = Rent::get()?.minimum_balance(new_len);
    require!(acc.lamports() >= min_bal, ErrCode::NotRentExempt);
    acc.realloc(new_len, false)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("mem_raw_false.rs", src);
        let found = analyze_account_lifecycle(&parsed);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "SG-MEM-001");
    }

    #[test]
    fn test_mem_05_clean_raw_realloc_with_rent_and_zero_init_true() {
        let src = "\
pub fn grow_safe_account(acc: &AccountInfo, new_len: usize) -> Result<(), u32> {
    let min_bal = Rent::get()?.minimum_balance(new_len);
    require!(acc.lamports() >= min_bal, ErrCode::NotRentExempt);
    acc.realloc(new_len, true)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("mem_raw_clean.rs", src);
        assert!(analyze_account_lifecycle(&parsed).is_empty());
    }

    #[test]
    fn test_mem_06_detects_manual_close_resurrection_missing_wipe_and_owner() {
        let src = "\
pub fn close_vault_manual(vault: &AccountInfo, dest: &AccountInfo) -> Result<(), u32> {
    let lamports = vault.lamports();
    **dest.lamports.borrow_mut() += lamports;
    **vault.lamports.borrow_mut() = 0;
    Ok(())
}
";
        let parsed = ParsedSource::parse("mem_close_vuln.rs", src);
        let found = analyze_account_lifecycle(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-MEM-002"]);
    }

    #[test]
    fn test_mem_07_detects_manual_close_missing_owner_reassign_only() {
        let src = "\
pub fn close_vault_half(vault: &AccountInfo, dest: &AccountInfo) -> Result<(), u32> {
    let lamports = vault.lamports();
    **dest.lamports.borrow_mut() += lamports;
    **vault.lamports.borrow_mut() = 0;
    vault.data.borrow_mut().fill(0);
    Ok(())
}
";
        let parsed = ParsedSource::parse("mem_close_half.rs", src);
        let found = analyze_account_lifecycle(&parsed);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "SG-MEM-002");
    }

    #[test]
    fn test_mem_08_clean_manual_close_with_closed_discriminator_and_assign() {
        let src = "\
pub fn close_vault_resurrection_proof(vault: &AccountInfo, dest: &AccountInfo) -> Result<(), u32> {
    let lamports = vault.lamports();
    **dest.lamports.borrow_mut() += lamports;
    **vault.lamports.borrow_mut() = 0;
    {
        let mut data = vault.data.borrow_mut();
        data.fill(0);
        data[..8].copy_from_slice(&CLOSED_ACCOUNT_DISCRIMINATOR);
    }
    vault.assign(&system_program::ID);
    vault.realloc(0, false)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("mem_close_clean.rs", src);
        assert!(analyze_account_lifecycle(&parsed).is_empty());
    }

    #[test]
    fn test_mem_09_token_interface_close_cpi_not_flagged_as_manual_resurrection() {
        let src = "\
pub fn close_t22_vault(ctx: Context<CloseT22>) -> Result<()> {
    token_interface::close_account(cpi_ctx)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("mem_t22_close.rs", src);
        assert!(analyze_account_lifecycle(&parsed).is_empty());
    }

    #[test]
    fn test_mem_10_comments_and_strings_never_trigger_mem_rules() {
        let src = "\
// acc.realloc(new_len, false); **vault.lamports.borrow_mut() = 0;
pub fn close_note() -> &'static str {
    \"realloc(128, false) lamports.borrow_mut() = 0\"
}
";
        let parsed = ParsedSource::parse("mem_comment.rs", src);
        assert!(analyze_account_lifecycle(&parsed).is_empty());
    }
}
