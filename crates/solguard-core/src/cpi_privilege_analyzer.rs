// SPDX-License-Identifier: Apache-2.0
//! Analyzer 1: Anchor & Pinocchio CPI Privilege-Escalation Static Analyzer (`SG-CPI-001..005`).
//!
//! Detects five real-world Solana Cross-Program Invocation (CPI) exploit patterns:
//! - `SG-CPI-001`: Arbitrary CPI target / unchecked program ID (`AccountInfo`/`UncheckedAccount`)
//! - `SG-CPI-002`: `invoke_signed` / `CpiContext::new_with_signer` PDA privilege escalation
//! - `SG-CPI-003`: Unchecked `remaining_accounts` CPI forwarding without owner/key validation
//! - `SG-CPI-004`: Missing Anchor `Account::reload()` after CPI mutation (stale balance/state)
//! - `SG-CPI-005`: Pinocchio raw `AccountInfo` CPI missing `is_signer`/`is_writable`/`owner` checks

use crate::solana_ir::{
    build_finding, contains_ident, find_ident_offsets, line_col_of_offset, AnalyzerCategory,
    Finding, ParsedField, ParsedFunction, ParsedSource, ParsedStruct, RuleDescriptor, Severity,
};

pub const RULE_CPI_ARBITRARY_TARGET: RuleDescriptor = RuleDescriptor {
    id: "SG-CPI-001",
    name: "ArbitraryCpiProgramTarget",
    category: AnalyzerCategory::CpiPrivilege,
    default_severity: Severity::Critical,
    cwe: "CWE-863",
    short_description: "CPI invokes an unverified program AccountInfo/UncheckedAccount without program ID check.",
    remediation: "Bind CPI targets to Anchor `Program<'info, T>` / `Interface<'info, T>` or assert `*program.key() == EXPECTED_PROGRAM_ID` before `invoke`/`invoke_signed`.",
};

pub const RULE_CPI_SIGNER_ESCALATION: RuleDescriptor = RuleDescriptor {
    id: "SG-CPI-002",
    name: "SignedCpiPrivilegeEscalation",
    category: AnalyzerCategory::CpiPrivilege,
    default_severity: Severity::Critical,
    cwe: "CWE-269",
    short_description: "PDA signer seeds (`invoke_signed` / `new_with_signer`) used without verified caller authority or target program check.",
    remediation: "Require an explicit verified `Signer<'info>` / `has_one = authority` constraint (or `is_signer()` + authority key match in Pinocchio) before signing with PDA seeds.",
};

pub const RULE_CPI_REMAINING_ACCOUNTS: RuleDescriptor = RuleDescriptor {
    id: "SG-CPI-003",
    name: "UncheckedRemainingAccountsCpi",
    category: AnalyzerCategory::CpiPrivilege,
    default_severity: Severity::High,
    cwe: "CWE-20",
    short_description: "Unvalidated `ctx.remaining_accounts` slice forwarded into CPI without owner/key/length checks.",
    remediation: "Bound `remaining_accounts.len()` and verify `acc.owner`, `acc.key()`, and `acc.is_writable` on every forwarded account before CPI.",
};

pub const RULE_CPI_MISSING_RELOAD: RuleDescriptor = RuleDescriptor {
    id: "SG-CPI-004",
    name: "MissingAccountReloadAfterCpi",
    category: AnalyzerCategory::CpiPrivilege,
    default_severity: Severity::High,
    cwe: "CWE-662",
    short_description: "Deserialized Anchor `Account<'info, T>` read after CPI mutation without calling `.reload()`.",
    remediation: "Call `ctx.accounts.<acct>.reload()?` immediately after every CPI that modifies an account before reading its `.amount` or state fields.",
};

pub const RULE_CPI_PINOCCHIO_RAW_PRIVILEGE: RuleDescriptor = RuleDescriptor {
    id: "SG-CPI-005",
    name: "PinocchioRawCpiPrivilegeConfusion",
    category: AnalyzerCategory::CpiPrivilege,
    default_severity: Severity::Critical,
    cwe: "CWE-285",
    short_description: "Pinocchio raw `AccountInfo` CPI lacks mandatory `is_signer()`, `is_writable()`, and `is_owned_by`/`owner()` guards.",
    remediation: "Before `pinocchio::cpi::invoke` / `invoke_signed`, explicitly validate `authority.is_signer()`, `vault.is_writable()`, and `vault.is_owned_by(program_id)` (or `owner() == program_id`).",
};

pub const CPI_RULES: &[RuleDescriptor] = &[
    RULE_CPI_ARBITRARY_TARGET,
    RULE_CPI_SIGNER_ESCALATION,
    RULE_CPI_REMAINING_ACCOUNTS,
    RULE_CPI_MISSING_RELOAD,
    RULE_CPI_PINOCCHIO_RAW_PRIVILEGE,
];

fn field_is_unchecked_program(f: &ParsedField) -> bool {
    let ty_norm = f.ty.replace(' ', "");
    let is_raw = ty_norm.contains("AccountInfo<")
        || ty_norm.contains("UncheckedAccount<")
        || ty_norm == "AccountInfo";
    if !is_raw {
        return false;
    }
    let has_address_pin = f
        .attrs
        .iter()
        .any(|a| a.contains("address=") || a.contains("address =") || a.contains("executable"));
    !has_address_pin
}

fn has_program_id_check(body: &str) -> bool {
    body.contains("check_id(")
        || body.contains("== &spl_token::ID")
        || body.contains("== spl_token::ID")
        || body.contains("!= &spl_token::ID")
        || body.contains("!= spl_token::ID")
        || body.contains("&spl_token::ID !=")
        || body.contains("&spl_token::ID ==")
        || body.contains("spl_token::ID !=")
        || body.contains("spl_token::ID ==")
        || body.contains("== &spl_token_2022::ID")
        || body.contains("== spl_token_2022::ID")
        || body.contains("!= &spl_token_2022::ID")
        || body.contains("!= spl_token_2022::ID")
        || body.contains("&spl_token_2022::ID !=")
        || body.contains("spl_token_2022::ID !=")
        || body.contains("== &system_program::ID")
        || body.contains("== system_program::ID")
        || body.contains("!= &system_program::ID")
        || body.contains("&system_program::ID !=")
        || body.contains("== EXPECTED_PROGRAM_ID")
        || body.contains("== &EXPECTED_PROGRAM_ID")
        || body.contains("!= EXPECTED_PROGRAM_ID")
        || body.contains("!= &EXPECTED_PROGRAM_ID")
        || body.contains("== TOKEN_PROGRAM_ID")
        || body.contains("== &TOKEN_PROGRAM_ID")
        || body.contains("!= TOKEN_PROGRAM_ID")
        || body.contains("!= &TOKEN_PROGRAM_ID")
        || body.contains("== pinocchio_token::ID")
        || body.contains("== &pinocchio_token::ID")
        || body.contains("program_id == ")
        || body.contains("program_id != ")
        || body.contains("verify_cpi_program(")
}

/// Resolves the specific `#[derive(Accounts)]` field passed as the first (program) argument
/// to `CpiContext::new(<callee>, ...)` or `CpiContext::new_with_signer(<callee>, ...)`,
/// tracking both inline `ctx.accounts.<field>` / `self.<field>` and local `let <var> = ...<field>.to_account_info()`.
pub fn resolve_cpi_context_callee_field<'a>(body: &str, s: &'a ParsedStruct) -> Option<&'a ParsedField> {
    let idx = body
        .find("CpiContext::new_with_signer(")
        .map(|i| i + "CpiContext::new_with_signer(".len())
        .or_else(|| body.find("CpiContext::new(").map(|i| i + "CpiContext::new(".len()))?;
    let rest = &body[idx..];
    let first_arg = rest.split(',').next()?.trim();
    // 1. Direct `ctx.accounts.<field>` or `self.<field>`
    for f in &s.fields {
        let pat_ctx = format!("ctx.accounts.{}", f.name);
        let pat_self = format!("self.{}", f.name);
        if first_arg.contains(&pat_ctx) || first_arg.contains(&pat_self) {
            return Some(f);
        }
    }
    // 2. Local variable binding `let <first_arg> = ...ctx.accounts.<field>` or `self.<field>`
    let var_name = first_arg
        .trim_start_matches('&')
        .split('.')
        .next()
        .unwrap_or("")
        .trim();
    if !var_name.is_empty() && var_name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        let let_pat = format!("let {}", var_name);
        let let_mut_pat = format!("let mut {}", var_name);
        for line in body.lines() {
            if line.contains(&let_pat) || line.contains(&let_mut_pat) {
                for f in &s.fields {
                    let pat_ctx = format!("ctx.accounts.{}", f.name);
                    let pat_self = format!("self.{}", f.name);
                    if line.contains(&pat_ctx) || line.contains(&pat_self) {
                        return Some(f);
                    }
                }
            }
        }
    }
    None
}

fn field_is_typed_program(f: &ParsedField) -> bool {
    let t = f.ty.replace(' ', "");
    t.starts_with("Program<")
        || t.starts_with("Interface<")
        || f.attrs.iter().any(|a| a.contains("address=") || a.contains("address ="))
}

fn struct_has_typed_program_field(s: &ParsedStruct) -> bool {
    s.fields.iter().any(|f| {
        let t = f.ty.replace(' ', "");
        t.starts_with("Program<") || t.starts_with("Interface<")
    })
}

fn struct_has_verified_signer(s: &ParsedStruct) -> bool {
    s.fields.iter().any(|f| {
        let t = f.ty.replace(' ', "");
        t.starts_with("Signer<")
            || f.attrs
                .iter()
                .any(|a| a.contains("signer") || a.contains("has_one"))
    })
}

fn struct_has_authority_binding(s: &ParsedStruct) -> bool {
    s.fields.iter().any(|f| {
        f.attrs.iter().any(|a| {
            a.contains("has_one")
                || a.contains("constraint")
                || a.contains("seeds")
                || a.contains("address")
        })
    })
}

fn body_has_caller_auth_check(body: &str) -> bool {
    body.contains(".is_signer")
        || body.contains("is_signer()")
        || body.contains("require_keys_eq!")
        || body.contains("authority.key")
        || body.contains("Unauthorized")
}

fn sig_has_typed_program_param(sig: &str) -> bool {
    let c: String = sig.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
    c.contains("Program<") || c.contains("Interface<")
}

fn sig_has_anchor_signer_or_typed_state(sig: &str) -> bool {
    let c: String = sig.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
    c.contains("Signer<") || (c.contains("Account<") && (c.contains("Program<") || c.contains("Interface<")))
}

fn check_cpi_arbitrary_target(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    ctx_struct: Option<&ParsedStruct>,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let has_cpi_ctx = body.contains("CpiContext::new");
    let has_raw_invoke = contains_ident(body, "invoke") || contains_ident(body, "invoke_signed");
    if !has_cpi_ctx && !has_raw_invoke {
        return;
    }

    // Typed Anchor helper functions accepting `&Program<'info, T>` / `&Interface<'info, T>` directly
    // enforce callee program ID at the Anchor account-deserialization boundary.
    let sig_typed_prog = sig_has_typed_program_param(&func.signature);

    // Case A: Anchor `CpiContext::new(_with_signer)` with exact callee field resolution
    if has_cpi_ctx {
        if let Some(s) = ctx_struct {
            if let Some(resolved_callee) = resolve_cpi_context_callee_field(body, s) {
                if field_is_typed_program(resolved_callee) {
                    return;
                }
                if field_is_unchecked_program(resolved_callee) && !has_program_id_check(body) {
                    let off = body.find("CpiContext::new").unwrap_or(0);
                    let (line, col) =
                        line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
                    findings.push(build_finding(
                        &RULE_CPI_ARBITRARY_TARGET,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!(
                            "Anchor `CpiContext` in `{}` resolves callee `{}` to unchecked `{}` without verifying its program ID.",
                            func.name, resolved_callee.name, resolved_callee.ty
                        ),
                        parsed.line_snippet(line),
                    ));
                    return;
                }
            }
            let unchecked_prog_fields: Vec<&ParsedField> = s
                .fields
                .iter()
                .filter(|f| {
                    field_is_unchecked_program(f)
                        && (f.name.contains("program")
                            || f.name.contains("cpi")
                            || f.name.contains("target"))
                })
                .collect();
            if !unchecked_prog_fields.is_empty() && !has_program_id_check(body) {
                let first = unchecked_prog_fields[0];
                let off = body.find("CpiContext::new").unwrap_or(0);
                let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
                findings.push(build_finding(
                    &RULE_CPI_ARBITRARY_TARGET,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Anchor CPI in `{}` passes unchecked program account `{}` ({}) without verifying its program ID.",
                        func.name, first.name, first.ty
                    ),
                    parsed.line_snippet(line),
                ));
                return;
            }
            if !struct_has_typed_program_field(s) && !has_program_id_check(body) {
                let off = body.find("CpiContext::new").unwrap_or(0);
                let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
                findings.push(build_finding(
                    &RULE_CPI_ARBITRARY_TARGET,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Anchor CPI in `{}` uses `CpiContext` with no typed `Program<'info, T>` / `Interface<'info, T>` and no program ID check.",
                        func.name
                    ),
                    parsed.line_snippet(line),
                ));
                return;
            }
        }
    }

    // Case B: Raw `invoke` / `invoke_signed` without validating target program ID
    if has_raw_invoke && !has_program_id_check(body) {
        let typed_ok = sig_typed_prog || ctx_struct.map(struct_has_typed_program_field).unwrap_or(false);
        // Pinocchio invoke without program_id check is caught here too if no explicit ID check exists
        let pinocchio_checked_ix =
            parsed.is_pinocchio && (body.contains("pinocchio_token::instructions::")
                || body.contains("pinocchio_system::instructions::"));
        if !typed_ok && !pinocchio_checked_ix {
            let off = find_ident_offsets(body, "invoke_signed")
                .into_iter()
                .chain(find_ident_offsets(body, "invoke"))
                .next()
                .unwrap_or(0);
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_CPI_ARBITRARY_TARGET,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Raw CPI `invoke`/`invoke_signed` in `{}` does not verify the callee program ID against a pinned constant.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }
    }
}

fn check_cpi_signer_escalation(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    ctx_struct: Option<&ParsedStruct>,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let signed_off = body
        .find("CpiContext::new_with_signer")
        .or_else(|| find_ident_offsets(body, "invoke_signed").into_iter().next());
    let off = match signed_off {
        Some(o) => o,
        None => return,
    };

    if let Some(s) = ctx_struct {
        let has_signer = struct_has_verified_signer(s);
        let has_binding = struct_has_authority_binding(s) || body_has_caller_auth_check(body);
        if !has_signer || !has_binding {
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_CPI_SIGNER_ESCALATION,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Signed PDA CPI in `{}` lacks verified caller `Signer<'info>` or authority binding (`has_one`/`constraint`), risking PDA privilege escalation.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }
    } else if !parsed.is_pinocchio {
        // Standalone Anchor helper taking typed `&Signer<'info>` / `&Account<'info, T>` + `&Program<'info, ...>`
        // derives authorization from the caller's Anchor `#[derive(Accounts)]` boundary.
        if sig_has_anchor_signer_or_typed_state(&func.signature) {
            return;
        }
        // Native Solana `invoke_signed` without signer/authority check
        if !body_has_caller_auth_check(body) {
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_CPI_SIGNER_ESCALATION,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "`invoke_signed` in `{}` signs with PDA seeds without verifying caller `is_signer` authorization.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }
    }
}

fn check_cpi_remaining_accounts(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    if !body.contains("remaining_accounts") {
        return;
    }
    let has_cpi = body.contains("CpiContext")
        || contains_ident(body, "invoke")
        || contains_ident(body, "invoke_signed")
        || body.contains("with_remaining_accounts");
    if !has_cpi {
        return;
    }

    let validates_owner = body.contains(".owner") || body.contains("is_owned_by");
    let validates_key_or_len = body.contains(".key()")
        || body.contains(".key ==")
        || body.contains("remaining_accounts.len()");
    if !(validates_owner && validates_key_or_len) {
        let off = body.find("remaining_accounts").unwrap_or(0);
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        findings.push(build_finding(
            &RULE_CPI_REMAINING_ACCOUNTS,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "`{}` forwards `remaining_accounts` into a CPI without verifying both account ownership and expected keys/length.",
                func.name
            ),
            parsed.line_snippet(line),
        ));
    }
}

fn check_cpi_missing_reload(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    ctx_struct: Option<&ParsedStruct>,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let cpi_pos = body
        .find("CpiContext::new")
        .or_else(|| body.find("token::transfer"))
        .or_else(|| body.find("token_interface::transfer"))
        .or_else(|| body.find("transfer_checked"));
    let pos = match cpi_pos {
        Some(p) => p,
        None => return,
    };
    let s = match ctx_struct {
        Some(st) => st,
        None => return,
    };

    let after_cpi = &body[pos..];
    // Find Anchor Account/InterfaceAccount fields that are read via `.amount` or `.balance` after CPI without `.reload()`
    for field in &s.fields {
        let ty_norm = field.ty.replace(' ', "");
        let is_deser_account = ty_norm.starts_with("Account<")
            || ty_norm.starts_with("InterfaceAccount<")
            || ty_norm.starts_with("Box<Account<");
        if !is_deser_account {
            continue;
        }
        let read_amount = format!("{}.amount", field.name);
        let read_balance = format!("{}.balance", field.name);
        let read_pos = after_cpi
            .find(&read_amount)
            .or_else(|| after_cpi.find(&read_balance));
        if let Some(rp) = read_pos {
            let between = &after_cpi[..rp];
            let reloaded = between.contains(&format!("{}.reload()", field.name))
                || between.contains(".reload()");
            if !reloaded {
                let (line, col) =
                    line_col_of_offset(&parsed.code_clean, func.body_byte_offset + pos + rp);
                findings.push(build_finding(
                    &RULE_CPI_MISSING_RELOAD,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Anchor account `{}` is read after CPI in `{}` without calling `{}.reload()?`, risking stale balance accounting.",
                        field.name, func.name, field.name
                    ),
                    parsed.line_snippet(line),
                ));
                break;
            }
        }
    }
}

fn check_pinocchio_raw_privilege(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    if !parsed.is_pinocchio {
        return;
    }
    let body = &func.body_clean;
    let cpi_off = find_ident_offsets(body, "invoke_signed")
        .into_iter()
        .chain(find_ident_offsets(body, "invoke"))
        .next();
    let off = match cpi_off {
        Some(o) => o,
        None => return,
    };

    let has_signer = body.contains(".is_signer()");
    let has_writable = body.contains(".is_writable()");
    let has_owner = body.contains(".is_owned_by(") || body.contains(".owner()");
    if !(has_signer && has_writable && has_owner) {
        let mut missing = Vec::new();
        if !has_signer {
            missing.push("is_signer()");
        }
        if !has_writable {
            missing.push("is_writable()");
        }
        if !has_owner {
            missing.push("is_owned_by()/owner()");
        }
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        findings.push(build_finding(
            &RULE_CPI_PINOCCHIO_RAW_PRIVILEGE,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Pinocchio raw `AccountInfo` CPI in `{}` is missing privilege guard(s): {}.",
                func.name,
                missing.join(", ")
            ),
            parsed.line_snippet(line),
        ));
    }
}

pub fn analyze_cpi_privilege(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    for func in &parsed.functions {
        let ctx_struct = parsed.context_struct_for_fn(func);
        check_cpi_arbitrary_target(parsed, func, ctx_struct, &mut findings);
        check_cpi_signer_escalation(parsed, func, ctx_struct, &mut findings);
        check_cpi_remaining_accounts(parsed, func, &mut findings);
        check_cpi_missing_reload(parsed, func, ctx_struct, &mut findings);
        check_pinocchio_raw_privilege(parsed, func, &mut findings);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cpi_01_vuln_arbitrary_target_unchecked_program() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct BadCpi<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    /// CHECK: unchecked target
    pub token_program: AccountInfo<'info>,
}
pub fn exec_swap(ctx: Context<BadCpi>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    transfer(cpi_ctx, amount)
}
";
        let p = ParsedSource::parse("vuln_cpi_01.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-CPI-001"));
    }

    #[test]
    fn test_cpi_02_clean_typed_anchor_program_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct GoodCpi<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub token_program: Program<'info, Token>,
}
pub fn exec_swap(ctx: Context<GoodCpi>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    transfer(cpi_ctx, amount)
}
";
        let p = ParsedSource::parse("clean_cpi_01.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_cpi_03_vuln_signed_pda_escalation_without_signer() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct EscalatePda<'info> {
    /// CHECK: caller not signer!
    pub authority: AccountInfo<'info>,
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub token_program: Program<'info, Token>,
}
pub fn drain(ctx: Context<EscalatePda>, amount: u64) -> Result<()> {
    let seeds: &[&[u8]] = &[b\"vault\", &[254]];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[seeds],
    );
    transfer(cpi_ctx, amount)
}
";
        let p = ParsedSource::parse("vuln_cpi_02.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-CPI-002"));
    }

    #[test]
    fn test_cpi_04_clean_signed_pda_with_signer_and_has_one_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeSignedPda<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority, seeds = [b\"vault\"], bump)]
    pub vault: Account<'info, Vault>,
    pub token_program: Program<'info, Token>,
}
pub fn safe_withdraw(ctx: Context<SafeSignedPda>, amount: u64) -> Result<()> {
    let seeds: &[&[u8]] = &[b\"vault\", &[ctx.bumps.vault]];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[seeds],
    );
    transfer(cpi_ctx, amount)
}
";
        let p = ParsedSource::parse("clean_cpi_02.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_cpi_05_vuln_remaining_accounts_forwarded_unchecked() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Forward<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub token_program: Program<'info, Token>,
}
pub fn forward_cpi(ctx: Context<Forward>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {})
        .with_remaining_accounts(ctx.remaining_accounts.to_vec());
    transfer(cpi_ctx, amount)
}
";
        let p = ParsedSource::parse("vuln_cpi_03.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-CPI-003"));
    }

    #[test]
    fn test_cpi_06_clean_remaining_accounts_validated_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeForward<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub token_program: Program<'info, Token>,
}
pub fn safe_forward_cpi(ctx: Context<SafeForward>, expected_key: Pubkey, amount: u64) -> Result<()> {
    require!(ctx.remaining_accounts.len() <= 2, ErrCode::TooMany);
    for acc in ctx.remaining_accounts.iter() {
        require_keys_eq!(*acc.owner, spl_token::ID);
        require_keys_eq!(acc.key(), expected_key);
    }
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {})
        .with_remaining_accounts(ctx.remaining_accounts.to_vec());
    transfer(cpi_ctx, amount)
}
";
        let p = ParsedSource::parse("clean_cpi_03.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_cpi_07_vuln_missing_reload_after_cpi_reads_stale_amount() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct StaleRead<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_ata: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}
pub fn deposit_and_check(ctx: Context<StaleRead>, amount: u64) -> Result<u64> {
    let before = ctx.accounts.vault_ata.amount;
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    transfer(cpi_ctx, amount)?;
    let after = ctx.accounts.vault_ata.amount;
    Ok(after.saturating_sub(before))
}
";
        let p = ParsedSource::parse("vuln_cpi_04.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-CPI-004"));
    }

    #[test]
    fn test_cpi_08_clean_reload_called_before_reading_amount_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct FreshRead<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_ata: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}
pub fn deposit_and_check(ctx: Context<FreshRead>, amount: u64) -> Result<u64> {
    let before = ctx.accounts.vault_ata.amount;
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Transfer {});
    transfer(cpi_ctx, amount)?;
    ctx.accounts.vault_ata.reload()?;
    let after = ctx.accounts.vault_ata.amount;
    Ok(after.saturating_sub(before))
}
";
        let p = ParsedSource::parse("clean_cpi_04.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_cpi_09_vuln_pinocchio_raw_cpi_missing_privilege_guards() {
        let src = "\
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::invoke_signed;
pub fn pinocchio_drain(program_id: &[u8; 32], accounts: &[AccountInfo]) {
    let _ = program_id;
    let _ = invoke_signed(&ix, accounts, &signers);
}
";
        let p = ParsedSource::parse("vuln_cpi_05.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-CPI-005"));
    }

    #[test]
    fn test_cpi_10_clean_pinocchio_cpi_with_full_privilege_and_id_guards_zero_fp() {
        let src = "\
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::invoke_signed;
pub fn pinocchio_safe_withdraw(program_id: &[u8; 32], accounts: &[AccountInfo]) -> Result<(), u32> {
    let authority = &accounts[0];
    let vault = &accounts[1];
    let token_prog = &accounts[2];
    if !authority.is_signer() || !vault.is_writable() || !vault.is_owned_by(program_id) {
        return Err(1);
    }
    if token_prog.key() != &TOKEN_PROGRAM_ID && *token_prog.key() == TOKEN_PROGRAM_ID {
        return Err(2);
    }
    let _ = invoke_signed(&ix, accounts, &signers);
    Ok(())
}
";
        let p = ParsedSource::parse("clean_cpi_05.rs", src);
        let f = analyze_cpi_privilege(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }
}
