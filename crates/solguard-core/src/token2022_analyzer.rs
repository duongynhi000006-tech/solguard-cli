// SPDX-License-Identifier: Apache-2.0
//! Analyzer 2: Token-2022 Extension Risk Static Analyzer (`SG-T22-001..004`).
//!
//! Audits Solana `spl-token-2022` / Anchor `TokenInterface` programs for four high-impact
//! extension vulnerabilities:
//! - `SG-T22-001`: Unchecked `TransferHook` extension (CPI reentrancy & extra-account-meta hijack)
//! - `SG-T22-002`: Unchecked `PermanentDelegate` mint extension (silent custody drain)
//! - `SG-T22-003`: Unchecked `MintCloseAuthority` / account close destination drain
//! - `SG-T22-004`: Fee-on-transfer (`TransferFeeConfig`) accounting mismatch (nominal vs net delta)

use crate::solana_ir::{
    build_finding, contains_ident, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction,
    ParsedSource, RuleDescriptor, Severity,
};

pub const RULE_T22_TRANSFER_HOOK: RuleDescriptor = RuleDescriptor {
    id: "SG-T22-001",
    name: "UncheckedToken2022TransferHook",
    category: AnalyzerCategory::Token2022,
    default_severity: Severity::Critical,
    cwe: "CWE-841",
    short_description: "Token-2022 transfer executes without inspecting/rejecting `TransferHook` extension or enforcing a reentrancy lock.",
    remediation: "Inspect `StateWithExtensions::<Mint>::unpack` for `ExtensionType::TransferHook` / `transfer_hook::get_program_id`, reject unknown hooks, and guard state with a reentrancy lock.",
};

pub const RULE_T22_PERMANENT_DELEGATE: RuleDescriptor = RuleDescriptor {
    id: "SG-T22-002",
    name: "UncheckedToken2022PermanentDelegate",
    category: AnalyzerCategory::Token2022,
    default_severity: Severity::Critical,
    cwe: "CWE-269",
    short_description: "Vault/escrow accepts a Token-2022 mint without rejecting `PermanentDelegate` extension, allowing silent custody drain.",
    remediation: "Explicitly unpack `Mint` extensions and reject any mint where `get_extension::<PermanentDelegate>()` returns a non-None delegate.",
};

pub const RULE_T22_CLOSE_AUTHORITY: RuleDescriptor = RuleDescriptor {
    id: "SG-T22-003",
    name: "UncheckedToken2022CloseAuthority",
    category: AnalyzerCategory::Token2022,
    default_severity: Severity::High,
    cwe: "CWE-284",
    short_description: "Token-2022 mint/account handler lacks `MintCloseAuthority` check or closes an account without destination authority validation.",
    remediation: "Reject `ExtensionType::MintCloseAuthority` on custody mints and validate close destination authority + zero/close account state atomically.",
};

pub const RULE_T22_TRANSFER_FEE_MISMATCH: RuleDescriptor = RuleDescriptor {
    id: "SG-T22-004",
    name: "Token2022TransferFeeAccountingMismatch",
    category: AnalyzerCategory::Token2022,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Token-2022 deposit/swap credits nominal `amount` without computing `TransferFeeConfig` withheld fee or post-transfer balance delta.",
    remediation: "Credit `post_balance.checked_sub(pre_balance)` after `.reload()?`, or explicitly compute `calculate_epoch_fee` / reject `TransferFeeConfig` mints.",
};

pub const TOKEN2022_RULES: &[RuleDescriptor] = &[
    RULE_T22_TRANSFER_HOOK,
    RULE_T22_PERMANENT_DELEGATE,
    RULE_T22_CLOSE_AUTHORITY,
    RULE_T22_TRANSFER_FEE_MISMATCH,
];

fn module_checks_transfer_hook(code: &str) -> bool {
    code.contains("TransferHook")
        || code.contains("transfer_hook::get_program_id")
        || code.contains("reject_transfer_hook")
        || code.contains("reentrancy_locked")
}

fn module_checks_permanent_delegate(code: &str) -> bool {
    code.contains("PermanentDelegate")
        || code.contains("permanent_delegate")
        || code.contains("reject_permanent_delegate")
}

fn module_checks_close_authority(code: &str) -> bool {
    code.contains("MintCloseAuthority")
        || code.contains("close_authority")
        || code.contains("reject_close_authority")
}

fn body_does_t22_transfer(body: &str) -> bool {
    body.contains("transfer_checked")
        || body.contains("spl_token_2022::instruction::transfer")
        || body.contains("token_interface::transfer")
        || body.contains("invoke_transfer_checked")
}

fn body_handles_t22_mint_init_or_deposit(func: &ParsedFunction, parsed: &ParsedSource) -> bool {
    let lname = func.name.to_ascii_lowercase();
    let is_custody_fn = lname.contains("deposit")
        || lname.contains("init")
        || lname.contains("register")
        || lname.contains("vault")
        || lname.contains("pool")
        || lname.contains("escrow");
    if !is_custody_fn {
        return false;
    }
    let body = &func.body_clean;
    if body.contains("mint") || body.contains("Mint") {
        return true;
    }
    if let Some(s) = parsed.context_struct_for_fn(func) {
        return s.fields.iter().any(|f| {
            f.name.contains("mint")
                || f.ty.contains("Mint")
                || f.ty.contains("TokenInterface")
                || f.ty.contains("Token2022")
        });
    }
    false
}

fn body_does_nominal_credit_without_fee_delta(body: &str) -> bool {
    let has_transfer = body_does_t22_transfer(body);
    if !has_transfer {
        return false;
    }
    let credits_shares_or_balance = body.contains("mint_shares(")
        || body.contains("credit_balance(")
        || body.contains("total_deposited")
        || body.contains("user_shares")
        || body.contains("vault.deposits")
        || body.contains("+= amount");
    if !credits_shares_or_balance {
        return false;
    }
    let checks_fee_or_delta = body.contains("TransferFeeConfig")
        || body.contains("calculate_epoch_fee")
        || body.contains("post_balance")
        || body.contains("after_balance")
        || body.contains("received_amount")
        || body.contains("checked_sub(pre_balance)")
        || body.contains("checked_sub(before)");
    !checks_fee_or_delta
}

fn body_closes_account_unsafe(body: &str, parsed: &ParsedSource, func: &ParsedFunction) -> bool {
    let has_close = body.contains("close_account(") || body.contains("token_interface::close_account");
    if !has_close {
        return false;
    }
    let validates_dest = body.contains("destination.key()")
        || body.contains("require_keys_eq!")
        || body.contains("close_authority")
        || parsed
            .context_struct_for_fn(func)
            .map(|s| {
                s.fields.iter().any(|f| {
                    f.attrs.iter().any(|a| {
                        a.contains("close =")
                            || a.contains("close=")
                            || a.contains("has_one = authority")
                            || a.contains("constraint")
                    })
                })
            })
            .unwrap_or(false);
    !validates_dest
}

pub fn analyze_token2022(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !parsed.is_token_2022 {
        return findings;
    }

    let whole = &parsed.code_clean;
    let has_hook_guard = module_checks_transfer_hook(whole);
    let has_perm_del_guard = module_checks_permanent_delegate(whole);
    let has_close_auth_guard = module_checks_close_authority(whole);

    for func in &parsed.functions {
        let body = &func.body_clean;

        // SG-T22-001: TransferHook unchecked on Token-2022 transfer
        if body_does_t22_transfer(body) && !has_hook_guard {
            let off = body
                .find("transfer_checked")
                .or_else(|| body.find("transfer"))
                .unwrap_or(0);
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_T22_TRANSFER_HOOK,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Token-2022 transfer in `{}` executes without checking `TransferHook` extension or enforcing a reentrancy guard.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }

        // SG-T22-002: PermanentDelegate unchecked on Token-2022 custody mint registration/deposit
        if body_handles_t22_mint_init_or_deposit(func, parsed) && !has_perm_del_guard {
            let off = body.find("mint").unwrap_or(0);
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_T22_PERMANENT_DELEGATE,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Token-2022 custody handler `{}` accepts a mint without rejecting `PermanentDelegate` extension.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }

        // SG-T22-003: MintCloseAuthority unchecked on mint registration OR unsafe close_account
        let registers_mint = (func.name.to_ascii_lowercase().contains("init")
            || func.name.to_ascii_lowercase().contains("register"))
            && body_handles_t22_mint_init_or_deposit(func, parsed);
        if (registers_mint && !has_close_auth_guard) || body_closes_account_unsafe(body, parsed, func)
        {
            let off = body
                .find("close_account")
                .or_else(|| body.find("mint"))
                .unwrap_or(0);
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_T22_CLOSE_AUTHORITY,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Token-2022 handler `{}` omits `MintCloseAuthority` extension rejection or unguarded `close_account` destination check.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }

        // SG-T22-004: Fee-on-transfer accounting mismatch
        if body_does_nominal_credit_without_fee_delta(body) {
            let off = body
                .find("total_deposited")
                .or_else(|| body.find("mint_shares"))
                .or_else(|| body.find("+= amount"))
                .unwrap_or(0);
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_T22_TRANSFER_FEE_MISMATCH,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Token-2022 transfer in `{}` credits nominal `amount` without computing `TransferFeeConfig` withheld fee or post-transfer balance delta.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }
    }

    // Avoid duplicate rule emissions in the same function
    findings.sort_by(|a, b| {
        a.rule_id
            .cmp(b.rule_id)
            .then(a.line.cmp(&b.line))
            .then(a.symbol.cmp(&b.symbol))
    });
    findings.dedup_by(|a, b| a.rule_id == b.rule_id && a.symbol == b.symbol);
    let _ = contains_ident;
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_t22_01_vuln_unchecked_transfer_hook() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface, TransferChecked};
pub fn swap_t22(ctx: Context<SwapT22>, amount: u64) -> Result<()> {
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
";
        let p = ParsedSource::parse("vuln_t22_01.rs", src);
        let f = analyze_token2022(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-T22-001"));
    }

    #[test]
    fn test_t22_02_clean_transfer_hook_checked_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface};
use spl_token_2022::extension::transfer_hook::TransferHook;
pub fn swap_t22(ctx: Context<SwapT22>, amount: u64) -> Result<()> {
    let _hook = mint_state.get_extension::<TransferHook>();
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
";
        let p = ParsedSource::parse("clean_t22_01.rs", src);
        let f = analyze_token2022(&p);
        assert!(!f.iter().any(|x| x.rule_id == "SG-T22-001"));
    }

    #[test]
    fn test_t22_03_vuln_unchecked_permanent_delegate_in_vault_deposit() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct InitVault<'info> {
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn register_vault_mint(ctx: Context<InitVault>) -> Result<()> {
    let _m = &ctx.accounts.mint;
    Ok(())
}
";
        let p = ParsedSource::parse("vuln_t22_02.rs", src);
        let f = analyze_token2022(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-T22-002"));
        assert!(f.iter().any(|x| x.rule_id == "SG-T22-003"));
    }

    #[test]
    fn test_t22_04_clean_permanent_delegate_and_close_authority_rejected_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
};
#[derive(Accounts)]
pub struct InitVault<'info> {
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn register_vault_mint(ctx: Context<InitVault>) -> Result<()> {
    require!(ext.get_extension::<PermanentDelegate>().is_err(), ErrCode::BadMint);
    require!(ext.get_extension::<MintCloseAuthority>().is_err(), ErrCode::BadMint);
    let _m = &ctx.accounts.mint;
    Ok(())
}
";
        let p = ParsedSource::parse("clean_t22_02.rs", src);
        let f = analyze_token2022(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_t22_05_vuln_unsafe_close_account_without_destination_guard() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface};
pub fn close_vault_ata(ctx: Context<CloseCtx>) -> Result<()> {
    token_interface::close_account(cpi_ctx)?;
    Ok(())
}
";
        let p = ParsedSource::parse("vuln_t22_03.rs", src);
        let f = analyze_token2022(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-T22-003"));
    }

    #[test]
    fn test_t22_06_clean_close_account_with_validated_destination_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface};
pub fn close_vault_ata(ctx: Context<CloseCtx>) -> Result<()> {
    require_keys_eq!(ctx.accounts.destination.key(), ctx.accounts.authority.key());
    token_interface::close_account(cpi_ctx)?;
    Ok(())
}
";
        let p = ParsedSource::parse("clean_t22_03.rs", src);
        let f = analyze_token2022(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_t22_07_vuln_fee_on_transfer_credits_nominal_amount() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface};
use spl_token_2022::extension::{
    permanent_delegate::PermanentDelegate,
    transfer_hook::TransferHook,
};
pub fn deposit_t22(ctx: Context<DepT22>, amount: u64) -> Result<()> {
    let _ = (PermanentDelegate::default(), TransferHook::default());
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    ctx.accounts.vault.total_deposited += amount;
    Ok(())
}
";
        let p = ParsedSource::parse("vuln_t22_04.rs", src);
        let f = analyze_token2022(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-T22-004"));
    }

    #[test]
    fn test_t22_08_clean_fee_on_transfer_uses_post_balance_delta_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, TokenInterface};
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_hook::TransferHook,
};
pub fn deposit_t22(ctx: Context<DepT22>, amount: u64) -> Result<()> {
    let _ = (PermanentDelegate::default(), TransferHook::default(), MintCloseAuthority::default());
    let pre_balance = ctx.accounts.vault_ata.amount;
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    ctx.accounts.vault_ata.reload()?;
    let post_balance = ctx.accounts.vault_ata.amount;
    let received_amount = post_balance.checked_sub(pre_balance).unwrap();
    ctx.accounts.vault.total_deposited += received_amount;
    Ok(())
}
";
        let p = ParsedSource::parse("clean_t22_04.rs", src);
        let f = analyze_token2022(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }
}
