// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Machine-Applicable OASIS SARIF v2.1.0 `results[].fixes[]` & `--emit-patch` Deterministic
//! RFC Unified-Diff Remediation Engine (`SolGuard CLI v1.8.0`).
//!
//! Synthesizes line-exact, machine-applicable OASIS SARIF 2.1.0 `fix` objects (directly
//! consumable by GitHub Code Scanning and VS Code SARIF Viewer) AND standard `git apply` /
//! `patch -p1` unified-diff hunks for high-confidence Solana vulnerabilities:
//!   - Missing Signer (`SG-SLV-001`, `SG-CPI-002`, `SG-V13-002`, `SG-V14-002`)
//!   - Missing Owner (`SG-SLV-003`, `SG-PDA-003`, `SG-V17-001`)
//!   - Unchecked Arithmetic / Rounding / Slippage (`SG-VLT-002`, `SG-PRG-001`, `SG-PRG-002`, `SG-V16-004`, `SG-RCB-001`)
//!   - Token-2022 `TransferFee` Balance-Delta (`SG-V18-002`, `SG-T22-004`)
//!   - Token-2022 Dangerous Extensions & Transfer-Hook Guards (`SG-V18-001`, `SG-V18-003`, `SG-V18-004`, `SG-T22-001`, `SG-T22-002`, `SG-T22-005`, `SG-V15-003`, `SG-V17-005`)
//!   - Account `realloc` / `resize` Zero-Init & Rent-Exemption (`SG-V18-005`, `SG-MEM-001`)
//!   - Arbitrary CPI Target, Missing Reload, Unverified Sysvar & `remaining_accounts` Guards (`SG-CPI-001`, `SG-CPI-004`, `SG-SLV-008`, `SG-V17-002`, `SG-V17-003`)
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, Pure-ASCII LF output.

use crate::solana_ir::{Finding, Severity};
use crate::{sha256_bytes, to_hex_lower};
use std::collections::BTreeMap;

pub const UNIFIED_DIFF_CONTEXT_LINES: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarifRegion {
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarifReplacement {
    pub deleted_region: SarifRegion,
    pub inserted_text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarifArtifactChange {
    pub artifact_uri: String,
    pub replacements: Vec<SarifReplacement>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarifFix {
    pub description: String,
    pub artifact_changes: Vec<SarifArtifactChange>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchEmissionReport {
    pub files_patched: usize,
    pub hunks_emitted: usize,
    pub fixes_applied: usize,
    pub fixes_skipped_overlap: usize,
    pub unified_diff: String,
    pub diff_sha256: String,
}

fn leading_indent(line: &str) -> String {
    let mut out = String::new();
    for ch in line.chars() {
        if ch == ' ' || ch == '\t' {
            out.push(ch);
        } else {
            break;
        }
    }
    out
}

fn sanitize_ascii_line(line: &str) -> String {
    line.chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect()
}

fn full_line_region(line_no: usize, orig_line: &str) -> SarifRegion {
    let ln = if line_no == 0 { 1 } else { line_no };
    let end_col = orig_line.chars().count().saturating_add(1).max(2);
    SarifRegion {
        start_line: ln,
        start_column: 1,
        end_line: ln,
        end_column: end_col,
    }
}

pub(crate) fn make_single_line_fix(
    file_uri: &str,
    line_no: usize,
    orig_line: &str,
    description: String,
    inserted_text: String,
) -> SarifFix {
    SarifFix {
        description,
        artifact_changes: vec![SarifArtifactChange {
            artifact_uri: file_uri.to_string(),
            replacements: vec![SarifReplacement {
                deleted_region: full_line_region(line_no, orig_line),
                inserted_text,
            }],
        }],
    }
}

fn infer_iter_var(raw_lines: &[&str], line_no: usize) -> String {
    let start = line_no.saturating_sub(6);
    let end = line_no.min(raw_lines.len());
    for ln in raw_lines[start..end].iter().rev() {
        let trimmed = ln.trim();
        if let Some(rest) = trimmed.strip_prefix("for ") {
            if let Some(var) = rest.split_whitespace().next() {
                let clean = var.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                if !clean.is_empty() && clean != "_" {
                    return clean.to_string();
                }
            }
        }
    }
    "acc".to_string()
}

fn infer_account_ident(orig_line: &str, fallback: &str) -> String {
    if let Some(pos) = orig_line.find(".resize(") {
        let before = orig_line[..pos].trim_end();
        let ident: String = before
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if !ident.is_empty() {
            return ident;
        }
    }
    if let Some(pos) = orig_line.find(".realloc(") {
        let before = orig_line[..pos].trim_end();
        let ident: String = before
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if !ident.is_empty() {
            return ident;
        }
    }
    fallback.to_string()
}

fn rewrite_compound_checked_math(orig_line: &str) -> Option<String> {
    let indent = leading_indent(orig_line);
    let trimmed = orig_line.trim();
    if let Some(idx) = trimmed.find(" += ") {
        let lhs = trimmed[..idx].trim();
        let rhs = trimmed[idx + 4..].trim().trim_end_matches(';').trim();
        if !lhs.is_empty() && !rhs.is_empty() && !lhs.starts_with('*') {
            return Some(format!(
                "{}{} = {}.checked_add({}).ok_or(ProgramError::ArithmeticOverflow)?;",
                indent, lhs, lhs, rhs
            ));
        }
    }
    if let Some(idx) = trimmed.find(" -= ") {
        let lhs = trimmed[..idx].trim();
        let rhs = trimmed[idx + 4..].trim().trim_end_matches(';').trim();
        if !lhs.is_empty() && !rhs.is_empty() && !lhs.starts_with('*') {
            return Some(format!(
                "{}{} = {}.checked_sub({}).ok_or(ProgramError::ArithmeticOverflow)?;",
                indent, lhs, lhs, rhs
            ));
        }
    }
    None
}

fn find_line_in_window(raw_lines: &[&str], center_line: usize, needle: &str) -> Option<(usize, String)> {
    let start = center_line.saturating_sub(1);
    let end = (center_line + 14).min(raw_lines.len());
    for idx in start..end {
        if raw_lines[idx].contains(needle) {
            return Some((idx + 1, sanitize_ascii_line(raw_lines[idx])));
        }
    }
    None
}

/// Synthesizes an OASIS SARIF 2.1.0 machine-applicable `SarifFix` for a single finding when
/// a deterministic, high-confidence remediation exists for the exact source line.
pub fn synthesize_fix_for_finding(
    finding: &Finding,
    raw_lines: &[&str],
) -> Option<SarifFix> {
    if raw_lines.is_empty() || finding.line == 0 || finding.line > raw_lines.len() {
        return None;
    }
    let orig_line = sanitize_ascii_line(raw_lines[finding.line - 1]);
    if orig_line.trim().is_empty() {
        return None;
    }
    let indent = leading_indent(&orig_line);

    match finding.rule_id {
        // --------------------------------------------------------------------
        // 1. Missing Signer (SG-SLV-001, SG-CPI-002, SG-V13-002, SG-V14-002)
        // --------------------------------------------------------------------
        "SG-SLV-001" | "SG-CPI-002" | "SG-V13-002" | "SG-V14-002" => {
            if orig_line.contains("AccountInfo<'info>") {
                let replaced = orig_line.replacen("AccountInfo<'info>", "Signer<'info>", 1);
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Enforce Anchor `Signer<'info>` constraint on `{}` to prevent unauthorized invocation ({}).",
                        finding.symbol, finding.rule_id
                    ),
                    replaced,
                ));
            }
            if orig_line.contains("UncheckedAccount<'info>") {
                let replaced = orig_line.replacen("UncheckedAccount<'info>", "Signer<'info>", 1);
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Replace `UncheckedAccount<'info>` with `Signer<'info>` on `{}` ({}).",
                        finding.symbol, finding.rule_id
                    ),
                    replaced,
                ));
            }
            // Pinocchio or native body line: inject runtime `is_signer` guard before the sink
            if orig_line.trim_start().starts_with("pub fn ") || orig_line.trim_start().starts_with("fn ") {
                if let Some((ln, body_line)) = find_line_in_window(raw_lines, finding.line + 1, "CpiContext::new_with_signer")
                    .or_else(|| find_line_in_window(raw_lines, finding.line + 1, "invoke_signed"))
                    .or_else(|| find_line_in_window(raw_lines, finding.line + 1, "borrow_mut_lamports"))
                {
                    let bi = leading_indent(&body_line);
                    let guard = if finding.rule_id == "SG-V13-002" {
                        format!(
                            "{}if !authority.is_signer() || !vault.is_owned_by(program_id) {{ return Err(ProgramError::MissingRequiredSignature.into()); }}\n{}",
                            bi, body_line
                        )
                    } else {
                        format!(
                            "{}require!(ctx.accounts.authority.is_signer, ProgramError::MissingRequiredSignature);\n{}",
                            bi, body_line
                        )
                    };
                    return Some(make_single_line_fix(
                        &finding.file_uri,
                        ln,
                        &body_line,
                        format!(
                            "Insert mandatory signer verification prior to privileged operation in `{}` ({}).",
                            finding.symbol, finding.rule_id
                        ),
                        guard,
                    ));
                }
                return None;
            }
            let guard = if finding.rule_id == "SG-V13-002" {
                format!(
                    "{}if !authority.is_signer() || !vault.is_owned_by(program_id) {{ return Err(ProgramError::MissingRequiredSignature.into()); }}\n{}",
                    indent, orig_line
                )
            } else {
                format!(
                    "{}if !authority.is_signer {{ return Err(ProgramError::MissingRequiredSignature.into()); }}\n{}",
                    indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Insert fail-closed `is_signer` authorization guard before `{}` ({}).",
                    finding.symbol, finding.rule_id
                ),
                guard,
            ))
        }

        // --------------------------------------------------------------------
        // 2. Missing Owner Check (SG-SLV-003, SG-PDA-003, SG-V17-001)
        // --------------------------------------------------------------------
        "SG-SLV-003" | "SG-PDA-003" | "SG-V17-001" => {
            if orig_line.contains("UncheckedAccount<'info>") || orig_line.contains("AccountInfo<'info>") {
                let inserted = format!(
                    "{}#[account(owner = crate::ID)]\n{}",
                    indent, orig_line
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Pin expected program owner via `#[account(owner = crate::ID)]` on `{}` ({}).",
                        finding.symbol, finding.rule_id
                    ),
                    inserted,
                ));
            }
            let acc_var = if finding.rule_id == "SG-V17-001" {
                infer_iter_var(raw_lines, finding.line)
            } else {
                "account".to_string()
            };
            let inserted = format!(
                "{}require_keys_eq!(*{}.owner, *ctx.program_id);\n{}",
                indent, acc_var, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Verify `{}.owner == ctx.program_id` prior to deserializing raw account data ({}).",
                    acc_var, finding.rule_id
                ),
                inserted,
            ))
        }

        // --------------------------------------------------------------------
        // 3. Unchecked Arithmetic / Rounding / Slippage
        // --------------------------------------------------------------------
        "SG-VLT-002" => {
            if let Some((ln, div_line)) = find_line_in_window(raw_lines, finding.line, ".checked_div(") {
                let replaced = div_line.replacen(".checked_div(", ".div_ceil(", 1);
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    ln,
                    &div_line,
                    format!(
                        "Use protocol-favorable ceiling division `.div_ceil(...)` in `{}` (SG-VLT-002).",
                        finding.symbol
                    ),
                    replaced,
                ));
            }
            if let Some((ln, ceil_line)) = find_line_in_window(raw_lines, finding.line, ".div_ceil(") {
                let replaced = ceil_line.replacen(".div_ceil(", ".checked_div(", 1);
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    ln,
                    &ceil_line,
                    format!(
                        "Use protocol-favorable floor division `.checked_div(...)` for user payout in `{}` (SG-VLT-002).",
                        finding.symbol
                    ),
                    replaced,
                ));
            }
            None
        }
        "SG-PRG-001" => {
            if let Some((ln, f_line)) = find_line_in_window(raw_lines, finding.line, "funding_rate") {
                let bi = leading_indent(&f_line);
                let inserted = format!(
                    "{}\n{}let funding_rate = funding_rate.clamp(-MAX_FUNDING_RATE_BPS, MAX_FUNDING_RATE_BPS);",
                    f_line, bi
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    ln,
                    &f_line,
                    format!(
                        "Clamp per-interval `funding_rate` within `[-MAX_FUNDING_RATE_BPS, MAX_FUNDING_RATE_BPS]` in `{}` (SG-PRG-001).",
                        finding.symbol
                    ),
                    inserted,
                ));
            }
            None
        }
        "SG-PRG-002" | "SG-V16-004" => {
            if orig_line.contains("min_amount_out: 0") {
                let replaced = orig_line.replacen("min_amount_out: 0", "min_amount_out", 1);
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Replace hardcoded zero `min_amount_out: 0` with caller-validated slippage floor in `{}` ({}).",
                        finding.symbol, finding.rule_id
                    ),
                    replaced,
                ));
            }
            if orig_line.trim_start().starts_with("pub fn ") || orig_line.trim_start().starts_with("fn ") {
                if let Some((ln, body_line)) = find_line_in_window(raw_lines, finding.line + 1, "amount_out") {
                    let bi = leading_indent(&body_line);
                    let inserted = format!(
                        "{}require!(min_amount_out > 0, ProgramError::InvalidArgument);\n{}",
                        bi, body_line
                    );
                    return Some(make_single_line_fix(
                        &finding.file_uri,
                        ln,
                        &body_line,
                        format!(
                            "Enforce positive `min_amount_out > 0` slippage floor in `{}` ({}).",
                            finding.symbol, finding.rule_id
                        ),
                        inserted,
                    ));
                }
                return None;
            }
            let inserted = format!(
                "{}require!(min_amount_out > 0 && amount_out >= min_amount_out, ProgramError::InvalidArgument);\n{}",
                indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce positive slippage floor `min_amount_out > 0` before executing swap in `{}` ({}).",
                    finding.symbol, finding.rule_id
                ),
                inserted,
            ))
        }
        "SG-RCB-001" => {
            if let Some(checked) = rewrite_compound_checked_math(&orig_line) {
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Replace unchecked arithmetic with overflow-safe `checked_*` scaling in `{}` (SG-RCB-001).",
                        finding.symbol
                    ),
                    checked,
                ));
            }
            None
        }

        // --------------------------------------------------------------------
        // 4. Token-2022 TransferFee Actual-Received Balance-Delta
        // --------------------------------------------------------------------
        "SG-V18-002" | "SG-T22-004" => {
            if orig_line.contains("checked_add(amount)") {
                let replaced = orig_line.replacen("checked_add(amount)", "checked_add(actual_received)", 1);
                let inserted = format!(
                    "{}ctx.accounts.vault_ata.reload()?;\n{}let actual_received = ctx.accounts.vault_ata.amount.checked_sub(balance_before).ok_or(ProgramError::ArithmeticOverflow)?;\n{}",
                    indent, indent, replaced
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Reload vault token account and credit post-fee `actual_received = balance_after - balance_before` instead of raw `amount` ({}).",
                        finding.rule_id
                    ),
                    inserted,
                ));
            }
            if orig_line.contains("saturating_add(amount)") {
                let replaced = orig_line.replacen("saturating_add(amount)", "checked_add(actual_received).ok_or(ProgramError::ArithmeticOverflow)?", 1);
                let inserted = format!(
                    "{}ctx.accounts.vault_ata.reload()?;\n{}let actual_received = ctx.accounts.vault_ata.amount.checked_sub(balance_before).ok_or(ProgramError::ArithmeticOverflow)?;\n{}",
                    indent, indent, replaced
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Credit post-fee balance delta `actual_received` with checked arithmetic instead of nominal `amount` ({}).",
                        finding.rule_id
                    ),
                    inserted,
                ));
            }
            if orig_line.contains("+= amount") {
                let lhs = orig_line
                    .split("+= amount")
                    .next()
                    .unwrap_or("")
                    .trim();
                let inserted = format!(
                    "{}ctx.accounts.vault_ata.reload()?;\n{}let actual_received = ctx.accounts.vault_ata.amount.checked_sub(balance_before).ok_or(ProgramError::ArithmeticOverflow)?;\n{}{} = {}.checked_add(actual_received).ok_or(ProgramError::ArithmeticOverflow)?;",
                    indent, indent, indent, lhs, lhs
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Replace nominal `+= amount` with post-reload balance-delta `checked_add(actual_received)` ({}).",
                        finding.rule_id
                    ),
                    inserted,
                ));
            }
            if orig_line.contains("balance_after") || orig_line.contains("post_balance") {
                let inserted = format!(
                    "{}ctx.accounts.vault_ata.reload()?;\n{}",
                    indent, orig_line
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Reload token account prior to reading `balance_after` so `TransferFeeConfig` delta reflects post-CPI state ({}).",
                        finding.rule_id
                    ),
                    inserted,
                ));
            }
            let inserted = format!(
                "{}let balance_before = ctx.accounts.vault_ata.amount;\n{}\n{}ctx.accounts.vault_ata.reload()?;\n{}let actual_received = ctx.accounts.vault_ata.amount.checked_sub(balance_before).ok_or(ProgramError::ArithmeticOverflow)?;",
                indent, orig_line, indent, indent
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Measure post-transfer balance delta (`balance_after - balance_before` after `.reload()?`) around Token-2022 transfer ({}).",
                    finding.rule_id
                ),
                inserted,
            ))
        }

        // --------------------------------------------------------------------
        // 5. Token-2022 Dangerous Extensions & TransferHook Guards
        // --------------------------------------------------------------------
        "SG-V18-001" => {
            if orig_line.contains("ExtensionType::PermanentDelegate => Ok(())") {
                let replaced = orig_line.replacen(
                    "ExtensionType::PermanentDelegate => Ok(())",
                    "ExtensionType::PermanentDelegate => Err(ProgramError::InvalidAccountData.into())",
                    1,
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Reject Token-2022 `ExtensionType::PermanentDelegate` instead of returning `Ok(())` (SG-V18-001).".to_string(),
                    replaced,
                ));
            }
            if orig_line.contains("ExtensionType::DefaultAccountState => Ok(())") {
                let replaced = orig_line.replacen(
                    "ExtensionType::DefaultAccountState => Ok(())",
                    "ExtensionType::DefaultAccountState => Err(ProgramError::InvalidAccountData.into())",
                    1,
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Reject Token-2022 `ExtensionType::DefaultAccountState` (Frozen) instead of returning `Ok(())` (SG-V18-001).".to_string(),
                    replaced,
                ));
            }
            let inserted = format!(
                "{}\n{}if let Ok(pd) = mint.get_extension::<PermanentDelegate>() {{ require!(Option::<Pubkey>::from(pd.delegate).is_none(), ProgramError::InvalidAccountData); }}\n{}if let Ok(das) = mint.get_extension::<DefaultAccountState>() {{ require!(das.state != AccountState::Frozen as u8, ProgramError::InvalidAccountData); }}",
                orig_line, indent, indent
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                "Enforce rejection of `PermanentDelegate` and `DefaultAccountState::Frozen` on Token-2022 mint (SG-V18-001).".to_string(),
                inserted,
            ))
        }
        "SG-V18-003" => {
            let inserted = format!(
                "{}\n{}require!(mint.get_extension::<MintCloseAuthority>().is_err(), ProgramError::InvalidAccountData);\n{}require!(mint.get_extension::<ConfidentialTransferMint>().is_err(), ProgramError::InvalidAccountData);",
                orig_line, indent, indent
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                "Reject `MintCloseAuthority` and `ConfidentialTransferMint` extensions before collateral/LP accounting (SG-V18-003).".to_string(),
                inserted,
            ))
        }
        "SG-V18-004" => {
            if orig_line.contains("TransferHookAccount") {
                let inserted = format!(
                    "{}\n{}require!(bool::from(ext.transferring), ProgramError::InvalidAccountData);",
                    orig_line, indent
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Assert `bool::from(ext.transferring)` in Transfer-Hook callback to block direct spoofed calls (SG-V18-004).".to_string(),
                    inserted,
                ));
            }
            let inserted = format!(
                "{}require!(!vault.reentrancy_locked, ProgramError::InvalidAccountData);\n{}vault.reentrancy_locked = true;\n{}require_keys_eq!(*hook_program.key, transfer_hook::get_program_id(&mint));\n{}ExtraAccountMetaList::check_account_infos::<ExecuteInstruction>(&extra_accounts)?;\n{}",
                indent, indent, indent, indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                "Verify `transfer_hook::get_program_id`, validate `ExtraAccountMetaList`, and enforce `reentrancy_locked` guard before Transfer-Hook CPI (SG-V18-004).".to_string(),
                inserted,
            ))
        }
        "SG-T22-001" | "SG-T22-002" | "SG-T22-005" | "SG-V15-003" => {
            let inserted = format!(
                "{}require!(mint.get_extension::<PermanentDelegate>().is_err() && mint.get_extension::<TransferHook>().is_err(), ProgramError::InvalidAccountData);\n{}",
                indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Reject unsafe Token-2022 `PermanentDelegate` and `TransferHook` mint extensions ({}).",
                    finding.rule_id
                ),
                inserted,
            ))
        }
        "SG-V17-005" => {
            let inserted = format!(
                "{}let (expected_metas, _) = Pubkey::find_program_address(&[b\"extra-account-metas\", mint.key().as_ref()], &hook_program_id);\n{}require_keys_eq!(extra_account_metas.key(), expected_metas);\n{}",
                indent, indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                "Derive and pin canonical `[b\"extra-account-metas\", mint.key()]` PDA before trusting hook extra accounts (SG-V17-005).".to_string(),
                inserted,
            ))
        }

        // --------------------------------------------------------------------
        // 6. Account `realloc` / `resize` Zero-Init & Rent-Exemption
        // --------------------------------------------------------------------
        "SG-MEM-001" => {
            // Check current line AND preceding 1..=4 attribute lines (Anchor `#[account(..., realloc::zero = false)]` sits above the field line)
            let win_start = finding.line.saturating_sub(5);
            let win_end = finding.line.min(raw_lines.len());
            for idx in (win_start..win_end).rev() {
                let candidate = sanitize_ascii_line(raw_lines[idx]);
                if candidate.contains("realloc::zero = false") {
                    let replaced = candidate.replacen("realloc::zero = false", "realloc::zero = true", 1);
                    return Some(make_single_line_fix(
                        &finding.file_uri,
                        idx + 1,
                        &candidate,
                        "Enable Anchor `realloc::zero = true` to zero-initialize expanded account memory (SG-MEM-001).".to_string(),
                        replaced,
                    ));
                }
                if candidate.contains("realloc::zero=false") {
                    let replaced = candidate.replacen("realloc::zero=false", "realloc::zero=true", 1);
                    return Some(make_single_line_fix(
                        &finding.file_uri,
                        idx + 1,
                        &candidate,
                        "Enable Anchor `realloc::zero=true` to zero-initialize expanded account memory (SG-MEM-001).".to_string(),
                        replaced,
                    ));
                }
            }
            if orig_line.contains(".realloc(") {
                let acct = infer_account_ident(&orig_line, "acc");
                let fixed_call = orig_line.replacen(", false)", ", true)", 1);
                let inserted = format!(
                    "{}let min_rent = Rent::get()?.minimum_balance(new_len);\n{}require!({}.lamports() >= min_rent, ProgramError::AccountNotRentExempt);\n{}",
                    indent, indent, acct, fixed_call
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Enforce `Rent::get()?.minimum_balance(new_len)` and `zero_init = true` on `.realloc()` (SG-MEM-001).".to_string(),
                    inserted,
                ));
            }
            None
        }
        "SG-V18-005" => {
            let acct = infer_account_ident(&orig_line, "account");
            if orig_line.contains(".resize(") {
                let inserted = format!(
                    "{}require!(new_len.saturating_sub({}.data_len()) <= MAX_PERMITTED_DATA_INCREASE, ProgramError::InvalidRealloc);\n{}let min_rent = Rent::get()?.minimum_balance(new_len);\n{}require!({}.lamports() >= min_rent, ProgramError::AccountNotRentExempt);\n{}",
                    indent, acct, indent, indent, acct, orig_line
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Enforce `MAX_PERMITTED_DATA_INCREASE` bound and `Rent::get()?.minimum_balance(new_len)` rent floor before `.resize()` (SG-V18-005).".to_string(),
                    inserted,
                ));
            }
            if orig_line.contains(".realloc(") {
                let inserted = format!(
                    "{}{{ let mut data = {}.try_borrow_mut_data()?; if new_len < data.len() {{ data[new_len..].fill(0); }} }}\n{}",
                    indent, acct, orig_line
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Zero truncated tail bytes (`data[new_len..].fill(0)`) prior to shrinking `.realloc()` and refunding excess lamports (SG-V18-005).".to_string(),
                    inserted,
                ));
            }
            None
        }

        // --------------------------------------------------------------------
        // 7. Arbitrary CPI Target, Missing Reload, Unverified Sysvar, Remaining Mut
        // --------------------------------------------------------------------
        "SG-CPI-001" => {
            if orig_line.contains("UncheckedAccount<'info>") {
                let replaced = orig_line.replacen("UncheckedAccount<'info>", "Program<'info, ExpectedProgram>", 1);
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Replace `UncheckedAccount<'info>` CPI target with typed `Program<'info, ExpectedProgram>` (SG-CPI-001).".to_string(),
                    replaced,
                ));
            }
            if orig_line.contains("AccountInfo<'info>") {
                let replaced = orig_line.replacen("AccountInfo<'info>", "Program<'info, ExpectedProgram>", 1);
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Replace raw `AccountInfo<'info>` CPI target with typed `Program<'info, ExpectedProgram>` (SG-CPI-001).".to_string(),
                    replaced,
                ));
            }
            let inserted = format!(
                "{}require_keys_eq!(*program.key, EXPECTED_PROGRAM_ID);\n{}",
                indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                "Pin CPI target program key against `EXPECTED_PROGRAM_ID` before invoking (SG-CPI-001).".to_string(),
                inserted,
            ))
        }
        "SG-CPI-004" => {
            let inserted = format!(
                "{}ctx.accounts.vault_ata.reload()?;\n{}",
                indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                "Reload deserialized Anchor account via `.reload()?` after CPI mutation before reading balance (SG-CPI-004).".to_string(),
                inserted,
            ))
        }
        "SG-SLV-008" => {
            if orig_line.contains("AccountInfo<'info>") {
                let replaced = orig_line.replacen("AccountInfo<'info>", "Sysvar<'info, Rent>", 1);
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Bind sysvar account with typed Anchor `Sysvar<'info, ...>` instead of raw `AccountInfo` (SG-SLV-008).".to_string(),
                    replaced,
                ));
            }
            if orig_line.contains("UncheckedAccount<'info>") {
                let replaced = orig_line.replacen("UncheckedAccount<'info>", "Sysvar<'info, Rent>", 1);
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    "Bind sysvar account with typed Anchor `Sysvar<'info, ...>` instead of `UncheckedAccount` (SG-SLV-008).".to_string(),
                    replaced,
                ));
            }
            None
        }
        "SG-V17-002" => {
            let acc_var = infer_iter_var(raw_lines, finding.line);
            let inserted = format!(
                "{}require!({}.is_writable, ProgramError::InvalidAccountData);\n{}require!(seen_keys.insert({}.key()), ProgramError::InvalidArgument);\n{}",
                indent, acc_var, indent, acc_var, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Verify `{}.is_writable` and deduplicate keys via `seen_keys.insert(...)` prior to mutable borrow (SG-V17-002).",
                    acc_var
                ),
                inserted,
            ))
        }
        "SG-V17-003" => {
            let inserted = format!(
                "{}require_keys_eq!(*callee.key, ALLOWED_CPI_PROGRAM);\n{}",
                indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                "Pin dynamic CPI target extracted from `remaining_accounts` against `ALLOWED_CPI_PROGRAM` (SG-V17-003).".to_string(),
                inserted,
            ))
        }

        // --------------------------------------------------------------------
        // 8. Suite 19: Interprocedural CPI Taint & Anchor 0.30/0.31 Safety (SG-V19-001..005)
        // --------------------------------------------------------------------
        "SG-V19-001" => {
            let inserted = format!(
                "{}for acc in cpi_accounts.iter() {{ require!(acc.is_signer && *acc.owner == *expected_owner, ProgramError::IllegalOwner); }}\n{}require_keys_eq!(*target_program.key, EXPECTED_CPI_PROGRAM_ID);\n{}",
                indent, indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Verify owner/signer privilege on forwarded `remaining_accounts` and pin `EXPECTED_CPI_PROGRAM_ID` prior to CPI in `{}` (SG-V19-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V19-002" => {
            let inserted = format!(
                "{}\n{}require_keys_eq!(state.authority, ctx.accounts.authority.key(), ProgramError::IllegalOwner);\n{}require!(ctx.accounts.authority.is_signer, ProgramError::MissingRequiredSignature);",
                orig_line, indent, indent
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `authority` key equality and signer check immediately after zero-copy `AccountLoader` borrow in `{}` (SG-V19-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V19-003" => {
            let inserted = format!(
                "{}require_keys_eq!(*ctx.accounts.token_program.key, spl_token_2022::ID);\n{}require_keys_eq!(ctx.accounts.authority.key(), expected_mint_authority);\n{}",
                indent, indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `token_program` (`spl_token_2022::ID`) and expected `mint_authority` before Anchor `InterfaceAccount` token CPI in `{}` (SG-V19-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V19-004" => {
            let inserted = format!(
                "{}let (_expected_pda, canonical_bump) = Pubkey::find_program_address(&[b\"vault\"], ctx.program_id);\n{}require_eq!(vault_bump, canonical_bump, ProgramError::InvalidSeeds);\n{}",
                indent, indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Derive and assert `canonical_bump` via `Pubkey::find_program_address` prior to `invoke_signed` in `{}` (SG-V19-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V19-005" => {
            if finding.message.contains(".reload()")
                || orig_line.contains(".amount")
                || orig_line.contains(".supply")
            {
                let target_expr = infer_reload_target_expr(&orig_line);
                let inserted = format!(
                    "{}{}.reload()?;\n{}",
                    indent, target_expr, orig_line
                );
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Call `{}.reload()?` after CPI mutation before reading post-CPI `.amount`/`.supply` in `{}` (SG-V19-005).",
                        target_expr, finding.symbol
                    ),
                    inserted,
                ));
            }
            let var_name = infer_let_binding_var(&orig_line).unwrap_or_else(|| "state".to_string());
            let inserted = format!(
                "{}\n{}require!(!{}.is_initialized, ProgramError::AccountAlreadyInitialized);\n{}{}.is_initialized = true;",
                orig_line, indent, var_name, indent, var_name
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Guard Anchor `init_if_needed` `AccountLoader` with explicit `{}.is_initialized` check in `{}` (SG-V19-005).",
                    var_name, finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V20-001" => {
            let inserted = format!(
                "{}let _expected_extra_metas = get_extra_account_metas_address(&mint_key, program_id);\n{}require_keys_eq!(*extra_metas.key, _expected_extra_metas);\n{}require!(extra_metas.owner == program_id && !reentrancy_guard, ProgramError::InvalidAccountData);\n{}",
                indent, indent, indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Verify canonical `extra_account_metas` PDA and enforce `reentrancy_guard` before Token-2022 transfer-hook execution in `{}` (SG-V20-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V20-002" => {
            let patched_orig = orig_line
                .replace("= None;", "= Some(expected_auditor_pubkey);")
                .replace("auditor_elgamal_pubkey: None", "auditor_elgamal_pubkey: Some(expected_auditor_pubkey)")
                .replace("OptionalNonZeroElGamalPubkey::default()", "OptionalNonZeroElGamalPubkey::try_from(Some(expected_auditor_pubkey))?");
            let inserted = if patched_orig != orig_line {
                format!(
                    "{}\n{}require!(auditor_elgamal_pubkey.is_some(), ProgramError::InvalidAccountData);\n{}verify_proof_context(proof_ctx, &zk_elgamal_proof_program::ID)?;",
                    patched_orig, indent, indent
                )
            } else {
                format!(
                    "{}require!(auditor_elgamal_pubkey.is_some(), ProgramError::InvalidAccountData);\n{}verify_proof_context(proof_ctx, &zk_elgamal_proof_program::ID)?;\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Require non-zero `auditor_elgamal_pubkey` and verify ZK ElGamal `ProofContextState` in `{}` (SG-V20-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V20-003" => {
            let unique_prefix = format!("b\"v20_{}\"", finding.symbol);
            let mut fixed_line = orig_line.clone();
            if fixed_line.contains(".concat()") {
                let mut rewrote_concat = false;
                for call_pat in ["find_program_address(&[", "create_program_address(&["] {
                    if fixed_line.contains(call_pat) {
                        let repl = format!(
                            "{}&(b\"v20_delim\".len() as u16).to_le_bytes(), b\":\", ",
                            call_pat
                        );
                        fixed_line = fixed_line.replacen(call_pat, &repl, 1);
                        rewrote_concat = true;
                        break;
                    }
                }
                if !rewrote_concat {
                    return None;
                }
                return Some(make_single_line_fix(
                    &finding.file_uri,
                    finding.line,
                    &orig_line,
                    format!(
                        "Inject explicit byte-length prefix and delimiter seed inside PDA seed slice to prevent `.concat()` collision in `{}` (SG-V20-003).",
                        finding.symbol
                    ),
                    fixed_line,
                ));
            }
            for gen_pfx in [
                "b\"vault\"",
                "b\"state\"",
                "b\"escrow\"",
                "b\"pool\"",
                "b\"user\"",
                "b\"account\"",
            ] {
                if fixed_line.contains(gen_pfx) {
                    fixed_line = fixed_line.replacen(gen_pfx, &unique_prefix, 1);
                    break;
                }
            }
            if fixed_line == orig_line {
                return None;
            }
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Assign unique instruction-scoped PDA domain prefix `{}` to eliminate cross-instruction seed collision in `{}` (SG-V20-003).",
                    unique_prefix, finding.symbol
                ),
                fixed_line,
            ))
        }
        "SG-V20-004" => {
            let tbl_var = infer_let_binding_var(&orig_line).unwrap_or_else(|| "table".to_string());
            let win_lo = finding.line.saturating_sub(6);
            let win_hi = (finding.line + 4).min(raw_lines.len());
            let nearby = raw_lines[win_lo..win_hi].join("\n");
            let has_owner = nearby.contains("address_lookup_table::program::ID")
                || nearby.contains("address_lookup_table::program::check_id");
            let inserted = if has_owner {
                format!(
                    "{}\n{}require!({}.meta.authority == Some(expected_authority) && {}.meta.deactivation_slot == u64::MAX, ProgramError::IllegalOwner);",
                    orig_line, indent, tbl_var, tbl_var
                )
            } else {
                format!(
                    "{}require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);\n{}\n{}require!({}.meta.authority == Some(expected_authority) && {}.meta.deactivation_slot == u64::MAX, ProgramError::IllegalOwner);",
                    indent, orig_line, indent, tbl_var, tbl_var
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `address_lookup_table::program::ID`, verify `{}.meta.authority`, and require active `deactivation_slot == u64::MAX` in `{}` (SG-V20-004).",
                    tbl_var, finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V20-005" => {
            let ix_var = infer_let_binding_var(&orig_line).unwrap_or_else(|| "prev_ix".to_string());
            let inserted = format!(
                "{}require!(sysvar::instructions::check_id(ix_sysvar.key) && get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ProgramError::PrivilegeEscalation);\n{}\n{}require_keys_eq!({}.program_id, expected_program_id);",
                indent, orig_line, indent, ix_var
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `sysvar::instructions::check_id`, top-level `TRANSACTION_LEVEL_STACK_HEIGHT`, and `{}.program_id` pinning in `{}` (SG-V20-005).",
                    ix_var, finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V21-001" => {
            let mut target_acct: Option<String> = None;
            for fld in [".amount", ".supply", ".total_assets", ".reserve_balance", ".delegated_amount"] {
                if let Some(pos) = orig_line.find(fld) {
                    let expr: String = orig_line[..pos]
                        .chars()
                        .rev()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    if !expr.is_empty() {
                        target_acct = Some(expr);
                        break;
                    }
                }
            }
            let acct_expr = target_acct?;
            let inserted = format!("{}{}.reload()?;\n{}", indent, acct_expr, orig_line);
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Call `{}.reload()?;` after CPI before reading cached post-CPI state in `{}` (SG-V21-001).",
                    acct_expr, finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V21-002" => {
            let (patched_orig, ext_var) = if let Some(raw_v) = infer_let_binding_var(&orig_line) {
                let clean_v = raw_v.trim_start_matches('_');
                let v = if clean_v.is_empty() { "mint_ext" } else { clean_v };
                let p_line = if raw_v.starts_with('_') {
                    orig_line.replacen(&format!("let {}", raw_v), &format!("let {}", v), 1)
                } else {
                    orig_line.clone()
                };
                (p_line, v.to_string())
            } else {
                (orig_line.clone(), "mint_ext".to_string())
            };
            let inserted = if orig_line.contains("StateWithExtensions") {
                format!(
                    "{}\n{}if let Ok(pd) = {}.get_extension::<PermanentDelegate>() {{ require!(Option::<Pubkey>::from(pd.delegate).is_none(), ProgramError::InvalidAccountData); }}\n{}require!({}.get_extension::<TransferFeeConfig>().is_err(), ProgramError::InvalidAccountData);",
                    patched_orig, indent, ext_var, indent, ext_var
                )
            } else {
                format!(
                    "{}if let Ok(pd) = {}.get_extension::<PermanentDelegate>() {{ require!(Option::<Pubkey>::from(pd.delegate).is_none(), ProgramError::InvalidAccountData); }}\n{}require!({}.get_extension::<TransferFeeConfig>().is_err(), ProgramError::InvalidAccountData);\n{}",
                    indent, ext_var, indent, ext_var, patched_orig
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Reject Token-2022 `PermanentDelegate` and `TransferFeeConfig` extensions before onboarding mint in `{}` (SG-V21-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V21-003" => {
            let rem_var = infer_let_binding_var(&orig_line)
                .or_else(|| {
                    let tr = orig_line.trim_start();
                    let rest = tr.strip_prefix("for ")?;
                    let ident: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if ident.is_empty() { None } else { Some(ident) }
                })?;
            let inserted = format!(
                "{}\n{}require!({}.owner == ctx.program_id && {}.key() == expected_key && {}.is_signer, ProgramError::IllegalOwner);",
                orig_line, indent, rem_var, rem_var, rem_var
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `.owner`, `.key()`, and `.is_signer` validation on `ctx.remaining_accounts` element `{}` in `{}` (SG-V21-003).",
                    rem_var, finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V21-004" => {
            let mut acct_var: Option<String> = None;
            for pat in [".try_borrow_mut_lamports", ".lamports.borrow_mut", ".set_lamports", ".sub_lamports"] {
                if let Some(pos) = orig_line.find(pat) {
                    let expr: String = orig_line[..pos]
                        .chars()
                        .rev()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    if !expr.is_empty() {
                        acct_var = Some(expr);
                        break;
                    }
                }
            }
            let acct = acct_var?;
            let inserted = format!(
                "{}\n{}{}.try_borrow_mut_data()?.fill(0);\n{}{}.assign(&system_program::ID);\n{}{}.resize(0)?;",
                orig_line, indent, acct, indent, acct, indent, acct
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Zero account data (`fill(0)`), reassign owner to `system_program::ID`, and shrink (`resize(0)`) on `{}` to prevent dust-revival in `{}` (SG-V21-004).",
                    acct, finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V21-005" => {
            let mut price_var: Option<String> = None;
            for fld in [".conf", ".price"] {
                if let Some(pos) = orig_line.find(fld) {
                    let expr: String = orig_line[..pos]
                        .chars()
                        .rev()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    if !expr.is_empty() {
                        price_var = Some(expr);
                        break;
                    }
                }
            }
            let pvar = price_var
                .or_else(|| infer_let_binding_var(&orig_line))
                .unwrap_or_else(|| "msg".to_string());
            let guard_stmt = format!(
                "{}require!(({}.conf as u128).saturating_mul(10_000) <= ({}.price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS) && clock.slot.saturating_sub({}.publish_slot) <= MAX_STALE_SLOTS, ProgramError::InvalidAccountData);",
                indent, pvar, pvar, pvar
            );
            let inserted = if orig_line.trim_start().starts_with("pub fn ") || orig_line.trim_start().starts_with("fn ") {
                format!("{}\n{}", orig_line, guard_stmt)
            } else if orig_line.trim_start().starts_with("let ") && !orig_line.contains(".price") && !orig_line.contains(".conf") {
                format!("{}\n{}", orig_line, guard_stmt)
            } else {
                format!("{}\n{}", guard_stmt, orig_line)
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce proportional `{}.conf / {}.price` ceiling (`MAX_CONF_BPS`) and `publish_slot` staleness bound in `{}` (SG-V21-005).",
                    pvar, pvar, finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V22-001" => {
            let sysvar_arg = if let Some(p) = orig_line.find("load_instruction_at_checked(") {
                let rest = &orig_line[p + "load_instruction_at_checked(".len()..];
                if let Some(comma) = rest.find(',') {
                    let after_c = &rest[comma + 1..];
                    let end = after_c.find(')').unwrap_or(after_c.len());
                    after_c[..end].trim().to_string()
                } else {
                    "&ctx.accounts.instructions_sysvar".to_string()
                }
            } else {
                "&ctx.accounts.instructions_sysvar".to_string()
            };
            let ix_var = infer_let_binding_var(&orig_line).unwrap_or_else(|| "ix".to_string());
            let mut inserted = format!(
                "{}require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ProgramError::InvalidInstructionData);\n{}let _cur_ix_idx = load_current_index_checked({})? as usize;\n{}",
                indent, indent, sysvar_arg, orig_line
            );
            if finding.message.contains("ix.program_id") {
                inserted.push_str(&format!(
                    "\n{}require_keys_eq!({}.program_id, expected_program_id);",
                    indent, ix_var
                ));
            }
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce top-level `get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT` and `load_current_index_checked` anchoring in `{}` (SG-V22-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V22-002" => {
            let inserted = format!(
                "{}require!(balance_after >= balance_before.checked_add(flash_fee).ok_or(ProgramError::ArithmeticOverflow)?, ProgramError::InvalidAccountData);\n{}",
                indent, orig_line
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce pre- vs post-repayment vault balance invariant (`balance_after >= balance_before + flash_fee`) in `{}` (SG-V22-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V22-003" => {
            let mut acct_var: Option<String> = None;
            for pat in [".try_borrow_mut_lamports", ".lamports.borrow_mut", ".sub_lamports"] {
                if let Some(pos) = orig_line.find(pat) {
                    let expr: String = orig_line[..pos]
                        .chars()
                        .rev()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    if !expr.is_empty() {
                        acct_var = Some(expr);
                        break;
                    }
                }
            }
            let acct = acct_var.unwrap_or_else(|| "vault_info".to_string());
            let amt = if let Some(p) = orig_line.find("-=") {
                orig_line[p + 2..].trim().trim_end_matches(';').trim().to_string()
            } else if let Some(p) = orig_line.find(".sub_lamports(") {
                let rest = &orig_line[p + ".sub_lamports(".len()..];
                let end = rest.find(')').unwrap_or(rest.len());
                rest[..end].trim().to_string()
            } else {
                "amount".to_string()
            };
            let inserted = format!(
                "{}let _min_rent = Rent::get()?.minimum_balance({}.data_len());\n{}let _post_lamports = {}.lamports().checked_sub({}).ok_or(ProgramError::InsufficientFunds)?;\n{}require!(_post_lamports >= _min_rent, ProgramError::InsufficientFunds);\n{}{}.sub_lamports({})?;",
                indent, acct, indent, acct, amt, indent, indent, acct, amt
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `Rent::get()?.minimum_balance({}.data_len())` floor and `checked_sub` before subtracting lamports in `{}` (SG-V22-003).",
                    acct, finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V22-004" => {
            let trimmed = orig_line.trim_start();
            let inserted = if trimmed.starts_with("pub ") && trimmed.contains(':') {
                format!(
                    "{}#[account(constraint = extra_bytes <= MAX_PERMITTED_DATA_INCREASE)]\n{}",
                    indent, orig_line
                )
            } else {
                format!(
                    "{}require!(entries.len() <= MAX_ENTRIES && extra_bytes <= MAX_PERMITTED_DATA_INCREASE, ProgramError::InvalidArgument);\n{}",
                    indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `MAX_PERMITTED_DATA_INCREASE` / `MAX_ENTRIES` upper bound before dynamic account reallocation or persistent `Vec` growth in `{}` (SG-V22-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V22-005" => {
            let inserted = if orig_line.contains("unix_timestamp + ")
                || orig_line.contains("clock.slot + ")
                || orig_line.contains("now + ")
            {
                let mut patched = orig_line.clone();
                if let Some(eq_p) = patched.find('=') {
                    let lhs = &patched[..=eq_p];
                    let rhs = patched[eq_p + 1..].trim().trim_end_matches(';').trim();
                    if let Some(plus_p) = rhs.find(" + ") {
                        let a = rhs[..plus_p].trim();
                        let b = rhs[plus_p + 3..].trim();
                        patched = format!(
                            "{} {}.checked_add({}).ok_or(ProgramError::ArithmeticOverflow)?;",
                            lhs, a, b
                        );
                    }
                }
                patched
            } else {
                let mut patched = orig_line.clone();
                patched = patched.replace("(now - start_ts)", "now.checked_sub(start_ts).ok_or(ProgramError::ArithmeticOverflow)?");
                patched = patched.replace("(clock.unix_timestamp - start_ts)", "clock.unix_timestamp.checked_sub(start_ts).ok_or(ProgramError::ArithmeticOverflow)?");
                patched = patched.replace(" / duration", ".checked_div(duration).ok_or(ProgramError::ArithmeticOverflow)?");
                patched = patched.replace(" / total_duration", ".checked_div(total_duration).ok_or(ProgramError::ArithmeticOverflow)?");
                format!(
                    "{}require!(end_ts > start_ts && now >= start_ts, ProgramError::InvalidArgument);\n{}",
                    indent, patched
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Guard `end_ts > start_ts` / `now >= start_ts` and replace unchecked `Clock` vesting/deadline math with `checked_sub`/`checked_add`/`checked_div` in `{}` (SG-V22-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V23-001" => {
            let inserted = format!(
                "{}\n{}require_keys_eq!(*ret_pid, expected_callee_id);",
                orig_line, indent
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Verify returned CPI `program_id` against pinned `expected_callee_id` (`require_keys_eq!`) in `{}` (SG-V23-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V23-002" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require!(meta.authority.is_none() && meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);\n{}    require_keys_eq!(lookup.account_key, expected_alt_key);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(meta.authority.is_none() && meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);\n{}require_keys_eq!(lookup.account_key, expected_alt_key);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Verify frozen ALT immutability (`meta.authority.is_none()`), active slot (`deactivation_slot == u64::MAX`), and canonical `expected_alt_key` in `{}` (SG-V23-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V23-003" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require_keys_eq!(*nonce_account.owner, system_program::ID);\n{}    require!(nonce_authority.is_signer, ProgramError::MissingRequiredSignature);\n{}    require_keys_eq!(nonce_data.authority, *nonce_authority.key);\n{}    require!(load_current_index_checked(ix_sysvar)? == 0, ProgramError::InvalidInstructionData);",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*nonce_account.owner, system_program::ID);\n{}require!(nonce_authority.is_signer, ProgramError::MissingRequiredSignature);\n{}require_keys_eq!(nonce_data.authority, *nonce_authority.key);\n{}require!(load_current_index_checked(ix_sysvar)? == 0, ProgramError::InvalidInstructionData);\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `system_program::ID` owner, `nonce_authority.is_signer`, `nonce_data.authority` key pin, and instruction-0 ordering (`load_current_index_checked == 0`) in `{}` (SG-V23-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V23-004" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require!(!*reentrancy_guard, ProgramError::InvalidAccountData);\n{}    require_keys_eq!(*extra_metas.key, get_extra_account_metas_address(mint.key, hook_program.key));",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(!*reentrancy_guard, ProgramError::InvalidAccountData);\n{}require_keys_eq!(*extra_metas.key, get_extra_account_metas_address(mint.key, hook_program.key));\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `reentrancy_guard` lock and canonical `get_extra_account_metas_address` PDA verification before Token-2022 `TransferHook` CPI in `{}` (SG-V23-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V23-005" => {
            let trimmed = orig_line.trim_start();
            let inserted = if trimmed.starts_with("#[account(") {
                if let Some(close_idx) = orig_line.rfind(")]") {
                    format!(
                        "{}, has_one = authority, constraint = !escrow.is_closed)]",
                        &orig_line[..close_idx]
                    )
                } else {
                    format!(
                        "{}#[account(has_one = authority, constraint = !escrow.is_closed)]\n{}",
                        indent, orig_line
                    )
                }
            } else {
                format!(
                    "{}#[account(has_one = authority, constraint = !escrow.is_closed)]\n{}",
                    indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Add `has_one = authority` and `!is_closed` revival/dust guard to shared Anchor `init_if_needed` account in `{}` (SG-V23-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V24-001" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require!(!*reentrancy_guard, ProgramError::InvalidAccountData);\n{}    require!(authority.is_signer, ProgramError::MissingRequiredSignature);\n{}    require_keys_eq!(*extra_metas.key, get_extra_account_metas_address(mint.key, hook_program.key));\n{}    verify_meta_signer_flags(&[])?;",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(!*reentrancy_guard, ProgramError::InvalidAccountData);\n{}require!(authority.is_signer, ProgramError::MissingRequiredSignature);\n{}require_keys_eq!(*extra_metas.key, get_extra_account_metas_address(mint.key, hook_program.key));\n{}verify_meta_signer_flags(&[])?;\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin canonical `get_extra_account_metas_address` PDA, validate `authority.is_signer` / `verify_meta_signer_flags`, and enforce `reentrancy_guard` in `{}` (SG-V24-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V24-002" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require!(governance_signer.is_signer && timelock_elapsed, ProgramError::MissingRequiredSignature);\n{}    require!(is_allowlisted_delegate(delegate), ProgramError::InvalidAccountData);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(governance_signer.is_signer && timelock_elapsed, ProgramError::MissingRequiredSignature);\n{}require!(is_allowlisted_delegate(delegate), ProgramError::InvalidAccountData);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Require governance signer + timelock (`governance_signer.is_signer && timelock_elapsed`) and `is_allowlisted_delegate` before Token-2022 PermanentDelegate/DefaultAccountState mutation in `{}` (SG-V24-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V24-003" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require!(amount >= min_dust_amount && fee_bps <= MAX_FEE_BASIS_POINTS, ProgramError::InvalidArgument);\n{}    let _scaled_fee_u128 = (amount as u128).checked_mul(fee_bps as u128).ok_or(ProgramError::ArithmeticOverflow)?.div_ceil(10_000u128);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(amount >= min_dust_amount && fee_bps <= MAX_FEE_BASIS_POINTS, ProgramError::InvalidArgument);\n{}let _scaled_fee_u128 = (amount as u128).checked_mul(fee_bps as u128).ok_or(ProgramError::ArithmeticOverflow)?.div_ceil(10_000u128);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `min_dust_amount` floor, `MAX_FEE_BASIS_POINTS` cap, and `u128` `div_ceil` rounding in `{}` (SG-V24-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V24-004" => {
            let inserted = format!(
                "{}\n{}set_authority(mint.key, creator.key, AuthorityType::CloseMint, None)?;\n{}set_authority(mint.key, creator.key, AuthorityType::FreezeAccount, None)?;\n{}assert_authorities_revoked(mint)?;",
                orig_line, indent, indent, indent
            );
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Revoke Token-2022 `CloseMint` and `FreezeAccount` authorities to `None` and assert revocation in `{}` (SG-V24-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V24-005" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    let required_tlv_len = ExtensionType::try_calculate_account_len::<Account>(&[ExtensionType::ConfidentialTransferAccount])?;\n{}    require!(tlv_data.len() >= required_tlv_len, ProgramError::InvalidAccountData);\n{}    let _ext = acct.get_extension::<ConfidentialTransferAccount>()?;",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}let required_tlv_len = ExtensionType::try_calculate_account_len::<Account>(&[ExtensionType::ConfidentialTransferAccount])?;\n{}require!(tlv_data.len() >= required_tlv_len, ProgramError::InvalidAccountData);\n{}let _ext = acct.get_extension::<ConfidentialTransferAccount>()?;\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Validate TLV length via `ExtensionType::try_calculate_account_len` and resolve via type-tagged `get_extension::<T>()` in `{}` (SG-V24-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V25-001" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require!(target_program.executable && *loader_v3_data.owner == LOADER_V3_ID, ProgramError::InvalidAccountData);\n{}    require!(loader_v3_authority.is_none(), ProgramError::InvalidAccountData);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(target_program.executable && *loader_v3_data.owner == LOADER_V3_ID, ProgramError::InvalidAccountData);\n{}require!(loader_v3_authority.is_none(), ProgramError::InvalidAccountData);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Verify `target_program.executable`, pin `LOADER_V3_ID` ProgramData owner, and enforce immutable `loader_v3_authority.is_none()` in `{}` (SG-V25-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V25-002" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require!(alt_meta.authority.is_none() && clock.slot > alt_meta.last_extended_slot && alt_meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);\n{}    require_keys_eq!(resolved_key, expected_cpi_account);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(alt_meta.authority.is_none() && clock.slot > alt_meta.last_extended_slot && alt_meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);\n{}\n{}require_keys_eq!(resolved_key, expected_cpi_account);",
                    indent, orig_line, indent
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Verify frozen ALT authority, `last_extended_slot`/`deactivation_slot` freshness, and `expected_cpi_account` key equality in `{}` (SG-V25-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V25-003" => {
            let patched_orig = orig_line
                .replace("10u64.pow(", "10u64.checked_pow(")
                .replace("10_u64.pow(", "10_u64.checked_pow(")
                .replace("10u128.pow(", "10u128.checked_pow(")
                .replace("10_u128.pow(", "10_u128.checked_pow(")
                .replace("10i64.pow(", "10i64.checked_pow(")
                .replace("10_i64.pow(", "10_i64.checked_pow(");
            let patched_orig = if patched_orig != orig_line && patched_orig.trim_end().ends_with(");") {
                format!(
                    "{}.ok_or(ProgramError::ArithmeticOverflow)?;",
                    &patched_orig.trim_end()[..patched_orig.trim_end().len() - 1]
                )
            } else {
                patched_orig
            };
            let inserted = if patched_orig != orig_line {
                format!(
                    "{}require!(expo >= MIN_ORACLE_EXPO && expo <= 0, ProgramError::InvalidArgument);\n{}require!((conf as u128).saturating_mul(10_000) <= (price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS), ProgramError::InvalidArgument);\n{}require!(clock.unix_timestamp.saturating_sub(publish_time) <= MAX_ORACLE_AGE, ProgramError::InvalidArgument);\n{}",
                    indent, indent, indent, patched_orig
                )
            } else {
                format!(
                    "{}require!(expo >= MIN_ORACLE_EXPO && expo <= 0, ProgramError::InvalidArgument);\n{}require!((conf as u128).saturating_mul(10_000) <= (price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS), ProgramError::InvalidArgument);\n{}require!(clock.unix_timestamp.saturating_sub(publish_time) <= MAX_ORACLE_AGE, ProgramError::InvalidArgument);\n{}let _checked_scale = 10u128.checked_pow((-expo) as u32).ok_or(ProgramError::ArithmeticOverflow)?;\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `MIN_ORACLE_EXPO` with `checked_pow`, proportional `conf / price <= MAX_CONF_BPS`, and `MAX_ORACLE_AGE` staleness bound in `{}` (SG-V25-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V25-004" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require!(min_amount_out > 0 && clock.unix_timestamp <= deadline_ts && jito_tip_lamports <= MAX_JITO_TIP_LAMPORTS, ProgramError::InvalidArgument);\n{}    require!(amount_out >= min_amount_out, ProgramError::InvalidArgument);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(min_amount_out > 0 && clock.unix_timestamp <= deadline_ts && jito_tip_lamports <= MAX_JITO_TIP_LAMPORTS, ProgramError::InvalidArgument);\n{}\n{}require!(amount_out >= min_amount_out, ProgramError::InvalidArgument);",
                    indent, orig_line, indent
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce positive `min_amount_out > 0`, `amount_out >= min_amount_out`, `deadline_ts` expiry, and `MAX_JITO_TIP_LAMPORTS` cap in `{}` (SG-V25-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V25-005" => {
            let inserted = if orig_line.trim_end().ends_with('{') {
                format!(
                    "{}\n{}    require!(new_len <= MAX_ZERO_COPY_BYTES && new_len % core::mem::size_of::<u64>() == 0, ProgramError::InvalidAccountData);\n{}    let min_rent = Rent::get()?.minimum_balance(new_len);\n{}    let rent_deficit = min_rent.saturating_sub(pda.lamports());\n{}    require!(pda.lamports().saturating_add(rent_deficit) >= min_rent, ProgramError::AccountNotRentExempt);",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(new_len <= MAX_ZERO_COPY_BYTES && new_len % core::mem::size_of::<u64>() == 0, ProgramError::InvalidAccountData);\n{}let min_rent = Rent::get()?.minimum_balance(new_len);\n{}let rent_deficit = min_rent.saturating_sub(pda.lamports());\n{}require!(pda.lamports().saturating_add(rent_deficit) >= min_rent, ProgramError::AccountNotRentExempt);\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Validate `MAX_ZERO_COPY_BYTES` / `size_of::<T>()` alignment and enforce `Rent::get()?.minimum_balance(new_len)` top-up before zero-copy resize in `{}` (SG-V25-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V26-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(!hook_reentrancy_locked && hook_authority.is_signer, ProgramError::IllegalOwner);\n{}    let expected_meta_list_pda = get_extra_account_metas_address(mint.key, hook_program.key);\n{}    require_keys_eq!(*extra_meta_list.key, expected_meta_list_pda);\n{}    require_keys_eq!(*hook_authority.key, expected_hook_authority);",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(!hook_reentrancy_locked && hook_authority.is_signer, ProgramError::IllegalOwner);\n{}let expected_meta_list_pda = get_extra_account_metas_address(mint.key, hook_program.key);\n{}require_keys_eq!(*extra_meta_list.key, expected_meta_list_pda);\n{}require_keys_eq!(*hook_authority.key, expected_hook_authority);\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce reentrancy lock, canonical `ExtraAccountMetaList` PDA pin, and signed `hook_authority` verification before confidential transfer-hook CPI in `{}` (SG-V26-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V26-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(merkle_root == expected_merkle_root && proof_nodes.len() == MAX_TREE_DEPTH, ProgramError::InvalidArgument);\n{}    require!(leaf_delegate.is_signer, ProgramError::MissingRequiredSignature);\n{}    require_keys_eq!(*tree_delegate.key, expected_tree_delegate);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(merkle_root == expected_merkle_root && proof_nodes.len() == MAX_TREE_DEPTH, ProgramError::InvalidArgument);\n{}require!(leaf_delegate.is_signer, ProgramError::MissingRequiredSignature);\n{}require_keys_eq!(*tree_delegate.key, expected_tree_delegate);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Validate Bubblegum/cNFT active Merkle root, `MAX_TREE_DEPTH` proof length, and signed `leaf_delegate`/`tree_delegate` in `{}` (SG-V26-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V26-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(nonce_ix_index == 0 && first_instruction_is_advance_nonce, ProgramError::InvalidInstructionData);\n{}    require!(nonce_blockhash != last_used_nonce_hash && retained_nonce_authority.is_none(), ProgramError::IllegalOwner);\n{}    require_keys_eq!(nonce_custodian.key(), expected_nonce_custodian);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(nonce_ix_index == 0 && first_instruction_is_advance_nonce, ProgramError::InvalidInstructionData);\n{}require!(nonce_blockhash != last_used_nonce_hash && retained_nonce_authority.is_none(), ProgramError::IllegalOwner);\n{}require_keys_eq!(nonce_custodian.key(), expected_nonce_custodian);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce index-0 durable nonce advance ordering, authority revocation/custodian pinning, and blockhash freshness in `{}` (SG-V26-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V26-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    let mut seen_remaining_keys = std::collections::BTreeSet::new();\n{}    for acc in remaining_slice.iter() {{\n{}        require!(seen_remaining_keys.insert(acc.key()) && acc.is_writable, ProgramError::InvalidAccountData);\n{}        require_keys_eq!(*acc.owner, EXPECTED_OWNER);\n{}        require_keys_eq!(acc.key(), expected_slice_pda);\n{}    }}",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}let mut seen_remaining_keys = std::collections::BTreeSet::new();\n{}for acc in remaining_slice.iter() {{\n{}    require!(seen_remaining_keys.insert(acc.key()) && acc.is_writable, ProgramError::InvalidAccountData);\n{}    require_keys_eq!(*acc.owner, EXPECTED_OWNER);\n{}    require_keys_eq!(acc.key(), expected_slice_pda);\n{}}}\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `BTreeSet` duplicate-key deduplication, `.is_writable`, and `.owner`/PDA validation on `remaining_accounts` slice in `{}` (SG-V26-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V26-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(lamports_in >= MIN_FIRST_STAKE_LAMPORTS, ProgramError::InvalidArgument);\n{}    let minted_shares = (((lamports_in as u128).checked_mul((pool_token_supply as u128).saturating_add(VIRTUAL_POOL_SHARES)).ok_or(ProgramError::ArithmeticOverflow)?) / ((total_lamports as u128).saturating_add(VIRTUAL_POOL_SHARES))) as u64;\n{}    require!(minted_shares > 0, ProgramError::InvalidArgument);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(lamports_in >= MIN_FIRST_STAKE_LAMPORTS, ProgramError::InvalidArgument);\n{}let minted_shares = (((lamports_in as u128).checked_mul((pool_token_supply as u128).saturating_add(VIRTUAL_POOL_SHARES)).ok_or(ProgramError::ArithmeticOverflow)?) / ((total_lamports as u128).saturating_add(VIRTUAL_POOL_SHARES))) as u64;\n{}require!(minted_shares > 0, ProgramError::InvalidArgument);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `MIN_FIRST_STAKE_LAMPORTS`, `u128` virtual-share `checked_mul`, and `minted_shares > 0` dust protection in `{}` (SG-V26-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V27-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(cpi_guard_locked && require_incoming_transfer_memos, ProgramError::IllegalOwner);\n{}    require_keys_eq!(*memo_program.key, spl_memo::ID);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(cpi_guard_locked && require_incoming_transfer_memos, ProgramError::IllegalOwner);\n{}require_keys_eq!(*memo_program.key, spl_memo::ID);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce Token-2022 `cpi_guard_locked`, `require_incoming_transfer_memos`, and `spl_memo::ID` program pin in `{}` (SG-V27-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V27-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(liquidation_bonus_bps <= MAX_LIQ_BONUS_BPS && close_factor_bps <= MAX_CLOSE_FACTOR_BPS, ProgramError::InvalidArgument);\n{}    require!(repay_amount <= max_close_factor_repay && protocol_reserves >= bad_debt_reserve_floor, ProgramError::InvalidArgument);\n{}    let _seized_u128 = (repay_amount as u128).checked_mul(10_000u128 + liquidation_bonus_bps as u128).ok_or(ProgramError::ArithmeticOverflow)?.div_ceil(10_000u128);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(liquidation_bonus_bps <= MAX_LIQ_BONUS_BPS && close_factor_bps <= MAX_CLOSE_FACTOR_BPS, ProgramError::InvalidArgument);\n{}require!(repay_amount <= max_close_factor_repay && protocol_reserves >= bad_debt_reserve_floor, ProgramError::InvalidArgument);\n{}let _seized_u128 = (repay_amount as u128).checked_mul(10_000u128 + liquidation_bonus_bps as u128).ok_or(ProgramError::ArithmeticOverflow)?.div_ceil(10_000u128);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `MAX_LIQ_BONUS_BPS`, `MAX_CLOSE_FACTOR_BPS`, `u128` `div_ceil`, and `bad_debt_reserve_floor` in `{}` (SG-V27-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V27-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(voter_deposit_slot < proposal_snapshot_slot && votes_cast_bps >= MIN_QUORUM_BPS, ProgramError::InvalidArgument);\n{}    require!(voter_authority.is_signer, ProgramError::MissingRequiredSignature);\n{}    require_keys_eq!(*voter_weight_record.owner, EXPECTED_REALM_GOV_PROGRAM);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(voter_deposit_slot < proposal_snapshot_slot && votes_cast_bps >= MIN_QUORUM_BPS, ProgramError::InvalidArgument);\n{}require!(voter_authority.is_signer, ProgramError::MissingRequiredSignature);\n{}require_keys_eq!(*voter_weight_record.owner, EXPECTED_REALM_GOV_PROGRAM);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce pre-proposal `proposal_snapshot_slot` deposit lockup, `MIN_QUORUM_BPS`, signer check, and `EXPECTED_REALM_GOV_PROGRAM` pin in `{}` (SG-V27-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V27-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(start_tick_index % (TICK_ARRAY_SIZE * tick_spacing) == 0, ProgramError::InvalidArgument);\n{}    require!(tick_array_next.key() != tick_array_curr.key(), ProgramError::InvalidAccountData);\n{}    let _delta = fee_growth_global_x64.wrapping_sub(fee_growth_outside_x64);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(start_tick_index % (TICK_ARRAY_SIZE * tick_spacing) == 0, ProgramError::InvalidArgument);\n{}require!(tick_array_next.key() != tick_array_curr.key(), ProgramError::InvalidAccountData);\n{}let _delta = fee_growth_global_x64.wrapping_sub(fee_growth_outside_x64);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce CLMM `TICK_ARRAY_SIZE * tick_spacing` alignment, duplicate tick-array check, and modular `wrapping_sub` fee growth in `{}` (SG-V27-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V27-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*auth_rules_program.key, MPL_TOKEN_AUTH_RULES_ID);\n{}    require_keys_eq!(*rule_set.key, expected_rule_set_pda);\n{}    require!(token_record_state == TokenState::Unlocked && royalty_paid >= required_royalty_bps_amount, ProgramError::IllegalOwner);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*auth_rules_program.key, MPL_TOKEN_AUTH_RULES_ID);\n{}require_keys_eq!(*rule_set.key, expected_rule_set_pda);\n{}require!(token_record_state == TokenState::Unlocked && royalty_paid >= required_royalty_bps_amount, ProgramError::IllegalOwner);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `MPL_TOKEN_AUTH_RULES_ID`, `expected_rule_set_pda`, `TokenState::Unlocked`, and creator royalty enforcement in `{}` (SG-V27-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V28-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*secp256r1_program.key, SECP256R1_PROGRAM_ID);\n{}    require!(sig_s_low_canonical && rp_id_hash == expected_rp_id_hash && challenge_nonce == expected_wallet_nonce, ProgramError::InvalidArgument);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*secp256r1_program.key, SECP256R1_PROGRAM_ID);\n{}require!(sig_s_low_canonical && rp_id_hash == expected_rp_id_hash && challenge_nonce == expected_wallet_nonce, ProgramError::InvalidArgument);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `SECP256R1_PROGRAM_ID`, enforce low-S `sig_s_low_canonical`, bind `rp_id_hash == expected_rp_id_hash`, and validate single-use `challenge_nonce` in `{}` (SG-V28-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V28-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    let mut seen_multisig_members = std::collections::BTreeSet::new();\n{}    require!(multisig_threshold >= 1 && approved_signers >= multisig_threshold && transaction_index > stale_transaction_index, ProgramError::MissingRequiredSignature);\n{}    require_keys_eq!(*multisig_vault.key, expected_multisig_vault_pda);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}let mut seen_multisig_members = std::collections::BTreeSet::new();\n{}require!(multisig_threshold >= 1 && approved_signers >= multisig_threshold && transaction_index > stale_transaction_index, ProgramError::MissingRequiredSignature);\n{}require_keys_eq!(*multisig_vault.key, expected_multisig_vault_pda);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `BTreeSet` unique signer dedup, `multisig_threshold` quorum, `stale_transaction_index` freshness, and `expected_multisig_vault_pda` pin in `{}` (SG-V28-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V28-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(!claim_status_claimed && claimant.is_signer && clock.unix_timestamp < clawback_start_ts, ProgramError::InvalidAccountData);\n{}    let _leaf_domain = (MERKLE_CLAIM_LEAF_PREFIX, distributor.key());\n{}    claim_status_claimed = true;",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(!claim_status_claimed && claimant.is_signer && clock.unix_timestamp < clawback_start_ts, ProgramError::InvalidAccountData);\n{}let _leaf_domain = (MERKLE_CLAIM_LEAF_PREFIX, distributor.key());\n{}claim_status_claimed = true;\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce double-claim bitmap lock, `(MERKLE_CLAIM_LEAF_PREFIX, distributor.key())` domain separation, `claimant.is_signer`, and `clawback_start_ts` window in `{}` (SG-V28-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V28-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(!curve_graduated && migration_authority.is_signer && lp_mint_burned, ProgramError::InvalidAccountData);\n{}    require_keys_eq!(*amm_program.key, EXPECTED_AMM_MIGRATION_PROGRAM);\n{}    let new_k = (virtual_sol_reserves as u128).checked_mul(virtual_token_reserves as u128).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(new_k >= prev_k, ProgramError::InvalidArgument);",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(!curve_graduated && migration_authority.is_signer && lp_mint_burned, ProgramError::InvalidAccountData);\n{}require_keys_eq!(*amm_program.key, EXPECTED_AMM_MIGRATION_PROGRAM);\n{}let new_k = (virtual_sol_reserves as u128).checked_mul(virtual_token_reserves as u128).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(new_k >= prev_k, ProgramError::InvalidArgument);\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `!curve_graduated`, `u128` `checked_mul` constant-product `new_k >= prev_k`, signed `migration_authority` + `EXPECTED_AMM_MIGRATION_PROGRAM` pin, and `lp_mint_burned` in `{}` (SG-V28-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V28-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*light_system_program.key, LIGHT_SYSTEM_PROGRAM_ID);\n{}    require!(verify_groth16_validity_proof(validity_proof) && nullifier_queue_inserted && state_tree_root_seq_idx <= active_root_seq, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*light_system_program.key, LIGHT_SYSTEM_PROGRAM_ID);\n{}require!(verify_groth16_validity_proof(validity_proof) && nullifier_queue_inserted && state_tree_root_seq_idx <= active_root_seq, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `LIGHT_SYSTEM_PROGRAM_ID`, verify `verify_groth16_validity_proof`, enforce `nullifier_queue_inserted`, and bound `state_tree_root_seq_idx <= active_root_seq` in `{}` (SG-V28-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V29-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*vrf_program.key, EXPECTED_VRF_PROGRAM_ID);\n{}    require!(reveal_slot > commit_slot && vrf_status_settled && !vrf_request_consumed, ProgramError::InvalidAccountData);\n{}    vrf_request_consumed = true;",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*vrf_program.key, EXPECTED_VRF_PROGRAM_ID);\n{}require!(reveal_slot > commit_slot && vrf_status_settled && !vrf_request_consumed, ProgramError::InvalidAccountData);\n{}vrf_request_consumed = true;\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_VRF_PROGRAM_ID`, enforce `reveal_slot > commit_slot` and `vrf_status_settled`, and persist `vrf_request_consumed = true` in `{}` (SG-V29-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V29-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*session_token.key, expected_session_token_pda);\n{}    require!(session_signer.is_signer && current_session_ts < session_valid_until && target_program_id == session_allowed_program, ProgramError::MissingRequiredSignature);\n{}    let next_spent = session_spent.checked_add(spend_amount).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(next_spent <= max_session_cap, ProgramError::InvalidArgument);",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*session_token.key, expected_session_token_pda);\n{}require!(session_signer.is_signer && current_session_ts < session_valid_until && target_program_id == session_allowed_program, ProgramError::MissingRequiredSignature);\n{}let next_spent = session_spent.checked_add(spend_amount).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(next_spent <= max_session_cap, ProgramError::InvalidArgument);\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `expected_session_token_pda`, assert `session_signer.is_signer` and expiry/scope, and enforce `max_session_cap` spend ceiling in `{}` (SG-V29-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V29-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*bin_array.key, expected_bin_array_pda);\n{}    let mut seen_bin_arrays = std::collections::BTreeSet::new();\n{}    require!(seen_bin_arrays.insert(*bin_array.key) && min_bin_id <= active_bin_id && active_bin_id <= max_bin_id, ProgramError::InvalidAccountData);\n{}    let _scaled = (amount_in as u128).checked_mul(bin_step_bps as u128).ok_or(ProgramError::ArithmeticOverflow)?;",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*bin_array.key, expected_bin_array_pda);\n{}let mut seen_bin_arrays = std::collections::BTreeSet::new();\n{}require!(seen_bin_arrays.insert(*bin_array.key) && min_bin_id <= active_bin_id && active_bin_id <= max_bin_id, ProgramError::InvalidAccountData);\n{}let _scaled = (amount_in as u128).checked_mul(bin_step_bps as u128).ok_or(ProgramError::ArithmeticOverflow)?;\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `expected_bin_array_pda`, deduplicate `seen_bin_arrays` with `BTreeSet`, enforce `min_bin_id <= active_bin_id <= max_bin_id`, and use `u128` `checked_mul` with `bin_step_bps` in `{}` (SG-V29-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V29-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*native_stake_program.key, NATIVE_STAKE_PROGRAM_ID);\n{}    require!(stake_withdrawer.is_signer && (stake_epoch >= lockup_epoch || lockup_custodian.is_signer) && validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT, ProgramError::MissingRequiredSignature);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*native_stake_program.key, NATIVE_STAKE_PROGRAM_ID);\n{}require!(stake_withdrawer.is_signer && (stake_epoch >= lockup_epoch || lockup_custodian.is_signer) && validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT, ProgramError::MissingRequiredSignature);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `NATIVE_STAKE_PROGRAM_ID`, verify `stake_withdrawer.is_signer`, enforce lockup/custodian guard, and bound `validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT` in `{}` (SG-V29-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V29-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(current_crank_slot >= next_crank_slot && !crank_epoch_executed && crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS && vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR, ProgramError::InvalidAccountData);\n{}    crank_epoch_executed = true;",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(current_crank_slot >= next_crank_slot && !crank_epoch_executed && crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS && vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR, ProgramError::InvalidAccountData);\n{}crank_epoch_executed = true;\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `current_crank_slot >= next_crank_slot`, single-payout `crank_epoch_executed = true`, `MAX_CRANK_BOUNTY_LAMPORTS` ceiling, and `MIN_PROTOCOL_SOLVENCY_FLOOR` in `{}` (SG-V29-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V30-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*jito_restaking_program.key, EXPECTED_JITO_RESTAKING_PROGRAM);\n{}    require!(ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS && !slash_epoch_settled && current_restake_epoch >= unbond_cooldown_epoch && slash_amount <= max_vault_slashable, ProgramError::InvalidAccountData);\n{}    slash_epoch_settled = true;",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*jito_restaking_program.key, EXPECTED_JITO_RESTAKING_PROGRAM);\n{}require!(ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS && !slash_epoch_settled && current_restake_epoch >= unbond_cooldown_epoch && slash_amount <= max_vault_slashable, ProgramError::InvalidAccountData);\n{}slash_epoch_settled = true;\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_JITO_RESTAKING_PROGRAM`, enforce `MIN_NCN_SLASH_QUORUM_BPS`, persist `slash_epoch_settled = true`, and bound cooldown/slash ceiling in `{}` (SG-V30-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V30-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*messenger_program.key, EXPECTED_CCTP_MESSENGER_ID);\n{}    require!(source_domain_id == expected_remote_domain && remote_sender_bytes == expected_remote_sender && ism_attestation_verified && !used_crosschain_nonce_bit, ProgramError::InvalidAccountData);\n{}    used_crosschain_nonce_bit = true;",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*messenger_program.key, EXPECTED_CCTP_MESSENGER_ID);\n{}require!(source_domain_id == expected_remote_domain && remote_sender_bytes == expected_remote_sender && ism_attestation_verified && !used_crosschain_nonce_bit, ProgramError::InvalidAccountData);\n{}used_crosschain_nonce_bit = true;\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_CCTP_MESSENGER_ID`, verify remote domain/sender and `ism_attestation_verified`, and persist `used_crosschain_nonce_bit = true` in `{}` (SG-V30-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V30-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*wsol_mint.key, spl_token::native_mint::ID);\n{}    require_keys_eq!(*close_destination.key, expected_wsol_recipient);\n{}    require!(sync_native_invoked && wsol_owner.is_signer && wsol_account_lamports >= wsol_rent_exempt_min, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*wsol_mint.key, spl_token::native_mint::ID);\n{}require_keys_eq!(*close_destination.key, expected_wsol_recipient);\n{}require!(sync_native_invoked && wsol_owner.is_signer && wsol_account_lamports >= wsol_rent_exempt_min, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `spl_token::native_mint::ID`, enforce `sync_native_invoked`, bind `wsol_owner.is_signer` and `expected_wsol_recipient`, and preserve `wsol_rent_exempt_min` in `{}` (SG-V30-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V30-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*token_acl_program.key, EXPECTED_TOKEN_ACL_PROGRAM);\n{}    require!(!account_on_sanctions_list && token_acl_gate_approved && rwa_issuer_authority.is_signer && acl_list_slot_fresh, ProgramError::IllegalOwner);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*token_acl_program.key, EXPECTED_TOKEN_ACL_PROGRAM);\n{}require!(!account_on_sanctions_list && token_acl_gate_approved && rwa_issuer_authority.is_signer && acl_list_slot_fresh, ProgramError::IllegalOwner);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_TOKEN_ACL_PROGRAM`, enforce `!account_on_sanctions_list && token_acl_gate_approved && acl_list_slot_fresh`, and require `rwa_issuer_authority.is_signer` in `{}` (SG-V30-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V30-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*futarchy_autocrat_program.key, EXPECTED_FUTARCHY_AUTOCRAT_ID);\n{}    let fail_twap_threshold = fail_twap_u128.checked_add(min_pass_margin_u128).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS && pass_twap_u128 > fail_twap_threshold && !futarchy_proposal_finalized, ProgramError::InvalidAccountData);\n{}    futarchy_proposal_finalized = true;",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*futarchy_autocrat_program.key, EXPECTED_FUTARCHY_AUTOCRAT_ID);\n{}let fail_twap_threshold = fail_twap_u128.checked_add(min_pass_margin_u128).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS && pass_twap_u128 > fail_twap_threshold && !futarchy_proposal_finalized, ProgramError::InvalidAccountData);\n{}futarchy_proposal_finalized = true;\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_FUTARCHY_AUTOCRAT_ID`, enforce `MIN_FUTARCHY_TWAP_SLOTS`, compare `pass_twap_u128 > fail_twap_threshold` via `checked_add`, and persist `futarchy_proposal_finalized = true` in `{}` (SG-V30-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V31-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*delegation_program.key, EXPECTED_DELEGATION_PROGRAM_ID);\n{}    require_keys_eq!(*delegation_pda.key, expected_delegation_pda);\n{}    require!(commit_seq > last_committed_seq && undelegate_authority.is_signer, ProgramError::InvalidAccountData);\n{}    last_committed_seq = commit_seq;",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*delegation_program.key, EXPECTED_DELEGATION_PROGRAM_ID);\n{}require_keys_eq!(*delegation_pda.key, expected_delegation_pda);\n{}require!(commit_seq > last_committed_seq && undelegate_authority.is_signer, ProgramError::InvalidAccountData);\n{}last_committed_seq = commit_seq;\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_DELEGATION_PROGRAM_ID` and `expected_delegation_pda`, enforce monotonic `commit_seq > last_committed_seq`, and require `undelegate_authority.is_signer` in `{}` (SG-V31-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V31-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*paymaster_sponsor.key, expected_paymaster_sponsor);\n{}    require!(paymaster_sponsor.is_signer && tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS && compute_unit_price <= MAX_COMPUTE_UNIT_PRICE && current_slot <= sponsor_expiry_slot && !sponsor_nonce_spent, ProgramError::MissingRequiredSignature);\n{}    sponsor_nonce_spent = true;",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*paymaster_sponsor.key, expected_paymaster_sponsor);\n{}require!(paymaster_sponsor.is_signer && tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS && compute_unit_price <= MAX_COMPUTE_UNIT_PRICE && current_slot <= sponsor_expiry_slot && !sponsor_nonce_spent, ProgramError::MissingRequiredSignature);\n{}sponsor_nonce_spent = true;\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin signed `expected_paymaster_sponsor`, bound `tx_fee_lamports` and `compute_unit_price`, check `sponsor_expiry_slot`, and lock `sponsor_nonce_spent = true` in `{}` (SG-V31-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V31-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(maker_owner != taker_owner && tick_size > 0 && limit_price % tick_size == 0 && (!is_post_only || bid_price < best_ask_price), ProgramError::InvalidArgument);\n{}    let _order_notional = (limit_price as u128).checked_mul(order_qty as u128).ok_or(ProgramError::ArithmeticOverflow)?;",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(maker_owner != taker_owner && tick_size > 0 && limit_price % tick_size == 0 && (!is_post_only || bid_price < best_ask_price), ProgramError::InvalidArgument);\n{}let _order_notional = (limit_price as u128).checked_mul(order_qty as u128).ok_or(ProgramError::ArithmeticOverflow)?;\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `maker_owner != taker_owner` STP, `limit_price % tick_size == 0`, post-only non-crossing (`bid_price < best_ask_price`), and `u128` `checked_mul` notional in `{}` (SG-V31-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V31-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    let remaining_stream_cap = total_allocated.checked_sub(withdrawn_amount).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(current_ts >= cliff_ts && end_ts > start_ts && claimable_amount <= remaining_stream_cap && vesting_admin.is_signer && is_cancelable && !stream_canceled, ProgramError::InvalidAccountData);\n{}    stream_canceled = true;",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}let remaining_stream_cap = total_allocated.checked_sub(withdrawn_amount).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(current_ts >= cliff_ts && end_ts > start_ts && claimable_amount <= remaining_stream_cap && vesting_admin.is_signer && is_cancelable && !stream_canceled, ProgramError::InvalidAccountData);\n{}stream_canceled = true;\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `current_ts >= cliff_ts && end_ts > start_ts`, `total_allocated.checked_sub(withdrawn_amount)` cap, `vesting_admin.is_signer && is_cancelable`, and `stream_canceled = true` in `{}` (SG-V31-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V31-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(clearing_price >= reserve_price_floor && clearing_price <= start_auction_price && reveal_slot > commit_end_slot && committed_bid_hash == expected_bid_hash && !bid_settled, ProgramError::InvalidAccountData);\n{}    bid_settled = true;",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(clearing_price >= reserve_price_floor && clearing_price <= start_auction_price && reveal_slot > commit_end_slot && committed_bid_hash == expected_bid_hash && !bid_settled, ProgramError::InvalidAccountData);\n{}bid_settled = true;\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Clamp `clearing_price >= reserve_price_floor && clearing_price <= start_auction_price`, verify `reveal_slot > commit_end_slot` and `committed_bid_hash == expected_bid_hash`, and lock `bid_settled = true` in `{}` (SG-V31-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V32-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*sol_value_calculator.key, EXPECTED_SOL_VALUE_CALCULATOR_ID);\n{}    require_keys_eq!(*lst_pool_state.key, expected_lst_pool_state);\n{}    require!(lst_epoch_updated == current_epoch && sol_per_lst_bps >= MIN_SOL_PER_LST_BPS && sol_per_lst_bps <= MAX_SOL_PER_LST_BPS, ProgramError::InvalidAccountData);\n{}    let _sanctum_sol_floor: u128 = u128::from(lst_amount).checked_mul(u128::from(sol_per_lst_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*sol_value_calculator.key, EXPECTED_SOL_VALUE_CALCULATOR_ID);\n{}require_keys_eq!(*lst_pool_state.key, expected_lst_pool_state);\n{}require!(lst_epoch_updated == current_epoch && sol_per_lst_bps >= MIN_SOL_PER_LST_BPS && sol_per_lst_bps <= MAX_SOL_PER_LST_BPS, ProgramError::InvalidAccountData);\n{}let _sanctum_sol_floor: u128 = u128::from(lst_amount).checked_mul(u128::from(sol_per_lst_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SOL_VALUE_CALCULATOR_ID` and `expected_lst_pool_state`, verify `lst_epoch_updated == current_epoch`, bound `sol_per_lst_bps`, and compute `u128` `checked_mul` floor in `{}` (SG-V32-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V32-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*mpl_core_program.key, EXPECTED_MPL_CORE_PROGRAM_ID);\n{}    require_keys_eq!(*core_collection.key, expected_collection_pda);\n{}    require!(asset_owner.is_signer && update_authority.is_signer && !is_permanent_freeze_or_burn_delegate, ProgramError::MissingRequiredSignature);",
                    orig_line, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*mpl_core_program.key, EXPECTED_MPL_CORE_PROGRAM_ID);\n{}require_keys_eq!(*core_collection.key, expected_collection_pda);\n{}require!(asset_owner.is_signer && update_authority.is_signer && !is_permanent_freeze_or_burn_delegate, ProgramError::MissingRequiredSignature);\n{}",
                    indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_MPL_CORE_PROGRAM_ID` and `expected_collection_pda`, require `asset_owner.is_signer && update_authority.is_signer`, and block unauthorized permanent freeze/burn delegates in `{}` (SG-V32-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V32-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(drawdown_amount <= max_epoch_insurance_drawdown && insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR && adl_rank_score >= min_adl_trigger_score && !deficit_settled, ProgramError::InvalidAccountData);\n{}    deficit_settled = true;",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require!(drawdown_amount <= max_epoch_insurance_drawdown && insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR && adl_rank_score >= min_adl_trigger_score && !deficit_settled, ProgramError::InvalidAccountData);\n{}deficit_settled = true;\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Enforce `drawdown_amount <= max_epoch_insurance_drawdown`, `insurance_fund_balance >= MIN_INSURANCE_RESERVE_FLOOR`, `adl_rank_score >= min_adl_trigger_score`, and single-settlement `deficit_settled = true` in `{}` (SG-V32-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V32-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*metadata_address.key, EXPECTED_TOKEN_METADATA_PROGRAM);\n{}    require!(expected_group_update_authority.is_signer && member_mint != group_mint && group_size.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)? <= max_group_size, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*metadata_address.key, EXPECTED_TOKEN_METADATA_PROGRAM);\n{}require!(expected_group_update_authority.is_signer && member_mint != group_mint && group_size.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)? <= max_group_size, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `metadata_address` to `EXPECTED_TOKEN_METADATA_PROGRAM`, require `expected_group_update_authority.is_signer`, forbid self-parenting (`member_mint != group_mint`), and check `group_size.checked_add(1)? <= max_group_size` in `{}` (SG-V32-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V32-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*loader_v4_program.key, EXPECTED_LOADER_V4_PROGRAM_ID);\n{}    require!(program_authority.is_signer && current_slot >= upgrade_timelock_eta_slot && loader_status != FINALIZED && buffer_hash == expected_elf_sha256 && close_recipient == expected_treasury_pda, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*loader_v4_program.key, EXPECTED_LOADER_V4_PROGRAM_ID);\n{}require!(program_authority.is_signer && current_slot >= upgrade_timelock_eta_slot && loader_status != FINALIZED && buffer_hash == expected_elf_sha256 && close_recipient == expected_treasury_pda, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_LOADER_V4_PROGRAM_ID`, require `program_authority.is_signer`, enforce upgrade timelock & `!= FINALIZED`, verify `buffer_hash == expected_elf_sha256`, and pin `close_recipient == expected_treasury_pda` in `{}` (SG-V32-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V33-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*surge_program.key, EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID);\n{}    require!(verify_ed25519_tee_quote_sig(quote_sig, quote_msg) && enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE, ProgramError::InvalidAccountData);\n{}    let _surge_age = current_slot.checked_sub(quote_slot).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(_surge_age <= MAX_SURGE_QUOTE_AGE_SLOTS, ProgramError::InvalidAccountData);\n{}    let _surge_dev_bps = u128::from(quote_price.abs_diff(ref_price)).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(ref_price.max(1));\n{}    require!(_surge_dev_bps <= MAX_SURGE_DEVIATION_BPS, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*surge_program.key, EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID);\n{}require!(verify_ed25519_tee_quote_sig(quote_sig, quote_msg) && enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE, ProgramError::InvalidAccountData);\n{}let _surge_age = current_slot.checked_sub(quote_slot).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(_surge_age <= MAX_SURGE_QUOTE_AGE_SLOTS, ProgramError::InvalidAccountData);\n{}let _surge_dev_bps = u128::from(quote_price.abs_diff(ref_price)).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(ref_price.max(1));\n{}require!(_surge_dev_bps <= MAX_SURGE_DEVIATION_BPS, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID`, verify TEE Ed25519 quote signature & `EXPECTED_SURGE_MR_ENCLAVE`, enforce checked slot age `<= MAX_SURGE_QUOTE_AGE_SLOTS`, and bound `u128` `checked_mul` deviation `<= MAX_SURGE_DEVIATION_BPS` in `{}` (SG-V33-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V33-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*kvault_program.key, EXPECTED_KVAULT_PROGRAM_ID);\n{}    require!(kvault_admin.is_signer && target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS, ProgramError::MissingRequiredSignature);\n{}    require!(sum_alloc_bps.checked_add(target_alloc_bps).ok_or(ProgramError::ArithmeticOverflow)? <= 10_000, ProgramError::InvalidAccountData);\n{}    require!(idle_liquidity_after >= min_idle_liquidity_floor && idle_liquidity_after >= pending_withdraw_demand, ProgramError::InsufficientFunds);",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*kvault_program.key, EXPECTED_KVAULT_PROGRAM_ID);\n{}require!(kvault_admin.is_signer && target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS, ProgramError::MissingRequiredSignature);\n{}require!(sum_alloc_bps.checked_add(target_alloc_bps).ok_or(ProgramError::ArithmeticOverflow)? <= 10_000, ProgramError::InvalidAccountData);\n{}require!(idle_liquidity_after >= min_idle_liquidity_floor && idle_liquidity_after >= pending_withdraw_demand, ProgramError::InsufficientFunds);\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_KVAULT_PROGRAM_ID`, require `kvault_admin.is_signer`, cap `target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS` and `sum_alloc_bps.checked_add(...) <= 10_000`, and enforce `idle_liquidity_after >= min_idle_liquidity_floor` above `pending_withdraw_demand` in `{}` (SG-V33-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V33-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*jupiter_dca_program.key, EXPECTED_JUPITER_DCA_PROGRAM_ID);\n{}    require!(current_dca_ts >= next_cycle_ts && cycle_frequency_secs >= MIN_DCA_CYCLE_SECS, ProgramError::InvalidAccountData);\n{}    require!(fill_out_amount >= min_out_amount_per_cycle && fill_out_amount <= max_out_amount_per_cycle && keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS && !dca_order_closed, ProgramError::InvalidArgument);\n{}    let _dca_rem = in_deposited_remaining.checked_sub(in_amount_per_cycle).ok_or(ProgramError::ArithmeticOverflow)?;",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*jupiter_dca_program.key, EXPECTED_JUPITER_DCA_PROGRAM_ID);\n{}require!(current_dca_ts >= next_cycle_ts && cycle_frequency_secs >= MIN_DCA_CYCLE_SECS, ProgramError::InvalidAccountData);\n{}require!(fill_out_amount >= min_out_amount_per_cycle && fill_out_amount <= max_out_amount_per_cycle && keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS && !dca_order_closed, ProgramError::InvalidArgument);\n{}let _dca_rem = in_deposited_remaining.checked_sub(in_amount_per_cycle).ok_or(ProgramError::ArithmeticOverflow)?;\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_JUPITER_DCA_PROGRAM_ID`, enforce cycle cadence, slippage band `[min_out_amount_per_cycle, max_out_amount_per_cycle]`, `keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS`, `!dca_order_closed`, and checked `in_deposited_remaining.checked_sub(...)` in `{}` (SG-V33-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V33-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*dln_dst_program.key, EXPECTED_DLN_DST_PROGRAM_ID);\n{}    require!(computed_order_id == expected_dln_order_id && src_chain_id == expected_src_chain_id, ProgramError::InvalidAccountData);\n{}    require!(take_amount_fulfilled >= expected_take_amount && receiver_pubkey == expected_receiver_pubkey && !dln_order_fulfilled, ProgramError::InvalidAccountData);\n{}    dln_order_fulfilled = true;",
                    orig_line, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*dln_dst_program.key, EXPECTED_DLN_DST_PROGRAM_ID);\n{}require!(computed_order_id == expected_dln_order_id && src_chain_id == expected_src_chain_id, ProgramError::InvalidAccountData);\n{}require!(take_amount_fulfilled >= expected_take_amount && receiver_pubkey == expected_receiver_pubkey && !dln_order_fulfilled, ProgramError::InvalidAccountData);\n{}dln_order_fulfilled = true;\n{}",
                    indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_DLN_DST_PROGRAM_ID`, verify `computed_order_id == expected_dln_order_id` & `src_chain_id`, enforce `take_amount_fulfilled` & `receiver_pubkey`, and lock `dln_order_fulfilled = true` in `{}` (SG-V33-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V33-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require!(obligation_owner.is_signer && emode_category_enabled, ProgramError::MissingRequiredSignature);\n{}    require!(collateral_emode_category == obligation_emode_category && debt_emode_category == obligation_emode_category, ProgramError::InvalidAccountData);\n{}    require!(emode_ltv_bps < emode_liq_threshold_bps && emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS, ProgramError::InvalidArgument);\n{}    let max_emode_borrow_u128 = u128::from(collateral_value).checked_mul(u128::from(emode_ltv_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}    let weighted_borrow_u128 = u128::from(borrow_value).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}    require!(weighted_borrow_u128 <= max_emode_borrow_u128, ProgramError::InsufficientFunds);",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require!(obligation_owner.is_signer && emode_category_enabled, ProgramError::MissingRequiredSignature);\n{}require!(collateral_emode_category == obligation_emode_category && debt_emode_category == obligation_emode_category, ProgramError::InvalidAccountData);\n{}require!(emode_ltv_bps < emode_liq_threshold_bps && emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS, ProgramError::InvalidArgument);\n{}let max_emode_borrow_u128 = u128::from(collateral_value).checked_mul(u128::from(emode_ltv_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}let weighted_borrow_u128 = u128::from(borrow_value).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}require!(weighted_borrow_u128 <= max_emode_borrow_u128, ProgramError::InsufficientFunds);\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Require `obligation_owner.is_signer && emode_category_enabled`, match collateral & debt E-Mode categories, enforce `emode_ltv_bps < emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS`, and verify checked `u128` `weighted_borrow_u128 <= max_emode_borrow_u128` in `{}` (SG-V33-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V34-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);\n{}    require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ProgramError::InvalidAccountData);\n{}    require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ProgramError::InvalidArgument);\n{}    let k_before_u128 = u128::from(reserve_x_before).checked_mul(u128::from(reserve_y_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let k_after_u128 = u128::from(reserve_x_after).checked_mul(u128::from(reserve_y_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(k_after_u128 >= k_before_u128, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);\n{}require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ProgramError::InvalidAccountData);\n{}require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ProgramError::InvalidArgument);\n{}let k_before_u128 = u128::from(reserve_x_before).checked_mul(u128::from(reserve_y_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let k_after_u128 = u128::from(reserve_x_after).checked_mul(u128::from(reserve_y_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(k_after_u128 >= k_before_u128, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_RAYDIUM_CPMM_PROGRAM_ID` & observation owner, bound fee/open-time/slippage, and enforce checked `u128` `checked_mul` constant-product `k_after_u128 >= k_before_u128` in `{}` (SG-V34-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V34-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*meteora_dbc_program.key, EXPECTED_METEORA_DBC_PROGRAM_ID);\n{}    require!(next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64, ProgramError::InvalidArgument);\n{}    let _dbc_scaled_u128 = u128::from(quote_reserve_accumulated).checked_mul(virtual_liq_x64).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS && dbc_migration_authority.is_signer && !dbc_pool_migrated, ProgramError::InvalidAccountData);\n{}    dbc_pool_migrated = true;",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*meteora_dbc_program.key, EXPECTED_METEORA_DBC_PROGRAM_ID);\n{}require!(next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64, ProgramError::InvalidArgument);\n{}let _dbc_scaled_u128 = u128::from(quote_reserve_accumulated).checked_mul(virtual_liq_x64).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS && dbc_migration_authority.is_signer && !dbc_pool_migrated, ProgramError::InvalidAccountData);\n{}dbc_pool_migrated = true;\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_METEORA_DBC_PROGRAM_ID`, bound Q64.64 `next_sqrt_price_x64` with checked `u128` `checked_mul`, check `migration_quote_threshold` & `MAX_DBC_FEE_BPS`, and lock `dbc_pool_migrated = true` under signed `dbc_migration_authority` in `{}` (SG-V34-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V34-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID);\n{}    require!(asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1), ProgramError::InvalidAccountData);\n{}    let weighted_assets_u128 = u128::from(collateral_usd).checked_mul(u128::from(asset_weight_maint_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}    let weighted_liabilities_u128 = u128::from(borrow_usd).checked_mul(u128::from(liability_weight_maint_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}    require!(weighted_assets_u128 >= weighted_liabilities_u128 && marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled, ProgramError::InsufficientFunds);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID);\n{}require!(asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1), ProgramError::InvalidAccountData);\n{}let weighted_assets_u128 = u128::from(collateral_usd).checked_mul(u128::from(asset_weight_maint_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}let weighted_liabilities_u128 = u128::from(borrow_usd).checked_mul(u128::from(liability_weight_maint_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}require!(weighted_assets_u128 >= weighted_liabilities_u128 && marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled, ProgramError::InsufficientFunds);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_MARGINFI_PROGRAM_ID`, enforce bank weight bounds & isolated tier, verify checked `u128` `weighted_assets_u128 >= weighted_liabilities_u128`, and check `marginfi_authority.is_signer`, `bank_borrow_limit` & `!marginfi_account_disabled` in `{}` (SG-V34-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V34-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*phoenix_program.key, EXPECTED_PHOENIX_CLOB_PROGRAM_ID);\n{}    require!(phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE, ProgramError::MissingRequiredSignature);\n{}    require!(price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key, ProgramError::InvalidArgument);\n{}    let _phoenix_notional_u128 = u128::from(price_in_ticks).checked_mul(u128::from(num_base_lots)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(quote_lots_filled >= min_quote_lots_out, ProgramError::InvalidArgument);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*phoenix_program.key, EXPECTED_PHOENIX_CLOB_PROGRAM_ID);\n{}require!(phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE, ProgramError::MissingRequiredSignature);\n{}require!(price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key, ProgramError::InvalidArgument);\n{}let _phoenix_notional_u128 = u128::from(price_in_ticks).checked_mul(u128::from(num_base_lots)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(quote_lots_filled >= min_quote_lots_out, ProgramError::InvalidArgument);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_PHOENIX_CLOB_PROGRAM_ID`, enforce signed `SEAT_APPROVED` & `MARKET_ACTIVE`, check positive tick/lot & STP (`phoenix_maker_key != phoenix_taker_key`), and compute checked `u128` notional with `quote_lots_filled >= min_quote_lots_out` in `{}` (SG-V34-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V34-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*fragmetric_program.key, EXPECTED_FRAGMETRIC_PROGRAM_ID);\n{}    let _frag_shares_u128 = u128::from(deposit_lamports).checked_mul(u128::from(fund_receipt_supply.max(1))).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(fund_net_nav_lamports.max(1));\n{}    require!(receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out, ProgramError::InvalidArgument);\n{}    require!(current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced, ProgramError::InvalidAccountData);\n{}    require!(frag_user_authority.is_signer && !frag_batch_settled, ProgramError::MissingRequiredSignature);\n{}    frag_batch_settled = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*fragmetric_program.key, EXPECTED_FRAGMETRIC_PROGRAM_ID);\n{}let _frag_shares_u128 = u128::from(deposit_lamports).checked_mul(u128::from(fund_receipt_supply.max(1))).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(fund_net_nav_lamports.max(1));\n{}require!(receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out, ProgramError::InvalidArgument);\n{}require!(current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced, ProgramError::InvalidAccountData);\n{}require!(frag_user_authority.is_signer && !frag_batch_settled, ProgramError::MissingRequiredSignature);\n{}frag_batch_settled = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_FRAGMETRIC_PROGRAM_ID`, verify checked `u128` receipt pricing (`receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out`), enforce withdrawal epoch, fee cap & `ncn_slash_snapshot_synced`, and lock `frag_batch_settled = true` under signed `frag_user_authority` in `{}` (SG-V34-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V35-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*jito_tip_router_program.key, EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID);\n{}    let ballot_stake_weight_u128 = u128::from(operator_votes).checked_mul(u128::from(operator_stake_weight)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let consensus_quorum_weight_u128 = u128::from(total_ncn_stake_weight).checked_mul(6_667).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}    require!(ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch, ProgramError::InvalidAccountData);\n{}    require!(merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0 && tip_router_operator.is_signer && !tip_claim_settled, ProgramError::MissingRequiredSignature);\n{}    tip_claim_settled = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*jito_tip_router_program.key, EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID);\n{}let ballot_stake_weight_u128 = u128::from(operator_votes).checked_mul(u128::from(operator_stake_weight)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let consensus_quorum_weight_u128 = u128::from(total_ncn_stake_weight).checked_mul(6_667).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n{}require!(ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch, ProgramError::InvalidAccountData);\n{}require!(merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0 && tip_router_operator.is_signer && !tip_claim_settled, ProgramError::MissingRequiredSignature);\n{}tip_claim_settled = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID`, verify checked `u128` quorum (`ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch`), enforce `merkle_proof_valid`, fee cap & `tip_claim_amount > 0`, and lock `tip_claim_settled = true` under signed `tip_router_operator` in `{}` (SG-V35-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V35-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*jup_perps_program.key, EXPECTED_JUP_PERPS_PROGRAM_ID);\n{}    require!(oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS && current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS && custody_aum_usd >= min_jlp_aum_usd, ProgramError::InvalidAccountData);\n{}    let position_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(leverage_x)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let max_leverage_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_leverage_x)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(position_notional_u128 <= max_leverage_notional_u128 && jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen, ProgramError::InvalidArgument);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*jup_perps_program.key, EXPECTED_JUP_PERPS_PROGRAM_ID);\n{}require!(oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS && current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS && custody_aum_usd >= min_jlp_aum_usd, ProgramError::InvalidAccountData);\n{}let position_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(leverage_x)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let max_leverage_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_leverage_x)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(position_notional_u128 <= max_leverage_notional_u128 && jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen, ProgramError::InvalidArgument);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_JUP_PERPS_PROGRAM_ID`, enforce oracle spread/staleness/AUM floor, verify checked `u128` `position_notional_u128 <= max_leverage_notional_u128`, and check signed `jup_perps_owner`, `min_jlp_amount_out` & `!jup_pool_frozen` in `{}` (SG-V35-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V35-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*wormhole_ntt_program.key, EXPECTED_WORMHOLE_NTT_PROGRAM_ID);\n{}    require!(valid_transceiver_attestations >= ntt_quorum_threshold && ntt_quorum_threshold > 0 && source_chain_id == expected_ntt_peer_chain, ProgramError::InvalidAccountData);\n{}    let _ntt_scaled_u128 = u128::from(inbound_transfer_amount).checked_mul(u128::from(rate_scale_factor.max(1))).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused && ntt_relayer_payer.is_signer && !ntt_digest_executed, ProgramError::MissingRequiredSignature);\n{}    ntt_digest_executed = true;",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*wormhole_ntt_program.key, EXPECTED_WORMHOLE_NTT_PROGRAM_ID);\n{}require!(valid_transceiver_attestations >= ntt_quorum_threshold && ntt_quorum_threshold > 0 && source_chain_id == expected_ntt_peer_chain, ProgramError::InvalidAccountData);\n{}let _ntt_scaled_u128 = u128::from(inbound_transfer_amount).checked_mul(u128::from(rate_scale_factor.max(1))).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused && ntt_relayer_payer.is_signer && !ntt_digest_executed, ProgramError::MissingRequiredSignature);\n{}ntt_digest_executed = true;\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_WORMHOLE_NTT_PROGRAM_ID`, enforce transceiver quorum & peer-chain binding, verify checked `u128` inbound rate capacity & `!ntt_manager_paused`, and lock `ntt_digest_executed = true` under signed `ntt_relayer_payer` in `{}` (SG-V35-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V35-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*pump_amm_program.key, EXPECTED_PUMP_AMM_PROGRAM_ID);\n{}    let pump_k_before_u128 = u128::from(pump_base_before).checked_mul(u128::from(pump_quote_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let pump_k_after_u128 = u128::from(pump_base_after).checked_mul(u128::from(pump_quote_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(pump_k_after_u128 >= pump_k_before_u128 && coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned, ProgramError::InvalidAccountData);\n{}    require!(min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out && pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled, ProgramError::InvalidArgument);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*pump_amm_program.key, EXPECTED_PUMP_AMM_PROGRAM_ID);\n{}let pump_k_before_u128 = u128::from(pump_base_before).checked_mul(u128::from(pump_quote_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let pump_k_after_u128 = u128::from(pump_base_after).checked_mul(u128::from(pump_quote_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(pump_k_after_u128 >= pump_k_before_u128 && coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned, ProgramError::InvalidAccountData);\n{}require!(min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out && pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled, ProgramError::InvalidArgument);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_PUMP_AMM_PROGRAM_ID`, verify checked `u128` constant-product `pump_k_after_u128 >= pump_k_before_u128`, enforce creator-fee cap, LP burn & slippage bounds, and verify signed `pump_pool_authority` & canonical pool PDA in `{}` (SG-V35-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V35-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*drift_vault_program.key, EXPECTED_DRIFT_VAULT_PROGRAM_ID);\n{}    require!(current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS && spot_market_deficit_u128 == 0 && vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS, ProgramError::InvalidAccountData);\n{}    let redeemed_assets_u128 = u128::from(withdraw_shares).checked_mul(u128::from(vault_equity_per_share)).ok_or(ProgramError::ArithmeticOverflow)? / 1_000_000;\n{}    require!(redeemed_assets_u128 <= vault_free_equity_u128 && drift_depositor_authority.is_signer && !withdraw_request_settled, ProgramError::InsufficientFunds);\n{}    withdraw_request_settled = true;",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*drift_vault_program.key, EXPECTED_DRIFT_VAULT_PROGRAM_ID);\n{}require!(current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS && spot_market_deficit_u128 == 0 && vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS, ProgramError::InvalidAccountData);\n{}let redeemed_assets_u128 = u128::from(withdraw_shares).checked_mul(u128::from(vault_equity_per_share)).ok_or(ProgramError::ArithmeticOverflow)? / 1_000_000;\n{}require!(redeemed_assets_u128 <= vault_free_equity_u128 && drift_depositor_authority.is_signer && !withdraw_request_settled, ProgramError::InsufficientFunds);\n{}withdraw_request_settled = true;\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_DRIFT_VAULT_PROGRAM_ID`, enforce cooldown window, `spot_market_deficit_u128 == 0` & profit-share cap, verify checked `u128` `redeemed_assets_u128 <= vault_free_equity_u128`, and lock `withdraw_request_settled = true` under signed `drift_depositor_authority` in `{}` (SG-V35-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V36-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);\n{}    require!(multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS, ProgramError::InvalidArgument);\n{}    let leveraged_debt_u128 = u128::from(borrow_amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let max_leveraged_debt_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_multiply_ltv_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(leveraged_debt_u128 <= max_leveraged_debt_u128 && multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);\n{}require!(multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS, ProgramError::InvalidArgument);\n{}let leveraged_debt_u128 = u128::from(borrow_amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let max_leveraged_debt_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_multiply_ltv_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(leveraged_debt_u128 <= max_leveraged_debt_u128 && multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID`, enforce LTV & flash-fee caps, verify checked `u128` `leveraged_debt_u128 <= max_leveraged_debt_u128`, and check slippage floor, signed `multiply_user_owner`, and `!multiply_loop_paused` in `{}` (SG-V36-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V36-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*meteora_damm_program.key, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID);\n{}    require!(damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts, ProgramError::InvalidArgument);\n{}    let _net_amount_u128 = u128::from(amount_in).checked_mul(u128::from(10_000u64.saturating_sub(damm_v2_fee_bps))).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64 && damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64 && split_numerator_bps <= 10_000, ProgramError::InvalidAccountData);\n{}    require!(damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked, ProgramError::InvalidArgument);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*meteora_damm_program.key, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID);\n{}require!(damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts, ProgramError::InvalidArgument);\n{}let _net_amount_u128 = u128::from(amount_in).checked_mul(u128::from(10_000u64.saturating_sub(damm_v2_fee_bps))).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64 && damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64 && split_numerator_bps <= 10_000, ProgramError::InvalidAccountData);\n{}require!(damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked, ProgramError::InvalidArgument);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_METEORA_DAMM_V2_PROGRAM_ID`, enforce fee-scheduler & activation gate, verify checked `u128` Q64.64 sqrt-price & split bounds, and check signed `damm_v2_position_owner`, slippage floor, and `!damm_v2_pool_locked` in `{}` (SG-V36-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V36-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*solayer_susd_program.key, EXPECTED_SOLAYER_SUSD_PROGRAM_ID);\n{}    require!(susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap, ProgramError::InvalidAccountData);\n{}    let susd_backing_u128 = u128::from(tbill_reserve_usd).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let susd_liability_u128 = u128::from(susd_total_supply).checked_mul(u128::from(susd_yield_index)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(susd_backing_u128 >= susd_liability_u128 && susd_holder_authority.is_signer && !susd_epoch_settled, ProgramError::InsufficientFunds);\n{}    susd_epoch_settled = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*solayer_susd_program.key, EXPECTED_SOLAYER_SUSD_PROGRAM_ID);\n{}require!(susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap, ProgramError::InvalidAccountData);\n{}let susd_backing_u128 = u128::from(tbill_reserve_usd).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let susd_liability_u128 = u128::from(susd_total_supply).checked_mul(u128::from(susd_yield_index)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(susd_backing_u128 >= susd_liability_u128 && susd_holder_authority.is_signer && !susd_epoch_settled, ProgramError::InsufficientFunds);\n{}susd_epoch_settled = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SOLAYER_SUSD_PROGRAM_ID`, enforce monotonic yield index & epoch cap, verify checked `u128` T-Bill reserve solvency, and lock `susd_epoch_settled = true` under signed `susd_holder_authority` in `{}` (SG-V36-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V36-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*exponent_pt_yt_program.key, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID);\n{}    require!((current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS, ProgramError::InvalidArgument);\n{}    let pt_minted_u128 = u128::from(sy_amount).checked_mul(u128::from(sy_exchange_rate)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let yt_minted_u128 = pt_minted_u128;\n{}    require!(pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out && exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*exponent_pt_yt_program.key, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID);\n{}require!((current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS, ProgramError::InvalidArgument);\n{}let pt_minted_u128 = u128::from(sy_amount).checked_mul(u128::from(sy_exchange_rate)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let yt_minted_u128 = pt_minted_u128;\n{}require!(pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out && exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_EXPONENT_PT_YT_PROGRAM_ID`, enforce maturity & implied-APY bounds, verify checked `u128` PT/YT conservation & slippage floor, and check signed `exponent_user_signer` in `{}` (SG-V36-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V36-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*squads_smart_acct_program.key, EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID);\n{}    require!(smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen, ProgramError::MissingRequiredSignature);\n{}    let weighted_spend_u128 = u128::from(spend_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let smart_acct_spent_u128 = u128::from(spent_before).checked_add(weighted_spend_u128).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(smart_acct_spent_u128 <= smart_acct_period_cap && current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*squads_smart_acct_program.key, EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID);\n{}require!(smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen, ProgramError::MissingRequiredSignature);\n{}let weighted_spend_u128 = u128::from(spend_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let smart_acct_spent_u128 = u128::from(spent_before).checked_add(weighted_spend_u128).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(smart_acct_spent_u128 <= smart_acct_period_cap && current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID`, enforce signed `smart_acct_member` & role guard, verify checked `u128` period spending cap, and validate time window & destination whitelist in `{}` (SG-V36-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V37-001" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*perena_numeraire_program.key, EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID);\n{}    require!(numeraire_amp_factor >= MIN_NUMERAIRE_AMP_FACTOR && numeraire_amp_factor <= MAX_NUMERAIRE_AMP_FACTOR && seed_pool_peg_dev_bps <= MAX_SEED_POOL_PEG_DEV_BPS, ProgramError::InvalidArgument);\n{}    let virtual_price_before_u128 = u128::from(virtual_price_before).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let virtual_price_after_u128 = u128::from(virtual_price_after).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(virtual_price_after_u128 >= virtual_price_before_u128 && numeraire_swap_out >= min_numeraire_swap_out && numeraire_lp_signer.is_signer && !seed_pool_paused, ProgramError::InvalidAccountData);",
                    orig_line, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*perena_numeraire_program.key, EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID);\n{}require!(numeraire_amp_factor >= MIN_NUMERAIRE_AMP_FACTOR && numeraire_amp_factor <= MAX_NUMERAIRE_AMP_FACTOR && seed_pool_peg_dev_bps <= MAX_SEED_POOL_PEG_DEV_BPS, ProgramError::InvalidArgument);\n{}let virtual_price_before_u128 = u128::from(virtual_price_before).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let virtual_price_after_u128 = u128::from(virtual_price_after).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(virtual_price_after_u128 >= virtual_price_before_u128 && numeraire_swap_out >= min_numeraire_swap_out && numeraire_lp_signer.is_signer && !seed_pool_paused, ProgramError::InvalidAccountData);\n{}",
                    indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_PERENA_NUMERAIRE_PROGRAM_ID`, bound amp factor & peg deviation, verify checked `u128` virtual-price monotonicity, and check slippage floor, signed `numeraire_lp_signer`, and `!seed_pool_paused` in `{}` (SG-V37-001).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V37-002" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*loopscale_program.key, EXPECTED_LOOPSCALE_PROGRAM_ID);\n{}    require!(loopscale_apr_bps <= MAX_LOOPSCALE_APR_BPS && collateral_haircut_bps <= MAX_COLLATERAL_HAIRCUT_BPS && current_loan_ts <= loan_maturity_ts, ProgramError::InvalidArgument);\n{}    let loan_principal_debt_u128 = u128::from(principal).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let haircut_collateral_u128 = u128::from(collateral_usd).checked_mul(u128::from(10_000u64.saturating_sub(collateral_haircut_bps))).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(loan_principal_debt_u128 <= haircut_collateral_u128 && loopscale_borrower_signer.is_signer && !loopscale_loan_settled, ProgramError::InvalidAccountData);\n{}    loopscale_loan_settled = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*loopscale_program.key, EXPECTED_LOOPSCALE_PROGRAM_ID);\n{}require!(loopscale_apr_bps <= MAX_LOOPSCALE_APR_BPS && collateral_haircut_bps <= MAX_COLLATERAL_HAIRCUT_BPS && current_loan_ts <= loan_maturity_ts, ProgramError::InvalidArgument);\n{}let loan_principal_debt_u128 = u128::from(principal).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let haircut_collateral_u128 = u128::from(collateral_usd).checked_mul(u128::from(10_000u64.saturating_sub(collateral_haircut_bps))).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(loan_principal_debt_u128 <= haircut_collateral_u128 && loopscale_borrower_signer.is_signer && !loopscale_loan_settled, ProgramError::InvalidAccountData);\n{}loopscale_loan_settled = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_LOOPSCALE_PROGRAM_ID`, bound fixed APR, collateral haircut & maturity, verify checked `u128` debt ceiling, and lock `loopscale_loan_settled = true` under signed `loopscale_borrower_signer` in `{}` (SG-V37-002).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V37-003" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*raydium_launchlab_program.key, EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID);\n{}    require!(launchlab_quote_raised >= launchlab_migrate_threshold && launchlab_platform_fee_bps <= MAX_LAUNCHLAB_FEE_BPS && current_launchlab_ts >= launchlab_vesting_cliff_ts, ProgramError::InvalidArgument);\n{}    let launchlab_k_before_u128 = u128::from(base_res_before).checked_mul(u128::from(quote_res_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let launchlab_k_after_u128 = u128::from(base_res_after).checked_mul(u128::from(quote_res_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(launchlab_k_after_u128 >= launchlab_k_before_u128 && launchlab_amount_out >= min_launchlab_amount_out && launchlab_migrator_signer.is_signer && !launchlab_curve_migrated, ProgramError::InvalidAccountData);\n{}    launchlab_curve_migrated = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*raydium_launchlab_program.key, EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID);\n{}require!(launchlab_quote_raised >= launchlab_migrate_threshold && launchlab_platform_fee_bps <= MAX_LAUNCHLAB_FEE_BPS && current_launchlab_ts >= launchlab_vesting_cliff_ts, ProgramError::InvalidArgument);\n{}let launchlab_k_before_u128 = u128::from(base_res_before).checked_mul(u128::from(quote_res_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let launchlab_k_after_u128 = u128::from(base_res_after).checked_mul(u128::from(quote_res_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(launchlab_k_after_u128 >= launchlab_k_before_u128 && launchlab_amount_out >= min_launchlab_amount_out && launchlab_migrator_signer.is_signer && !launchlab_curve_migrated, ProgramError::InvalidAccountData);\n{}launchlab_curve_migrated = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_RAYDIUM_LAUNCHLAB_PROGRAM_ID`, enforce graduation threshold, fee cap & vesting cliff, verify checked `u128` constant-product curve bound & slippage floor, and lock `launchlab_curve_migrated = true` under signed `launchlab_migrator_signer` in `{}` (SG-V37-003).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V37-004" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*tensor_swap_program.key, EXPECTED_TENSOR_SWAP_PROGRAM_ID);\n{}    require!(tensor_curve_delta_bps <= MAX_TENSOR_CURVE_DELTA_BPS && creator_royalty_bps >= min_creator_royalty_bps && tensor_maker_fee_bps <= MAX_TENSOR_MAKER_FEE_BPS, ProgramError::InvalidArgument);\n{}    let tensor_escrow_paid_u128 = u128::from(escrow_lamports).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let tensor_total_price_u128 = u128::from(spot_price_lamports).checked_mul(u128::from(nft_qty)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(tensor_escrow_paid_u128 >= tensor_total_price_u128 && tensor_pool_owner.is_signer && !tensor_order_filled, ProgramError::InvalidAccountData);\n{}    tensor_order_filled = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*tensor_swap_program.key, EXPECTED_TENSOR_SWAP_PROGRAM_ID);\n{}require!(tensor_curve_delta_bps <= MAX_TENSOR_CURVE_DELTA_BPS && creator_royalty_bps >= min_creator_royalty_bps && tensor_maker_fee_bps <= MAX_TENSOR_MAKER_FEE_BPS, ProgramError::InvalidArgument);\n{}let tensor_escrow_paid_u128 = u128::from(escrow_lamports).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let tensor_total_price_u128 = u128::from(spot_price_lamports).checked_mul(u128::from(nft_qty)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(tensor_escrow_paid_u128 >= tensor_total_price_u128 && tensor_pool_owner.is_signer && !tensor_order_filled, ProgramError::InvalidAccountData);\n{}tensor_order_filled = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_TENSOR_SWAP_PROGRAM_ID`, enforce curve-delta, creator-royalty & maker-fee bounds, verify checked `u128` escrow settlement, and lock `tensor_order_filled = true` under signed `tensor_pool_owner` in `{}` (SG-V37-004).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        "SG-V37-005" => {
            let inserted = if orig_line.trim_start().starts_with("pub fn ")
                || orig_line.trim_start().starts_with("fn ")
            {
                format!(
                    "{}\n{}    require_keys_eq!(*helium_subdao_program.key, EXPECTED_HELIUM_SUBDAO_PROGRAM_ID);\n{}    require!(vehnt_lockup_end_ts > current_subdao_ts && dc_burn_amount > 0 && subdao_epoch_id == current_subdao_epoch, ProgramError::InvalidArgument);\n{}    let subdao_dc_burned_u128 = u128::from(dc_prior).checked_add(u128::from(dc_burn_amount)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    let vehnt_voting_power_u128 = u128::from(staked_hnt).checked_mul(u128::from(lockup_multiplier)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}    require!(subdao_dc_burned_u128 >= expected_dc_burn_u128 && vehnt_voting_power_u128 <= max_vehnt_voting_power_u128 && subdao_delegator_signer.is_signer && !subdao_epoch_claimed, ProgramError::InvalidAccountData);\n{}    subdao_epoch_claimed = true;",
                    orig_line, indent, indent, indent, indent, indent, indent
                )
            } else {
                format!(
                    "{}require_keys_eq!(*helium_subdao_program.key, EXPECTED_HELIUM_SUBDAO_PROGRAM_ID);\n{}require!(vehnt_lockup_end_ts > current_subdao_ts && dc_burn_amount > 0 && subdao_epoch_id == current_subdao_epoch, ProgramError::InvalidArgument);\n{}let subdao_dc_burned_u128 = u128::from(dc_prior).checked_add(u128::from(dc_burn_amount)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}let vehnt_voting_power_u128 = u128::from(staked_hnt).checked_mul(u128::from(lockup_multiplier)).ok_or(ProgramError::ArithmeticOverflow)?;\n{}require!(subdao_dc_burned_u128 >= expected_dc_burn_u128 && vehnt_voting_power_u128 <= max_vehnt_voting_power_u128 && subdao_delegator_signer.is_signer && !subdao_epoch_claimed, ProgramError::InvalidAccountData);\n{}subdao_epoch_claimed = true;\n{}",
                    indent, indent, indent, indent, indent, indent, orig_line
                )
            };
            Some(make_single_line_fix(
                &finding.file_uri,
                finding.line,
                &orig_line,
                format!(
                    "Pin `EXPECTED_HELIUM_SUBDAO_PROGRAM_ID`, validate veHNT lockup, DC burn & epoch alignment, verify checked `u128` DC conservation & voting-power ceiling, and lock `subdao_epoch_claimed = true` under signed `subdao_delegator_signer` in `{}` (SG-V37-005).",
                    finding.symbol
                ),
                inserted,
            ))
        }
        _ => crate::v40_bicentennial_fixes_and_corpus::build_v40_bicentennial_fix(
            finding, &orig_line, &indent,
        )
        .or_else(|| {
            crate::v50_interproc_fixes_and_corpus::build_v50_interproc_fix(
                finding, &orig_line, &indent,
            )
        })
        .or_else(|| {
            crate::v60_fixes_and_corpus::build_v60_symbolic_fix(
                finding, &orig_line, &indent,
            )
        })
        .or_else(|| {
            crate::v70_fixes_and_corpus::build_v70_ast_fix(
                finding, &orig_line, &indent,
            )
        })
        .or_else(|| {
            crate::v80_fixes_and_corpus::build_v80_cfg_fix(
                finding, &orig_line, &indent,
            )
        })
        .or_else(|| {
            crate::v90_fixes_and_corpus::build_v90_sbf_fix(
                finding, &orig_line, &indent,
            )
        })
        .or_else(|| {
            crate::v100_fixes_and_corpus::build_v100_sbf_cpi_fix(
                finding, &orig_line, &indent,
            )
        }),
    }
}

fn infer_let_binding_var(orig_line: &str) -> Option<String> {
    let trimmed = orig_line.trim_start();
    let rest = trimmed.strip_prefix("let ")?;
    let rest = rest.trim_start().strip_prefix("mut ").unwrap_or(rest).trim_start();
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident.is_empty() {
        None
    } else {
        Some(ident)
    }
}

fn infer_reload_target_expr(orig_line: &str) -> String {
    let needle = if orig_line.contains(".amount") {
        ".amount"
    } else if orig_line.contains(".supply") {
        ".supply"
    } else {
        return "ctx.accounts.vault_ata".to_string();
    };
    if let Some(pos) = orig_line.find(needle) {
        let prefix = &orig_line[..pos];
        let bytes = prefix.as_bytes();
        let mut start = bytes.len();
        while start > 0 {
            let b = bytes[start - 1];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
                start -= 1;
            } else {
                break;
            }
        }
        let expr = prefix[start..].trim_matches('.');
        if !expr.is_empty() {
            return expr.to_string();
        }
    }
    "ctx.accounts.vault_ata".to_string()
}

/// Builds a deterministic map `finding.fingerprint_sha256 -> Vec<SarifFix>` for all findings
/// whose source file is available in `sources_by_uri`.
pub fn build_sarif_fixes_map(
    sources_by_uri: &BTreeMap<String, String>,
    findings: &[Finding],
) -> BTreeMap<String, Vec<SarifFix>> {
    let mut lines_cache: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (uri, src) in sources_by_uri {
        lines_cache.insert(uri.as_str(), src.lines().collect());
    }
    let mut out: BTreeMap<String, Vec<SarifFix>> = BTreeMap::new();
    for f in findings {
        if let Some(raw_lines) = lines_cache.get(f.file_uri.as_str()) {
            if let Some(fix) = synthesize_fix_for_finding(f, raw_lines) {
                out.entry(f.fingerprint_sha256.clone()).or_default().push(fix);
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
struct PlannedLineEdit {
    new_lines: Vec<String>,
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
    }
}

/// Applies non-overlapping single-line `SarifFix` replacements to `source` in-memory,
/// returning the patched source text and `(applied_count, skipped_overlap_count)`.
pub fn apply_sarif_fixes_to_source(
    source: &str,
    fixes: &[SarifFix],
) -> Result<(String, usize, usize), String> {
    let orig_lines: Vec<String> = source.lines().map(sanitize_ascii_line).collect();
    let trailing_nl = source.ends_with('\n');
    let mut line_edits: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut applied = 0usize;
    let mut skipped = 0usize;

    for fix in fixes {
        for ac in &fix.artifact_changes {
            for rep in &ac.replacements {
                let sl = rep.deleted_region.start_line;
                let el = rep.deleted_region.end_line;
                if sl == 0 || sl != el || sl > orig_lines.len() {
                    return Err(format!(
                        "Unsupported or out-of-bounds SARIF replacement region {}..={} (total lines={})",
                        sl,
                        el,
                        orig_lines.len()
                    ));
                }
                if line_edits.contains_key(&sl) {
                    skipped += 1;
                    continue;
                }
                let repl_lines: Vec<String> =
                    rep.inserted_text.split('\n').map(sanitize_ascii_line).collect();
                line_edits.insert(sl, repl_lines);
                applied += 1;
            }
        }
    }

    let mut out_lines: Vec<String> = Vec::with_capacity(orig_lines.len() + applied * 2);
    for (idx, line) in orig_lines.iter().enumerate() {
        let ln = idx + 1;
        if let Some(repl) = line_edits.get(&ln) {
            out_lines.extend(repl.iter().cloned());
        } else {
            out_lines.push(line.clone());
        }
    }

    let mut result = out_lines.join("\n");
    if trailing_nl && !out_lines.is_empty() {
        result.push('\n');
    }
    Ok((result, applied, skipped))
}

fn emit_file_unified_diff(
    file_uri: &str,
    orig_lines: &[String],
    line_edits: &BTreeMap<usize, PlannedLineEdit>,
) -> (String, usize) {
    if line_edits.is_empty() || orig_lines.is_empty() {
        return (String::new(), 0);
    }

    // Group sorted 1-based edited lines into contiguous unified-diff hunk spans
    let edit_lines: Vec<usize> = line_edits.keys().copied().collect();
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for ln in edit_lines {
        let win_start = ln.saturating_sub(UNIFIED_DIFF_CONTEXT_LINES).max(1);
        let win_end = (ln + UNIFIED_DIFF_CONTEXT_LINES).min(orig_lines.len());
        if let Some(last) = groups.last_mut() {
            if win_start <= last.1 + 1 {
                last.1 = last.1.max(win_end);
                continue;
            }
        }
        groups.push((win_start, win_end));
    }

    let mut diff = String::with_capacity(1024);
    diff.push_str(&format!("--- a/{}\n", file_uri));
    diff.push_str(&format!("+++ b/{}\n", file_uri));

    let mut cumulative_delta: isize = 0;
    let mut hunks = 0usize;

    for (h_start, h_end) in groups {
        let old_start = h_start;
        let old_count = h_end - h_start + 1;
        let new_start = ((h_start as isize) + cumulative_delta).max(1) as usize;
        let mut new_count = 0usize;
        let mut body = String::new();

        for ln in h_start..=h_end {
            let old_text = &orig_lines[ln - 1];
            if let Some(edit) = line_edits.get(&ln) {
                body.push('-');
                body.push_str(old_text);
                body.push('\n');
                for nl in &edit.new_lines {
                    body.push('+');
                    body.push_str(nl);
                    body.push('\n');
                    new_count += 1;
                }
            } else {
                body.push(' ');
                body.push_str(old_text);
                body.push('\n');
                new_count += 1;
            }
        }

        diff.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            old_start, old_count, new_start, new_count
        ));
        diff.push_str(&body);
        cumulative_delta += (new_count as isize) - (old_count as isize);
        hunks += 1;
    }

    (diff, hunks)
}

/// Generates a deterministic, Pure-ASCII LF RFC unified-diff patch (`git apply` / `patch -p1`
/// compatible) covering all machine-applicable fixes across one or more scanned files.
pub fn emit_unified_diff_patch(
    sources_by_uri: &BTreeMap<String, String>,
    findings: &[Finding],
    fixes_by_fp: &BTreeMap<String, Vec<SarifFix>>,
) -> PatchEmissionReport {
    let mut per_file_edits: BTreeMap<String, BTreeMap<usize, PlannedLineEdit>> = BTreeMap::new();
    let mut fixes_applied = 0usize;
    let mut fixes_skipped_overlap = 0usize;

    // Prioritize highest-severity findings deterministically when two findings map to the same line
    let mut ordered_findings: Vec<&Finding> = findings.iter().collect();
    ordered_findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(severity_rank(a.severity).cmp(&severity_rank(b.severity)))
            .then(a.line.cmp(&b.line))
            .then(a.rule_id.cmp(b.rule_id))
            .then(a.fingerprint_sha256.cmp(&b.fingerprint_sha256))
    });

    for f in ordered_findings {
        let Some(fixes) = fixes_by_fp.get(&f.fingerprint_sha256) else {
            continue;
        };
        let Some(fix) = fixes.first() else {
            continue;
        };
        let Some(ac) = fix.artifact_changes.first() else {
            continue;
        };
        let Some(rep) = ac.replacements.first() else {
            continue;
        };
        if rep.deleted_region.start_line == 0
            || rep.deleted_region.start_line != rep.deleted_region.end_line
        {
            continue;
        }
        let Some(src) = sources_by_uri.get(&ac.artifact_uri) else {
            continue;
        };
        let total_lines = src.lines().count();
        if rep.deleted_region.start_line > total_lines {
            continue;
        }
        let file_map = per_file_edits.entry(ac.artifact_uri.clone()).or_default();
        if file_map.contains_key(&rep.deleted_region.start_line) {
            fixes_skipped_overlap += 1;
            continue;
        }
        let new_lines: Vec<String> = rep
            .inserted_text
            .split('\n')
            .map(sanitize_ascii_line)
            .collect();
        file_map.insert(
            rep.deleted_region.start_line,
            PlannedLineEdit { new_lines },
        );
        fixes_applied += 1;
    }

    let mut unified_diff = String::new();
    let mut files_patched = 0usize;
    let mut hunks_emitted = 0usize;

    for (uri, edits) in &per_file_edits {
        if edits.is_empty() {
            continue;
        }
        let Some(src) = sources_by_uri.get(uri) else {
            continue;
        };
        let orig_lines: Vec<String> = src.lines().map(sanitize_ascii_line).collect();
        let (file_diff, file_hunks) = emit_file_unified_diff(uri, &orig_lines, edits);
        if file_hunks > 0 {
            unified_diff.push_str(&file_diff);
            files_patched += 1;
            hunks_emitted += file_hunks;
        }
    }

    let diff_sha256 = to_hex_lower(&sha256_bytes(unified_diff.as_bytes()));
    PatchEmissionReport {
        files_patched,
        hunks_emitted,
        fixes_applied,
        fixes_skipped_overlap,
        unified_diff,
        diff_sha256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sarif_benchmark::{all_v26_rules, analyze_solana_source};
    use crate::v15_sarif_lsp_exporter::{
        render_sarif_v2_1_0_with_fixes, validate_sarif_v2_1_0_json,
    };
    use std::collections::BTreeSet;

    #[test]
    fn test_v18_fix_01_missing_signer_roundtrip_eliminates_finding() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct AdminOp<'info> {
    pub authority: AccountInfo<'info>,
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
}
pub fn update_fee(ctx: Context<AdminOp>, fee_bps: u16) -> Result<()> {
    ctx.accounts.vault.admin = ctx.accounts.authority.key();
    ctx.accounts.vault.fee_bps = fee_bps;
    Ok(())
}
";
        let findings = analyze_solana_source("programs/vault/src/admin.rs", src);
        assert!(findings.iter().any(|f| f.rule_id == "SG-SLV-001"), "findings={:?}", findings);

        let mut map = BTreeMap::new();
        map.insert("programs/vault/src/admin.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &findings);
        assert!(!fixes_map.is_empty());

        let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
        let (patched, applied, skipped) =
            apply_sarif_fixes_to_source(src, &all_fixes).expect("patch apply ok");
        assert_eq!(applied, 1);
        assert_eq!(skipped, 0);
        assert!(patched.contains("pub authority: Signer<'info>,"));

        let post_findings = analyze_solana_source("programs/vault/src/admin.rs", &patched);
        assert!(
            !post_findings.iter().any(|f| f.rule_id == "SG-SLV-001"),
            "SG-SLV-001 should be eliminated after patch, got {:?}",
            post_findings
        );
    }

    #[test]
    fn test_v18_fix_02_realloc_zero_false_roundtrip_eliminates_sg_mem_001() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct GrowVault<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, realloc = 1024, realloc::payer = payer, realloc::zero = false)]
    pub vault: Account<'info, VaultState>,
    pub system_program: Program<'info, System>,
}
";
        let findings = analyze_solana_source("programs/vault/src/grow.rs", src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-MEM-001");

        let mut map = BTreeMap::new();
        map.insert("programs/vault/src/grow.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &findings);
        let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
        let (patched, applied, _) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
        assert_eq!(applied, 1);
        assert!(patched.contains("realloc::zero = true"));

        let post = analyze_solana_source("programs/vault/src/grow.rs", &patched);
        assert!(post.is_empty(), "Expected 0 findings after realloc fix, got {:?}", post);
    }

    #[test]
    fn test_v18_fix_03_solana2_resize_roundtrip_eliminates_sg_v18_005() {
        let src = "\
use anchor_lang::prelude::*;
pub fn expand_orderbook(book: &AccountInfo, new_len: usize) -> Result<()> {
    book.resize(new_len)?;
    Ok(())
}
";
        let findings = analyze_solana_source("programs/book/src/resize.rs", src);
        assert!(findings.iter().any(|f| f.rule_id == "SG-V18-005"));

        let mut map = BTreeMap::new();
        map.insert("programs/book/src/resize.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &findings);
        let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
        let (patched, applied, _) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
        assert_eq!(applied, 1);
        assert!(patched.contains("MAX_PERMITTED_DATA_INCREASE"));
        assert!(patched.contains("Rent::get()?.minimum_balance(new_len)"));

        let post = analyze_solana_source("programs/book/src/resize.rs", &patched);
        assert!(post.is_empty(), "Expected 0 findings after resize fix, got {:?}", post);
    }

    #[test]
    fn test_v18_fix_04_transfer_fee_delta_and_unified_diff_rfc_format() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    transfer_hook::TransferHook,
};
pub fn deposit_fee_vault(ctx: Context<DepositCtx>, amount: u64, fee: u64) -> Result<()> {
    let _ = (PermanentDelegate::default(), TransferHook::default(), MintCloseAuthority::default(), TransferFeeConfig::default());
    let balance_before = ctx.accounts.vault_ata.amount;
    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;
    ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(amount).unwrap();
    Ok(())
}
";
        let findings = analyze_solana_source("programs/t22/src/fee.rs", src);
        assert_eq!(findings.len(), 1, "findings={:?}", findings);
        assert_eq!(findings[0].rule_id, "SG-V18-002");

        let mut map = BTreeMap::new();
        map.insert("programs/t22/src/fee.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &findings);
        let patch = emit_unified_diff_patch(&map, &findings, &fixes_map);

        assert_eq!(patch.files_patched, 1);
        assert_eq!(patch.hunks_emitted, 1);
        assert_eq!(patch.fixes_applied, 1);
        assert!(patch.unified_diff.is_ascii());
        assert!(!patch.unified_diff.contains('\r'));
        assert!(patch.unified_diff.contains("--- a/programs/t22/src/fee.rs\n"));
        assert!(patch.unified_diff.contains("+++ b/programs/t22/src/fee.rs\n"));
        assert!(patch.unified_diff.contains("@@ -9,6 +9,8 @@\n"));
        assert!(patch.unified_diff.contains("+    ctx.accounts.vault_ata.reload()?;\n"));
        assert!(patch.unified_diff.contains("actual_received"));

        let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
        let (patched, _, _) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
        let post = analyze_solana_source("programs/t22/src/fee.rs", &patched);
        assert!(
            !post.iter().any(|f| f.rule_id == "SG-V18-002"),
            "SG-V18-002 should be eliminated after balance-delta patch, got {:?}",
            post
        );
    }

    #[test]
    fn test_v18_fix_05_sarif_210_fixes_array_passes_strict_schema_validator() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_hook::TransferHookAccount;
pub fn transfer_hook_execute(source_data: &[u8], vault: &mut VaultState, amount: u64) -> Result<()> {
    let acct = StateWithExtensions::<Account>::unpack(source_data)?;
    let ext = acct.get_extension::<TransferHookAccount>()?;
    vault.hook_volume = vault.hook_volume.saturating_add(amount);
    Ok(())
}
";
        let findings = analyze_solana_source("programs/t22/src/hook.rs", src);
        let mut map = BTreeMap::new();
        map.insert("programs/t22/src/hook.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &findings);
        let rules = all_v26_rules();
        let sarif = render_sarif_v2_1_0_with_fixes(&rules, &findings, &fixes_map);

        assert!(sarif.contains("\"fixes\": ["));
        assert!(sarif.contains("\"artifactChanges\": ["));
        assert!(sarif.contains("\"deletedRegion\":"));
        assert!(sarif.contains("\"insertedContent\":"));
        let (r_cnt, res_cnt) = validate_sarif_v2_1_0_json(&sarif, 122)
            .expect("SARIF with fixes[] must pass strict schema validator");
        assert_eq!(r_cnt, 122);
        assert_eq!(res_cnt, findings.len());
    }

    #[test]
    fn test_v18_fix_06_deterministic_diff_sha256_and_overlap_handling() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct MultiBug<'info> {
    pub authority: AccountInfo<'info>,
    pub dex_program: UncheckedAccount<'info>,
}
pub fn run_op(ctx: Context<MultiBug>, amount: u64) -> Result<()> {
    let _auth = ctx.accounts.authority.key();
    let cpi_ctx = CpiContext::new(ctx.accounts.dex_program.to_account_info(), SwapIx {});
    swap_cpi(cpi_ctx, amount)
}
";
        let findings = analyze_solana_source("programs/multi/src/lib.rs", src);
        let mut map = BTreeMap::new();
        map.insert("programs/multi/src/lib.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &findings);

        let p1 = emit_unified_diff_patch(&map, &findings, &fixes_map);
        let p2 = emit_unified_diff_patch(&map, &findings, &fixes_map);
        assert_eq!(p1, p2);
        assert!(p1.fixes_applied >= 2);
        assert_eq!(p1.diff_sha256.len(), 64);
    }

    #[test]
    fn test_v18_fix_07_vault_rounding_and_perm_delegate_fixes() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};
pub fn initialize_t22_pool(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        match ext {
            ExtensionType::PermanentDelegate => Ok(()),
            _ => Ok(()),
        }?;
    }
    Ok(())
}
pub fn preview_withdraw(assets: u128, total_shares: u128, tracked_assets: u128) -> u128 {
    assets.checked_mul(total_shares).unwrap().checked_div(tracked_assets).unwrap()
}
";
        let findings = analyze_solana_source("programs/pool/src/lib.rs", src);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id).collect();
        assert!(ids.contains(&"SG-V18-001"), "ids={:?}", ids);
        assert!(ids.contains(&"SG-VLT-002"), "ids={:?}", ids);

        let mut map = BTreeMap::new();
        map.insert("programs/pool/src/lib.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &findings);
        let patch = emit_unified_diff_patch(&map, &findings, &fixes_map);
        assert!(patch.unified_diff.contains("ExtensionType::PermanentDelegate => Err(ProgramError::InvalidAccountData.into())"));
        assert!(patch.unified_diff.contains(".div_ceil("));
    }

    #[test]
    fn test_v19_fix_08_suite19_all_5_rules_roundtrip_5_to_0() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, TransferChecked};

fn relay_remaining_cpi<'info>(cpi_accounts: &[AccountInfo<'info>], target_program: &AccountInfo<'info>, data: Vec<u8>) -> Result<()> {
    let ix = Instruction { program_id: *target_program.key, accounts: vec![], data };
    invoke(&ix, cpi_accounts)?;
    Ok(())
}

pub fn entry_remaining_forward<'info>(ctx: Context<EntryOnly<'info>>, data: Vec<u8>) -> Result<()> {
    let target = &ctx.remaining_accounts[0];
    relay_remaining_cpi(ctx.remaining_accounts, target, data)
}

#[derive(Accounts)]
pub struct LoaderMutBad<'info> {
    #[account(mut)]
    pub pool_state: AccountLoader<'info, PoolZeroCopy>,
    pub authority: Signer<'info>,
}

pub fn update_zero_copy_fee(ctx: Context<LoaderMutBad>, fee_bps: u16) -> Result<()> {
    let mut state = ctx.accounts.pool_state.load_mut()?;
    state.fee_bps = fee_bps;
    Ok(())
}

#[derive(Accounts)]
pub struct IfaceMintBad<'info> {
    #[account(mut)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub dest_ata: InterfaceAccount<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: AccountInfo<'info>,
}

pub fn mint_iface_shares(ctx: Context<IfaceMintBad>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {});
    token_interface::mint_to(cpi_ctx, amount)?;
    Ok(())
}

#[derive(Accounts)]
pub struct BumpCpiBad<'info> {
    #[account(mut)]
    pub vault: AccountInfo<'info>,
    pub dest: AccountInfo<'info>,
    pub authority: Signer<'info>,
}

pub fn transfer_with_caller_bump(ctx: Context<BumpCpiBad>, vault_bump: u8, amount: u64) -> Result<()> {
    let seeds: &[&[u8]] = &[b\"vault\", &[vault_bump]];
    let signer_seeds = &[seeds];
    let ix = system_instruction::transfer(ctx.accounts.vault.key, ctx.accounts.dest.key, amount);
    invoke_signed(&ix, &[ctx.accounts.vault.clone(), ctx.accounts.dest.clone()], signer_seeds)?;
    Ok(())
}

#[derive(Accounts)]
pub struct StaleReloadBad<'info> {
    #[account(mut, token::token_program = token_program, token::authority = authority)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    #[account(mut, token::token_program = token_program, token::authority = authority)]
    pub user_ata: InterfaceAccount<'info, TokenAccount>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn deposit_stale_read(ctx: Context<StaleReloadBad>, amount: u64) -> Result<u64> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), TransferChecked {
        from: ctx.accounts.user_ata.to_account_info(),
        mint: ctx.accounts.mint.to_account_info(),
        to: ctx.accounts.vault_ata.to_account_info(),
        authority: ctx.accounts.authority.to_account_info(),
    });
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    let post_bal = ctx.accounts.vault_ata.amount;
    Ok(post_bal)
}
";
        let pre_v19: Vec<_> = analyze_solana_source("programs/v19/src/lib.rs", src)
            .into_iter()
            .filter(|f| f.rule_id.starts_with("SG-V19-"))
            .collect();
        let pre_ids: BTreeSet<&str> = pre_v19.iter().map(|f| f.rule_id).collect();
        assert_eq!(pre_ids.len(), 5, "expected all 5 SG-V19 rules, got {:?}", pre_ids);

        let mut map = BTreeMap::new();
        map.insert("programs/v19/src/lib.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &pre_v19);
        assert_eq!(fixes_map.len(), 5, "expected 5/5 Suite 19 SARIF fixes");

        let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
        let (patched, applied, skipped) =
            apply_sarif_fixes_to_source(src, &all_fixes).expect("patch apply ok");
        assert_eq!(applied, 5);
        assert_eq!(skipped, 0);

        let post_v19: Vec<_> = analyze_solana_source("programs/v19/src/lib.rs", &patched)
            .into_iter()
            .filter(|f| f.rule_id.starts_with("SG-V19-"))
            .collect();
        assert!(
            post_v19.is_empty(),
            "expected Suite 19 findings 5 -> 0 after patch, remaining: {:?}",
            post_v19
        );

        let rules = all_v26_rules();
        let sarif = render_sarif_v2_1_0_with_fixes(&rules, &pre_v19, &fixes_map);
        let (r_cnt, res_cnt) = validate_sarif_v2_1_0_json(&sarif, 122).expect("valid v26 SARIF");
        assert_eq!(r_cnt, 122);
        assert_eq!(res_cnt, 5);
    }

    #[test]
    fn test_v19_fix_09_account_loader_init_if_needed_roundtrip_eliminates_sg_v19_005() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitConfig<'info> {
    #[account(init_if_needed, payer = admin, space = 8 + 64, seeds = [b\"cfg\"], bump)]
    pub config: AccountLoader<'info, VaultConfig>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}
pub fn initialize_config(ctx: Context<InitConfig>, fee_bps: u16) -> Result<()> {
    let mut cfg = ctx.accounts.config.load_init()?;
    cfg.admin = ctx.accounts.admin.key();
    cfg.fee_bps = fee_bps;
    Ok(())
}
";
        let findings = analyze_solana_source("programs/vault/src/init_cfg.rs", src);
        let v19_only: Vec<_> = findings
            .into_iter()
            .filter(|f| f.rule_id == "SG-V19-005")
            .collect();
        assert_eq!(v19_only.len(), 1, "expected SG-V19-005, got {:?}", v19_only);

        let mut map = BTreeMap::new();
        map.insert("programs/vault/src/init_cfg.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &v19_only);
        assert_eq!(fixes_map.len(), 1);
        let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
        let (patched, applied, skipped) =
            apply_sarif_fixes_to_source(src, &all_fixes).expect("patch apply ok");
        assert_eq!(applied, 1);
        assert_eq!(skipped, 0);
        assert!(patched.contains("require!(!cfg.is_initialized, ProgramError::AccountAlreadyInitialized);"));
        assert!(patched.contains("cfg.is_initialized = true;"));

        let post = analyze_solana_source("programs/vault/src/init_cfg.rs", &patched);
        assert!(post.is_empty(), "expected 0 findings after patch, got {:?}", post);
    }

    #[test]
    fn test_v19_fix_10_interface_mint_supply_reload_and_unified_diff() {
        let src = "\
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};
#[derive(Accounts)]
pub struct MintSupplyBad<'info> {
    #[account(mut, token::token_program = token_program, token::authority = authority)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    #[account(mut, mint::authority = authority, mint::token_program = token_program)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    pub authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn mint_and_read_supply(ctx: Context<MintSupplyBad>, amount: u64) -> Result<u64> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {
        mint: ctx.accounts.share_mint.to_account_info(),
        to: ctx.accounts.vault_ata.to_account_info(),
        authority: ctx.accounts.authority.to_account_info(),
    });
    token_interface::mint_to(cpi_ctx, amount)?;
    let post_supply = ctx.accounts.share_mint.supply;
    Ok(post_supply)
}
";
        let findings = analyze_solana_source("programs/vault/src/supply.rs", src);
        assert_eq!(findings.len(), 1, "expected exact 1 SG-V19-005, got {:?}", findings);
        assert_eq!(findings[0].rule_id, "SG-V19-005");

        let mut map = BTreeMap::new();
        map.insert("programs/vault/src/supply.rs".to_string(), src.to_string());
        let fixes_map = build_sarif_fixes_map(&map, &findings);
        let patch_rep = emit_unified_diff_patch(&map, &findings, &fixes_map);
        assert_eq!(patch_rep.files_patched, 1);
        assert_eq!(patch_rep.hunks_emitted, 1);
        assert!(patch_rep.unified_diff.contains("+    ctx.accounts.share_mint.reload()?;"));

        let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
        let (patched, applied, _) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
        assert_eq!(applied, 1);
        let post = analyze_solana_source("programs/vault/src/supply.rs", &patched);
        assert!(post.is_empty(), "expected 0 findings after supply reload patch, got {:?}", post);
    }

    #[test]
    fn test_v20_fix_11_all_five_suite20_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V20-001",
                "programs/v20/src/hook.rs",
                "use anchor_lang::prelude::*;\npub fn on_transfer_hook(vault_total: &mut u64, hook_cpi: &AccountInfo, amount: u64) -> Result<()> {\n    *vault_total = vault_total.checked_add(amount).unwrap();\n    transfer_checked_with_transfer_hook(hook_cpi, amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V20-002",
                "programs/v20/src/ct.rs",
                "use anchor_lang::prelude::*;\npub fn settle_confidential_withdraw(amount_ct: &[u8]) -> Result<()> {\n    let auditor_elgamal_pubkey: Option<[u8; 32]> = None;\n    let _ = auditor_elgamal_pubkey;\n    withdraw_confidential(amount_ct, 0)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V20-003",
                "programs/v20/src/pda.rs",
                "use anchor_lang::prelude::*;\npub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {\n    let (pda, _bump) = Pubkey::find_program_address(&[b\"vault\", tenant_ns.as_bytes()], program_id);\n    pda\n}\npub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {\n    let (pda, _bump) = Pubkey::find_program_address(&[b\"vault\", escrow_slug.as_bytes()], program_id);\n    pda\n}\n",
            ),
            (
                "SG-V20-003",
                "programs/v20/src/pda_concat.rs",
                "use anchor_lang::prelude::*;\npub fn derive_concat_pda(program_id: &Pubkey, a: &str, b: &str) -> Pubkey {\n    let (pda, _bump) = Pubkey::find_program_address(&[&[a.as_bytes(), b.as_bytes()].concat()], program_id);\n    pda\n}\n",
            ),
            (
                "SG-V20-004",
                "programs/v20/src/alt.rs",
                "use anchor_lang::prelude::*;\npub fn resolve_versioned_alt(alt_account: &AccountInfo) -> Result<usize> {\n    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);\n    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;\n    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);\n    Ok(table.addresses.len())\n}\n",
            ),
            (
                "SG-V20-005",
                "programs/v20/src/sysvar.rs",
                "use anchor_lang::prelude::*;\npub fn authorize_via_prev_instruction(ix_sysvar: &AccountInfo) -> Result<()> {\n    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);\n    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;\n    require!(prev_ix.data.starts_with(&[0x55, 0xaa, 0x01, 0x02]), ProgramError::InvalidInstructionData);\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v21_fix_12_all_five_suite21_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V21-001",
                "programs/v21/src/reload.rs",
                "use anchor_lang::prelude::*;\n#[derive(Accounts)]\npub struct VaultMintCtx<'info> {\n    pub authority: Signer<'info>,\n    #[account(mut, has_one = authority)]\n    pub vault_state: Account<'info, VaultState>,\n    pub token_program: Program<'info, Token>,\n}\npub fn execute_vault_mint(ctx: Context<VaultMintCtx>, amount: u64) -> Result<()> {\n    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {});\n    token::mint_to(cpi_ctx, amount)?;\n    let post_assets = ctx.accounts.vault_state.total_assets;\n    require!(post_assets >= amount, ErrCode::Slippage);\n    Ok(())\n}\n",
            ),
            (
                "SG-V21-002",
                "programs/v21/src/t22_mint.rs",
                "use anchor_lang::prelude::*;\nuse anchor_spl::token_interface::{Mint, TokenInterface};\n#[derive(Accounts)]\npub struct OnboardT22MintCtx<'info> {\n    pub authority: Signer<'info>,\n    #[account(mut, has_one = authority)]\n    pub vault_cfg: Account<'info, VaultConfig>,\n    pub mint: InterfaceAccount<'info, Mint>,\n    pub token_program: Interface<'info, TokenInterface>,\n}\npub fn enable_token_mint(ctx: Context<OnboardT22MintCtx>) -> Result<()> {\n    ctx.accounts.vault_cfg.collateral_mint = ctx.accounts.mint.key();\n    Ok(())\n}\n",
            ),
            (
                "SG-V21-003",
                "programs/v21/src/remaining.rs",
                "use anchor_lang::prelude::*;\npub fn rotate_treasury_from_extra(ctx: Context<RotateCtx>) -> Result<()> {\n    let extra_auth = &ctx.remaining_accounts[0];\n    ctx.accounts.config.authority = extra_auth.key();\n    Ok(())\n}\n",
            ),
            (
                "SG-V21-004",
                "programs/v21/src/settle.rs",
                "use anchor_lang::prelude::*;\npub fn settle_and_drain_escrow(escrow: &AccountInfo, dest: &AccountInfo) -> Result<()> {\n    let lamports = escrow.lamports();\n    escrow.sub_lamports(lamports)?;\n    dest.add_lamports(lamports)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V21-005",
                "programs/v21/src/oracle.rs",
                "use anchor_lang::prelude::*;\npub fn price_collateral_from_pull(msg: &PriceFeedMessage, amount: u64) -> Result<u128> {\n    let px = msg.price as u128;\n    Ok(px.saturating_mul(amount as u128))\n}\n",
            ),
            (
                "SG-V21-005",
                "programs/v21/src/oracle_superficial.rs",
                "use anchor_lang::prelude::*;\npub fn read_pyth_v2_superficial(price_update: &PriceUpdateV2, clock: &Clock) -> Result<i64> {\n    let p = price_update.get_price_no_older_than(clock, 30, &FEED_ID)?;\n    let _ignored_conf = p.conf;\n    require!(p.price > 0 && p.exponent <= 0, ErrCode::BadPrice);\n    Ok(p.price)\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v22_fix_13_all_five_suite22_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V22-001",
                "programs/v22/src/sysvar_checked.rs",
                "use anchor_lang::prelude::*;\nuse solana_program::sysvar::instructions::load_instruction_at_checked;\n#[derive(Accounts)]\npub struct VerifyRelayerIx<'info> {\n    pub caller: Signer<'info>,\n    #[account(address = sysvar::instructions::ID)]\n    pub instructions_sysvar: UncheckedAccount<'info>,\n}\npub fn verify_relayer_caller_ix(ctx: Context<VerifyRelayerIx>, target_idx: usize) -> Result<()> {\n    let ix = load_instruction_at_checked(target_idx, &ctx.accounts.instructions_sysvar)?;\n    require_keys_eq!(ix.program_id, EXPECTED_RELAYER_ID);\n    Ok(())\n}\n",
            ),
            (
                "SG-V22-002",
                "programs/v22/src/flash_settle.rs",
                "use anchor_lang::prelude::*;\npub fn flash_repay_settlement(ctx: Context<FlashRepayCtx>, repay_amount: u64) -> Result<()> {\n    let _ = repay_amount;\n    ctx.accounts.pool.flash_loan_active = false;\n    Ok(())\n}\n",
            ),
            (
                "SG-V22-003",
                "programs/v22/src/lamport_sweep.rs",
                "use anchor_lang::prelude::*;\npub fn sweep_protocol_fee(ctx: Context<SweepFeeCtx>, fee_lamports: u64) -> Result<()> {\n    let vault_info = ctx.accounts.vault.to_account_info();\n    let treasury_info = ctx.accounts.treasury.to_account_info();\n    **vault_info.try_borrow_mut_lamports()? -= fee_lamports;\n    **treasury_info.try_borrow_mut_lamports()? += fee_lamports;\n    Ok(())\n}\n",
            ),
            (
                "SG-V22-004",
                "programs/v22/src/vec_dos.rs",
                "use anchor_lang::prelude::*;\npub fn append_order_entries(ctx: Context<OrderBookCtx>, entries: Vec<u64>) -> Result<()> {\n    ctx.accounts.orderbook.entries.extend(entries);\n    Ok(())\n}\n",
            ),
            (
                "SG-V22-005",
                "programs/v22/src/vesting.rs",
                "use anchor_lang::prelude::*;\npub fn claim_vesting_tranche(ctx: Context<VestingCtx>) -> Result<u64> {\n    let clock = Clock::get()?;\n    let now = clock.unix_timestamp;\n    let start_ts = ctx.accounts.schedule.start_ts;\n    let end_ts = ctx.accounts.schedule.end_ts;\n    let elapsed = (now - start_ts) as u64;\n    let duration = (end_ts - start_ts) as u64;\n    let vested = ctx.accounts.schedule.total_amount * elapsed / duration;\n    Ok(vested)\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v23_fix_14_all_five_suite23_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V23-001",
                "programs/v23/src/return_data.rs",
                "use anchor_lang::prelude::*;\npub fn settle_quote_via_return_data(buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64> {\n    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);\n    require!(len >= 8, ErrCode::EmptyReturn);\n    Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))\n}\n",
            ),
            (
                "SG-V23-002",
                "programs/v23/src/alt_lookup.rs",
                "use anchor_lang::prelude::*;\npub fn resolve_alt_keys(lookup: &MessageAddressTableLookup, loaded: &LoadedAddresses) -> Result<usize> {\n    let _ = lookup.account_key;\n    Ok(loaded.writable.len() + loaded.readonly.len())\n}\n",
            ),
            (
                "SG-V23-003",
                "programs/v23/src/durable_nonce.rs",
                "use anchor_lang::prelude::*;\npub fn execute_durable_nonce_tx(ctx: Context<NonceCtx>) -> Result<()> {\n    let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);\n    let _ = ix;\n    Ok(())\n}\n",
            ),
            (
                "SG-V23-004",
                "programs/v23/src/transfer_hook_cpi.rs",
                "use anchor_lang::prelude::*;\npub fn dispatch_hook_cpi<'info>(hook_program: &AccountInfo<'info>, accounts: &[AccountInfo<'info>], amount: u64) -> Result<()> {\n    let ix_data = TransferHookInstruction::Execute { amount }.pack();\n    execute_transfer_hook_cpi(hook_program.key, &ix_data, accounts)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V23-005",
                "programs/v23/src/shared_init.rs",
                "use anchor_lang::prelude::*;\n#[derive(Accounts)]\npub struct SharedPoolInit<'info> {\n    #[account(init_if_needed, payer = admin, space = 8 + 128, seeds = [b\"global_pool\"], bump)]\n    pub pool: Account<'info, GlobalPool>,\n    #[account(mut)]\n    pub admin: Signer<'info>,\n    pub system_program: Program<'info, System>,\n}\npub fn init_or_update_pool(ctx: Context<SharedPoolInit>, fee_bps: u16) -> Result<()> {\n    if !ctx.accounts.pool.is_initialized {\n        ctx.accounts.pool.is_initialized = true;\n        ctx.accounts.pool.authority = ctx.accounts.admin.key();\n    }\n    ctx.accounts.pool.fee_bps = fee_bps;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v24_fix_15_all_five_suite24_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V24-001",
                "programs/v24/src/hook.rs",
                "use anchor_lang::prelude::*;\npub fn setup_hook_metas(mint: &AccountInfo, hook_program: &AccountInfo, extra_metas: &AccountInfo) -> Result<()> {\n    let meta = ExtraAccountMeta::new_with_seeds(&[Seed::Literal { bytes: b\"cfg\".to_vec() }], true, true)?;\n    initialize_extra_account_meta_list(extra_metas, &[meta])?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V24-002",
                "programs/v24/src/delegate_gov.rs",
                "use anchor_lang::prelude::*;\npub fn configure_delegate_and_state(mint: &AccountInfo, delegate: &Pubkey) -> Result<()> {\n    initialize_permanent_delegate(mint.key, delegate)?;\n    update_default_account_state(mint.key, AccountState::Frozen)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V24-003",
                "programs/v24/src/scaled_dust.rs",
                "use anchor_lang::prelude::*;\npub fn quote_scaled_swap(cfg: &ScaledUiAmountConfig, amount: u64, fee_bps: u64) -> Result<u64> {\n    let scaled = compute_scaled_fee_bps(cfg, amount, fee_bps);\n    Ok(scaled * fee_bps / 10_000)\n}\n",
            ),
            (
                "SG-V24-004",
                "programs/v24/src/mint_auth.rs",
                "use anchor_lang::prelude::*;\npub fn launch_lp_mint(mint: &AccountInfo, creator: &AccountInfo) -> Result<()> {\n    initialize_mint_close_authority(mint.key, Some(creator.key))?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V24-005",
                "programs/v24/src/tlv.rs",
                "use anchor_lang::prelude::*;\npub fn decode_ext_header(tlv_data: &[u8]) -> Result<u64> {\n    let raw = parse_confidential_tlv_slice(&tlv_data[165..197]);\n    Ok(u64::from_le_bytes(raw[..8].try_into().unwrap()))\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v25_fix_16_all_five_suite25_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V25-001",
                "programs/v25/src/bpf_loader.rs",
                "use anchor_lang::prelude::*;\npub fn upgrade_vault_program(target_program: &AccountInfo, loader_v3_data: &AccountInfo) -> Result<()> {\n    dispatch_upgradeable_cpi(target_program, loader_v3_data)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V25-002",
                "programs/v25/src/alt_route.rs",
                "use anchor_lang::prelude::*;\npub fn resolve_vault_alt_route(alt_table: &AltLookupTableSlice, alt_lookup_index: usize) -> Result<Pubkey> {\n    let resolved_key = resolve_alt_cpi_account(&alt_table.addresses[alt_lookup_index]);\n    Ok(resolved_key)\n}\n",
            ),
            (
                "SG-V25-003",
                "programs/v25/src/oracle_expo.rs",
                "use anchor_lang::prelude::*;\npub fn quote_collateral_pyth(price: i64, conf: u64, expo: i32) -> Result<u64> {\n    let factor = 10u64.pow((-expo) as u32);\n    let _ = scale_oracle_price_exponent(price, conf, factor);\n    Ok((price as u64) / factor)\n}\n",
            ),
            (
                "SG-V25-004",
                "programs/v25/src/dex_jito.rs",
                "use anchor_lang::prelude::*;\npub fn execute_liquidation_bundle(amount_in: u64, min_amount_out: u64, jito_tip_lamports: u64) -> Result<u64> {\n    let amount_out = execute_dex_swap_with_tip(amount_in, min_amount_out, jito_tip_lamports)?;\n    Ok(amount_out)\n}\n",
            ),
            (
                "SG-V25-005",
                "programs/v25/src/bytemuck_pda.rs",
                "use anchor_lang::prelude::*;\npub fn grow_orderbook_ring(pda: &AccountInfo, new_len: usize) -> Result<()> {\n    resize_zero_copy_pda(pda, new_len)?;\n    let _ring: &mut [u64] = bytemuck::cast_slice_mut(&mut pda.try_borrow_mut_data()?);\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v26_fix_17_all_five_suite26_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V26-001",
                "programs/v26/src/hook_conf.rs",
                "use anchor_lang::prelude::*;\npub fn execute_vault_hook_transfer(mint: &AccountInfo, hook_program: &AccountInfo, extra_meta_list: &AccountInfo, hook_authority: &AccountInfo, amount: u64) -> Result<()> {\n    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V26-002",
                "programs/v26/src/cnft_merkle.rs",
                "use anchor_lang::prelude::*;\npub fn transfer_merkle_asset_leaf(merkle_tree: &AccountInfo, merkle_root: [u8; 32], leaf_hash: [u8; 32], proof_nodes: &[[u8; 32]]) -> Result<()> {\n    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V26-003",
                "programs/v26/src/nonce_order.rs",
                "use anchor_lang::prelude::*;\npub fn queue_offline_treasury_nonce(nonce_custodian: &AccountInfo, nonce_blockhash: [u8; 32]) -> Result<()> {\n    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V26-004",
                "programs/v26/src/remaining_slice.rs",
                "use anchor_lang::prelude::*;\npub fn settle_remaining_slice_fees(remaining_slice: &[AccountInfo], fee_lamports: u64) -> Result<()> {\n    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V26-005",
                "programs/v26/src/stake_pool_dust.rs",
                "use anchor_lang::prelude::*;\npub fn issue_liquid_stake_shares(lamports_in: u64, pool_token_supply: u64, total_lamports: u64) -> Result<u64> {\n    let shares = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);\n    Ok(shares)\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v27_fix_18_all_five_suite27_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V27-001",
                "programs/v27/src/t22_cpi_memo.rs",
                "use anchor_lang::prelude::*;\npub fn execute_memo_gated_payout(token_account: &AccountInfo, memo_ix: &AccountInfo, amount: u64) -> Result<()> {\n    dispatch_cpi_guarded_transfer(token_account, memo_ix, amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V27-002",
                "programs/v27/src/lending_liq.rs",
                "use anchor_lang::prelude::*;\npub fn process_underwater_seize(repay_amount: u64, total_debt: u64, liquidation_bonus_bps: u64) -> Result<u64> {\n    let seized = compute_liquidation_bonus_seize(repay_amount, total_debt, liquidation_bonus_bps);\n    Ok(seized)\n}\n",
            ),
            (
                "SG-V27-003",
                "programs/v27/src/gov_flash_vote.rs",
                "use anchor_lang::prelude::*;\npub fn submit_dao_ballot(voter_weight_record: &AccountInfo, proposal: &AccountInfo, ballot_weight: u64) -> Result<()> {\n    cast_governance_ballot_v27(voter_weight_record, proposal, ballot_weight)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V27-004",
                "programs/v27/src/clmm_tick.rs",
                "use anchor_lang::prelude::*;\npub fn advance_clmm_tick_step(tick_array_curr: &AccountInfo, tick_array_next: &AccountInfo, start_tick_index: i32, fee_growth_global_x64: u128, fee_growth_outside_x64: u128) -> Result<u128> {\n    let inside = cross_clmm_tick_array_step(tick_array_curr, tick_array_next, start_tick_index, fee_growth_global_x64, fee_growth_outside_x64)?;\n    Ok(inside)\n}\n",
            ),
            (
                "SG-V27-005",
                "programs/v27/src/pnft_ruleset.rs",
                "use anchor_lang::prelude::*;\npub fn settle_programmable_nft(asset_mint: &AccountInfo, token_record: &AccountInfo, rule_set: &AccountInfo, sale_lamports: u64) -> Result<()> {\n    transfer_pnft_with_ruleset(asset_mint, token_record, rule_set, sale_lamports)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v28_fix_19_all_five_suite28_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V28-001",
                "programs/v28/src/passkey.rs",
                "use anchor_lang::prelude::*;\npub fn unlock_passkey_wallet(secp256r1_program: &AccountInfo, pubkey_bytes: &[u8; 33], sig_bytes: &[u8; 64]) -> Result<()> {\n    verify_secp256r1_passkey_ix(secp256r1_program, pubkey_bytes, sig_bytes)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V28-002",
                "programs/v28/src/squads.rs",
                "use anchor_lang::prelude::*;\npub fn run_treasury_multisig_batch(multisig_vault: &AccountInfo, transaction_index: u64) -> Result<()> {\n    execute_squads_vault_batch(multisig_vault, transaction_index)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V28-003",
                "programs/v28/src/airdrop.rs",
                "use anchor_lang::prelude::*;\npub fn distribute_airdrop_claim(distributor: &AccountInfo, claimant: &AccountInfo, leaf_index: u64, amount: u64) -> Result<()> {\n    claim_merkle_airdrop_tokens(distributor, claimant, leaf_index, amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V28-004",
                "programs/v28/src/curve.rs",
                "use anchor_lang::prelude::*;\npub fn launch_curve_graduation(amm_program: &AccountInfo, virtual_sol_reserves: u64, virtual_token_reserves: u64) -> Result<()> {\n    graduate_bonding_curve_pool(amm_program, virtual_sol_reserves, virtual_token_reserves)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V28-005",
                "programs/v28/src/zk.rs",
                "use anchor_lang::prelude::*;\npub fn settle_compressed_note(light_system_program: &AccountInfo, validity_proof: &[u8], compressed_note_hash: [u8; 32]) -> Result<()> {\n    verify_zk_compressed_state_tx(light_system_program, validity_proof, compressed_note_hash)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v29_fix_20_all_five_suite29_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V29-001",
                "programs/v29/src/vrf.rs",
                "use anchor_lang::prelude::*;\npub fn settle_vrf_draw(vrf_program: &AccountInfo, randomness: [u8; 32]) -> Result<()> {\n    fulfill_vrf_randomness_cb(vrf_program, randomness)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V29-002",
                "programs/v29/src/session.rs",
                "use anchor_lang::prelude::*;\npub fn run_session_op(session_token: &AccountInfo, spend_amount: u64) -> Result<()> {\n    execute_session_key_action(session_token, spend_amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V29-003",
                "programs/v29/src/dlmm.rs",
                "use anchor_lang::prelude::*;\npub fn run_dlmm_swap(bin_array: &AccountInfo, active_bin_id: i32, amount_in: u64) -> Result<()> {\n    swap_dlmm_bin_array(bin_array, active_bin_id, amount_in)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V29-004",
                "programs/v29/src/stake.rs",
                "use anchor_lang::prelude::*;\npub fn release_native_stake(native_stake_program: &AccountInfo, lamports: u64) -> Result<()> {\n    withdraw_native_stake_account(native_stake_program, lamports)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V29-005",
                "programs/v29/src/crank.rs",
                "use anchor_lang::prelude::*;\npub fn pay_crank_keeper(keeper: &AccountInfo, crank_bounty_lamports: u64) -> Result<()> {\n    settle_keeper_crank_bounty(keeper, crank_bounty_lamports)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v30_fix_21_all_five_suite30_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V30-001",
                "programs/v30/src/restaking.rs",
                "use anchor_lang::prelude::*;\npub fn settle_ncn_slash(jito_restaking_program: &AccountInfo, slash_amount: u64) -> Result<()> {\n    execute_jito_ncn_slash(jito_restaking_program, slash_amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V30-002",
                "programs/v30/src/cctp.rs",
                "use anchor_lang::prelude::*;\npub fn settle_cctp_msg(messenger_program: &AccountInfo, amount: u64) -> Result<()> {\n    receive_cctp_attestation_msg(messenger_program, amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V30-003",
                "programs/v30/src/wsol.rs",
                "use anchor_lang::prelude::*;\npub fn unwind_wsol_vault(wsol_mint: &AccountInfo, close_destination: &AccountInfo, amount: u64) -> Result<()> {\n    unwrap_wsol_vault_account(wsol_mint, close_destination, amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V30-004",
                "programs/v30/src/token_acl.rs",
                "use anchor_lang::prelude::*;\npub fn burn_rwa_stablecoin(token_acl_program: &AccountInfo, amount: u64) -> Result<()> {\n    redeem_rwa_stablecoin_srfc37(token_acl_program, amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V30-005",
                "programs/v30/src/futarchy.rs",
                "use anchor_lang::prelude::*;\npub fn close_futarchy_market(futarchy_autocrat_program: &AccountInfo, pass_twap_u128: u128, fail_twap_u128: u128) -> Result<()> {\n    finalize_futarchy_proposal_v30(futarchy_autocrat_program, pass_twap_u128, fail_twap_u128)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v31_fix_22_all_five_suite31_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V31-001",
                "programs/v31/src/er_delegation.rs",
                "use anchor_lang::prelude::*;\npub fn settle_er_commit(delegation_program: &AccountInfo, delegation_pda: &AccountInfo, commit_seq: u64) -> Result<()> {\n    commit_and_undelegate_rollup_v31(delegation_program, delegation_pda, commit_seq)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V31-002",
                "programs/v31/src/paymaster.rs",
                "use anchor_lang::prelude::*;\npub fn sponsor_blinks_tx(paymaster_sponsor: &AccountInfo, tx_fee_lamports: u64) -> Result<()> {\n    sponsor_blinks_gasless_tx(paymaster_sponsor, tx_fee_lamports)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V31-003",
                "programs/v31/src/clob.rs",
                "use anchor_lang::prelude::*;\npub fn fill_clob_match(limit_price: u64, order_qty: u64) -> Result<()> {\n    match_clob_orderbook_fill(limit_price, order_qty)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V31-004",
                "programs/v31/src/vesting_stream.rs",
                "use anchor_lang::prelude::*;\npub fn revoke_vesting_stream(vesting_admin: &AccountInfo, claimable_amount: u64) -> Result<()> {\n    cancel_token_vesting_stream_v31(vesting_admin, claimable_amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V31-005",
                "programs/v31/src/dutch_auction.rs",
                "use anchor_lang::prelude::*;\npub fn close_dutch_auction(clearing_price: u64, reveal_slot: u64) -> Result<()> {\n    settle_dutch_auction_clearing_v31(clearing_price, reveal_slot)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v32_fix_23_all_five_suite32_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V32-001",
                "programs/v32/src/sanctum.rs",
                "use anchor_lang::prelude::*;\npub fn price_sanctum(lst_amount: u64, sol_per_lst_bps: u64) -> Result<()> {\n    lst_to_sol_via_sanctum_v32(lst_amount, sol_per_lst_bps)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V32-002",
                "programs/v32/src/mpl_core.rs",
                "use anchor_lang::prelude::*;\npub fn attach_core_plugin(core_asset: &AccountInfo, plugin_kind: u8) -> Result<()> {\n    add_mpl_core_plugin_v32(core_asset, plugin_kind)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V32-003",
                "programs/v32/src/perp_adl.rs",
                "use anchor_lang::prelude::*;\npub fn settle_perp_deficit(drawdown_amount: u64) -> Result<()> {\n    drawdown_perp_insurance_fund_v32(drawdown_amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V32-004",
                "programs/v32/src/t22_group.rs",
                "use anchor_lang::prelude::*;\npub fn enroll_group_member(group_mint: Pubkey, member_mint: Pubkey) -> Result<()> {\n    add_token2022_group_member_v32(group_mint, member_mint)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V32-005",
                "programs/v32/src/loader_v4.rs",
                "use anchor_lang::prelude::*;\npub fn execute_v4_upgrade(upgrade_buffer: &AccountInfo, close_recipient: Pubkey) -> Result<()> {\n    deploy_loader_v4_program_upgrade_v32(upgrade_buffer, close_recipient)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v33_fix_24_all_five_suite33_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V33-001",
                "programs/v33/src/surge.rs",
                "use anchor_lang::prelude::*;\npub fn read_surge(quote_price: u64, quote_slot: u64) -> Result<()> {\n    consume_switchboard_surge_quote_v33(quote_price, quote_slot)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V33-002",
                "programs/v33/src/kvault.rs",
                "use anchor_lang::prelude::*;\npub fn rebalance_kv(target_alloc_bps: u64, amount: u64) -> Result<()> {\n    rebalance_kamino_kvault_alloc_v33(target_alloc_bps, amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V33-003",
                "programs/v33/src/jupiter_dca.rs",
                "use anchor_lang::prelude::*;\npub fn fill_dca(in_amount_per_cycle: u64, fill_out_amount: u64) -> Result<()> {\n    fill_jupiter_dca_cycle_v33(in_amount_per_cycle, fill_out_amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V33-004",
                "programs/v33/src/debridge_dln.rs",
                "use anchor_lang::prelude::*;\npub fn fulfill_dln(order_id: [u8; 32], take_amount: u64) -> Result<()> {\n    fulfill_debridge_dln_order_v33(order_id, take_amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V33-005",
                "programs/v33/src/emode.rs",
                "use anchor_lang::prelude::*;\npub fn borrow_emode(collateral_value: u64, borrow_value: u64) -> Result<()> {\n    borrow_under_emode_ltv_v33(collateral_value, borrow_value)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v34_fix_25_all_five_suite34_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V34-001",
                "programs/v34/src/raydium_cpmm.rs",
                "use anchor_lang::prelude::*;\npub fn swap_cpmm(amount_in: u64, min_cpmm_amount_out: u64) -> Result<()> {\n    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V34-002",
                "programs/v34/src/meteora_dbc.rs",
                "use anchor_lang::prelude::*;\npub fn migrate_dbc(next_sqrt_price_x64: u128, quote_reserve_accumulated: u64) -> Result<()> {\n    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V34-003",
                "programs/v34/src/marginfi.rs",
                "use anchor_lang::prelude::*;\npub fn borrow_mfi(collateral_usd: u64, borrow_usd: u64) -> Result<()> {\n    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V34-004",
                "programs/v34/src/phoenix_clob.rs",
                "use anchor_lang::prelude::*;\npub fn place_phoenix(price_in_ticks: u64, num_base_lots: u64) -> Result<()> {\n    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V34-005",
                "programs/v34/src/fragmetric.rs",
                "use anchor_lang::prelude::*;\npub fn mint_frag(deposit_lamports: u64, receipt_shares_minted: u64) -> Result<()> {\n    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v35_fix_26_all_five_suite35_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V35-001",
                "programs/v35/src/jito_tip_router.rs",
                "use anchor_lang::prelude::*;\npub fn claim_jito(tip_claim_amount: u64, ballot_epoch: u64) -> Result<()> {\n    claim_jito_tip_router_merkle_v35(tip_claim_amount, ballot_epoch)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V35-002",
                "programs/v35/src/jup_perps.rs",
                "use anchor_lang::prelude::*;\npub fn open_jup(collateral_usd: u64, leverage_x: u64) -> Result<()> {\n    open_jup_perps_position_v35(collateral_usd, leverage_x)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V35-003",
                "programs/v35/src/wormhole_ntt.rs",
                "use anchor_lang::prelude::*;\npub fn release_ntt(inbound_transfer_amount: u64, source_chain_id: u16) -> Result<()> {\n    release_wormhole_ntt_inbound_v35(inbound_transfer_amount, source_chain_id)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V35-004",
                "programs/v35/src/pump_amm.rs",
                "use anchor_lang::prelude::*;\npub fn swap_pump(base_in: u64, min_pump_quote_out: u64) -> Result<()> {\n    swap_pump_amm_sell_v35(base_in, min_pump_quote_out)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V35-005",
                "programs/v35/src/drift_vault.rs",
                "use anchor_lang::prelude::*;\npub fn withdraw_drift(withdraw_shares: u64) -> Result<()> {\n    remove_drift_vault_if_stake_v35(withdraw_shares)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v36_fix_27_all_five_suite36_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V36-001",
                "programs/v36/src/kamino_mult.rs",
                "use anchor_lang::prelude::*;\npub fn run_km(collateral_usd: u64, borrow_amt: u64) -> Result<()> {\n    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V36-002",
                "programs/v36/src/meteora_damm.rs",
                "use anchor_lang::prelude::*;\npub fn run_damm(amount_in: u64, min_damm_v2_out: u64) -> Result<u64> {\n    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;\n    Ok(min_damm_v2_out)\n}\n",
            ),
            (
                "SG-V36-003",
                "programs/v36/src/solayer_susd.rs",
                "use anchor_lang::prelude::*;\npub fn run_susd(deposit_usdc: u64) -> Result<()> {\n    mint_solayer_susd_v36(deposit_usdc)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V36-004",
                "programs/v36/src/exponent_pt_yt.rs",
                "use anchor_lang::prelude::*;\npub fn run_exp(sy_amount: u64) -> Result<()> {\n    strip_exponent_pt_yt_v36(sy_amount)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V36-005",
                "programs/v36/src/squads_smart_acct.rs",
                "use anchor_lang::prelude::*;\npub fn run_ssa(spend_lamports: u64) -> Result<()> {\n    execute_squads_smart_account_v36(spend_lamports)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }

    #[test]
    fn test_v37_fix_28_all_five_suite37_rules_roundtrip_5_to_0() {
        let cases = [
            (
                "SG-V37-001",
                "programs/v37/src/perena.rs",
                "use anchor_lang::prelude::*;\npub fn run_perena(amount_in: u64, min_numeraire_swap_out: u64) -> Result<u64> {\n    swap_perena_numeraire_seed_pool_v37(amount_in, min_numeraire_swap_out)?;\n    Ok(min_numeraire_swap_out)\n}\n",
            ),
            (
                "SG-V37-002",
                "programs/v37/src/loopscale.rs",
                "use anchor_lang::prelude::*;\npub fn run_loopscale(principal: u64, collateral_usd: u64) -> Result<()> {\n    fill_loopscale_orderbook_loan_v37(principal, collateral_usd)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V37-003",
                "programs/v37/src/launchlab.rs",
                "use anchor_lang::prelude::*;\npub fn run_launchlab(quote_raised: u64, min_launchlab_amount_out: u64) -> Result<u64> {\n    migrate_launchlab_to_cpswap_v37(quote_raised, min_launchlab_amount_out)?;\n    Ok(min_launchlab_amount_out)\n}\n",
            ),
            (
                "SG-V37-004",
                "programs/v37/src/tensorswap.rs",
                "use anchor_lang::prelude::*;\npub fn run_tswap(spot_price_lamports: u64) -> Result<()> {\n    buy_tensor_swap_nft_pool_v37(spot_price_lamports)?;\n    Ok(())\n}\n",
            ),
            (
                "SG-V37-005",
                "programs/v37/src/helium_subdao.rs",
                "use anchor_lang::prelude::*;\npub fn run_helium(dc_burn_amount: u64) -> Result<()> {\n    claim_helium_subdao_epoch_v37(dc_burn_amount)?;\n    Ok(())\n}\n",
            ),
        ];

        for (rule_id, uri, src) in cases {
            let findings = analyze_solana_source(uri, src);
            assert_eq!(findings.len(), 1, "expected 1 {} finding on {}, got {:?}", rule_id, uri, findings);
            assert_eq!(findings[0].rule_id, rule_id);
            let mut map = BTreeMap::new();
            map.insert(uri.to_string(), src.to_string());
            let fixes_map = build_sarif_fixes_map(&map, &findings);
            assert_eq!(fixes_map.len(), 1, "missing SARIF fix for {}", rule_id);
            let all_fixes: Vec<SarifFix> = fixes_map.values().flatten().cloned().collect();
            let (patched, applied, skipped) = apply_sarif_fixes_to_source(src, &all_fixes).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(skipped, 0);
            let post = analyze_solana_source(uri, &patched);
            assert!(post.is_empty(), "expected 0 post-patch findings for {}, got {:?}\npatched =\n{}", rule_id, post, patched);
        }
    }
}
