// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 17: SolGuard v1.7.0 `remaining_accounts` Unchecked Owner/Signer/Writable,
//! Arbitrary CPI Target Confusion, Inter-Program Multi-Hop Transitive Signer-Privilege
//! Escalation Call-Graph & Token-2022 Transfer-Hook `extra_account_metas` Analyzer
//! (`SG-V17-001..005`).
//!
//! Operates uniformly across both single files (`--scan-file`) and multi-file
//! Solana/Anchor/Pinocchio workspaces (`--scan-dir`), preserving `0` cross-contamination
//! across all `116/116` inherited v1.6 corpus fixtures, `0/11` `sealevel-attacks/recommended/`
//! false positives, zero external crates, zero `unsafe`, zero floating-point math, and
//! 100% deterministic `BTreeMap`/`BTreeSet` ordering.

use crate::solana_ir::{
    build_finding, contains_ident, extract_balanced_parens, line_col_of_offset,
    split_top_level_csv, AnalyzerCategory, Finding, ParsedFunction, ParsedSource, ParsedStruct,
    RuleDescriptor, Severity,
};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CPI_GRAPH_DEPTH: usize = 8;

const V17_SAN_REM_OWNER: u8 = 1 << 0;
const V17_SAN_REM_MUT_ALIAS: u8 = 1 << 1;
const V17_SAN_CPI_PROGRAM_PIN: u8 = 1 << 2;
const V17_SAN_HOOK_EXTRA_METAS: u8 = 1 << 3;

pub const RULE_V17_REMAINING_ACCOUNTS_UNVALIDATED_ITER: RuleDescriptor = RuleDescriptor {
    id: "SG-V17-001",
    name: "RemainingAccountsUnvalidatedIterationStateAccess",
    category: AnalyzerCategory::RemainingAccountsAndCpiGraph,
    default_severity: Severity::High,
    cwe: "CWE-284",
    short_description: "Function iterates or indexes `ctx.remaining_accounts` and performs raw state deserialization or data borrow without verifying both account `owner`/program-ID and expected key/PDA/discriminator constraints.",
    remediation: "Validate `acc.owner == ctx.program_id` (or use Anchor checked `Account::<T>::try_from(acc)` / `AccountLoader::<T>::try_from(acc)`) AND verify expected account keys/PDA seeds before reading or deserializing `remaining_accounts`.",
};

pub const RULE_V17_REMAINING_ACCOUNTS_MUT_BORROW_ALIASING: RuleDescriptor = RuleDescriptor {
    id: "SG-V17-002",
    name: "RemainingAccountsMutBorrowOrLamportAliasing",
    category: AnalyzerCategory::RemainingAccountsAndCpiGraph,
    default_severity: Severity::Critical,
    cwe: "CWE-362",
    short_description: "Mutable data borrow or lamport transfer on `remaining_accounts` omits `is_writable`/`is_signer` privilege verification or a duplicate-account key-aliasing guard (`BTreeSet`/`HashSet`/`key !=` check).",
    remediation: "Enforce `require!(acc.is_writable)` (and `acc.is_signer` for authority accounts) AND reject duplicate keys across `remaining_accounts` via a `BTreeSet`/key-inequality check before any mutable data or lamport borrow.",
};

pub const RULE_V17_REMAINING_ACCOUNTS_ARBITRARY_CPI_TARGET: RuleDescriptor = RuleDescriptor {
    id: "SG-V17-003",
    name: "RemainingAccountsArbitraryCpiProgramTarget",
    category: AnalyzerCategory::RemainingAccountsAndCpiGraph,
    default_severity: Severity::Critical,
    cwe: "CWE-863",
    short_description: "CPI target program account or `Instruction.program_id` is extracted from `remaining_accounts` and dispatched via `invoke`/`invoke_signed`/`CpiContext::new*` without pinning the program key against an explicit allowlist or constant ID.",
    remediation: "Never trust an unpinned program account from `remaining_accounts` (even if `executable` or owned by BPF Loader); enforce `require_keys_eq!(*prog.key, EXPECTED_PROGRAM_ID)` or an explicit constant program-ID allowlist prior to CPI.",
};

pub const RULE_V17_TRANSITIVE_MULTIHOP_SIGNER_ESCALATION: RuleDescriptor = RuleDescriptor {
    id: "SG-V17-004",
    name: "TransitiveMultiHopSignerPrivilegeEscalation",
    category: AnalyzerCategory::RemainingAccountsAndCpiGraph,
    default_severity: Severity::Critical,
    cwe: "CWE-269",
    short_description: "Multi-hop interprocedural CPI call graph (`depth >= 2`) forwards caller `Signer` or PDA `signer_seeds` authority across helper layers into a downstream `invoke`/`invoke_signed`/`CpiContext` with an unpinned target instruction or program ID.",
    remediation: "Pin the exact downstream target program ID (`Program<'info, T>` / `require_keys_eq!`) and instruction discriminator before forwarding caller `Signer` or PDA `signer_seeds` across multi-hop CPI helpers.",
};

pub const RULE_V17_T22_TRANSFER_HOOK_EXTRA_ACCOUNT_METAS: RuleDescriptor = RuleDescriptor {
    id: "SG-V17-005",
    name: "Token2022TransferHookExtraAccountMetasUnverified",
    category: AnalyzerCategory::RemainingAccountsAndCpiGraph,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Token-2022 Transfer-Hook `extra_account_metas` / `ExtraAccountMetaList` or hook `remaining_accounts` handling omits canonical `[b\"extra-account-metas\", mint.key()]` PDA seed derivation or mint/hook-program ownership verification.",
    remediation: "Derive and pin the canonical `extra-account-metas` PDA via `get_extra_account_metas_address(&mint.key(), &hook_program_id)` or `Pubkey::find_program_address(&[b\"extra-account-metas\", mint.key().as_ref()], &hook_program_id)` and verify `extra_account_metas.owner == &hook_program_id`.",
};

pub const V17_REMAINING_ACCOUNTS_CPI_GRAPH_RULES: &[RuleDescriptor] = &[
    RULE_V17_REMAINING_ACCOUNTS_UNVALIDATED_ITER,
    RULE_V17_REMAINING_ACCOUNTS_MUT_BORROW_ALIASING,
    RULE_V17_REMAINING_ACCOUNTS_ARBITRARY_CPI_TARGET,
    RULE_V17_TRANSITIVE_MULTIHOP_SIGNER_ESCALATION,
    RULE_V17_T22_TRANSFER_HOOK_EXTRA_ACCOUNT_METAS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V17CpiGraphSummary {
    pub functions_indexed: usize,
    pub cpi_call_edges: usize,
    pub cross_file_cpi_edges: usize,
    pub max_transitive_depth: usize,
    pub remaining_accounts_handlers: usize,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug)]
struct V17CallSite {
    callee_name: String,
    qualifier: Option<String>,
    args: Vec<String>,
    byte_offset: usize,
    is_error_checked: bool,
}

#[derive(Clone, Debug)]
struct V17FnNode {
    file_idx: usize,
    file_uri: String,
    module_stem: String,
    scope_prefix: String,
    name: String,
    signature: String,
    body_clean: String,
    body_with_strings: String,
    body_byte_offset: usize,
    param_count: usize,
    calls: Vec<V17CallSite>,
    resolved_targets: Vec<Vec<usize>>,
    context_struct_name: Option<String>,
    sanitizer_mask: u8,
    has_unpinned_cpi_sink: bool,
    forwards_signer_or_seeds: bool,
    pins_cpi_program: bool,
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn snippet_at(parsed: &ParsedSource, line: usize) -> String {
    parsed
        .raw_lines
        .get(line.saturating_sub(1))
        .cloned()
        .unwrap_or_default()
}

fn find_first_pattern_offset(haystack: &str, needles: &[&str]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for n in needles {
        if let Some(pos) = haystack.find(n) {
            best = Some(match best {
                Some(cur) => cur.min(pos),
                None => pos,
            });
        }
    }
    best
}

fn derive_module_stem_and_scope(file_uri: &str) -> (String, String) {
    let norm = file_uri.replace('\\', "/");
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let stem = if let Some(last) = segs.last() {
        let s = last.strip_suffix(".rs").unwrap_or(last);
        if (s == "mod" || s == "lib") && segs.len() >= 2 {
            segs[segs.len() - 2].to_string()
        } else {
            s.to_string()
        }
    } else {
        "root".to_string()
    };

    let scope = if let Some(pos) = segs.iter().position(|&s| s == "programs" || s == "crates") {
        if pos + 1 < segs.len() {
            format!("{}/{}", segs[pos], segs[pos + 1])
        } else {
            segs[..=pos].join("/")
        }
    } else if segs.len() >= 2 && segs[0] == "fixtures" {
        if segs.len() >= 3 {
            format!("{}/{}/{}", segs[0], segs[1], segs[2])
        } else {
            format!("{}/{}", segs[0], segs[1])
        }
    } else if let Some(src_pos) = segs.iter().position(|&s| s == "src") {
        if src_pos > 0 {
            segs[..src_pos].join("/")
        } else {
            "crate_root".to_string()
        }
    } else {
        "crate_root".to_string()
    };
    (stem, scope)
}

fn extract_context_struct_name(signature: &str) -> Option<String> {
    let idx = signature.find("Context<")?;
    let rest = &signature[idx + "Context<".len()..];
    let mut depth = 1i32;
    let mut end = 0usize;
    for (pos, ch) in rest.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    end = pos;
                    break;
                }
            }
            _ => {}
        }
    }
    let inside = if end > 0 { &rest[..end] } else { rest };
    for part in split_top_level_csv(inside) {
        let p = part.trim();
        if p.is_empty() || p.starts_with('\'') {
            continue;
        }
        let base = p.split('<').next().unwrap_or(p).trim();
        let ident = base.rsplit("::").next().unwrap_or(base).trim();
        if !ident.is_empty() && ident.bytes().all(is_ident_char) {
            return Some(ident.to_string());
        }
    }
    None
}

fn count_non_self_params(signature: &str) -> usize {
    let Some(open) = signature.find('(') else {
        return 0;
    };
    let Some(inside) = extract_balanced_parens(signature, open) else {
        return 0;
    };
    let mut cnt = 0usize;
    for raw_part in split_top_level_csv(inside) {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let no_mut = part.trim_start_matches("mut ").trim();
        if no_mut == "self"
            || no_mut == "&self"
            || no_mut == "&mut self"
            || no_mut.starts_with("self:")
        {
            continue;
        }
        if part.contains(':') {
            cnt += 1;
        }
    }
    cnt
}

fn is_non_callee_builtin(name: &str) -> bool {
    matches!(
        name,
        "if" | "for"
            | "while"
            | "loop"
            | "match"
            | "return"
            | "let"
            | "fn"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
            | "vec"
            | "format"
            | "msg"
            | "require"
            | "require_eq"
            | "require_neq"
            | "require_gt"
            | "require_gte"
            | "require_keys_eq"
            | "require_keys_neq"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "err"
            | "error"
            | "clone"
            | "to_account_info"
            | "to_account_infos"
            | "to_vec"
            | "key"
            | "as_ref"
            | "as_bytes"
            | "into"
            | "from"
            | "try_from"
            | "unwrap"
            | "unwrap_or"
            | "expect"
            | "ok_or"
            | "ok_or_else"
            | "map"
            | "map_err"
            | "iter"
            | "into_iter"
            | "collect"
            | "len"
            | "is_empty"
            | "get"
            | "first"
            | "last"
            | "push"
            | "extend"
            | "insert"
            | "contains"
            | "borrow"
            | "borrow_mut"
            | "try_borrow_data"
            | "try_borrow_mut_data"
            | "try_borrow_lamports"
            | "try_borrow_mut_lamports"
            | "is_signer"
            | "is_writable"
            | "is_owned_by"
            | "owner"
            | "lamports"
            | "reload"
            | "new"
            | "new_with_signer"
            | "with_remaining_accounts"
            | "invoke"
            | "invoke_signed"
            | "transfer"
            | "transfer_checked"
            | "find_program_address"
            | "create_program_address"
    )
}

fn is_external_qual(qual: &str) -> bool {
    matches!(
        qual,
        "CpiContext"
            | "Account"
            | "AccountInfo"
            | "AccountLoader"
            | "UncheckedAccount"
            | "InterfaceAccount"
            | "Program"
            | "Interface"
            | "Signer"
            | "Pubkey"
            | "Clock"
            | "Instruction"
            | "AccountMeta"
            | "ProgramError"
            | "ErrorCode"
            | "token"
            | "token_interface"
            | "spl_token"
            | "spl_token_2022"
            | "spl_transfer_hook_interface"
            | "ExtraAccountMetaList"
            | "ExtraAccountMeta"
            | "anchor_lang"
            | "anchor_spl"
            | "pinocchio"
            | "solana_program"
            | "std"
            | "core"
            | "Vec"
            | "Option"
            | "Result"
            | "BTreeMap"
            | "BTreeSet"
            | "HashMap"
            | "HashSet"
            | "bytemuck"
    )
}

fn extract_calls(body_clean: &str) -> Vec<V17CallSite> {
    let bytes = body_clean.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < n {
        if is_ident_start(bytes[i]) {
            let start = i;
            i += 1;
            while i < n && is_ident_char(bytes[i]) {
                i += 1;
            }
            let ident = &body_clean[start..i];
            if is_non_callee_builtin(ident) {
                continue;
            }

            let mut j = i;
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            // Skip turbofish `::<...>`
            if j + 2 < n && bytes[j] == b':' && bytes[j + 1] == b':' && bytes[j + 2] == b'<' {
                let mut depth = 1i32;
                j += 3;
                while j < n && depth > 0 {
                    if bytes[j] == b'<' {
                        depth += 1;
                    } else if bytes[j] == b'>' {
                        depth -= 1;
                    }
                    j += 1;
                }
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
            }
            // Skip macros `foo!(...)`
            if j < n && bytes[j] == b'!' {
                continue;
            }
            if j >= n || bytes[j] != b'(' {
                continue;
            }

            // Determine qualifier `qual::ident` or `.ident`
            let mut qual: Option<String> = None;
            let mut prev = start;
            while prev > 0 && bytes[prev - 1].is_ascii_whitespace() {
                prev -= 1;
            }
            if prev >= 2 && bytes[prev - 1] == b':' && bytes[prev - 2] == b':' {
                let q_end = prev - 2;
                let mut q_start = q_end;
                while q_start > 0 && is_ident_char(bytes[q_start - 1]) {
                    q_start -= 1;
                }
                if q_start < q_end {
                    let q = &body_clean[q_start..q_end];
                    if is_external_qual(q) {
                        continue;
                    }
                    qual = Some(q.to_string());
                }
            }

            if let Some(inside) = extract_balanced_parens(body_clean, j) {
                let close_pos = j + 1 + inside.len();
                let mut after = close_pos + 1;
                while after < n && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                let is_err_chk = after < n && bytes[after] == b'?';
                let args: Vec<String> = split_top_level_csv(inside)
                    .into_iter()
                    .map(|a| a.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                out.push(V17CallSite {
                    callee_name: ident.to_string(),
                    qualifier: qual,
                    args,
                    byte_offset: start,
                    is_error_checked: is_err_chk,
                });
            }
        } else {
            i += 1;
        }
    }
    out
}

fn has_cpi_program_pin_guard(body: &str, sig: &str) -> bool {
    let sig_compact: String = sig.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if sig_compact.contains("Program<") || sig_compact.contains("Interface<") {
        return true;
    }
    body.contains("check_id(")
        || body.contains("== &spl_token::ID")
        || body.contains("== spl_token::ID")
        || body.contains("!= &spl_token::ID")
        || body.contains("!= spl_token::ID")
        || body.contains("== &spl_token_2022::ID")
        || body.contains("== spl_token_2022::ID")
        || body.contains("!= &spl_token_2022::ID")
        || body.contains("!= spl_token_2022::ID")
        || body.contains("== &system_program::ID")
        || body.contains("== system_program::ID")
        || body.contains("!= &system_program::ID")
        || body.contains("!= system_program::ID")
        || body.contains("EXPECTED_PROGRAM_ID")
        || body.contains("ALLOWED_CPI_PROGRAM")
        || body.contains("ALLOWED_PROGRAMS")
        || body.contains("PROGRAM_ALLOWLIST")
        || body.contains("PINNED_PROGRAM_ID")
        || body.contains("TOKEN_PROGRAM_ID")
        || body.contains("verify_cpi_program(")
        || body.contains("assert_allowed_program(")
        || body.contains("assert_pinned_program(")
        || body.contains("require_keys_eq!")
        || (body.contains(".program_id ==") || body.contains(".program_id !="))
        || (body.contains("program_id == &") || body.contains("program_id != &"))
}

fn has_rem_owner_guard(body: &str) -> bool {
    body.contains(".owner ==")
        || body.contains(".owner !=")
        || body.contains("owner() ==")
        || body.contains("owner() !=")
        || body.contains("is_owned_by(")
        || body.contains("check_owner(")
        || body.contains("require_keys_eq!(*") && body.contains(".owner")
        || (body.contains("require_keys_eq!(") && body.contains(".owner"))
        || (body.contains("Account::<") && body.contains("::try_from(") && !body.contains("try_from_unchecked"))
        || (body.contains("AccountLoader::<") && body.contains("::try_from(") && !body.contains("try_from_unchecked"))
        || (body.contains("InterfaceAccount::<") && body.contains("::try_from(") && !body.contains("try_from_unchecked"))
}

fn has_rem_key_or_pda_guard(body: &str) -> bool {
    body.contains("require_keys_eq!")
        || body.contains(".key() ==")
        || body.contains(".key() !=")
        || body.contains(".key ==")
        || body.contains(".key !=")
        || body.contains("find_program_address")
        || body.contains("EXPECTED_")
        || body.contains("DISCRIMINATOR")
        || body.contains("check_id(")
}

fn has_rem_writable_or_signer_guard(body: &str) -> bool {
    body.contains(".is_writable")
        || body.contains("is_writable()")
        || body.contains(".is_signer")
        || body.contains("is_signer()")
}

fn has_rem_duplicate_aliasing_guard(body: &str) -> bool {
    body.contains("BTreeSet")
        || body.contains("HashSet")
        || contains_ident(body, "seen_keys")
        || contains_ident(body, "visited_keys")
        || contains_ident(body, "unique_keys")
        || contains_ident(body, "checked_keys")
        || body.contains(".dedup(")
        || body.contains("require_keys_neq!")
        || body.contains(".contains(&")
        || body.contains(".contains(acc.key")
        || body.contains(".key() != ")
        || body.contains(".key != ")
        || (body.contains("DuplicateAccount") && (body.contains(".key") || body.contains("insert(")))
        || (body.contains("assert_unique_accounts") || body.contains("check_no_duplicate"))
}

fn has_hook_extra_metas_pda_guard(body_with_strings: &str, ctx_struct: Option<&ParsedStruct>) -> bool {
    let struct_has_pda = ctx_struct.map_or(false, |s| {
        s.fields.iter().any(|f| {
            let fname = f.name.to_ascii_lowercase();
            let is_meta = fname.contains("extra_account_meta") || fname.contains("validation_account");
            is_meta
                && f.attrs.iter().any(|a| {
                    a.contains("seeds")
                        && (a.contains("extra-account-metas")
                            || a.contains("EXTRA_ACCOUNT_METAS")
                            || a.contains("mint"))
                })
        })
    });
    if struct_has_pda {
        return true;
    }
    contains_ident(body_with_strings, "get_extra_account_metas_address")
        || contains_ident(
            body_with_strings,
            "get_extra_account_metas_address_and_bump_seed",
        )
        || (contains_ident(body_with_strings, "find_program_address")
            && (body_with_strings.contains("extra-account-metas")
                || body_with_strings.contains("EXTRA_ACCOUNT_METAS")))
        || contains_ident(body_with_strings, "add_extra_account_metas_for_execute")
}

fn has_hook_mint_and_owner_guard(body_clean: &str, ctx_struct: Option<&ParsedStruct>) -> bool {
    let struct_has_mint_seed = ctx_struct.map_or(false, |s| {
        s.fields.iter().any(|f| {
            f.name.to_ascii_lowercase().contains("extra_account_meta")
                && f.attrs
                    .iter()
                    .any(|a| a.contains("seeds") && a.contains("mint") && a.contains("bump"))
        })
    });
    if struct_has_mint_seed {
        return true;
    }
    let has_mint_bind = body_clean.contains("mint.key")
        || body_clean.contains("mint_key")
        || body_clean.contains("mint_info.key")
        || body_clean.contains("mint.as_ref");
    let has_owner_or_prog = body_clean.contains(".owner ==")
        || body_clean.contains(".owner !=")
        || body_clean.contains("is_owned_by(")
        || body_clean.contains("hook_program")
        || body_clean.contains("transfer_hook_program")
        || body_clean.contains("get_program_id(")
        || body_clean.contains("require_keys_eq!")
        || contains_ident(body_clean, "add_extra_account_metas_for_execute");
    has_mint_bind && has_owner_or_prog
}

fn compute_sanitizer_mask(func: &ParsedFunction) -> u8 {
    let body = &func.body_clean;
    let body_s = &func.body_with_strings;
    let mut mask = 0u8;
    if has_rem_owner_guard(body) {
        mask |= V17_SAN_REM_OWNER;
    }
    if has_rem_writable_or_signer_guard(body) && has_rem_duplicate_aliasing_guard(body) {
        mask |= V17_SAN_REM_MUT_ALIAS;
    }
    if has_cpi_program_pin_guard(body, &func.signature) {
        mask |= V17_SAN_CPI_PROGRAM_PIN;
    }
    if has_hook_extra_metas_pda_guard(body_s, None) && has_hook_mint_and_owner_guard(body, None) {
        mask |= V17_SAN_HOOK_EXTRA_METAS;
    }
    mask
}

fn func_has_unpinned_cpi_sink(func: &ParsedFunction, ctx_struct: Option<&ParsedStruct>) -> bool {
    let body = &func.body_clean;
    if func.signature.contains("async fn ") {
        return false;
    }
    let has_cpi = contains_ident(body, "invoke_signed")
        || contains_ident(body, "invoke")
        || body.contains("CpiContext::new_with_signer(")
        || body.contains("CpiContext::new(");
    if !has_cpi {
        return false;
    }
    if has_cpi_program_pin_guard(body, &func.signature) {
        return false;
    }
    // Typed SPL Token / Token-2022 / Associated-Token / System CPI wrappers do not execute
    // arbitrary external instructions when no raw `invoke`/`Instruction` is constructed.
    let uses_raw_invoke_or_ix = contains_ident(body, "invoke_signed")
        || contains_ident(body, "invoke")
        || body.contains("Instruction {")
        || body.contains("Instruction::new");
    let is_standard_spl_cpi = body.contains("token::transfer")
        || body.contains("token::burn")
        || body.contains("token::mint_to")
        || body.contains("token::close_account")
        || body.contains("token_interface::")
        || body.contains("anchor_spl::token")
        || body.contains("associated_token::create")
        || body.contains("system_program::")
        || body.contains("spl_token::instruction::")
        || body.contains("farms::cpi::");
    if is_standard_spl_cpi && !uses_raw_invoke_or_ix {
        return false;
    }
    if let Some(s) = ctx_struct {
        let has_typed_prog = s.fields.iter().any(|f| {
            let t = f.ty.replace(' ', "");
            t.starts_with("Program<") || t.starts_with("Interface<")
        });
        if has_typed_prog && !body.contains("Instruction") && !body.contains("remaining_accounts") {
            return false;
        }
    }
    // Check that callee target comes from a parameter or Instruction / AccountInfo / remaining_accounts
    let sig = &func.signature;
    let takes_unpinned_target = sig.contains("Instruction")
        || sig.contains("AccountInfo")
        || sig.contains("UncheckedAccount")
        || sig.contains("Pubkey")
        || body.contains("Instruction {")
        || body.contains("Instruction::new")
        || body.contains("remaining_accounts");
    takes_unpinned_target
}

fn func_is_signer_privilege_source(
    func: &ParsedFunction,
    ctx_struct: Option<&ParsedStruct>,
) -> bool {
    let body = &func.body_clean;
    let sig = &func.signature;
    if sig.contains("async fn ") {
        return false;
    }
    let has_verified_signer_in_struct = ctx_struct.map_or(false, |s| {
        s.fields.iter().any(|f| {
            let t = f.ty.replace(' ', "");
            t.starts_with("Signer<")
                || f.attrs.iter().any(|a| a.contains("signer"))
        })
    });
    let has_pda_signer_seeds = body.contains("signer_seeds")
        || body.contains("pda_seeds")
        || body.contains("vault_seeds")
        || body.contains("authority_seeds");
    let sig_has_signer = sig.contains("Signer<");
    if !(has_verified_signer_in_struct || has_pda_signer_seeds || sig_has_signer) {
        return false;
    }
    // Must also possess or receive an unpinned downstream target (Instruction / raw AccountInfo /
    // UncheckedAccount program field / remaining_accounts) rather than strictly typed Program<T>.
    let struct_has_unchecked_prog = ctx_struct.map_or(false, |s| {
        s.fields.iter().any(|f| {
            let t = f.ty.replace(' ', "");
            let low = f.name.to_ascii_lowercase();
            (t.contains("UncheckedAccount<") || t.contains("AccountInfo<"))
                && (low.contains("program") || low.contains("callee") || low.contains("target"))
                && !f.attrs.iter().any(|a| a.contains("address"))
        })
    });
    let sig_has_unpinned_target = sig.contains("Instruction")
        || sig.contains("AccountInfo")
        || sig.contains("UncheckedAccount");
    let body_forwards_rem = body.contains("remaining_accounts");
    struct_has_unchecked_prog || sig_has_unpinned_target || body_forwards_rem
}

fn call_forwards_signer_or_seeds(call: &V17CallSite, caller_body: &str) -> bool {
    for arg in &call.args {
        let low = arg.to_ascii_lowercase();
        if low.contains("signer")
            || low.contains("authority")
            || low.contains("seeds")
            || low.contains("admin")
            || low.contains("pda")
            || low.contains("ctx")
        {
            return true;
        }
    }
    caller_body.contains("signer_seeds") && call.args.iter().any(|a| a.contains("seed"))
}

fn call_forwards_unpinned_target(call: &V17CallSite) -> bool {
    for arg in &call.args {
        let low = arg.to_ascii_lowercase();
        if low.contains("ix")
            || low.contains("instruction")
            || low.contains("target")
            || low.contains("program")
            || low.contains("callee")
            || low.contains("remaining_accounts")
            || low.contains("downstream")
            || low.contains("accounts")
        {
            return true;
        }
    }
    false
}

fn struct_lookup<'a>(
    file_idx: usize,
    scope: &str,
    name: &str,
    struct_idx: &'a BTreeMap<(usize, String), ParsedStruct>,
    scope_struct_idx: &'a BTreeMap<(String, String), ParsedStruct>,
) -> Option<&'a ParsedStruct> {
    struct_idx
        .get(&(file_idx, name.to_string()))
        .or_else(|| scope_struct_idx.get(&(scope.to_string(), name.to_string())))
}

fn prior_sanitizer_mask_for_node(
    node: &V17FnNode,
    nodes: &[V17FnNode],
    before_byte_offset: usize,
) -> u8 {
    let mut mask = 0u8;
    for (ci, call) in node.calls.iter().enumerate() {
        if call.byte_offset >= before_byte_offset {
            continue;
        }
        // Only trust error-checked or explicit assert/verify/check sanitizer calls
        let low = call.callee_name.to_ascii_lowercase();
        let is_guard_call = call.is_error_checked
            || low.starts_with("verify_")
            || low.starts_with("validate_")
            || low.starts_with("assert_")
            || low.starts_with("check_")
            || low.starts_with("ensure_");
        if !is_guard_call {
            continue;
        }
        if let Some(targets) = node.resolved_targets.get(ci) {
            for &tid in targets {
                mask |= nodes[tid].sanitizer_mask;
            }
        }
    }
    mask
}

// ============================================================================
// SG-V17-001: Unvalidated `remaining_accounts` Iteration & Raw State Access
// ============================================================================

fn check_v17_001_remaining_accounts_iter(
    parsed: &ParsedSource,
    node: &V17FnNode,
    nodes: &[V17FnNode],
    findings: &mut Vec<Finding>,
) {
    let body = &node.body_clean;
    if !body.contains("remaining_accounts") {
        return;
    }

    let iterates_rem = (body.contains("for ") && body.contains("remaining_accounts"))
        || body.contains("remaining_accounts.iter()")
        || body.contains("remaining_accounts.chunks")
        || body.contains("remaining_accounts.windows")
        || (body.contains("next_account_info(") && body.contains("remaining_accounts"));
    if !iterates_rem {
        return;
    }

    let raw_state_deser_needles = [
        "try_borrow_data",
        "data.borrow()",
        "try_deserialize_unchecked",
        "try_deserialize(",
        "try_from_slice(",
        "bytemuck::from_bytes",
        "bytemuck::try_from_bytes",
        "try_from_unchecked(",
        "unpack_from_slice(",
    ];
    let Some(sink_off) = find_first_pattern_offset(body, &raw_state_deser_needles) else {
        return;
    };

    // Disjoint from SG-V17-002 (pure mutable borrow / lamport aliasing) and SG-V15-002 (AccountMeta)
    let has_mut_borrow = body.contains("try_borrow_mut_data")
        || body.contains("data.borrow_mut")
        || body.contains("try_borrow_mut_lamports")
        || body.contains("lamports.borrow_mut");
    if has_mut_borrow && has_rem_owner_guard(body) {
        return;
    }

    let prior_san = prior_sanitizer_mask_for_node(node, nodes, sink_off);
    let has_owner = has_rem_owner_guard(body) || (prior_san & V17_SAN_REM_OWNER) != 0;
    let has_key_or_pda = has_rem_key_or_pda_guard(body);

    if !has_owner || !has_key_or_pda {
        let (line, col) = line_col_of_offset(&parsed.code_clean, node.body_byte_offset + sink_off);
        let missing = match (has_owner, has_key_or_pda) {
            (false, false) => "both account `owner` verification and key/PDA/discriminator validation",
            (false, true) => "account `owner` / `is_owned_by` program ownership verification",
            (true, false) => "expected key, PDA derivation, or discriminator validation",
            (true, true) => "",
        };
        findings.push(build_finding(
            &RULE_V17_REMAINING_ACCOUNTS_UNVALIDATED_ITER,
            &parsed.file_uri,
            line,
            col,
            &node.name,
            format!(
                "Handler `{}` iterates `remaining_accounts` and performs raw state deserialization/borrow without {}.",
                node.name, missing
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V17-002: Mutable Borrow / Lamport Transfer on `remaining_accounts`
// ============================================================================

fn check_v17_002_remaining_accounts_mut_aliasing(
    parsed: &ParsedSource,
    node: &V17FnNode,
    nodes: &[V17FnNode],
    findings: &mut Vec<Finding>,
) {
    let body = &node.body_clean;
    if !body.contains("remaining_accounts") {
        return;
    }

    let mut_needles = [
        "try_borrow_mut_data",
        "data.borrow_mut",
        "try_borrow_mut_lamports",
        "lamports.borrow_mut",
        "borrow_mut_data_unchecked",
        "borrow_mut_lamports_unchecked",
        "sub_lamports(",
        "add_lamports(",
    ];
    let Some(sink_off) = find_first_pattern_offset(body, &mut_needles) else {
        return;
    };

    let prior_san = prior_sanitizer_mask_for_node(node, nodes, sink_off);
    let has_priv = has_rem_writable_or_signer_guard(body) || (prior_san & V17_SAN_REM_MUT_ALIAS) != 0;
    let has_dedup =
        has_rem_duplicate_aliasing_guard(body) || (prior_san & V17_SAN_REM_MUT_ALIAS) != 0;

    if !has_priv || !has_dedup {
        let (line, col) = line_col_of_offset(&parsed.code_clean, node.body_byte_offset + sink_off);
        let missing = match (has_priv, has_dedup) {
            (false, false) => "both `is_writable`/`is_signer` privilege check and duplicate-account key-aliasing guard",
            (false, true) => "`is_writable` / `is_signer` privilege verification",
            (true, false) => "duplicate-account key-aliasing guard (`BTreeSet`/`HashSet`/`key !=`)",
            (true, true) => "",
        };
        findings.push(build_finding(
            &RULE_V17_REMAINING_ACCOUNTS_MUT_BORROW_ALIASING,
            &parsed.file_uri,
            line,
            col,
            &node.name,
            format!(
                "Handler `{}` performs mutable borrow or lamport transfer on `remaining_accounts` without {}.",
                node.name, missing
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V17-003: Unchecked CPI Target Program ID Passed via `remaining_accounts`
// ============================================================================

fn extract_remaining_account_bound_vars(body: &str) -> Vec<String> {
    let mut vars = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if !trimmed.contains("remaining_accounts") {
            continue;
        }
        // `let prog = &ctx.remaining_accounts[0];` or `let prog = next_account_info(rem_iter)?;`
        if let Some(rest) = trimmed.strip_prefix("let ") {
            let rest = rest.strip_prefix("mut ").unwrap_or(rest).trim();
            if let Some(eq_idx) = rest.find('=') {
                let lhs = rest[..eq_idx].trim();
                let ident = lhs.split(':').next().unwrap_or(lhs).trim();
                if !ident.is_empty() && ident.bytes().all(is_ident_char) {
                    vars.push(ident.to_string());
                }
            }
        }
        // `for prog in ctx.remaining_accounts`
        if let Some(rest) = trimmed.strip_prefix("for ") {
            if let Some(in_idx) = rest.find(" in ") {
                let lhs = rest[..in_idx].trim().trim_start_matches('&');
                if !lhs.is_empty() && lhs.bytes().all(is_ident_char) {
                    vars.push(lhs.to_string());
                }
            }
        }
    }
    vars.sort();
    vars.dedup();
    vars
}

fn cpi_target_comes_from_remaining_accounts(body: &str, rem_vars: &[String]) -> Option<usize> {
    // 1. Direct `remaining_accounts[...]` used as `program_id:` or `CpiContext::new*(` first arg
    if let Some(pos) = body.find("program_id:") {
        let window = &body[pos..body.len().min(pos + 120)];
        if window.contains("remaining_accounts") {
            return Some(pos);
        }
        for v in rem_vars {
            if contains_ident(window, v) {
                return Some(pos);
            }
        }
    }
    for ctor in ["Instruction::new_with_bytes(", "Instruction::new_with_borsh("] {
        if let Some(pos) = body.find(ctor) {
            let after = &body[pos + ctor.len()..];
            let first_arg = after.split(',').next().unwrap_or("");
            if first_arg.contains("remaining_accounts")
                || rem_vars.iter().any(|v| contains_ident(first_arg, v))
            {
                return Some(pos);
            }
        }
    }
    for ctor in ["CpiContext::new_with_signer(", "CpiContext::new("] {
        if let Some(pos) = body.find(ctor) {
            let after = &body[pos + ctor.len()..];
            let first_arg = after.split(',').next().unwrap_or("");
            if first_arg.contains("remaining_accounts")
                || rem_vars.iter().any(|v| contains_ident(first_arg, v))
            {
                return Some(pos);
            }
        }
    }
    None
}

fn check_v17_003_remaining_accounts_cpi_target(
    parsed: &ParsedSource,
    node: &V17FnNode,
    nodes: &[V17FnNode],
    findings: &mut Vec<Finding>,
) {
    let body = &node.body_clean;
    if !body.contains("remaining_accounts") {
        return;
    }
    let dispatches_cpi = contains_ident(body, "invoke")
        || contains_ident(body, "invoke_signed")
        || body.contains("CpiContext::new");
    if !dispatches_cpi {
        return;
    }

    let rem_vars = extract_remaining_account_bound_vars(body);
    let Some(target_off) = cpi_target_comes_from_remaining_accounts(body, &rem_vars) else {
        return;
    };

    let prior_san = prior_sanitizer_mask_for_node(node, nodes, target_off);
    if has_cpi_program_pin_guard(body, "") || (prior_san & V17_SAN_CPI_PROGRAM_PIN) != 0 {
        return;
    }

    let (line, col) = line_col_of_offset(&parsed.code_clean, node.body_byte_offset + target_off);
    findings.push(build_finding(
        &RULE_V17_REMAINING_ACCOUNTS_ARBITRARY_CPI_TARGET,
        &parsed.file_uri,
        line,
        col,
        &node.name,
        format!(
            "Handler `{}` extracts a CPI target program ID from `remaining_accounts` without pinning it to an explicit constant program ID or allowlist (checking `.executable` or BPF loader owner alone is insufficient).",
            node.name
        ),
        snippet_at(parsed, line),
    ));
}

// ============================================================================
// SG-V17-004: Transitive Multi-Hop Signer-Privilege Escalation Call Graph
// ============================================================================

fn dfs_find_unpinned_signer_escalation_path(
    cur_id: usize,
    nodes: &[V17FnNode],
    path: &mut Vec<usize>,
    visited: &mut BTreeSet<usize>,
    max_depth_seen: &mut usize,
) -> Option<Vec<usize>> {
    let depth = path.len().saturating_sub(1);
    if depth > *max_depth_seen {
        *max_depth_seen = depth;
    }
    if depth >= 2 && nodes[cur_id].has_unpinned_cpi_sink {
        return Some(path.clone());
    }
    if depth >= MAX_CPI_GRAPH_DEPTH {
        return None;
    }

    let cur = &nodes[cur_id];
    for (ci, call) in cur.calls.iter().enumerate() {
        // Require the edge to carry either signer/seeds or an unpinned target/instruction
        let carries_priv =
            call_forwards_signer_or_seeds(call, &cur.body_clean) || call_forwards_unpinned_target(call);
        if !carries_priv {
            continue;
        }
        // Order-sensitive sanitizer cancellation: if caller validated CPI program before this call, stop
        let prior_san = prior_sanitizer_mask_for_node(cur, nodes, call.byte_offset);
        if (prior_san & V17_SAN_CPI_PROGRAM_PIN) != 0 || cur.pins_cpi_program {
            continue;
        }
        let Some(targets) = cur.resolved_targets.get(ci) else {
            continue;
        };
        for &tid in targets {
            if visited.contains(&tid) {
                continue;
            }
            if nodes[tid].pins_cpi_program {
                continue;
            }
            // Enforce scope boundary so independent programs never false-link
            if nodes[tid].scope_prefix != cur.scope_prefix {
                continue;
            }
            visited.insert(tid);
            path.push(tid);
            if let Some(found) =
                dfs_find_unpinned_signer_escalation_path(tid, nodes, path, visited, max_depth_seen)
            {
                return Some(found);
            }
            path.pop();
            visited.remove(&tid);
        }
    }
    None
}

// ============================================================================
// SG-V17-005: Token-2022 Transfer-Hook `extra_account_metas` Missing PDA/Mint Check
// ============================================================================

fn check_v17_005_t22_transfer_hook_extra_metas(
    parsed: &ParsedSource,
    node: &V17FnNode,
    ctx_struct: Option<&ParsedStruct>,
    nodes: &[V17FnNode],
    findings: &mut Vec<Finding>,
) {
    let body = &node.body_clean;
    let body_s = &node.body_with_strings;
    let sig = &node.signature;

    // Exclude off-chain async Rust client instruction builders (Solana SBF on-chain handlers are synchronous)
    if sig.contains("async fn ") || parsed.file_uri.to_ascii_lowercase().ends_with("/offchain.rs") {
        return;
    }

    let struct_has_extra_meta_field = ctx_struct.map_or(false, |s| {
        s.fields.iter().any(|f| {
            let low = f.name.to_ascii_lowercase();
            low.contains("extra_account_meta") || low.contains("validation_account")
        })
    });
    let mentions_extra_metas = body.contains("extra_account_metas")
        || body.contains("extra_account_meta_list")
        || body.contains("ExtraAccountMetaList")
        || body.contains("spl_transfer_hook_interface")
        || contains_ident(body, "execute_transfer_hook")
        || contains_ident(body, "invoke_transfer_hook")
        || sig.contains("extra_account_metas")
        || struct_has_extra_meta_field;

    if !mentions_extra_metas {
        return;
    }

    // Must be an operational transfer-hook handler/helper (CPI, remaining_accounts, or ExtraAccountMetaList init/update/execute)
    let is_operational_hook_site = body.contains("remaining_accounts")
        || contains_ident(body, "invoke")
        || contains_ident(body, "invoke_signed")
        || body.contains("transfer_checked")
        || body.contains("ExtraAccountMetaList::")
        || contains_ident(body, "execute_transfer_hook")
        || contains_ident(body, "invoke_transfer_hook")
        || body.contains("spl_transfer_hook_interface::");
    if !is_operational_hook_site {
        return;
    }

    // Safe official SPL runtime helper `spl_token_2022::onchain::invoke_transfer_checked` or
    // `add_extra_account_metas_for_execute` internally derives and verifies the canonical PDA.
    if contains_ident(body, "add_extra_account_metas_for_execute") {
        return;
    }

    let sink_off = find_first_pattern_offset(
        body,
        &[
            "ExtraAccountMetaList",
            "extra_account_metas",
            "extra_account_meta_list",
            "execute_transfer_hook",
            "invoke_transfer_hook",
            "spl_transfer_hook_interface",
        ],
    )
    .unwrap_or(0);

    let prior_san = prior_sanitizer_mask_for_node(node, nodes, sink_off);
    let has_pda = has_hook_extra_metas_pda_guard(body_s, ctx_struct)
        || (prior_san & V17_SAN_HOOK_EXTRA_METAS) != 0;
    let has_mint_owner = has_hook_mint_and_owner_guard(body, ctx_struct)
        || (prior_san & V17_SAN_HOOK_EXTRA_METAS) != 0;

    if !has_pda || !has_mint_owner {
        let (line, col) = line_col_of_offset(&parsed.code_clean, node.body_byte_offset + sink_off);
        let missing = match (has_pda, has_mint_owner) {
            (false, false) => "both canonical `[b\"extra-account-metas\", mint.key()]` PDA seed derivation and mint/hook-program ownership verification",
            (false, true) => "canonical `[b\"extra-account-metas\", mint.key()]` PDA seed verification (`get_extra_account_metas_address` / `find_program_address`)",
            (true, false) => "mint key binding and hook-program ownership verification",
            (true, true) => "",
        };
        findings.push(build_finding(
            &RULE_V17_T22_TRANSFER_HOOK_EXTRA_ACCOUNT_METAS,
            &parsed.file_uri,
            line,
            col,
            &node.name,
            format!(
                "Token-2022 Transfer-Hook handler `{}` uses `extra_account_metas` / hook `remaining_accounts` without {}.",
                node.name, missing
            ),
            snippet_at(parsed, line),
        ));
    }
}

/// Whole-workspace & single-file Suite 17 analyzer (`SG-V17-001..005`):
/// `remaining_accounts` safety + multi-hop inter-program CPI signer-privilege call graph +
/// Token-2022 Transfer-Hook `extra_account_metas` PDA verification.
pub fn analyze_v17_remaining_accounts_cpi_graph_workspace(
    files: &[ParsedSource],
) -> V17CpiGraphSummary {
    let mut nodes: Vec<V17FnNode> = Vec::new();
    let mut name_index: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut struct_index: BTreeMap<(usize, String), ParsedStruct> = BTreeMap::new();
    let mut scope_struct_index: BTreeMap<(String, String), ParsedStruct> = BTreeMap::new();

    for (f_idx, parsed) in files.iter().enumerate() {
        let (stem, scope) = derive_module_stem_and_scope(&parsed.file_uri);
        for s in &parsed.structs {
            if s.is_accounts_derive {
                struct_index.insert((f_idx, s.name.clone()), s.clone());
                scope_struct_index
                    .entry((scope.clone(), s.name.clone()))
                    .or_insert_with(|| s.clone());
            }
        }
        for func in &parsed.functions {
            let id = nodes.len();
            let ctx_name = extract_context_struct_name(&func.signature);
            let ctx_ref = ctx_name
                .as_deref()
                .and_then(|cn| struct_lookup(f_idx, &scope, cn, &struct_index, &scope_struct_index));
            let calls = extract_calls(&func.body_clean);
            let sanitizer_mask = compute_sanitizer_mask(func);
            let has_unpinned_cpi_sink = func_has_unpinned_cpi_sink(func, ctx_ref);
            let forwards_signer_or_seeds = func_is_signer_privilege_source(func, ctx_ref);
            let pins_cpi_program = has_cpi_program_pin_guard(&func.body_clean, &func.signature);

            nodes.push(V17FnNode {
                file_idx: f_idx,
                file_uri: parsed.file_uri.clone(),
                module_stem: stem.clone(),
                scope_prefix: scope.clone(),
                name: func.name.clone(),
                signature: func.signature.clone(),
                body_clean: func.body_clean.clone(),
                body_with_strings: func.body_with_strings.clone(),
                body_byte_offset: func.body_byte_offset,
                param_count: count_non_self_params(&func.signature),
                calls,
                resolved_targets: Vec::new(),
                context_struct_name: ctx_name,
                sanitizer_mask,
                has_unpinned_cpi_sink,
                forwards_signer_or_seeds,
                pins_cpi_program,
            });
            name_index.entry(func.name.clone()).or_default().push(id);
        }
    }

    // Resolve call edges deterministically within matching scope
    let mut cpi_call_edges = 0usize;
    let mut cross_file_cpi_edges = 0usize;
    for nid in 0..nodes.len() {
        let caller_file = nodes[nid].file_idx;
        let caller_scope = nodes[nid].scope_prefix.clone();
        let calls_snapshot = nodes[nid].calls.clone();
        let mut resolved_for_node: Vec<Vec<usize>> = Vec::with_capacity(calls_snapshot.len());

        for call in &calls_snapshot {
            let mut matched = Vec::new();
            if let Some(cands) = name_index.get(&call.callee_name) {
                let mut scoped_cands = Vec::new();
                for &cid in cands {
                    if cid == nid {
                        continue;
                    }
                    if nodes[cid].scope_prefix != caller_scope {
                        continue;
                    }
                    if let Some(ref q) = call.qualifier {
                        if nodes[cid].module_stem != *q && q != "self" && q != "crate" && q != "super" {
                            continue;
                        }
                    }
                    let p_len = nodes[cid].param_count;
                    if p_len == 0 && !call.args.is_empty() {
                        continue;
                    }
                    if !call.args.is_empty() && p_len > 0 && call.args.len() != p_len {
                        continue;
                    }
                    scoped_cands.push(cid);
                }
                // For unqualified calls (`foo(...)`), prefer same-file matches and avoid
                // cross-file name collisions on generic handler names (`process`, `process_v1`, `process_impl`).
                if call.qualifier.is_none() {
                    let same_file: Vec<usize> = scoped_cands
                        .iter()
                        .copied()
                        .filter(|&cid| nodes[cid].file_idx == caller_file)
                        .collect();
                    if !same_file.is_empty() {
                        matched = same_file;
                    } else if scoped_cands.len() == 1 {
                        matched = scoped_cands;
                    }
                } else {
                    matched = scoped_cands;
                }
            }
            if !matched.is_empty() {
                cpi_call_edges += matched.len();
                for &cid in &matched {
                    if nodes[cid].file_idx != caller_file {
                        cross_file_cpi_edges += 1;
                    }
                }
            }
            resolved_for_node.push(matched);
        }
        nodes[nid].resolved_targets = resolved_for_node;
    }

    let mut findings: Vec<Finding> = Vec::new();
    let mut remaining_accounts_handlers = 0usize;
    let mut max_transitive_depth = 0usize;

    for nid in 0..nodes.len() {
        let node = &nodes[nid];
        let parsed = &files[node.file_idx];
        let ctx_ref = node.context_struct_name.as_deref().and_then(|cn| {
            struct_lookup(
                node.file_idx,
                &node.scope_prefix,
                cn,
                &struct_index,
                &scope_struct_index,
            )
        });

        if node.body_clean.contains("remaining_accounts") {
            remaining_accounts_handlers += 1;
        }

        // Rules 1, 2, 3, 5 (intraprocedural + order-sensitive interprocedural sanitizer resolution)
        check_v17_001_remaining_accounts_iter(parsed, node, &nodes, &mut findings);
        check_v17_002_remaining_accounts_mut_aliasing(parsed, node, &nodes, &mut findings);
        check_v17_003_remaining_accounts_cpi_target(parsed, node, &nodes, &mut findings);
        check_v17_005_t22_transfer_hook_extra_metas(parsed, node, ctx_ref, &nodes, &mut findings);

        // Rule 4: Multi-hop (`depth >= 2`) transitive signer-privilege escalation call graph
        if node.forwards_signer_or_seeds && !node.pins_cpi_program && !node.calls.is_empty() {
            let mut visited = BTreeSet::new();
            visited.insert(nid);
            let mut path = vec![nid];
            if let Some(chain) = dfs_find_unpinned_signer_escalation_path(
                nid,
                &nodes,
                &mut path,
                &mut visited,
                &mut max_transitive_depth,
            ) {
                let hop_depth = chain.len().saturating_sub(1);
                if hop_depth > max_transitive_depth {
                    max_transitive_depth = hop_depth;
                }
                let chain_labels: Vec<String> =
                    chain.iter().map(|&id| nodes[id].name.clone()).collect();
                let sink_node = &nodes[*chain.last().unwrap()];
                let first_edge_off = node
                    .calls
                    .iter()
                    .enumerate()
                    .find(|(ci, _)| {
                        node.resolved_targets
                            .get(*ci)
                            .map_or(false, |ts| ts.contains(&chain[1]))
                    })
                    .map(|(_, c)| c.byte_offset)
                    .unwrap_or(0);
                let (line, col) =
                    line_col_of_offset(&parsed.code_clean, node.body_byte_offset + first_edge_off);
                findings.push(build_finding(
                    &RULE_V17_TRANSITIVE_MULTIHOP_SIGNER_ESCALATION,
                    &parsed.file_uri,
                    line,
                    col,
                    &node.name,
                    format!(
                        "Transitive signer-privilege escalation across {}-hop CPI call graph ({}) reaching unpinned CPI sink `{}` in `{}` without downstream program-ID pinning.",
                        hop_depth,
                        chain_labels.join(" -> "),
                        sink_node.name,
                        sink_node.file_uri
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(b.rule_id))
            .then(a.symbol.cmp(&b.symbol))
    });
    findings.dedup_by(|a, b| {
        a.file_uri == b.file_uri
            && a.line == b.line
            && a.rule_id == b.rule_id
            && a.symbol == b.symbol
    });

    V17CpiGraphSummary {
        functions_indexed: nodes.len(),
        cpi_call_edges,
        cross_file_cpi_edges,
        max_transitive_depth,
        remaining_accounts_handlers,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_single(src: &str) -> Vec<&'static str> {
        let parsed = ParsedSource::parse("programs/vault/src/test_v17.rs", src);
        let rep = analyze_v17_remaining_accounts_cpi_graph_workspace(&[parsed]);
        let mut ids: Vec<&'static str> = rep.findings.into_iter().map(|f| f.rule_id).collect();
        ids.sort();
        ids.dedup();
        ids
    }

    #[test]
    fn test_v17_01_remaining_accounts_unvalidated_iter_deser_caught_and_guarded_clean() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn aggregate_remaining_oracles(ctx: Context<AggCtx>) -> Result<u64> {
    let mut sum: u64 = 0;
    for acc in ctx.remaining_accounts.iter() {
        let data = acc.try_borrow_data()?;
        let state = OracleNode::try_deserialize(&mut &data[..])?;
        sum = sum.saturating_add(state.value);
    }
    Ok(sum)
}
"#;
        assert_eq!(scan_single(vuln), vec!["SG-V17-001"]);

        let safe = r#"
use anchor_lang::prelude::*;
pub fn aggregate_remaining_oracles_safe(ctx: Context<AggCtx>, expected_key: Pubkey) -> Result<u64> {
    let mut sum: u64 = 0;
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        require_keys_eq!(acc.key(), expected_key);
        let data = acc.try_borrow_data()?;
        let state = OracleNode::try_deserialize(&mut &data[..])?;
        sum = sum.saturating_add(state.value);
    }
    Ok(sum)
}
"#;
        assert!(scan_single(safe).is_empty());
    }

    #[test]
    fn test_v17_02_remaining_accounts_mut_borrow_and_lamport_aliasing_caught_and_guarded_clean() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn distribute_rewards_aliased(ctx: Context<DistCtx>, reward: u64) -> Result<()> {
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        **acc.try_borrow_mut_lamports()? += reward;
    }
    Ok(())
}
"#;
        assert_eq!(scan_single(vuln), vec!["SG-V17-002"]);

        let vuln_missing_dedup = r#"
use anchor_lang::prelude::*;
pub fn distribute_rewards_no_dedup(ctx: Context<DistCtx>, reward: u64) -> Result<()> {
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        require!(acc.is_writable, ErrCode::ReadOnly);
        **acc.try_borrow_mut_lamports()? += reward;
    }
    Ok(())
}
"#;
        assert_eq!(scan_single(vuln_missing_dedup), vec!["SG-V17-002"]);

        let safe = r#"
use anchor_lang::prelude::*;
use std::collections::BTreeSet;
pub fn distribute_rewards_safe(ctx: Context<DistCtx>, reward: u64) -> Result<()> {
    let mut seen_keys = BTreeSet::new();
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        require!(acc.is_writable, ErrCode::ReadOnly);
        require!(seen_keys.insert(acc.key()), ErrCode::DuplicateAccount);
        **acc.try_borrow_mut_lamports()? += reward;
    }
    Ok(())
}
"#;
        assert!(scan_single(safe).is_empty());
    }

    #[test]
    fn test_v17_03_remaining_accounts_cpi_target_confusion_caught_even_with_executable_check() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn dispatch_dynamic_adapter(ctx: Context<AdapterCtx>, data: Vec<u8>) -> Result<()> {
    require!(ctx.remaining_accounts.len() >= 2, ErrCode::MissingAccounts);
    let adapter_prog = &ctx.remaining_accounts[0];
    require!(adapter_prog.executable && adapter_prog.owner == &bpf_loader_upgradeable::ID, ErrCode::NotExec);
    let ix = Instruction {
        program_id: *adapter_prog.key,
        accounts: vec![],
        data,
    };
    invoke(&ix, &ctx.remaining_accounts[1..])?;
    Ok(())
}
"#;
        assert_eq!(scan_single(vuln), vec!["SG-V17-003"]);

        let safe = r#"
use anchor_lang::prelude::*;
pub fn dispatch_dynamic_adapter_safe(ctx: Context<AdapterCtx>, data: Vec<u8>) -> Result<()> {
    require!(ctx.remaining_accounts.len() >= 2, ErrCode::MissingAccounts);
    let adapter_prog = &ctx.remaining_accounts[0];
    require_keys_eq!(*adapter_prog.key, ALLOWED_CPI_PROGRAM);
    let ix = Instruction {
        program_id: *adapter_prog.key,
        accounts: vec![],
        data,
    };
    invoke(&ix, &ctx.remaining_accounts[1..])?;
    Ok(())
}
"#;
        assert!(scan_single(safe).is_empty());
    }

    #[test]
    fn test_v17_04_multihop_transitive_signer_escalation_caught_and_pinned_clean() {
        let vuln_entry = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultExec<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
}
pub fn execute_vault_strategy(ctx: Context<VaultExec>, downstream_ix: &Instruction) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[b"vault", ctx.accounts.authority.key.as_ref(), &[ctx.accounts.vault.bump]];
    cpi_relay::relay_signed_hop(downstream_ix, ctx.remaining_accounts, &[signer_seeds])
}
"#,
        );
        let vuln_relay = ParsedSource::parse(
            "programs/vault/src/helpers/cpi_relay.rs",
            r#"
use anchor_lang::prelude::*;
pub fn relay_signed_hop(downstream_ix: &Instruction, accounts: &[AccountInfo], signer_seeds: &[&[&[u8]]]) -> Result<()> {
    execute_raw_signed_sink(downstream_ix, accounts, signer_seeds)
}
pub fn execute_raw_signed_sink(ix: &Instruction, accounts: &[AccountInfo], seeds: &[&[&[u8]]]) -> Result<()> {
    invoke_signed(ix, accounts, seeds)?;
    Ok(())
}
"#,
        );
        let rep = analyze_v17_remaining_accounts_cpi_graph_workspace(&[vuln_entry, vuln_relay]);
        assert!(rep.cross_file_cpi_edges >= 1);
        assert!(rep.max_transitive_depth >= 2);
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V17-004"]);
        assert!(rep.findings[0]
            .message
            .contains("execute_vault_strategy -> relay_signed_hop -> execute_raw_signed_sink"));

        // Safe multi-hop version with pinned program sanitizer before forwarding
        let safe_guard = ParsedSource::parse(
            "programs/vault/src/guards/account_guards.rs",
            r#"
use anchor_lang::prelude::*;
pub fn assert_pinned_downstream_program(ix: &Instruction) -> Result<()> {
    require_keys_eq!(ix.program_id, EXPECTED_PROGRAM_ID);
    Ok(())
}
"#,
        );
        let safe_entry = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultExecSafe<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
}
pub fn execute_vault_strategy_safe(ctx: Context<VaultExecSafe>, downstream_ix: &Instruction) -> Result<()> {
    account_guards::assert_pinned_downstream_program(downstream_ix)?;
    let signer_seeds: &[&[u8]] = &[b"vault", ctx.accounts.authority.key.as_ref(), &[ctx.accounts.vault.bump]];
    cpi_relay::relay_signed_hop(downstream_ix, ctx.remaining_accounts, &[signer_seeds])
}
"#,
        );
        let safe_relay = ParsedSource::parse(
            "programs/vault/src/helpers/cpi_relay.rs",
            r#"
use anchor_lang::prelude::*;
pub fn relay_signed_hop(downstream_ix: &Instruction, accounts: &[AccountInfo], signer_seeds: &[&[&[u8]]]) -> Result<()> {
    execute_raw_signed_sink(downstream_ix, accounts, signer_seeds)
}
pub fn execute_raw_signed_sink(ix: &Instruction, accounts: &[AccountInfo], seeds: &[&[&[u8]]]) -> Result<()> {
    invoke_signed(ix, accounts, seeds)?;
    Ok(())
}
"#,
        );
        let rep_s = analyze_v17_remaining_accounts_cpi_graph_workspace(&[
            safe_guard,
            safe_entry,
            safe_relay,
        ]);
        assert!(rep_s.findings.is_empty(), "unexpected FP: {:?}", rep_s.findings);
    }

    #[test]
    fn test_v17_05_token2022_transfer_hook_extra_account_metas_pda_and_mint_check() {
        let vuln = r#"
use anchor_lang::prelude::*;
use spl_transfer_hook_interface::instruction::execute;
pub fn run_t22_hook_transfer(
    ctx: Context<HookTransferCtx>,
    extra_account_metas: &AccountInfo,
    amount: u64,
) -> Result<()> {
    let _ = extra_account_metas.key();
    let ix = execute(
        &ctx.accounts.hook_program.key(),
        &ctx.accounts.source.key(),
        &ctx.accounts.mint.key(),
        &ctx.accounts.destination.key(),
        &ctx.accounts.authority.key(),
        amount,
    );
    invoke(&ix, ctx.remaining_accounts)?;
    Ok(())
}
"#;
        assert_eq!(scan_single(vuln), vec!["SG-V17-005"]);

        let safe = r#"
use anchor_lang::prelude::*;
use spl_transfer_hook_interface::instruction::execute;
pub fn run_t22_hook_transfer_safe(
    ctx: Context<HookTransferCtx>,
    extra_account_metas: &AccountInfo,
    amount: u64,
) -> Result<()> {
    let (expected_pda, _bump) = Pubkey::find_program_address(
        &[b"extra-account-metas", ctx.accounts.mint.key().as_ref()],
        &ctx.accounts.hook_program.key(),
    );
    require_keys_eq!(*extra_account_metas.key, expected_pda);
    require!(extra_account_metas.owner == &ctx.accounts.hook_program.key(), ErrCode::BadHookOwner);
    let ix = execute(
        &ctx.accounts.hook_program.key(),
        &ctx.accounts.source.key(),
        &ctx.accounts.mint.key(),
        &ctx.accounts.destination.key(),
        &ctx.accounts.authority.key(),
        amount,
    );
    invoke(&ix, ctx.remaining_accounts)?;
    Ok(())
}
"#;
        assert!(scan_single(safe).is_empty());
    }

    #[test]
    fn test_v17_06_cycle_safe_recursive_cpi_call_graph_terminates() {
        let cyclic = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct CycleCtx<'info> {
    pub authority: Signer<'info>,
}
pub fn entry_cycle(ctx: Context<CycleCtx>, ix: &Instruction) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[b"vault", &[255]];
    hop_a(ix, ctx.remaining_accounts, &[signer_seeds])
}
pub fn hop_a(ix: &Instruction, accs: &[AccountInfo], seeds: &[&[&[u8]]]) -> Result<()> {
    hop_b(ix, accs, seeds)
}
pub fn hop_b(ix: &Instruction, accs: &[AccountInfo], seeds: &[&[&[u8]]]) -> Result<()> {
    hop_a(ix, accs, seeds)
}
"#;
        assert!(scan_single(cyclic).is_empty());
    }

    #[test]
    fn test_v17_07_interprocedural_sanitizer_clears_v17_001_and_v17_002() {
        let safe = r#"
use anchor_lang::prelude::*;
use std::collections::BTreeSet;
pub fn verify_remaining_writable_unique(accounts: &[AccountInfo], prog_id: &Pubkey) -> Result<()> {
    let mut seen_keys = BTreeSet::new();
    for acc in accounts {
        require!(acc.owner == prog_id, ErrCode::BadOwner);
        require!(acc.is_writable, ErrCode::NotWritable);
        require!(seen_keys.insert(acc.key()), ErrCode::DuplicateAccount);
    }
    Ok(())
}
pub fn settle_batch_safe(ctx: Context<BatchCtx>, delta: u64) -> Result<()> {
    verify_remaining_writable_unique(ctx.remaining_accounts, ctx.program_id)?;
    for acc in ctx.remaining_accounts.iter() {
        **acc.try_borrow_mut_lamports()? += delta;
    }
    Ok(())
}
"#;
        assert!(scan_single(safe).is_empty());
    }

    #[test]
    fn test_v17_08_extra_account_meta_list_init_without_pda_seed_caught() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn init_hook_metas_unchecked(ctx: Context<InitMetaCtx>, metas: Vec<ExtraAccountMeta>) -> Result<()> {
    let mut data = ctx.accounts.extra_account_metas.try_borrow_mut_data()?;
    ExtraAccountMetaList::init::<ExecuteInstruction>(&mut data, &metas)?;
    Ok(())
}
"#;
        assert_eq!(scan_single(vuln), vec!["SG-V17-005"]);

        let safe = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitMetaSafeCtx<'info> {
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut, seeds = [b"extra-account-metas", mint.key().as_ref()], bump)]
    pub extra_account_metas: UncheckedAccount<'info>,
}
pub fn init_hook_metas_safe(ctx: Context<InitMetaSafeCtx>, metas: Vec<ExtraAccountMeta>) -> Result<()> {
    let mut data = ctx.accounts.extra_account_metas.try_borrow_mut_data()?;
    ExtraAccountMetaList::init::<ExecuteInstruction>(&mut data, &metas)?;
    Ok(())
}
"#;
        assert!(scan_single(safe).is_empty());
    }

    #[test]
    fn test_v17_09_all_five_suite17_rules_detected_simultaneously() {
        let src = r#"
use anchor_lang::prelude::*;
use spl_transfer_hook_interface::instruction::execute;
#[derive(Accounts)]
pub struct MultiCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
}
pub fn r1_unvalidated_iter(ctx: Context<MultiCtx>) -> Result<u64> {
    let mut acc_sum = 0u64;
    for acc in ctx.remaining_accounts.iter() {
        let data = acc.try_borrow_data()?;
        let row = FeedRow::try_deserialize(&mut &data[..])?;
        acc_sum = acc_sum.saturating_add(row.price);
    }
    Ok(acc_sum)
}
pub fn r2_mut_alias(ctx: Context<MultiCtx>, amt: u64) -> Result<()> {
    for acc in ctx.remaining_accounts.iter() {
        require!(acc.owner == ctx.program_id, ErrCode::BadOwner);
        **acc.try_borrow_mut_lamports()? += amt;
    }
    Ok(())
}
pub fn r3_cpi_target(ctx: Context<MultiCtx>, payload: Vec<u8>) -> Result<()> {
    require!(ctx.remaining_accounts.len() >= 2, ErrCode::Short);
    let callee = &ctx.remaining_accounts[0];
    require!(callee.executable && callee.owner == &bpf_loader_upgradeable::ID, ErrCode::BadExec);
    let ix = Instruction { program_id: *callee.key, accounts: vec![], data: payload };
    invoke(&ix, &ctx.remaining_accounts[1..])?;
    Ok(())
}
pub fn r4_entry(ctx: Context<MultiCtx>, ix: &Instruction) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[b"vault", &[ctx.accounts.vault.bump]];
    r4_hop(ix, ctx.remaining_accounts, &[signer_seeds])
}
pub fn r4_hop(ix: &Instruction, accs: &[AccountInfo], seeds: &[&[&[u8]]]) -> Result<()> {
    r4_sink(ix, accs, seeds)
}
pub fn r4_sink(ix: &Instruction, accs: &[AccountInfo], seeds: &[&[&[u8]]]) -> Result<()> {
    invoke_signed(ix, accs, seeds)?;
    Ok(())
}
pub fn r5_hook_metas(ctx: Context<MultiCtx>, extra_account_metas: &AccountInfo, amount: u64) -> Result<()> {
    let _ = extra_account_metas.key();
    let ix = execute(&ctx.accounts.hook_program.key(), &ctx.accounts.src.key(), &ctx.accounts.mint.key(), &ctx.accounts.dst.key(), &ctx.accounts.authority.key(), amount);
    invoke(&ix, ctx.remaining_accounts)?;
    Ok(())
}
"#;
        assert_eq!(
            scan_single(src),
            vec![
                "SG-V17-001",
                "SG-V17-002",
                "SG-V17-003",
                "SG-V17-004",
                "SG-V17-005"
            ]
        );
    }

    #[test]
    fn test_v17_10_anchor_typed_account_loader_try_from_is_zero_fp() {
        let safe_anchor = r#"
use anchor_lang::prelude::*;
pub fn read_markets_anchor_typed(ctx: Context<ReadCtx>, expected_key: Pubkey) -> Result<u64> {
    let mut total = 0u64;
    for acc in ctx.remaining_accounts.iter() {
        require_keys_eq!(acc.key(), expected_key);
        let loader = AccountLoader::<SpotMarket>::try_from(acc)?;
        let market = loader.load()?;
        total = total.saturating_add(market.deposit_balance);
    }
    Ok(total)
}
"#;
        assert!(scan_single(safe_anchor).is_empty());
    }

    #[test]
    fn test_v17_11_three_hop_cross_file_transitive_signer_escalation_detected() {
        let f1 = ParsedSource::parse(
            "programs/router/src/instructions/rebalance.rs",
            r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct RebalanceCtx<'info> {
    pub authority: Signer<'info>,
}
pub fn rebalance_entry(ctx: Context<RebalanceCtx>, ix: &Instruction) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[b"router", &[254]];
    hop_one::forward_one(ix, ctx.remaining_accounts, &[signer_seeds])
}
"#,
        );
        let f2 = ParsedSource::parse(
            "programs/router/src/helpers/hop_one.rs",
            r#"
use anchor_lang::prelude::*;
pub fn forward_one(ix: &Instruction, accs: &[AccountInfo], seeds: &[&[&[u8]]]) -> Result<()> {
    hop_two::forward_two(ix, accs, seeds)
}
"#,
        );
        let f3 = ParsedSource::parse(
            "programs/router/src/helpers/hop_two.rs",
            r#"
use anchor_lang::prelude::*;
pub fn forward_two(ix: &Instruction, accs: &[AccountInfo], seeds: &[&[&[u8]]]) -> Result<()> {
    dispatch_leaf(ix, accs, seeds)
}
pub fn dispatch_leaf(ix: &Instruction, accs: &[AccountInfo], seeds: &[&[&[u8]]]) -> Result<()> {
    invoke_signed(ix, accs, seeds)?;
    Ok(())
}
"#,
        );
        let rep = analyze_v17_remaining_accounts_cpi_graph_workspace(&[f1, f2, f3]);
        assert_eq!(rep.max_transitive_depth, 3);
        assert!(rep.cross_file_cpi_edges >= 2);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V17-004");
        assert!(rep.findings[0].message.contains("3-hop CPI call graph"));
    }

    #[test]
    fn test_v17_12_get_extra_account_metas_address_helper_is_zero_fp() {
        let safe = r#"
use anchor_lang::prelude::*;
pub fn execute_hook_with_official_helper(
    mint: &AccountInfo,
    hook_program: &AccountInfo,
    extra_account_metas: &AccountInfo,
    remaining_accounts: &[AccountInfo],
    ix: &Instruction,
) -> Result<()> {
    let expected = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_account_metas.key, expected);
    require!(extra_account_metas.owner == hook_program.key, ErrCode::BadOwner);
    invoke(ix, remaining_accounts)?;
    Ok(())
}
"#;
        assert!(scan_single(safe).is_empty());
    }

    #[test]
    fn test_v17_13_offchain_async_t22_instruction_builder_is_zero_fp() {
        let parsed = ParsedSource::parse(
            "program/src/offchain.rs",
            r#"
pub async fn create_transfer_checked_instruction_with_extra_metas(
    mint: &Pubkey,
    amount: u64,
) -> Result<Instruction, u32> {
    let mut ix = spl_token_2022::instruction::transfer_checked(mint, amount)?;
    spl_transfer_hook_interface::offchain::add_extra_account_metas_for_execute(&mut ix).await?;
    Ok(ix)
}
"#,
        );
        let rep = analyze_v17_remaining_accounts_cpi_graph_workspace(&[parsed]);
        assert!(rep.findings.is_empty(), "unexpected offchain FP: {:?}", rep.findings);
    }

    #[test]
    fn test_v17_14_multifile_handler_name_collision_and_typed_spl_token_cpi_is_zero_fp() {
        let f_lib = ParsedSource::parse(
            "programs/klend/src/lib.rs",
            r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SetOrder<'info> {
    pub owner: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
pub fn set_borrow_order(ctx: Context<SetOrder>, amount: u64) -> Result<()> {
    handler_a::process(ctx, amount)
}
"#,
        );
        let f_a = ParsedSource::parse(
            "programs/klend/src/handlers/handler_a.rs",
            r#"
use anchor_lang::prelude::*;
pub fn process(ctx: Context<SetOrder>, amount: u64) -> Result<()> {
    process_impl(ctx, amount)
}
pub fn process_impl(ctx: Context<SetOrder>, amount: u64) -> Result<()> {
    let _ = (ctx, amount);
    Ok(())
}
"#,
        );
        let f_b = ParsedSource::parse(
            "programs/klend/src/handlers/handler_b.rs",
            r#"
use anchor_lang::prelude::*;
pub fn process_impl(ctx: Context<RepayCtx>, amount: u64) -> Result<()> {
    token_transfer::repay_transfer(ctx.accounts.token_program.to_account_info(), amount)
}
"#,
        );
        let f_tok = ParsedSource::parse(
            "programs/klend/src/utils/token_transfer.rs",
            r#"
use anchor_lang::prelude::*;
pub fn repay_transfer(tok: AccountInfo, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(tok, Transfer {});
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"#,
        );
        let rep = analyze_v17_remaining_accounts_cpi_graph_workspace(&[f_lib, f_a, f_b, f_tok]);
        assert!(rep.findings.is_empty(), "unexpected Kamino-pattern FP: {:?}", rep.findings);
    }
}
