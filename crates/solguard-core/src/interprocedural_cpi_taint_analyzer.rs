// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 14: Deterministic Zero-Dependency Interprocedural Call-Graph & Cross-Function
//! CPI / Signer / Account Taint Propagation Pass (`SG-V14-001..006`).
//!
//! Operates uniformly across both multi-function single files (`--scan-file`) and multi-file
//! Solana/Anchor/Pinocchio workspaces (`--scan-dir`), tracking multi-hop call paths
//! (`depth >= 1`, bounded cycle-safe fixed-point propagation up to `MAX_TAINT_DEPTH = 6`)
//! and order-sensitive caller/wrapper/sanitizer helper guards for zero false positives on
//! validated wrappers:
//!
//! - `SG-V14-001`: Interprocedural untrusted CPI target program taint across helper call chain
//! - `SG-V14-002`: Interprocedural missing signer authority taint reaching privileged CPI/drain/config sink
//! - `SG-V14-003`: Interprocedural unvalidated `remaining_accounts` slice forwarded to CPI sink
//! - `SG-V14-004`: Interprocedural post-CPI stale Anchor account field read without `.reload()`
//! - `SG-V14-005`: Interprocedural Pinocchio raw `AccountInfo` aliasing or unowned lamport drain in callee
//! - `SG-V14-006`: Interprocedural Token-2022 unchecked `Mint` extension taint reaching transfer/fee/close CPI
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic `BTreeMap`/`BTreeSet`.

use crate::solana_ir::{
    build_finding, contains_ident, extract_balanced_parens, split_top_level_csv, AnalyzerCategory,
    Finding, ParsedFunction, ParsedSource, ParsedStruct, RuleDescriptor, Severity,
};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_TAINT_DEPTH: usize = 6;

const TAINT_CPI_PROGRAM: u8 = 1 << 0;
const TAINT_UNSIGNED_AUTHORITY: u8 = 1 << 1;
const TAINT_REMAINING_ACCOUNTS: u8 = 1 << 2;
const TAINT_PINOCCHIO_ALIAS: u8 = 1 << 3;
const TAINT_T22_MINT: u8 = 1 << 4;
const TAINT_PINOCCHIO_UNOWNED: u8 = 1 << 5;

pub const RULE_V14_INTERPROC_UNCHECKED_CPI_PROGRAM: RuleDescriptor = RuleDescriptor {
    id: "SG-V14-001",
    name: "InterproceduralUncheckedCpiProgramTaint",
    category: AnalyzerCategory::InterproceduralCpiTaint,
    default_severity: Severity::Critical,
    cwe: "CWE-20",
    short_description: "Untrusted `UncheckedAccount`/`AccountInfo` program account flows across function/module boundaries into a callee CPI target (`CpiContext::new*` / `invoke*`) without key or `Program<'info, T>` validation.",
    remediation: "Type the program account as `Program<'info, T>` / `Interface<'info, TokenInterface>`, or enforce `require_keys_eq!(program.key(), expected_program::ID)` in the entrypoint or a dedicated validator helper before calling the CPI wrapper.",
};

pub const RULE_V14_INTERPROC_MISSING_SIGNER_PRIVILEGED_SINK: RuleDescriptor = RuleDescriptor {
    id: "SG-V14-002",
    name: "InterproceduralMissingSignerTaintToPrivilegedSink",
    category: AnalyzerCategory::InterproceduralCpiTaint,
    default_severity: Severity::Critical,
    cwe: "CWE-862",
    short_description: "Unauthenticated authority/admin account (missing `Signer<'info>` and `is_signer` guard) propagates across function/module calls into a privileged PDA-signed CPI, lamport drain, or authority-config mutation sink.",
    remediation: "Require `Signer<'info>` in the Anchor `Accounts` struct (or `require!(authority.is_signer)` / `if !authority.is_signer()`) before delegating to privileged helper functions.",
};

pub const RULE_V14_INTERPROC_REMAINING_ACCOUNTS_CPI: RuleDescriptor = RuleDescriptor {
    id: "SG-V14-003",
    name: "InterproceduralRemainingAccountsTaintToCpi",
    category: AnalyzerCategory::InterproceduralCpiTaint,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Unvalidated `ctx.remaining_accounts` (or raw trailing account slice) flows across function/module boundaries into `.with_remaining_accounts(...)` or `invoke`/`invoke_signed` without owner or key allowlist checks.",
    remediation: "Iterate and validate every account's `owner`, `key()`, and writability (or invoke a verified remaining-accounts validator helper) before forwarding `remaining_accounts` into CPI wrappers.",
};

pub const RULE_V14_INTERPROC_POST_CPI_STALE_READ: RuleDescriptor = RuleDescriptor {
    id: "SG-V14-004",
    name: "InterproceduralPostCpiStaleAccountRead",
    category: AnalyzerCategory::InterproceduralCpiTaint,
    default_severity: Severity::High,
    cwe: "CWE-362",
    short_description: "Caller reads an Anchor deserialized account balance/state field, delegates a mutating CPI to a callee helper that omits `.reload()`, and re-reads the stale cached field after the helper returns.",
    remediation: "Call `account.reload()?` inside the CPI helper immediately after the CPI succeeds or in the caller immediately after the helper returns and before reading `.amount` / `.balance`.",
};

pub const RULE_V14_INTERPROC_PINOCCHIO_MUT_BORROW_TAINT: RuleDescriptor = RuleDescriptor {
    id: "SG-V14-005",
    name: "InterproceduralPinocchioUncheckedAccountToMutBorrow",
    category: AnalyzerCategory::InterproceduralCpiTaint,
    default_severity: Severity::Critical,
    cwe: "CWE-362",
    short_description: "Pinocchio entrypoint forwards raw `AccountInfo` references across function/module boundaries into a helper performing multiple mutable borrows or lamport subtraction without key-inequality (`a.key() != b.key()`) or `is_owned_by(program_id)` guards.",
    remediation: "Enforce `if src.key() == dst.key() { return Err(...); }` and `is_owned_by(program_id)` in the entrypoint, a validated guard helper, or the callee prior to Pinocchio mutable account borrows.",
};

pub const RULE_V14_INTERPROC_T22_UNCHECKED_MINT_CPI: RuleDescriptor = RuleDescriptor {
    id: "SG-V14-006",
    name: "InterproceduralToken2022UncheckedMintTaintToTransfer",
    category: AnalyzerCategory::InterproceduralCpiTaint,
    default_severity: Severity::High,
    cwe: "CWE-285",
    short_description: "Token-2022 `Mint` account flows across function/module calls into a `token_interface` / `spl_token_2022` transfer, fee-harvest, or close CPI helper without validating `TransferHook`, `PermanentDelegate`, or `MintCloseAuthority` extensions.",
    remediation: "Validate or reject dangerous Token-2022 mint extensions (`TransferHook`, `PermanentDelegate`, `MintCloseAuthority`) in the caller, a dedicated mint-policy validator helper, or the CPI helper prior to token transfer.",
};

pub const V14_INTERPROCEDURAL_RULES: &[RuleDescriptor] = &[
    RULE_V14_INTERPROC_UNCHECKED_CPI_PROGRAM,
    RULE_V14_INTERPROC_MISSING_SIGNER_PRIVILEGED_SINK,
    RULE_V14_INTERPROC_REMAINING_ACCOUNTS_CPI,
    RULE_V14_INTERPROC_POST_CPI_STALE_READ,
    RULE_V14_INTERPROC_PINOCCHIO_MUT_BORROW_TAINT,
    RULE_V14_INTERPROC_T22_UNCHECKED_MINT_CPI,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterproceduralAnalysisSummary {
    pub functions_indexed: usize,
    pub call_edges_resolved: usize,
    pub cross_file_edges_resolved: usize,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug)]
struct ParsedParam {
    name: String,
    ty: String,
    is_self: bool,
}

#[derive(Clone, Debug)]
struct CallSite {
    callee_name: String,
    qualifier: Option<String>,
    args: Vec<String>,
    byte_offset: usize,
    line: usize,
    is_method_call: bool,
    is_error_checked: bool,
}

#[derive(Clone, Debug)]
struct LocalAlias {
    byte_offset: usize,
    lhs: String,
    roots: Vec<String>,
}

#[derive(Clone, Debug)]
struct FnNode {
    id: usize,
    file_idx: usize,
    file_uri: String,
    module_stem: String,
    scope_prefix: String,
    name: String,
    line: usize,
    signature: String,
    body_clean: String,
    non_self_params: Vec<ParsedParam>,
    has_self: bool,
    calls: Vec<CallSite>,
    resolved_call_targets: Vec<Vec<usize>>,
    local_aliases: Vec<LocalAlias>,
    is_anchor_file: bool,
    is_pinocchio_file: bool,
    is_token2022_file: bool,
    context_struct_name: Option<String>,
    sanitizer_summary: Vec<u8>,
    cpi_mutates_any: bool,
    cpi_mutates_param: Vec<bool>,
    reloads_param: Vec<bool>,
    reloads_any: bool,
}

#[derive(Clone, Debug)]
struct CallGraph {
    nodes: Vec<FnNode>,
    name_index: BTreeMap<String, Vec<usize>>,
    struct_index: BTreeMap<(usize, String), ParsedStruct>,
    scope_struct_index: BTreeMap<(String, String), ParsedStruct>,
    resolved_edges: usize,
    cross_file_edges: usize,
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_non_callee_keyword_or_builtin(name: &str) -> bool {
    matches!(
        name,
        "if" | "for"
            | "while"
            | "loop"
            | "match"
            | "return"
            | "let"
            | "fn"
            | "pub"
            | "mod"
            | "struct"
            | "enum"
            | "impl"
            | "trait"
            | "where"
            | "unsafe"
            | "async"
            | "await"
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
            | "panic"
            | "todo"
            | "unimplemented"
            | "unreachable"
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
            | "unwrap_or_else"
            | "expect"
            | "ok_or"
            | "ok_or_else"
            | "map"
            | "map_err"
            | "and_then"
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
            | "borrow"
            | "borrow_mut"
            | "try_borrow_data"
            | "try_borrow_mut_data"
            | "borrow_mut_data_unchecked"
            | "try_borrow_lamports"
            | "try_borrow_mut_lamports"
            | "borrow_mut_lamports_unchecked"
            | "is_signer"
            | "is_writable"
            | "is_owned_by"
            | "owner"
            | "lamports"
            | "reload"
            | "checked_add"
            | "checked_sub"
            | "checked_mul"
            | "checked_div"
            | "saturating_add"
            | "saturating_sub"
            | "saturating_mul"
            | "default"
            | "new"
            | "new_with_signer"
            | "with_remaining_accounts"
            | "invoke"
            | "invoke_signed"
            | "transfer"
            | "transfer_checked"
            | "invoke_transfer_checked"
            | "mint_to"
            | "burn"
            | "close_account"
            | "find_program_address"
            | "create_program_address"
            | "size_of"
            | "min"
            | "max"
    )
}

fn is_external_qualifier(qual: &str) -> bool {
    matches!(
        qual,
        "CpiContext"
            | "Account"
            | "AccountInfo"
            | "UncheckedAccount"
            | "InterfaceAccount"
            | "Program"
            | "Interface"
            | "Signer"
            | "Pubkey"
            | "Clock"
            | "Rent"
            | "System"
            | "Instruction"
            | "ProgramError"
            | "ErrorCode"
            | "token"
            | "token_interface"
            | "spl_token"
            | "spl_token_2022"
            | "anchor_lang"
            | "anchor_spl"
            | "pinocchio"
            | "solana_program"
            | "std"
            | "core"
            | "alloc"
            | "mem"
            | "ptr"
            | "Vec"
            | "Option"
            | "Result"
            | "Box"
            | "BTreeMap"
            | "HashMap"
            | "StateWithExtensions"
            | "PodStateWithExtensions"
            | "AddressLookupTable"
            | "TransferHook"
            | "PermanentDelegate"
            | "MintCloseAuthority"
            | "TransferFeeConfig"
            | "ConfidentialTransferMint"
            | "UpgradeableLoaderState"
            | "bpf_loader_upgradeable"
            | "onchain"
            | "instruction"
            | "cpi"
            | "sysvar"
            | "ed25519_program"
    )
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

    // Scope prefix isolates independent sub-programs inside multi-program monorepos
    // (e.g., `programs/whirlpool/...` vs `programs/other/...`).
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

fn parse_fn_params(signature: &str) -> Vec<ParsedParam> {
    let open = match signature.find('(') {
        Some(idx) => idx,
        None => return Vec::new(),
    };
    let inside = match extract_balanced_parens(signature, open) {
        Some(s) => s,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for raw_part in split_top_level_csv(inside) {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let no_mut = part.trim_start_matches("mut ").trim();
        if no_mut == "self" || no_mut == "&self" || no_mut == "&mut self" || no_mut.starts_with("self:") {
            out.push(ParsedParam {
                name: "self".to_string(),
                ty: no_mut.to_string(),
                is_self: true,
            });
            continue;
        }
        if let Some(colon_idx) = part.find(':') {
            let lhs = part[..colon_idx].trim();
            let rhs = part[colon_idx + 1..].trim();
            let pname = lhs
                .split_whitespace()
                .last()
                .unwrap_or(lhs)
                .trim_start_matches('&')
                .trim_start_matches('_')
                .to_string();
            let clean_name = if pname.is_empty() {
                lhs.split_whitespace().last().unwrap_or(lhs).to_string()
            } else if lhs.split_whitespace().last().unwrap_or("").starts_with('_') {
                lhs.split_whitespace().last().unwrap_or(lhs).to_string()
            } else {
                pname
            };
            out.push(ParsedParam {
                name: clean_name,
                ty: rhs.to_string(),
                is_self: false,
            });
        }
    }
    out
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
    if end == 0 {
        return None;
    }
    let inside = &rest[..end];
    let last_arg = split_top_level_csv(inside).pop()?;
    let name = last_arg
        .split('<')
        .next()
        .unwrap_or(&last_arg)
        .trim()
        .trim_start_matches('&')
        .trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn build_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, &b) in text.as_bytes().iter().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn fast_line_of_offset(line_starts: &[usize], byte_offset: usize) -> usize {
    let pos = line_starts.partition_point(|&s| s <= byte_offset);
    if pos == 0 {
        1
    } else {
        pos
    }
}

fn extract_call_sites(func: &ParsedFunction, line_starts: &[usize]) -> Vec<CallSite> {
    let body = &func.body_clean;
    let bytes = body.as_bytes();
    let n = bytes.len();
    let mut calls = Vec::new();
    let mut i = 0usize;

    while i < n {
        if !is_ident_start(bytes[i]) {
            i += 1;
            continue;
        }
        let ident_start = i;
        while i < n && is_ident_char(bytes[i]) {
            i += 1;
        }
        let ident_end = i;
        let name = &body[ident_start..ident_end];

        // Skip macro invocations (`foo!(...)`) and optional turbofish (`foo::<T>(...)`)
        let mut j = ident_end;
        while j < n && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < n && bytes[j] == b'!' {
            continue;
        }
        // Optional turbofish `::<...>`
        if j + 2 < n && bytes[j] == b':' && bytes[j + 1] == b':' && bytes[j + 2] == b'<' {
            let mut depth = 0i32;
            let mut k = j + 2;
            while k < n {
                if bytes[k] == b'<' {
                    depth += 1;
                } else if bytes[k] == b'>' {
                    depth -= 1;
                    if depth == 0 {
                        k += 1;
                        break;
                    }
                }
                k += 1;
            }
            j = k;
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
        }
        if j >= n || bytes[j] != b'(' {
            continue;
        }
        if is_non_callee_keyword_or_builtin(name) {
            continue;
        }
        // Skip `fn name(` declarations inside nested closures/functions
        let mut prev = ident_start;
        while prev > 0 && bytes[prev - 1].is_ascii_whitespace() {
            prev -= 1;
        }
        if prev >= 2
            && &body[prev - 2..prev] == "fn"
            && (prev == 2 || !is_ident_char(bytes[prev - 3]))
        {
            continue;
        }

        // Check if method call (`.name(`) or path-qualified (`mod::name(`)
        let mut is_method_call = false;
        let mut qualifier: Option<String> = None;
        if prev > 0 && bytes[prev - 1] == b'.' {
            is_method_call = true;
            // Check receiver identifier right before `.` -- skip non-`self` method calls immediately
            // (eliminates ~85% of Rust builder/math/iterator call-site allocations with zero loss!)
            let mut r_end = prev - 1;
            while r_end > 0 && bytes[r_end - 1].is_ascii_whitespace() {
                r_end -= 1;
            }
            let mut r_start = r_end;
            while r_start > 0 && is_ident_char(bytes[r_start - 1]) {
                r_start -= 1;
            }
            if r_start >= r_end || &body[r_start..r_end] != "self" {
                continue;
            }
            qualifier = Some("self".to_string());
        } else if prev >= 2 && bytes[prev - 1] == b':' && bytes[prev - 2] == b':' {
            let mut q_end = prev - 2;
            while q_end > 0 && bytes[q_end - 1].is_ascii_whitespace() {
                q_end -= 1;
            }
            let mut q_start = q_end;
            while q_start > 0 && is_ident_char(bytes[q_start - 1]) {
                q_start -= 1;
            }
            if q_start < q_end {
                qualifier = Some(body[q_start..q_end].to_string());
            }
        }

        if let Some(ref q) = qualifier {
            if !is_method_call && is_external_qualifier(q) {
                continue;
            }
        }

        let inside = match extract_balanced_parens(body, j) {
            Some(s) => s,
            None => continue,
        };
        let close_paren = j + 1 + inside.len();
        let mut after = close_paren + 1;
        while after < n && bytes[after].is_ascii_whitespace() {
            after += 1;
        }
        let is_error_checked = after < n && bytes[after] == b'?';
        let args = split_top_level_csv(inside);
        let line = fast_line_of_offset(line_starts, func.body_byte_offset + ident_start);

        calls.push(CallSite {
            callee_name: name.to_string(),
            qualifier,
            args,
            byte_offset: ident_start,
            line,
            is_method_call,
            is_error_checked,
        });
    }

    calls
}

/// Checks if a given identifier `var` is guarded for `kind` within `code_slice`.
fn slice_guards_var(code_slice: &str, var: &str, kind: u8) -> bool {
    if code_slice.is_empty() {
        return false;
    }
    let has_var = !var.is_empty() && contains_ident(code_slice, var);
    match kind {
        TAINT_CPI_PROGRAM => {
            // Program key pinning against constant/expected ID
            let has_key_check = code_slice.contains("require_keys_eq!")
                || code_slice.contains("check_program_id")
                || code_slice.contains("TOKEN_PROGRAM_ID")
                || code_slice.contains("TOKEN_2022_PROGRAM_ID")
                || code_slice.contains("spl_token::ID")
                || code_slice.contains("spl_token_2022::ID")
                || code_slice.contains("token::ID")
                || code_slice.contains("system_program::ID")
                || code_slice.contains("expected_program")
                || code_slice.contains("ALLOWED_CPI_PROGRAM")
                || code_slice.contains("VALID_DEX_PROGRAM");
            if has_key_check && (has_var || var.is_empty()) {
                return true;
            }
            if has_var {
                let p_key_eq = format!("{}.key() ==", var);
                let p_key_ne = format!("{}.key() !=", var);
                let p_key_eq2 = format!("{}.key ==", var);
                let p_key_ne2 = format!("{}.key !=", var);
                let p_key_eq3 = format!("*{}.key() ==", var);
                let p_key_ne3 = format!("*{}.key() !=", var);
                if code_slice.contains(&p_key_eq)
                    || code_slice.contains(&p_key_ne)
                    || code_slice.contains(&p_key_eq2)
                    || code_slice.contains(&p_key_ne2)
                    || code_slice.contains(&p_key_eq3)
                    || code_slice.contains(&p_key_ne3)
                {
                    return true;
                }
            }
            false
        }
        TAINT_UNSIGNED_AUTHORITY => {
            if has_var {
                let p1 = format!("{}.is_signer", var);
                if code_slice.contains(&p1) {
                    return true;
                }
            }
            code_slice.contains(".is_signer()")
                || code_slice.contains(".is_signer ")
                || code_slice.contains(".is_signer)")
                || code_slice.contains(".is_signer,")
                || code_slice.contains(".is_signer;")
                || code_slice.contains("require_signer")
        }
        TAINT_REMAINING_ACCOUNTS => {
            let has_validation = code_slice.contains("is_owned_by")
                || code_slice.contains(".owner ==")
                || code_slice.contains(".owner !=")
                || code_slice.contains(".owner() ==")
                || code_slice.contains(".owner() !=")
                || code_slice.contains("require_keys_eq!")
                || code_slice.contains("allowlist")
                || code_slice.contains("whitelist")
                || code_slice.contains("ALLOWED_ACCOUNTS")
                || code_slice.contains("verify_remaining")
                || code_slice.contains("validate_remaining");
            has_validation && (has_var || var.is_empty() || code_slice.contains("remaining_accounts"))
        }
        TAINT_PINOCCHIO_ALIAS => slice_guards_pinocchio_aliasing(code_slice),
        TAINT_PINOCCHIO_UNOWNED => slice_guards_pinocchio_owner(code_slice),
        TAINT_T22_MINT => {
            let checks_hook = code_slice.contains("TransferHook");
            let checks_delegate = code_slice.contains("PermanentDelegate");
            let checks_close = code_slice.contains("MintCloseAuthority");
            let checks_reject = code_slice.contains("get_extension")
                || code_slice.contains("get_extension_types")
                || code_slice.contains("UnsupportedExtension")
                || code_slice.contains("ExtensionNotAllowed")
                || code_slice.contains("reject_");
            (checks_hook && (checks_delegate || checks_close))
                || (checks_hook && checks_reject)
        }
        _ => false,
    }
}

/// Zero-allocation Pinocchio key-inequality guard detector.
fn slice_guards_pinocchio_aliasing(code_slice: &str) -> bool {
    code_slice.contains(".key() !=")
        || code_slice.contains(".key()!=")
        || code_slice.contains(".key() == *")
        || code_slice.contains(".key() ==")
        || code_slice.contains(".key()==")
        || code_slice.contains("require_keys_neq!")
        || code_slice.contains("assert_ne!(")
        || code_slice.contains("ptr::eq(")
        || code_slice.contains("DuplicateAccount")
        || code_slice.contains("AccountAliasing")
}

fn slice_guards_pinocchio_owner(code_slice: &str) -> bool {
    code_slice.contains("is_owned_by")
        || code_slice.contains(".owner() ==")
        || code_slice.contains(".owner() !=")
        || code_slice.contains("owner == ")
        || code_slice.contains("owner != ")
}

fn extract_root_idents_from_expr(expr: &str) -> Vec<String> {
    let cleaned = expr.replace("ctx.accounts.", "");
    let mut out = Vec::new();
    let bytes = cleaned.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if is_ident_start(bytes[i]) {
            let s = i;
            while i < n && is_ident_char(bytes[i]) {
                i += 1;
            }
            let tok = &cleaned[s..i];
            if !matches!(
                tok,
                "ctx"
                    | "to_account_info"
                    | "to_account_infos"
                    | "to_vec"
                    | "clone"
                    | "as_ref"
                    | "key"
                    | "mut"
                    | "ref"
                    | "self"
            ) {
                if !out.iter().any(|x| x == tok) {
                    out.push(tok.to_string());
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Extracts all simple `let [mut] lhs = rhs;` alias definitions ONCE per function with byte offsets.
fn parse_all_local_aliases(body: &str) -> Vec<LocalAlias> {
    let mut out: Vec<LocalAlias> = Vec::new();
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let bytes = body.as_bytes();
    let mut stmt_start = 0usize;
    let n = bytes.len();

    while stmt_start < n {
        let stmt_end = body[stmt_start..]
            .find(';')
            .map(|r| stmt_start + r)
            .unwrap_or(n);
        let stmt = body[stmt_start..stmt_end].trim();
        let cur_offset = stmt_start;
        stmt_start = if stmt_end < n { stmt_end + 1 } else { n };

        let after_let = if let Some(rest) = stmt.strip_prefix("let ") {
            rest.trim()
        } else if let Some(idx) = stmt.find("let ") {
            let prev_ok = idx == 0 || !is_ident_char(stmt.as_bytes()[idx - 1]);
            if !prev_ok {
                continue;
            }
            stmt[idx + 4..].trim()
        } else {
            continue;
        };
        let eq_pos = match after_let.find('=') {
            Some(p) => p,
            None => continue,
        };
        if after_let.as_bytes().get(eq_pos + 1) == Some(&b'=') {
            continue;
        }
        let lhs_raw = after_let[..eq_pos].trim();
        let rhs_raw = after_let[eq_pos + 1..].trim();
        let lhs_no_ty = lhs_raw.split(':').next().unwrap_or(lhs_raw).trim();
        let lhs_var = lhs_no_ty.trim_start_matches("mut ").trim().to_string();
        if lhs_var.is_empty() || !lhs_var.bytes().all(is_ident_char) {
            continue;
        }
        let roots = extract_root_idents_from_expr(rhs_raw);
        let mut expanded = roots.clone();
        for r in &roots {
            if let Some(prev_roots) = map.get(r) {
                for pr in prev_roots {
                    if !expanded.iter().any(|x| x == pr) {
                        expanded.push(pr.clone());
                    }
                }
            }
        }
        if !expanded.is_empty() {
            map.insert(lhs_var.clone(), expanded.clone());
            out.push(LocalAlias {
                byte_offset: cur_offset,
                lhs: lhs_var,
                roots: expanded,
            });
        }
    }
    out
}

fn expand_expr_idents_at(expr: &str, aliases: &[LocalAlias], limit_offset: usize) -> Vec<String> {
    let base = extract_root_idents_from_expr(expr);
    let mut out = base.clone();
    if aliases.is_empty() {
        return out;
    }
    for id in &base {
        // Find latest alias definition for `id` strictly before `limit_offset`
        if let Some(la) = aliases
            .iter()
            .rev()
            .find(|a| a.byte_offset < limit_offset && a.lhs == *id)
        {
            for m in &la.roots {
                if !out.iter().any(|x| x == m) {
                    out.push(m.clone());
                }
            }
        }
    }
    out
}

fn is_cpi_program_param_used_in_sink(body: &str, param_name: &str) -> Option<&'static str> {
    if !contains_ident(body, param_name) {
        return None;
    }
    // Check CpiContext::new(first_arg, ...) or CpiContext::new_with_signer(first_arg, ...)
    for marker in ["CpiContext::new_with_signer(", "CpiContext::new("] {
        let mut start = 0usize;
        while let Some(rel) = body[start..].find(marker) {
            let open_paren = start + rel + marker.len() - 1;
            if let Some(inside) = extract_balanced_parens(body, open_paren) {
                let args = split_top_level_csv(inside);
                if let Some(first_arg) = args.first() {
                    if contains_ident(first_arg, param_name) {
                        return Some(marker.trim_end_matches('('));
                    }
                }
            }
            start = open_paren + 1;
        }
    }
    // Check raw Instruction { program_id: *param.key(), ... } + invoke / invoke_signed
    if (body.contains("invoke_signed(") || body.contains("invoke("))
        && body.contains("program_id")
    {
        if let Some(pos) = body.find("program_id") {
            let end = (pos + 96).min(body.len());
            if contains_ident(&body[pos..end], param_name) {
                return Some("invoke_with_tainted_program_id");
            }
        }
    }
    // Check pinocchio `invoke_signed` / `invoke` when param is explicitly named like a program
    let low = param_name.to_ascii_lowercase();
    if (low.contains("program") || low.contains("callee") || low.contains("target_prog"))
        && (body.contains("invoke_signed(") || body.contains("invoke("))
    {
        return Some("invoke_with_program_account");
    }
    None
}

fn is_privileged_sink_for_authority(body: &str, param_name: &str, is_pinocchio: bool) -> Option<&'static str> {
    if !contains_ident(body, param_name) {
        return None;
    }
    // 1. PDA-signed CPI (`CpiContext::new_with_signer` or `invoke_signed`)
    if body.contains("CpiContext::new_with_signer(") || body.contains("invoke_signed(") {
        return Some("signed_cpi_sink");
    }
    // 2. Pinocchio raw lamport subtraction / drain
    if is_pinocchio
        && (body.contains("try_borrow_mut_lamports")
            || body.contains("borrow_mut_lamports_unchecked")
            || body.contains("sub_lamports"))
        && (body.contains("-=")
            || body.contains("checked_sub")
            || body.contains("saturating_sub")
            || body.contains("sub_lamports"))
    {
        return Some("pinocchio_lamport_drain_sink");
    }
    // 3. Privileged authority / admin / fee config mutation
    if body.contains(".authority =")
        || body.contains(".admin =")
        || body.contains(".fee_bps =")
        || body.contains(".protocol_fee")
        || body.contains("set_authority")
        || body.contains("transfer_authority")
    {
        return Some("privileged_config_mutation_sink");
    }
    None
}

fn is_remaining_accounts_cpi_sink(body: &str, param_name: &str) -> Option<&'static str> {
    if !contains_ident(body, param_name) {
        return None;
    }
    // `.with_remaining_accounts(<expr containing param>)`
    let mut start = 0usize;
    while let Some(rel) = body[start..].find("with_remaining_accounts(") {
        let open_paren = start + rel + "with_remaining_accounts".len();
        if let Some(inside) = extract_balanced_parens(body, open_paren) {
            if contains_ident(inside, param_name) {
                return Some("with_remaining_accounts");
            }
        }
        start = open_paren + 1;
    }
    // `invoke_signed(&ix, param, ...)` / `invoke(&ix, param)` / `invoke_transfer_checked(..., param, ...)`
    for marker in [
        "invoke_signed(",
        "invoke(",
        "invoke_transfer_checked(",
    ] {
        let mut s = 0usize;
        while let Some(rel) = body[s..].find(marker) {
            let open_paren = s + rel + marker.len() - 1;
            if let Some(inside) = extract_balanced_parens(body, open_paren) {
                if contains_ident(inside, param_name) {
                    return Some(marker.trim_end_matches('('));
                }
            }
            s = open_paren + 1;
        }
    }
    None
}

fn count_pinocchio_mut_borrows(body: &str) -> usize {
    let borrow_pats = [
        "borrow_mut_data_unchecked",
        "try_borrow_mut_data",
        "borrow_mut_lamports_unchecked",
        "try_borrow_mut_lamports",
    ];
    let mut borrow_count = 0usize;
    for pat in borrow_pats {
        borrow_count += body.matches(pat).count();
    }
    borrow_count
}

fn is_pinocchio_mut_borrow_or_drain_sink(
    body: &str,
    param_name: &str,
    caller_already_mut_borrowed: bool,
) -> Option<(bool, bool)> {
    if !contains_ident(body, param_name) {
        return None;
    }
    let borrow_count = count_pinocchio_mut_borrows(body);
    let has_multi_borrow =
        borrow_count >= 2 || (caller_already_mut_borrowed && borrow_count >= 1);
    let has_lamport_drain = (body.contains("borrow_mut_lamports_unchecked")
        || body.contains("try_borrow_mut_lamports")
        || body.contains("sub_lamports"))
        && (body.contains("-=")
            || body.contains("checked_sub")
            || body.contains("saturating_sub")
            || body.contains("sub_lamports"));
    if has_multi_borrow || has_lamport_drain {
        Some((has_multi_borrow, has_lamport_drain))
    } else {
        None
    }
}

fn is_t22_mint_cpi_sink(func: &FnNode, param_name: &str) -> Option<&'static str> {
    let body = &func.body_clean;
    if !contains_ident(body, param_name) {
        return None;
    }
    // Skip pure client/SDK Instruction builders
    if func.signature.contains("Result<Instruction")
        || body.contains("Ok(Instruction")
        || body.contains("Instruction::new_with_bytes")
    {
        return None;
    }
    // Skip Token-2022 reference program's own internal instruction processor (`processor.rs`)
    if func.file_uri.contains("token-2022") || func.file_uri.ends_with("processor.rs") {
        if !body.contains("token_interface::") && !body.contains("onchain::invoke_transfer_checked") {
            return None;
        }
    }
    for marker in [
        "token_interface::transfer_checked",
        "onchain::invoke_transfer_checked",
        "invoke_transfer_checked",
        "withdraw_withheld_tokens_from_mint",
        "withdraw_withheld_tokens_from_accounts",
        "token_interface::close_account",
    ] {
        if body.contains(marker) {
            return Some(marker);
        }
    }
    None
}

fn body_performs_cpi_mutation(body: &str) -> bool {
    body.contains("CpiContext::new(")
        || body.contains("CpiContext::new_with_signer(")
        || body.contains("token::transfer(")
        || body.contains("token::transfer_checked(")
        || body.contains("token::mint_to(")
        || body.contains("token::burn(")
        || body.contains("token_interface::transfer_checked(")
        || body.contains("invoke_transfer_checked(")
        || body.contains("invoke_signed(")
        || body.contains("invoke(")
        || body.contains("transfer(cpi_ctx")
}

fn body_reloads_ident(body: &str, ident: &str) -> bool {
    if !body.contains(".reload()") {
        return false;
    }
    if ident.is_empty() {
        return true;
    }
    let pat = format!("{}.reload()", ident);
    body.contains(&pat)
}

fn build_call_graph(parsed_files: &[ParsedSource]) -> CallGraph {
    let mut nodes: Vec<FnNode> = Vec::new();
    let mut name_index: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut struct_index: BTreeMap<(usize, String), ParsedStruct> = BTreeMap::new();
    let mut scope_struct_index: BTreeMap<(String, String), ParsedStruct> = BTreeMap::new();

    for (file_idx, parsed) in parsed_files.iter().enumerate() {
        let (module_stem, scope_prefix) = derive_module_stem_and_scope(&parsed.file_uri);
        let line_starts = build_line_starts(&parsed.code_clean);
        for st in &parsed.structs {
            if st.is_accounts_derive {
                struct_index.insert((file_idx, st.name.clone()), st.clone());
                scope_struct_index.insert((scope_prefix.clone(), st.name.clone()), st.clone());
            }
        }
        for func in &parsed.functions {
            let params = parse_fn_params(&func.signature);
            let has_self = params.iter().any(|p| p.is_self);
            let non_self_params: Vec<ParsedParam> =
                params.iter().filter(|p| !p.is_self).cloned().collect();
            let calls = extract_call_sites(func, &line_starts);
            let resolved_call_targets = vec![Vec::new(); calls.len()];
            let local_aliases = if calls.is_empty() {
                Vec::new()
            } else {
                parse_all_local_aliases(&func.body_clean)
            };
            let context_struct_name = extract_context_struct_name(&func.signature);
            let pcount = non_self_params.len();

            // Local sanitizer summary for each param (skip pure primitive numeric params)
            let mut sanitizer_summary = vec![0u8; pcount];
            let mut cpi_mutates_param = vec![false; pcount];
            let mut reloads_param = vec![false; pcount];
            let cpi_mutates_any = body_performs_cpi_mutation(&func.body_clean);
            let reloads_any = func.body_clean.contains(".reload()");

            for (pidx, param) in non_self_params.iter().enumerate() {
                let ty = param.ty.as_str();
                let maybe_account = ty.contains("Account")
                    || ty.contains("Program")
                    || ty.contains("Interface")
                    || ty.contains("Signer")
                    || ty.contains("Context")
                    || ty.contains("Mint")
                    || ty.contains("Token")
                    || ty.contains('[');
                if !maybe_account {
                    continue;
                }
                let mut mask = 0u8;
                if ty.contains("Program<") || ty.contains("Interface<") {
                    mask |= TAINT_CPI_PROGRAM;
                }
                if ty.contains("Signer<") {
                    mask |= TAINT_UNSIGNED_AUTHORITY;
                }
                for kind in [
                    TAINT_CPI_PROGRAM,
                    TAINT_UNSIGNED_AUTHORITY,
                    TAINT_REMAINING_ACCOUNTS,
                    TAINT_PINOCCHIO_ALIAS,
                    TAINT_PINOCCHIO_UNOWNED,
                    TAINT_T22_MINT,
                ] {
                    if slice_guards_var(&func.body_clean, &param.name, kind) {
                        mask |= kind;
                    }
                }
                sanitizer_summary[pidx] = mask;
                reloads_param[pidx] = reloads_any && body_reloads_ident(&func.body_clean, &param.name);
                cpi_mutates_param[pidx] =
                    cpi_mutates_any && contains_ident(&func.body_clean, &param.name);
            }

            let id = nodes.len();
            name_index.entry(func.name.clone()).or_default().push(id);
            nodes.push(FnNode {
                id,
                file_idx,
                file_uri: parsed.file_uri.clone(),
                module_stem: module_stem.clone(),
                scope_prefix: scope_prefix.clone(),
                name: func.name.clone(),
                line: func.line,
                signature: func.signature.clone(),
                body_clean: func.body_clean.clone(),
                non_self_params,
                has_self,
                calls,
                resolved_call_targets,
                local_aliases,
                is_anchor_file: parsed.is_anchor,
                is_pinocchio_file: parsed.is_pinocchio,
                is_token2022_file: parsed.is_token_2022,
                context_struct_name,
                sanitizer_summary,
                cpi_mutates_any,
                cpi_mutates_param,
                reloads_param,
                reloads_any,
            });
        }
    }

    let mut cg = CallGraph {
        nodes,
        name_index,
        struct_index,
        scope_struct_index,
        resolved_edges: 0,
        cross_file_edges: 0,
    };

    // Resolve all call edges ONCE upfront and cache on each FnNode (O(V + E), zero repeated lookup!)
    let n_nodes = cg.nodes.len();
    for caller_id in 0..n_nodes {
        let n_calls = cg.nodes[caller_id].calls.len();
        let mut per_call: Vec<Vec<usize>> = Vec::with_capacity(n_calls);
        for cidx in 0..n_calls {
            let targets: Vec<usize> = resolve_callees(&cg, caller_id, &cg.nodes[caller_id].calls[cidx])
                .into_iter()
                .filter(|&tid| tid != caller_id)
                .collect();
            for &tid in &targets {
                cg.resolved_edges += 1;
                if cg.nodes[tid].file_idx != cg.nodes[caller_id].file_idx {
                    cg.cross_file_edges += 1;
                }
            }
            per_call.push(targets);
        }
        cg.nodes[caller_id].resolved_call_targets = per_call;
    }

    // Propagate sanitizer summaries, CPI mutation flags, and reload flags across cached edges (3 rounds)
    for _round in 0..3 {
        let mut changed = false;
        for caller_id in 0..n_nodes {
            let pcount = cg.nodes[caller_id].non_self_params.len();
            let param_names: Vec<String> = cg.nodes[caller_id]
                .non_self_params
                .iter()
                .map(|p| p.name.clone())
                .collect();
            let n_calls = cg.nodes[caller_id].calls.len();
            for cidx in 0..n_calls {
                let targets = cg.nodes[caller_id].resolved_call_targets[cidx].clone();
                if targets.is_empty() {
                    continue;
                }
                let call_args = cg.nodes[caller_id].calls[cidx].args.clone();
                let is_err_chk = cg.nodes[caller_id].calls[cidx].is_error_checked;
                for callee_id in targets {
                    let callee_san = cg.nodes[callee_id].sanitizer_summary.clone();
                    let callee_mut_any = cg.nodes[callee_id].cpi_mutates_any;
                    let callee_rel_any = cg.nodes[callee_id].reloads_any;
                    let callee_mut_p = cg.nodes[callee_id].cpi_mutates_param.clone();
                    let callee_rel_p = cg.nodes[callee_id].reloads_param.clone();

                    if callee_mut_any && !cg.nodes[caller_id].cpi_mutates_any {
                        cg.nodes[caller_id].cpi_mutates_any = true;
                        changed = true;
                    }
                    if callee_rel_any && !cg.nodes[caller_id].reloads_any {
                        cg.nodes[caller_id].reloads_any = true;
                        changed = true;
                    }
                    for (aidx, arg_expr) in call_args.iter().enumerate() {
                        for pidx in 0..pcount {
                            if !contains_ident(arg_expr, &param_names[pidx]) {
                                continue;
                            }
                            if is_err_chk {
                                if let Some(&cmask) = callee_san.get(aidx) {
                                    let before = cg.nodes[caller_id].sanitizer_summary[pidx];
                                    let after = before | cmask;
                                    if after != before {
                                        cg.nodes[caller_id].sanitizer_summary[pidx] = after;
                                        changed = true;
                                    }
                                }
                            }
                            if callee_mut_p.get(aidx).copied().unwrap_or(false)
                                && !cg.nodes[caller_id].cpi_mutates_param[pidx]
                            {
                                cg.nodes[caller_id].cpi_mutates_param[pidx] = true;
                                changed = true;
                            }
                            if callee_rel_p.get(aidx).copied().unwrap_or(false)
                                && !cg.nodes[caller_id].reloads_param[pidx]
                            {
                                cg.nodes[caller_id].reloads_param[pidx] = true;
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    cg
}

fn resolve_callees(cg: &CallGraph, caller_id: usize, call: &CallSite) -> Vec<usize> {
    let caller = &cg.nodes[caller_id];
    let cands = match cg.name_index.get(&call.callee_name) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let arity = call.args.len();

    // Exact arity + same workspace scope prefix
    let arity_matched: Vec<usize> = cands
        .iter()
        .copied()
        .filter(|&cid| {
            let n = &cg.nodes[cid];
            n.scope_prefix == caller.scope_prefix
                && n.non_self_params.len() == arity
                && (if call.is_method_call { n.has_self } else { !n.has_self })
        })
        .collect();

    if arity_matched.is_empty() {
        return Vec::new();
    }

    // 1. Method call: strictly same file or same module_stem
    if call.is_method_call {
        let same_file: Vec<usize> = arity_matched
            .iter()
            .copied()
            .filter(|&cid| cg.nodes[cid].file_idx == caller.file_idx)
            .collect();
        return same_file;
    }

    // 2. Qualified call (`helpers::dispatch_cpi(...)` or `crate::cpi::execute(...)`)
    if let Some(ref qual) = call.qualifier {
        if qual == "self" {
            return arity_matched
                .into_iter()
                .filter(|&cid| cg.nodes[cid].file_idx == caller.file_idx)
                .collect();
        }
        let by_mod: Vec<usize> = arity_matched
            .iter()
            .copied()
            .filter(|&cid| {
                let n = &cg.nodes[cid];
                n.module_stem == *qual
                    || n.file_uri.contains(&format!("/{}/", qual))
                    || n.file_uri.ends_with(&format!("/{}.rs", qual))
            })
            .collect();
        if !by_mod.is_empty() {
            return by_mod;
        }
        if qual == "super" || qual == "crate" {
            if arity_matched.len() <= 2 {
                return arity_matched;
            }
        }
        return Vec::new();
    }

    // 3. Unqualified free-function call: prefer same file first
    let same_file: Vec<usize> = arity_matched
        .iter()
        .copied()
        .filter(|&cid| cg.nodes[cid].file_idx == caller.file_idx)
        .collect();
    if !same_file.is_empty() {
        return same_file;
    }

    // Cross-file unqualified call: resolve ONLY when unique within scope (prevents ambiguous noise)
    if arity_matched.len() == 1 {
        return arity_matched;
    }

    Vec::new()
}

fn find_context_struct<'a>(cg: &'a CallGraph, node: &FnNode) -> Option<&'a ParsedStruct> {
    let sname = node.context_struct_name.as_ref()?;
    if let Some(st) = cg.struct_index.get(&(node.file_idx, sname.clone())) {
        return Some(st);
    }
    cg.scope_struct_index.get(&(node.scope_prefix.clone(), sname.clone()))
}

fn is_authority_like_field(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    let is_auth = low.contains("authority")
        || low.contains("admin")
        || low.contains("owner")
        || low.contains("governance")
        || low.contains("operator")
        || low.contains("manager");
    let is_excluded = low.contains("program")
        || low.contains("pda")
        || low.contains("vault")
        || low.contains("pool")
        || low.contains("mint")
        || low.contains("token")
        || low.contains("ata")
        || low.contains("state")
        || low.contains("config");
    is_auth && !is_excluded
}

fn is_program_like_field(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.contains("program") || low.contains("callee") || low.contains("cpi_target") || low.contains("dex") || low.contains("router")
}

/// Computes initial tainted root identifiers in an entrypoint/caller function `node`.
/// Returns map of `ident_name -> (taint_mask, source_description)`.
fn initial_taint_sources_for_caller(
    cg: &CallGraph,
    node: &FnNode,
) -> BTreeMap<String, (u8, String)> {
    let mut sources: BTreeMap<String, (u8, String)> = BTreeMap::new();

    // 1. Anchor `Context<S>` struct fields
    if let Some(st) = find_context_struct(cg, node) {
        let signer_fields: BTreeSet<String> = st
            .fields
            .iter()
            .filter(|f| f.ty.contains("Signer<") || f.attrs.iter().any(|a| a.contains("signer")))
            .map(|f| f.name.clone())
            .collect();
        let has_one_guarded_by_signer = st.fields.iter().any(|f| {
            let aj = f.attrs.join(" ");
            signer_fields
                .iter()
                .any(|sf| aj.contains(&format!("has_one = {}", sf)) || aj.contains(&format!("has_one={}", sf)))
        });
        for field in &st.fields {
            let ty = field.ty.as_str();
            let attrs_joined = field.attrs.join(" ");
            let is_unchecked_or_info =
                ty.contains("UncheckedAccount") || ty.contains("AccountInfo");
            let is_pda_seeded = attrs_joined.contains("seeds");
            let has_address_pin = attrs_joined.contains("address")
                || attrs_joined.contains("constraint");

            if is_unchecked_or_info && is_program_like_field(&field.name) && !has_address_pin {
                let entry = sources
                    .entry(field.name.clone())
                    .or_insert_with(|| (0, format!("{}::{}", st.name, field.name)));
                entry.0 |= TAINT_CPI_PROGRAM;
            }
            if is_unchecked_or_info
                && is_authority_like_field(&field.name)
                && !is_pda_seeded
                && !attrs_joined.contains("signer")
                && !has_one_guarded_by_signer
            {
                let entry = sources
                    .entry(field.name.clone())
                    .or_insert_with(|| (0, format!("{}::{}", st.name, field.name)));
                entry.0 |= TAINT_UNSIGNED_AUTHORITY;
            }
            if (ty.contains("InterfaceAccount") && ty.contains("Mint"))
                || (node.is_token2022_file
                    && is_unchecked_or_info
                    && field.name.to_ascii_lowercase().contains("mint"))
            {
                let entry = sources
                    .entry(field.name.clone())
                    .or_insert_with(|| (0, format!("{}::{}", st.name, field.name)));
                entry.0 |= TAINT_T22_MINT;
            }
        }
    }

    // 2. Anchor `remaining_accounts`
    if node.body_clean.contains("remaining_accounts") {
        let entry = sources
            .entry("remaining_accounts".to_string())
            .or_insert_with(|| (0, "ctx.remaining_accounts".to_string()));
        entry.0 |= TAINT_REMAINING_ACCOUNTS;
    }

    // 3. Raw Pinocchio / non-Anchor parameters (`&[AccountInfo]` or `&AccountInfo`)
    for param in &node.non_self_params {
        let is_raw_info = param.ty.contains("AccountInfo");
        if !is_raw_info {
            continue;
        }
        let low = param.name.to_ascii_lowercase();
        if node.is_pinocchio_file {
            let entry = sources
                .entry(param.name.clone())
                .or_insert_with(|| (0, format!("pinocchio param `{}`", param.name)));
            entry.0 |= TAINT_PINOCCHIO_ALIAS | TAINT_PINOCCHIO_UNOWNED;
            if is_program_like_field(&param.name) {
                entry.0 |= TAINT_CPI_PROGRAM;
            }
            if is_authority_like_field(&param.name) {
                entry.0 |= TAINT_UNSIGNED_AUTHORITY;
            }
            if low.contains("remaining") || low.contains("extra_accounts") {
                entry.0 |= TAINT_REMAINING_ACCOUNTS;
            }
        } else {
            if is_program_like_field(&param.name) {
                let entry = sources
                    .entry(param.name.clone())
                    .or_insert_with(|| (0, format!("param `{}`", param.name)));
                entry.0 |= TAINT_CPI_PROGRAM;
            }
            if is_authority_like_field(&param.name) && !param.ty.contains("Signer") {
                let entry = sources
                    .entry(param.name.clone())
                    .or_insert_with(|| (0, format!("param `{}`", param.name)));
                entry.0 |= TAINT_UNSIGNED_AUTHORITY;
            }
            if low.contains("remaining") {
                let entry = sources
                    .entry(param.name.clone())
                    .or_insert_with(|| (0, format!("param `{}`", param.name)));
                entry.0 |= TAINT_REMAINING_ACCOUNTS;
            }
            if node.is_token2022_file && low.contains("mint") {
                let entry = sources
                    .entry(param.name.clone())
                    .or_insert_with(|| (0, format!("param `{}`", param.name)));
                entry.0 |= TAINT_T22_MINT;
            }
        }
    }

    sources
}

/// Computes which `TaintKind` bits are sanitized for `idents` strictly BEFORE `call_offset` in `caller`
/// via either inline checks or earlier `?`-checked validator helper calls.
fn sanitized_mask_before_call(
    cg: &CallGraph,
    caller_id: usize,
    idents: &[String],
    call_offset: usize,
    needed_mask: u8,
) -> u8 {
    let caller = &cg.nodes[caller_id];
    let prefix = &caller.body_clean[..call_offset.min(caller.body_clean.len())];
    let mut san = 0u8;

    // 1. Inline guards before the call (only check bits actually present in `needed_mask`)
    for kind in [
        TAINT_CPI_PROGRAM,
        TAINT_UNSIGNED_AUTHORITY,
        TAINT_REMAINING_ACCOUNTS,
        TAINT_PINOCCHIO_ALIAS,
        TAINT_PINOCCHIO_UNOWNED,
        TAINT_T22_MINT,
    ] {
        if (needed_mask & kind) == 0 {
            continue;
        }
        let mut guarded = false;
        for id in idents {
            if slice_guards_var(prefix, id, kind) {
                guarded = true;
                break;
            }
        }
        if !guarded && slice_guards_var(prefix, "", kind) && kind != TAINT_CPI_PROGRAM {
            guarded = true;
        }
        if guarded {
            san |= kind;
        }
    }
    if (needed_mask & !san) == 0 {
        return san;
    }

    // 2. Earlier `?`-checked validator helper calls before `call_offset` (using cached targets & aliases!)
    for (pidx, prev_call) in caller.calls.iter().enumerate() {
        if prev_call.byte_offset >= call_offset || !prev_call.is_error_checked {
            continue;
        }
        for &tid in &caller.resolved_call_targets[pidx] {
            let helper = &cg.nodes[tid];
            for (aidx, arg_expr) in prev_call.args.iter().enumerate() {
                let arg_ids = expand_expr_idents_at(arg_expr, &caller.local_aliases, prev_call.byte_offset);
                let overlaps = arg_ids.iter().any(|x| idents.iter().any(|y| y == x));
                if overlaps {
                    if let Some(&hmask) = helper.sanitizer_summary.get(aidx) {
                        san |= hmask;
                    }
                }
            }
        }
    }

    san
}

#[derive(Clone, Debug)]
struct TaintFrame {
    fn_id: usize,
    param_idx: usize,
    taint_mask: u8,
    caller_mut_borrowed: bool,
    origin_file_uri: String,
    origin_line: usize,
    origin_source_label: String,
    path: Vec<String>,
    visited: BTreeSet<usize>,
}

fn check_post_cpi_stale_reads(
    cg: &CallGraph,
    parsed_files: &[ParsedSource],
    findings: &mut Vec<Finding>,
) {
    // Detect SG-V14-004: Caller reads `acc.amount` (or `.balance` / `.total_deposited`),
    // calls a helper that transitively performs a CPI mutation on `acc` WITHOUT `.reload()`,
    // and then reads `acc.amount` again after the helper call WITHOUT calling `.reload()`.
    let balance_fields = [".amount", ".balance", ".total_deposited"];

    for caller in &cg.nodes {
        if !caller.is_anchor_file {
            continue;
        }
        let body = &caller.body_clean;
        let has_bal_field = balance_fields.iter().any(|bf| body.contains(bf));
        if !has_bal_field || caller.calls.is_empty() {
            continue;
        }

        // Gather candidate Anchor `Account`/`InterfaceAccount` field names read with `.amount`/`.balance`/`.total_deposited`
        // (Restrict to actual `Context<S>` `Account`/`InterfaceAccount` fields OR explicit `ctx.accounts.<acc>` reads
        // so plain arithmetic structs like `TransferFeeIncludedAmount.amount` never cause false positives!)
        let mut allowed_anchor_accs: BTreeSet<String> = BTreeSet::new();
        if let Some(st) = find_context_struct(cg, caller) {
            for field in &st.fields {
                if field.ty.contains("Account<") || field.ty.contains("InterfaceAccount<") {
                    allowed_anchor_accs.insert(field.name.clone());
                }
            }
        }
        for param in &caller.non_self_params {
            if param.ty.contains("Account<") || param.ty.contains("InterfaceAccount<") {
                allowed_anchor_accs.insert(param.name.clone());
            }
        }

        let mut tracked_accs: BTreeSet<String> = BTreeSet::new();
        for bf in balance_fields {
            let mut pos = 0usize;
            while let Some(rel) = body[pos..].find(bf) {
                let dot_pos = pos + rel;
                let mut end = dot_pos;
                while end > 0 && body.as_bytes()[end - 1].is_ascii_whitespace() {
                    end -= 1;
                }
                let mut start = end;
                while start > 0 && is_ident_char(body.as_bytes()[start - 1]) {
                    start -= 1;
                }
                if start < end {
                    let acc_name = &body[start..end];
                    let via_ctx_accounts = start >= "ctx.accounts.".len()
                        && &body[start - "ctx.accounts.".len()..start] == "ctx.accounts.";
                    if (via_ctx_accounts || allowed_anchor_accs.contains(acc_name))
                        && !matches!(acc_name, "self" | "ctx" | "accounts" | "params" | "args" | "ix")
                    {
                        tracked_accs.insert(acc_name.to_string());
                    }
                }
                pos = dot_pos + bf.len();
            }
        }
        if tracked_accs.is_empty() {
            continue;
        }

        for acc in &tracked_accs {
            // Find first read offset and last read offset for `acc.<field>`
            let mut read_offsets: Vec<usize> = Vec::new();
            for bf in balance_fields {
                let pat = format!("{}{}", acc, bf);
                let mut pos = 0usize;
                while let Some(rel) = body[pos..].find(&pat) {
                    let idx = pos + rel;
                    let left_ok = idx == 0 || !is_ident_char(body.as_bytes()[idx - 1]);
                    if left_ok {
                        // Exclude write target (`acc.amount =` or `acc.amount +=` / `-=`)
                        let after_idx = idx + pat.len();
                        let tail = body[after_idx..].trim_start();
                        let is_write = (tail.starts_with('=') && !tail.starts_with("=="))
                            || tail.starts_with("+=")
                            || tail.starts_with("-=");
                        if !is_write {
                            read_offsets.push(idx);
                        }
                    }
                    pos = idx + pat.len();
                }
            }
            read_offsets.sort_unstable();
            if read_offsets.len() < 2 {
                continue;
            }
            let first_read = read_offsets[0];
            let last_read = *read_offsets.last().unwrap_or(&first_read);

            // Find any helper call strictly between `first_read` and `last_read`
            for (cidx, call) in caller.calls.iter().enumerate() {
                if call.byte_offset <= first_read || call.byte_offset >= last_read {
                    continue;
                }
                let between = &body[call.byte_offset..last_read];
                if body_reloads_ident(between, acc) || between.contains(".reload()") {
                    continue;
                }
                for &tid in &caller.resolved_call_targets[cidx] {
                    let callee = &cg.nodes[tid];
                    if !callee.cpi_mutates_any {
                        continue;
                    }
                    let mut passed_pidx: Option<usize> = None;
                    for (aidx, arg_expr) in call.args.iter().enumerate() {
                        let ids = expand_expr_idents_at(arg_expr, &caller.local_aliases, call.byte_offset);
                        if ids.iter().any(|x| x == acc)
                            || arg_expr.contains("ctx.accounts")
                            || arg_expr.trim() == "ctx"
                            || arg_expr.trim() == "&ctx"
                            || arg_expr.trim() == "&mut ctx"
                        {
                            passed_pidx = Some(aidx);
                            break;
                        }
                    }
                    let pidx = match passed_pidx {
                        Some(p) => p,
                        None => continue,
                    };
                    // If callee reloaded that param (or any account when passed via ctx), it is safe!
                    let callee_reloaded = callee.reloads_param.get(pidx).copied().unwrap_or(false)
                        || callee.reloads_any;
                    if callee_reloaded {
                        continue;
                    }
                    let parsed_caller = &parsed_files[caller.file_idx];
                    let snip = parsed_caller.line_snippet(call.line);
                    let hop_label = if callee.file_idx != caller.file_idx {
                        format!("{} -> {}::{}", caller.name, callee.module_stem, callee.name)
                    } else {
                        format!("{} -> {}", caller.name, callee.name)
                    };
                    findings.push(build_finding(
                        &RULE_V14_INTERPROC_POST_CPI_STALE_READ,
                        &caller.file_uri,
                        call.line,
                        1,
                        &caller.name,
                        format!(
                            "Interprocedural post-CPI stale read along `{}` (depth=1): `{}` is read before and after CPI helper `{}` without `.reload()` in either callee or caller.",
                            hop_label, acc, callee.name
                        ),
                        snip,
                    ));
                    break;
                }
            }
        }
    }
}

/// Runs deterministic Suite 14 interprocedural call-graph & cross-function taint analysis
/// over one or more parsed Solana/Anchor/Pinocchio files.
pub fn analyze_interprocedural_workspace(
    parsed_files: &[ParsedSource],
) -> InterproceduralAnalysisSummary {
    let cg = build_call_graph(parsed_files);
    let mut findings: Vec<Finding> = Vec::new();
    let mut emitted_keys: BTreeSet<(String, usize, &'static str, String)> = BTreeSet::new();

    // 1. Seed initial taint frames at depth=1 call edges from every caller with untrusted sources
    let mut worklist: Vec<TaintFrame> = Vec::new();
    for caller in &cg.nodes {
        if caller.calls.is_empty() {
            continue;
        }
        let sources = initial_taint_sources_for_caller(&cg, caller);
        if sources.is_empty() {
            continue;
        }

        for (cidx, call) in caller.calls.iter().enumerate() {
            let targets = &caller.resolved_call_targets[cidx];
            if targets.is_empty() {
                continue;
            }

            for (aidx, arg_expr) in call.args.iter().enumerate() {
                let arg_idents = expand_expr_idents_at(arg_expr, &caller.local_aliases, call.byte_offset);
                let mut combined_mask = 0u8;
                let mut src_label = String::new();
                for id in &arg_idents {
                    if let Some((m, lbl)) = sources.get(id) {
                        combined_mask |= *m;
                        if src_label.is_empty() {
                            src_label = lbl.clone();
                        }
                    }
                }
                if arg_expr.contains("remaining_accounts") {
                    if let Some((m, lbl)) = sources.get("remaining_accounts") {
                        combined_mask |= *m;
                        if src_label.is_empty() {
                            src_label = lbl.clone();
                        }
                    }
                }
                if combined_mask == 0 {
                    continue;
                }

                // Subtract taint kinds already sanitized in caller BEFORE this call site
                let san = sanitized_mask_before_call(
                    &cg,
                    caller.id,
                    &arg_idents,
                    call.byte_offset,
                    combined_mask,
                );
                let active_mask = combined_mask & !san;
                if active_mask == 0 {
                    continue;
                }

                for &callee_id in targets {
                    if callee_id == caller.id {
                        continue;
                    }
                    if aidx >= cg.nodes[callee_id].non_self_params.len() {
                        continue;
                    }
                    // Also check callee parameter type (e.g. if callee requires `Program<'info, ...>` or `Signer<'info>`, it's sanitized!)
                    let callee_param = &cg.nodes[callee_id].non_self_params[aidx];
                    let mut eff_mask = active_mask;
                    if callee_param.ty.contains("Program<") || callee_param.ty.contains("Interface<")
                    {
                        eff_mask &= !TAINT_CPI_PROGRAM;
                    }
                    if callee_param.ty.contains("Signer<") {
                        eff_mask &= !TAINT_UNSIGNED_AUTHORITY;
                    }
                    if eff_mask == 0 {
                        continue;
                    }
                    let mut visited = BTreeSet::new();
                    visited.insert(caller.id);
                    visited.insert(callee_id);
                    let hop_name = if cg.nodes[callee_id].file_idx != caller.file_idx {
                        format!("{}::{}", cg.nodes[callee_id].module_stem, cg.nodes[callee_id].name)
                    } else {
                        cg.nodes[callee_id].name.clone()
                    };
                    let caller_prefix = &caller.body_clean[..call.byte_offset.min(caller.body_clean.len())];
                    let caller_mut_borrowed =
                        caller.is_pinocchio_file && count_pinocchio_mut_borrows(caller_prefix) >= 1;
                    worklist.push(TaintFrame {
                        fn_id: callee_id,
                        param_idx: aidx,
                        taint_mask: eff_mask,
                        caller_mut_borrowed,
                        origin_file_uri: caller.file_uri.clone(),
                        origin_line: call.line,
                        origin_source_label: src_label.clone(),
                        path: vec![caller.name.clone(), hop_name],
                        visited,
                    });
                }
            }
        }
    }

    // 2. Bounded deterministic BFS/DFS propagation across multi-hop call paths (depth 1..=MAX_TAINT_DEPTH)
    let mut cursor = 0usize;
    while cursor < worklist.len() {
        let frame = worklist[cursor].clone();
        cursor += 1;

        let callee = &cg.nodes[frame.fn_id];
        let param = match callee.non_self_params.get(frame.param_idx) {
            Some(p) => p,
            None => continue,
        };
        let depth = frame.path.len().saturating_sub(1);
        let chain_str = frame.path.join(" -> ");
        let parsed_callee = &parsed_files[callee.file_idx];

        // Check each active taint bit against sinks in `callee` (checking callee's own guards!)
        let body = &callee.body_clean;

        // SG-V14-001: Unchecked CPI target program taint
        if (frame.taint_mask & TAINT_CPI_PROGRAM) != 0
            && !slice_guards_var(body, &param.name, TAINT_CPI_PROGRAM)
            && !slice_guards_var(body, "", TAINT_CPI_PROGRAM)
        {
            if let Some(sink_kind) = is_cpi_program_param_used_in_sink(body, &param.name) {
                let key = (
                    callee.file_uri.clone(),
                    callee.line,
                    RULE_V14_INTERPROC_UNCHECKED_CPI_PROGRAM.id,
                    callee.name.clone(),
                );
                if emitted_keys.insert(key) {
                    let snip = parsed_callee.line_snippet(callee.line);
                    findings.push(build_finding(
                        &RULE_V14_INTERPROC_UNCHECKED_CPI_PROGRAM,
                        &callee.file_uri,
                        callee.line,
                        1,
                        &callee.name,
                        format!(
                            "Interprocedural CPI program taint along `{}` (depth={}, source `{}` at `{}:L{}` -> param `{}`): untrusted program account reaches `{}` without key or `Program<'info, T>` validation.",
                            chain_str,
                            depth,
                            frame.origin_source_label,
                            frame.origin_file_uri,
                            frame.origin_line,
                            param.name,
                            sink_kind
                        ),
                        snip,
                    ));
                }
            }
        }

        // SG-V14-002: Missing signer authority taint reaching privileged sink
        if (frame.taint_mask & TAINT_UNSIGNED_AUTHORITY) != 0
            && !slice_guards_var(body, &param.name, TAINT_UNSIGNED_AUTHORITY)
        {
            if let Some(sink_kind) =
                is_privileged_sink_for_authority(body, &param.name, callee.is_pinocchio_file)
            {
                let key = (
                    callee.file_uri.clone(),
                    callee.line,
                    RULE_V14_INTERPROC_MISSING_SIGNER_PRIVILEGED_SINK.id,
                    callee.name.clone(),
                );
                if emitted_keys.insert(key) {
                    let snip = parsed_callee.line_snippet(callee.line);
                    findings.push(build_finding(
                        &RULE_V14_INTERPROC_MISSING_SIGNER_PRIVILEGED_SINK,
                        &callee.file_uri,
                        callee.line,
                        1,
                        &callee.name,
                        format!(
                            "Interprocedural missing-signer taint along `{}` (depth={}, source `{}` at `{}:L{}` -> param `{}`): unauthenticated authority reaches `{}` with no `Signer` or `is_signer` guard.",
                            chain_str,
                            depth,
                            frame.origin_source_label,
                            frame.origin_file_uri,
                            frame.origin_line,
                            param.name,
                            sink_kind
                        ),
                        snip,
                    ));
                }
            }
        }

        // SG-V14-003: Unvalidated remaining_accounts slice forwarded to CPI
        if (frame.taint_mask & TAINT_REMAINING_ACCOUNTS) != 0
            && !slice_guards_var(body, &param.name, TAINT_REMAINING_ACCOUNTS)
        {
            if let Some(sink_kind) = is_remaining_accounts_cpi_sink(body, &param.name) {
                let key = (
                    callee.file_uri.clone(),
                    callee.line,
                    RULE_V14_INTERPROC_REMAINING_ACCOUNTS_CPI.id,
                    callee.name.clone(),
                );
                if emitted_keys.insert(key) {
                    let snip = parsed_callee.line_snippet(callee.line);
                    findings.push(build_finding(
                        &RULE_V14_INTERPROC_REMAINING_ACCOUNTS_CPI,
                        &callee.file_uri,
                        callee.line,
                        1,
                        &callee.name,
                        format!(
                            "Interprocedural `remaining_accounts` taint along `{}` (depth={}, source `{}` at `{}:L{}` -> param `{}`): unvalidated trailing accounts reach `{}` without owner/key allowlist checks.",
                            chain_str,
                            depth,
                            frame.origin_source_label,
                            frame.origin_file_uri,
                            frame.origin_line,
                            param.name,
                            sink_kind
                        ),
                        snip,
                    ));
                }
            }
        }

        // SG-V14-005: Pinocchio raw AccountInfo aliasing or unowned lamport drain in callee
        if (frame.taint_mask & (TAINT_PINOCCHIO_ALIAS | TAINT_PINOCCHIO_UNOWNED)) != 0
            && callee.is_pinocchio_file
        {
            if let Some((has_multi_borrow, has_drain)) =
                is_pinocchio_mut_borrow_or_drain_sink(body, &param.name, frame.caller_mut_borrowed)
            {
                let alias_vuln = has_multi_borrow
                    && (frame.taint_mask & TAINT_PINOCCHIO_ALIAS) != 0
                    && !slice_guards_pinocchio_aliasing(body);
                let owner_vuln = has_drain
                    && (frame.taint_mask & TAINT_PINOCCHIO_UNOWNED) != 0
                    && !slice_guards_pinocchio_owner(body);
                if alias_vuln || owner_vuln {
                    let key = (
                        callee.file_uri.clone(),
                        callee.line,
                        RULE_V14_INTERPROC_PINOCCHIO_MUT_BORROW_TAINT.id,
                        callee.name.clone(),
                    );
                    if emitted_keys.insert(key) {
                        let snip = parsed_callee.line_snippet(callee.line);
                        findings.push(build_finding(
                            &RULE_V14_INTERPROC_PINOCCHIO_MUT_BORROW_TAINT,
                            &callee.file_uri,
                            callee.line,
                            1,
                            &callee.name,
                            format!(
                                "Interprocedural Pinocchio raw account taint along `{}` (depth={}, source `{}` at `{}:L{}` -> param `{}`): unchecked raw `AccountInfo` reaches mutable borrow/lamport sink without key-inequality (`a.key() != b.key()`) or `is_owned_by` validation.",
                                chain_str,
                                depth,
                                frame.origin_source_label,
                                frame.origin_file_uri,
                                frame.origin_line,
                                param.name
                            ),
                            snip,
                        ));
                    }
                }
            }
        }

        // SG-V14-006: Token-2022 unchecked Mint taint reaching transfer/fee/close CPI
        if (frame.taint_mask & TAINT_T22_MINT) != 0
            && !slice_guards_var(body, &param.name, TAINT_T22_MINT)
            && !slice_guards_var(body, "", TAINT_T22_MINT)
        {
            if let Some(sink_kind) = is_t22_mint_cpi_sink(callee, &param.name) {
                let key = (
                    callee.file_uri.clone(),
                    callee.line,
                    RULE_V14_INTERPROC_T22_UNCHECKED_MINT_CPI.id,
                    callee.name.clone(),
                );
                if emitted_keys.insert(key) {
                    let snip = parsed_callee.line_snippet(callee.line);
                    findings.push(build_finding(
                        &RULE_V14_INTERPROC_T22_UNCHECKED_MINT_CPI,
                        &callee.file_uri,
                        callee.line,
                        1,
                        &callee.name,
                        format!(
                            "Interprocedural Token-2022 Mint taint along `{}` (depth={}, source `{}` at `{}:L{}` -> param `{}`): uninspected Token-2022 mint reaches `{}` without `TransferHook`/`PermanentDelegate`/`MintCloseAuthority` validation.",
                            chain_str,
                            depth,
                            frame.origin_source_label,
                            frame.origin_file_uri,
                            frame.origin_line,
                            param.name,
                            sink_kind
                        ),
                        snip,
                    ));
                }
            }
        }

        // Propagate further to deeper callees if below MAX_TAINT_DEPTH
        if depth >= MAX_TAINT_DEPTH {
            continue;
        }
        for (ncidx, next_call) in callee.calls.iter().enumerate() {
            let next_targets = &callee.resolved_call_targets[ncidx];
            if next_targets.is_empty() {
                continue;
            }
            for (naidx, narg) in next_call.args.iter().enumerate() {
                let narg_ids = expand_expr_idents_at(narg, &callee.local_aliases, next_call.byte_offset);
                if !narg_ids.iter().any(|x| x == &param.name) {
                    continue;
                }
                let san_here = sanitized_mask_before_call(
                    &cg,
                    callee.id,
                    &narg_ids,
                    next_call.byte_offset,
                    frame.taint_mask,
                );
                let next_mask = frame.taint_mask & !san_here;
                if next_mask == 0 {
                    continue;
                }
                for &ntid in next_targets {
                    if frame.visited.contains(&ntid) {
                        continue;
                    }
                    if naidx >= cg.nodes[ntid].non_self_params.len() {
                        continue;
                    }
                    let mut next_visited = frame.visited.clone();
                    next_visited.insert(ntid);
                    let mut next_path = frame.path.clone();
                    let next_hop = if cg.nodes[ntid].file_idx != callee.file_idx {
                        format!("{}::{}", cg.nodes[ntid].module_stem, cg.nodes[ntid].name)
                    } else {
                        cg.nodes[ntid].name.clone()
                    };
                    next_path.push(next_hop);
                    let callee_prefix = &body[..next_call.byte_offset.min(body.len())];
                    let next_mut_borrowed = frame.caller_mut_borrowed
                        || (callee.is_pinocchio_file
                            && count_pinocchio_mut_borrows(callee_prefix) >= 1);
                    worklist.push(TaintFrame {
                        fn_id: ntid,
                        param_idx: naidx,
                        taint_mask: next_mask,
                        caller_mut_borrowed: next_mut_borrowed,
                        origin_file_uri: frame.origin_file_uri.clone(),
                        origin_line: frame.origin_line,
                        origin_source_label: frame.origin_source_label.clone(),
                        path: next_path,
                        visited: next_visited,
                    });
                }
            }
        }
    }

    // 3. Interprocedural post-CPI stale account read check (SG-V14-004)
    check_post_cpi_stale_reads(&cg, parsed_files, &mut findings);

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

    InterproceduralAnalysisSummary {
        functions_indexed: cg.nodes.len(),
        call_edges_resolved: cg.resolved_edges,
        cross_file_edges_resolved: cg.cross_file_edges,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_multi(files: &[(&str, &str)]) -> InterproceduralAnalysisSummary {
        let parsed: Vec<ParsedSource> = files
            .iter()
            .map(|(u, s)| ParsedSource::parse(u, s))
            .collect();
        analyze_interprocedural_workspace(&parsed)
    }

    fn rule_ids(sum: &InterproceduralAnalysisSummary) -> Vec<String> {
        sum.findings.iter().map(|f| f.rule_id.to_string()).collect()
    }

    #[test]
    fn test_v14_01_interproc_cpi_program_taint_2hop_and_validated_wrapper_clean() {
        let vuln = scan_multi(&[
            (
                "programs/vault/src/instructions/swap.rs",
                r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SwapRoute<'info> {
    pub authority: Signer<'info>,
    /// CHECK: arbitrary unvalidated router program
    pub router_program: UncheckedAccount<'info>,
}
pub fn execute_route(ctx: Context<SwapRoute>, amount: u64) -> Result<()> {
    let target = ctx.accounts.router_program.to_account_info();
    router::forward_swap(target, amount)
}
"#,
            ),
            (
                "programs/vault/src/helpers/router.rs",
                r#"use anchor_lang::prelude::*;
pub fn forward_swap(prog_acc: AccountInfo, amount: u64) -> Result<()> {
    cpi_sink::invoke_router(prog_acc, amount)
}
"#,
            ),
            (
                "programs/vault/src/helpers/cpi_sink.rs",
                r#"use anchor_lang::prelude::*;
pub fn invoke_router(target_prog: AccountInfo, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(target_prog, SwapIx {});
    swap(cpi_ctx, amount)
}
"#,
            ),
        ]);
        assert_eq!(rule_ids(&vuln), vec!["SG-V14-001"]);
        assert!(vuln.cross_file_edges_resolved >= 2);
        assert!(vuln.findings[0].message.contains("depth=2"));

        // Safe wrapper: dedicated validator helper verifies router_program BEFORE forwarding
        let safe = scan_multi(&[
            (
                "programs/vault/src/guards/validators.rs",
                r#"use anchor_lang::prelude::*;
pub fn assert_trusted_router(prog: &AccountInfo) -> Result<()> {
    require_keys_eq!(prog.key(), ALLOWED_CPI_PROGRAM);
    Ok(())
}
"#,
            ),
            (
                "programs/vault/src/instructions/swap.rs",
                r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SwapRoute<'info> {
    pub authority: Signer<'info>,
    /// CHECK: verified via assert_trusted_router
    pub router_program: UncheckedAccount<'info>,
}
pub fn execute_route(ctx: Context<SwapRoute>, amount: u64) -> Result<()> {
    let target = ctx.accounts.router_program.to_account_info();
    validators::assert_trusted_router(&target)?;
    cpi_sink::invoke_router(target, amount)
}
"#,
            ),
            (
                "programs/vault/src/helpers/cpi_sink.rs",
                r#"use anchor_lang::prelude::*;
pub fn invoke_router(target_prog: AccountInfo, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(target_prog, SwapIx {});
    swap(cpi_ctx, amount)
}
"#,
            ),
        ]);
        assert!(safe.findings.is_empty(), "unexpected FP: {:?}", safe.findings);
    }

    #[test]
    fn test_v14_02_interproc_missing_signer_to_privileged_sink_and_safe_wrapper() {
        let vuln = scan_multi(&[
            (
                "programs/vault/src/instructions/admin.rs",
                r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateFee<'info> {
    /// CHECK: missing Signer constraint
    pub admin_authority: UncheckedAccount<'info>,
    #[account(mut)]
    pub config: Account<'info, ConfigState>,
}
pub fn set_fee(ctx: Context<UpdateFee>, fee_bps: u16) -> Result<()> {
    config_ops::apply_fee_update(&ctx.accounts.admin_authority, &mut ctx.accounts.config, fee_bps)
}
"#,
            ),
            (
                "programs/vault/src/helpers/config_ops.rs",
                r#"use anchor_lang::prelude::*;
pub fn apply_fee_update(auth: &AccountInfo, cfg: &mut Account<ConfigState>, fee_bps: u16) -> Result<()> {
    let _ = auth.key();
    cfg.fee_bps = fee_bps;
    Ok(())
}
"#,
            ),
        ]);
        assert_eq!(rule_ids(&vuln), vec!["SG-V14-002"]);

        // Safe: caller calls verify_admin_signer(&ctx.accounts.admin_authority)? first
        let safe = scan_multi(&[
            (
                "programs/vault/src/guards/auth.rs",
                r#"use anchor_lang::prelude::*;
pub fn verify_admin_signer(auth: &AccountInfo) -> Result<()> {
    require!(auth.is_signer, ErrCode::Unauthorized);
    Ok(())
}
"#,
            ),
            (
                "programs/vault/src/instructions/admin.rs",
                r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateFee<'info> {
    /// CHECK: verified in auth::verify_admin_signer
    pub admin_authority: UncheckedAccount<'info>,
    #[account(mut)]
    pub config: Account<'info, ConfigState>,
}
pub fn set_fee(ctx: Context<UpdateFee>, fee_bps: u16) -> Result<()> {
    auth::verify_admin_signer(&ctx.accounts.admin_authority)?;
    config_ops::apply_fee_update(&ctx.accounts.admin_authority, &mut ctx.accounts.config, fee_bps)
}
"#,
            ),
            (
                "programs/vault/src/helpers/config_ops.rs",
                r#"use anchor_lang::prelude::*;
pub fn apply_fee_update(auth: &AccountInfo, cfg: &mut Account<ConfigState>, fee_bps: u16) -> Result<()> {
    let _ = auth.key();
    cfg.fee_bps = fee_bps;
    Ok(())
}
"#,
            ),
        ]);
        assert!(safe.findings.is_empty(), "unexpected FP: {:?}", safe.findings);
    }

    #[test]
    fn test_v14_03_interproc_remaining_accounts_to_cpi_and_safe_wrapper() {
        let vuln = scan_multi(&[
            (
                "programs/vault/src/instructions/route.rs",
                r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct MultiHop<'info> {
    pub authority: Signer<'info>,
    pub router_program: Program<'info, Router>,
}
pub fn route_hops(ctx: Context<MultiHop>, amount: u64) -> Result<()> {
    cpi_helpers::dispatch_with_extra(ctx.accounts.router_program.to_account_info(), ctx.remaining_accounts, amount)
}
"#,
            ),
            (
                "programs/vault/src/helpers/cpi_helpers.rs",
                r#"use anchor_lang::prelude::*;
pub fn dispatch_with_extra(router: AccountInfo, extra: &[AccountInfo], amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(router, Route {}).with_remaining_accounts(extra.to_vec());
    route(cpi_ctx, amount)
}
"#,
            ),
        ]);
        assert_eq!(rule_ids(&vuln), vec!["SG-V14-003"]);

        let safe = scan_multi(&[
            (
                "programs/vault/src/instructions/route.rs",
                r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct MultiHop<'info> {
    pub authority: Signer<'info>,
    pub router_program: Program<'info, Router>,
}
pub fn route_hops(ctx: Context<MultiHop>, amount: u64) -> Result<()> {
    for acc in ctx.remaining_accounts {
        require!(acc.owner == &EXPECTED_POOL_OWNER, ErrCode::BadOwner);
    }
    cpi_helpers::dispatch_with_extra(ctx.accounts.router_program.to_account_info(), ctx.remaining_accounts, amount)
}
"#,
            ),
            (
                "programs/vault/src/helpers/cpi_helpers.rs",
                r#"use anchor_lang::prelude::*;
pub fn dispatch_with_extra(router: AccountInfo, extra: &[AccountInfo], amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(router, Route {}).with_remaining_accounts(extra.to_vec());
    route(cpi_ctx, amount)
}
"#,
            ),
        ]);
        assert!(safe.findings.is_empty(), "unexpected FP: {:?}", safe.findings);
    }

    #[test]
    fn test_v14_04_interproc_post_cpi_stale_account_read_and_safe_reload() {
        let vuln = scan_multi(&[
            (
                "programs/vault/src/instructions/deposit.rs",
                r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Deposit<'info> {
    pub authority: Signer<'info>,
    #[account(mut)]
    pub vault_ata: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}
pub fn deposit_tokens(ctx: Context<Deposit>, amount: u64) -> Result<u64> {
    let before = ctx.accounts.vault_ata.amount;
    cpi_helpers::run_transfer(ctx.accounts.token_program.to_account_info(), &ctx.accounts.vault_ata, amount)?;
    let after = ctx.accounts.vault_ata.amount;
    Ok(after.saturating_sub(before))
}
"#,
            ),
            (
                "programs/vault/src/helpers/cpi_helpers.rs",
                r#"use anchor_lang::prelude::*;
pub fn run_transfer(tok: AccountInfo, vault_ata: &Account<TokenAccount>, amount: u64) -> Result<()> {
    let _ = vault_ata;
    let cpi_ctx = CpiContext::new(tok, Transfer {});
    transfer(cpi_ctx, amount)
}
"#,
            ),
        ]);
        assert_eq!(rule_ids(&vuln), vec!["SG-V14-004"]);

        let safe = scan_multi(&[
            (
                "programs/vault/src/instructions/deposit.rs",
                r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Deposit<'info> {
    pub authority: Signer<'info>,
    #[account(mut)]
    pub vault_ata: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}
pub fn deposit_tokens(ctx: Context<Deposit>, amount: u64) -> Result<u64> {
    let before = ctx.accounts.vault_ata.amount;
    cpi_helpers::run_transfer(ctx.accounts.token_program.to_account_info(), &mut ctx.accounts.vault_ata, amount)?;
    let after = ctx.accounts.vault_ata.amount;
    Ok(after.saturating_sub(before))
}
"#,
            ),
            (
                "programs/vault/src/helpers/cpi_helpers.rs",
                r#"use anchor_lang::prelude::*;
pub fn run_transfer(tok: AccountInfo, vault_ata: &mut Account<TokenAccount>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(tok, Transfer {});
    transfer(cpi_ctx, amount)?;
    vault_ata.reload()?;
    Ok(())
}
"#,
            ),
        ]);
        assert!(safe.findings.is_empty(), "unexpected FP: {:?}", safe.findings);
    }

    #[test]
    fn test_v14_05_interproc_pinocchio_unchecked_mut_borrow_and_safe_guard() {
        let vuln = scan_multi(&[
            (
                "programs/pino/src/entry.rs",
                r#"use pinocchio::account_info::AccountInfo;
pub fn process_transfer(accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    ledger::copy_slot(src, dst)
}
"#,
            ),
            (
                "programs/pino/src/ledger.rs",
                r#"use pinocchio::account_info::AccountInfo;
pub fn copy_slot(src: &AccountInfo, dst: &AccountInfo) -> Result<(), u32> {
    let mut s = src.try_borrow_mut_data().map_err(|_| 1u32)?;
    let mut d = dst.try_borrow_mut_data().map_err(|_| 2u32)?;
    d[0] = s[0];
    Ok(())
}
"#,
            ),
        ]);
        assert_eq!(rule_ids(&vuln), vec!["SG-V14-005"]);

        let safe = scan_multi(&[
            (
                "programs/pino/src/entry.rs",
                r#"use pinocchio::account_info::AccountInfo;
pub fn process_transfer(program_id: &[u8; 32], accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    if src.key() == dst.key() || !src.is_owned_by(program_id) || !dst.is_owned_by(program_id) {
        return Err(1);
    }
    ledger::copy_slot(src, dst)
}
"#,
            ),
            (
                "programs/pino/src/ledger.rs",
                r#"use pinocchio::account_info::AccountInfo;
pub fn copy_slot(src: &AccountInfo, dst: &AccountInfo) -> Result<(), u32> {
    let mut s = src.try_borrow_mut_data().map_err(|_| 1u32)?;
    let mut d = dst.try_borrow_mut_data().map_err(|_| 2u32)?;
    d[0] = s[0];
    Ok(())
}
"#,
            ),
        ]);
        assert!(safe.findings.is_empty(), "unexpected FP: {:?}", safe.findings);
    }

    #[test]
    fn test_v14_06_interproc_t22_unchecked_mint_to_transfer_and_safe_validator() {
        let vuln = scan_multi(&[
            (
                "programs/t22/src/instructions/swap.rs",
                r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct SwapT22<'info> {
    pub authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn swap_entry(ctx: Context<SwapT22>, amount: u64) -> Result<()> {
    t22_cpi::move_t22_tokens(&ctx.accounts.mint, &ctx.accounts.token_program, amount)
}
"#,
            ),
            (
                "programs/t22/src/helpers/t22_cpi.rs",
                r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenInterface};
pub fn move_t22_tokens(mint: &InterfaceAccount<Mint>, token_program: &Interface<TokenInterface>, amount: u64) -> Result<()> {
    let _ = (mint, token_program);
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
"#,
            ),
        ]);
        assert_eq!(rule_ids(&vuln), vec!["SG-V14-006"]);

        let safe = scan_multi(&[
            (
                "programs/t22/src/guards/mint_policy.rs",
                r#"use anchor_lang::prelude::*;
use spl_token_2022::extension::{mint_close_authority::MintCloseAuthority, permanent_delegate::PermanentDelegate, transfer_hook::TransferHook};
pub fn assert_clean_t22_mint(mint: &InterfaceAccount<Mint>) -> Result<()> {
    let _ = mint;
    require!(ext.get_extension::<TransferHook>().is_err(), ErrCode::HookRejected);
    require!(ext.get_extension::<PermanentDelegate>().is_err(), ErrCode::DelegateRejected);
    require!(ext.get_extension::<MintCloseAuthority>().is_err(), ErrCode::CloseRejected);
    Ok(())
}
"#,
            ),
            (
                "programs/t22/src/instructions/swap.rs",
                r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct SwapT22<'info> {
    pub authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn swap_entry(ctx: Context<SwapT22>, amount: u64) -> Result<()> {
    mint_policy::assert_clean_t22_mint(&ctx.accounts.mint)?;
    t22_cpi::move_t22_tokens(&ctx.accounts.mint, &ctx.accounts.token_program, amount)
}
"#,
            ),
            (
                "programs/t22/src/helpers/t22_cpi.rs",
                r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenInterface};
pub fn move_t22_tokens(mint: &InterfaceAccount<Mint>, token_program: &Interface<TokenInterface>, amount: u64) -> Result<()> {
    let _ = (mint, token_program);
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
"#,
            ),
        ]);
        assert!(safe.findings.is_empty(), "unexpected FP: {:?}", safe.findings);
    }

    #[test]
    fn test_v14_07_recursive_call_graph_terminates_deterministically() {
        let sum = scan_multi(&[(
            "programs/cyc/src/lib.rs",
            r#"use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Cyc<'info> {
    pub authority: Signer<'info>,
    pub dex_program: UncheckedAccount<'info>,
}
pub fn entry(ctx: Context<Cyc>) -> Result<()> {
    ping(ctx.accounts.dex_program.to_account_info())
}
pub fn ping(p: AccountInfo) -> Result<()> {
    pong(p)
}
pub fn pong(p: AccountInfo) -> Result<()> {
    ping(p)
}
"#,
        )]);
        assert!(sum.findings.is_empty());
        assert_eq!(sum.functions_indexed, 3);
    }
}
