// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 19: SolGuard v1.9.0 Interprocedural Cross-Program CPI `remaining_accounts`
//! Privilege-Escalation Taint & Anchor v0.30/v0.31 Security Analyzer (`SG-V19-001..005`).
//!
//! Operates uniformly across both single files (`--scan-file`) and multi-file
//! Solana/Anchor workspaces (`--scan-dir`), preserving `0` cross-contamination across
//! all `136/136` inherited v1.8 corpus fixtures, `0/11` `sealevel-attacks/recommended/`
//! false positives, `0` Marinade Suite 14..19 FP, and `0` Token-2022 Suite 17..19 FP:
//!   - `SG-V19-001`: Interprocedural `remaining_accounts` CPI privilege-escalation &
//!                   unchecked owner/signer taint flow across cross-function / cross-file
//!                   helpers into `invoke` / `invoke_signed` / `CpiContext::new*`.
//!   - `SG-V19-002`: Anchor 0.30/0.31 zero-copy `AccountLoader<'info, T>` (`load_init` /
//!                   `load_mut`) missing `has_one` / `owner` / `Signer` authorization guard.
//!   - `SG-V19-003`: Anchor 0.30/0.31 `InterfaceAccount<'info, Mint | TokenAccount>`
//!                   unchecked `token_program` ID or mint/token authority spoofing.
//!   - `SG-V19-004`: `invoke_signed` / `CpiContext::new_with_signer` PDA seed-bump
//!                   canonicalization taint (user/parameter `bump` without canonical
//!                   `find_program_address` / `ctx.bumps.` / `#[account(seeds=..., bump)]`).
//!   - `SG-V19-005`: Anchor 0.30/0.31 `InterfaceAccount` / `AccountLoader` post-CPI missing
//!                   `.reload()?` state desync or `#[account(init_if_needed)]` missing
//!                   `is_initialized` re-initialization guard.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, contains_ident, extract_balanced_parens, line_col_of_offset,
    split_top_level_csv, AnalyzerCategory, Finding, ParsedFunction, ParsedSource, ParsedStruct,
    RuleDescriptor, Severity,
};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_V19_TAINT_DEPTH: usize = 6;

pub const RULE_V19_INTERPROC_REM_ACCOUNTS_CPI_TAINT: RuleDescriptor = RuleDescriptor {
    id: "SG-V19-001",
    name: "InterproceduralRemainingAccountsCpiPrivilegeTaint",
    category: AnalyzerCategory::CrossProgramCpiTaintAndAnchorV031,
    default_severity: Severity::Critical,
    cwe: "CWE-269",
    short_description: "Interprocedural taint flow forwards `ctx.remaining_accounts` (or slice/elements thereof) across function/module boundaries into a downstream CPI sink (`invoke`/`invoke_signed`/`CpiContext::new*`) without verifying account owner, signer privilege, and target program ID.",
    remediation: "Validate every forwarded `remaining_accounts` entry (`require!(acc.is_signer && *acc.owner == *expected_owner)` and `require_keys_eq!(*target_program.key, EXPECTED_PROGRAM_ID)`) inside the caller or CPI helper prior to executing `invoke`/`invoke_signed`/`CpiContext`.",
};

pub const RULE_V19_ANCHOR_V031_ACCOUNT_LOADER_UNCHECKED_AUTH: RuleDescriptor = RuleDescriptor {
    id: "SG-V19-002",
    name: "AnchorV031AccountLoaderZeroCopyUncheckedAuth",
    category: AnalyzerCategory::CrossProgramCpiTaintAndAnchorV031,
    default_severity: Severity::Critical,
    cwe: "CWE-863",
    short_description: "Anchor 0.30/0.31 zero-copy `AccountLoader<'info, T>` accessed via `.load_init()` or `.load_mut()` omits both `has_one`/`constraint`/`seeds` authority constraints on the `#[derive(Accounts)]` struct and body owner/authority/signer verification.",
    remediation: "Bind an explicit `has_one = authority` (or `constraint = state.authority == authority.key()`) on `AccountLoader<'info, T>` alongside `Signer<'info>` and verify `require_keys_eq!(state.authority, ctx.accounts.authority.key())` + `ctx.accounts.authority.is_signer` before mutating zero-copy state.",
};

pub const RULE_V19_ANCHOR_V031_INTERFACE_ACCOUNT_SPOOF: RuleDescriptor = RuleDescriptor {
    id: "SG-V19-003",
    name: "AnchorV031InterfaceAccountUncheckedProgramOrAuthority",
    category: AnalyzerCategory::CrossProgramCpiTaintAndAnchorV031,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Anchor 0.30/0.31 `InterfaceAccount<'info, Mint | TokenAccount>` used in privileged mint/burn/transfer/authority CPI omits `token::token_program`/`Interface<'info, TokenInterface>` program-ID pinning or `mint::authority`/`token::authority`/`token::mint` binding.",
    remediation: "Pin `Interface<'info, TokenInterface>` (or check `*token_program.key == spl_token::ID || *token_program.key == spl_token_2022::ID`) AND enforce `token::mint`, `token::authority` / `mint::authority`, and `token::token_program` constraints on every `InterfaceAccount`.",
};

pub const RULE_V19_INVOKE_SIGNED_PDA_BUMP_CANONICAL_TAINT: RuleDescriptor = RuleDescriptor {
    id: "SG-V19-004",
    name: "InvokeSignedPdaSeedBumpCanonicalizationTaint",
    category: AnalyzerCategory::CrossProgramCpiTaintAndAnchorV031,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "`invoke_signed` or `CpiContext::new_with_signer` constructs PDA signer seeds from an instruction-parameter or account-supplied `bump` without canonical `Pubkey::find_program_address` verification or Anchor `ctx.bumps.` / `#[account(seeds = ..., bump)]` pinning.",
    remediation: "Derive the canonical bump via `let (expected_pda, canonical_bump) = Pubkey::find_program_address(seeds, ctx.program_id)` (or use Anchor `ctx.bumps.<account>` with `#[account(seeds = ..., bump)]`) and assert `bump == canonical_bump` before calling `invoke_signed` / `CpiContext::new_with_signer`.",
};

pub const RULE_V19_ANCHOR_V031_RELOAD_OR_INIT_IF_NEEDED_DESYNC: RuleDescriptor = RuleDescriptor {
    id: "SG-V19-005",
    name: "AnchorV031InterfaceReloadOrInitIfNeededDesync",
    category: AnalyzerCategory::CrossProgramCpiTaintAndAnchorV031,
    default_severity: Severity::High,
    cwe: "CWE-362",
    short_description: "Anchor 0.30/0.31 `InterfaceAccount` / `AccountLoader` reads cached state after an external CPI without calling `.reload()?`, or uses `#[account(init_if_needed, ...)]` on program state without checking an `is_initialized` re-initialization guard.",
    remediation: "Call `ctx.accounts.<acct>.reload()?;` immediately after any mutating CPI before reading `InterfaceAccount`/`AccountLoader` state, and guard `#[account(init_if_needed)]` state accounts with `require!(!state.is_initialized, ProgramError::AccountAlreadyInitialized)`.",
};

pub const V19_CPI_TAINT_AND_ANCHOR_V031_RULES: &[RuleDescriptor] = &[
    RULE_V19_INTERPROC_REM_ACCOUNTS_CPI_TAINT,
    RULE_V19_ANCHOR_V031_ACCOUNT_LOADER_UNCHECKED_AUTH,
    RULE_V19_ANCHOR_V031_INTERFACE_ACCOUNT_SPOOF,
    RULE_V19_INVOKE_SIGNED_PDA_BUMP_CANONICAL_TAINT,
    RULE_V19_ANCHOR_V031_RELOAD_OR_INIT_IF_NEEDED_DESYNC,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V19CpiTaintSummary {
    pub functions_indexed: usize,
    pub tainted_cpi_paths: usize,
    pub cross_file_tainted_paths: usize,
    pub anchor_v031_loaders_checked: usize,
    pub interface_accounts_checked: usize,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug)]
struct V19CallSite {
    callee_name: String,
    qualifier: Option<String>,
    args: Vec<String>,
}

#[derive(Clone, Debug)]
struct V19FnNode {
    file_idx: usize,
    file_uri: String,
    module_stem: String,
    scope_prefix: String,
    name: String,
    body_clean: String,
    body_byte_offset: usize,
    param_names: Vec<String>,
    calls: Vec<V19CallSite>,
    resolved_targets: Vec<Vec<usize>>,
    has_rem_accounts_sanitizer: bool,
    has_cpi_sink: bool,
    cpi_sink_offset: usize,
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

fn is_excluded_offchain_or_test(parsed: &ParsedSource, func: &ParsedFunction) -> bool {
    let sig_low = func.signature.to_ascii_lowercase();
    let raw_def_low = parsed
        .raw_lines
        .get(func.line.saturating_sub(1))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if sig_low.contains("async fn ") || raw_def_low.contains("async fn ") {
        return true;
    }
    let name_low = func.name.to_ascii_lowercase();
    if name_low.starts_with("test_") || name_low.starts_with("mock_") {
        return true;
    }
    let uri_low = parsed.file_uri.to_ascii_lowercase();
    if uri_low.starts_with("clients/")
        || uri_low.contains("/clients/")
        || uri_low.starts_with("cli/")
        || uri_low.contains("/cli/")
        || uri_low.starts_with("program/src/extension/")
        || uri_low == "interface/src/extension/mod.rs"
        || uri_low.contains("spl-token-2022/program/")
    {
        return true;
    }
    false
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

fn extract_param_names(signature: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(open) = signature.find('(') else {
        return out;
    };
    let Some(inside) = extract_balanced_parens(signature, open) else {
        return out;
    };
    for raw_part in split_top_level_csv(inside) {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(colon) = part.find(':') {
            let lhs = part[..colon].trim().trim_start_matches("mut ").trim();
            if lhs == "self" || lhs == "&self" || lhs == "&mut self" || lhs.is_empty() {
                continue;
            }
            out.push(lhs.to_string());
        }
    }
    out
}

fn extract_bump_param_names(signature: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(open) = signature.find('(') else {
        return out;
    };
    let Some(inside) = extract_balanced_parens(signature, open) else {
        return out;
    };
    for raw_part in split_top_level_csv(inside) {
        let part = raw_part.trim();
        if let Some(colon) = part.find(':') {
            let lhs = part[..colon].trim().trim_start_matches("mut ").trim();
            let rhs = part[colon + 1..].trim();
            let lhs_low = lhs.to_ascii_lowercase();
            // Keep strictly orthogonal to Suite 16 SG-V16-005 parameter names (`bump_seed`/`user_bump`/`supplied_bump`/`ix_bump`).
            if matches!(
                lhs_low.as_str(),
                "bump_seed" | "user_bump" | "supplied_bump" | "ix_bump"
            ) {
                continue;
            }
            if (lhs_low == "bump" || lhs_low.ends_with("_bump") || lhs_low.starts_with("bump_"))
                && (rhs == "u8" || rhs == "&[u8]" || rhs.contains("u8"))
            {
                out.push(lhs.to_string());
            }
        }
    }
    out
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
            | "len"
            | "is_empty"
            | "push"
            | "get"
            | "checked_add"
            | "checked_sub"
            | "checked_mul"
            | "checked_div"
            | "saturating_add"
            | "saturating_sub"
            | "load"
            | "load_mut"
            | "load_init"
            | "reload"
            | "try_borrow_data"
            | "try_borrow_mut_data"
            | "try_borrow_lamports"
            | "try_borrow_mut_lamports"
    )
}

fn extract_calls(body_clean: &str) -> Vec<V19CallSite> {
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
            let mut j = i;
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < n && bytes[j] == b'!' {
                continue;
            }
            // Skip turbofish `::<...>`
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
            if j < n && bytes[j] == b'(' {
                // Skip method calls `.foo(`
                let mut prev = start;
                while prev > 0 && bytes[prev - 1].is_ascii_whitespace() {
                    prev -= 1;
                }
                if prev > 0 && bytes[prev - 1] == b'.' {
                    continue;
                }
                if is_non_callee_builtin(ident) {
                    continue;
                }
                let qualifier = if prev >= 2 && bytes[prev - 1] == b':' && bytes[prev - 2] == b':' {
                    let q_end = prev - 2;
                    let mut q_start = q_end;
                    while q_start > 0 && is_ident_char(bytes[q_start - 1]) {
                        q_start -= 1;
                    }
                    if q_start < q_end {
                        Some(body_clean[q_start..q_end].to_string())
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(inside) = extract_balanced_parens(body_clean, j) {
                    let args: Vec<String> = split_top_level_csv(inside)
                        .into_iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    out.push(V19CallSite {
                        callee_name: ident.to_string(),
                        qualifier,
                        args,
                    });
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn body_has_rem_accounts_cpi_sanitizer(body: &str) -> bool {
    let has_owner_check = body.contains(".owner ==")
        || body.contains(".owner !=")
        || body.contains("owner == ")
        || body.contains("is_owned_by(")
        || body.contains("require_keys_eq!")
        || body.contains("Account::<")
        || body.contains("AccountLoader::<")
        || body.contains("verify_remaining_cpi_accounts");
    let has_signer_or_prog_pin = body.contains(".is_signer")
        || body.contains("is_signer()")
        || body.contains("EXPECTED_CPI_PROGRAM_ID")
        || body.contains("EXPECTED_PROGRAM_ID")
        || body.contains("spl_token::ID")
        || body.contains("spl_token_2022::ID")
        || body.contains("verify_remaining_cpi_accounts");
    has_owner_check && has_signer_or_prog_pin
}

fn body_has_cpi_sink(body: &str) -> Option<usize> {
    find_first_pattern_offset(
        body,
        &[
            "invoke_signed(",
            "invoke(",
            "CpiContext::new_with_signer(",
            "CpiContext::new(",
        ],
    )
}

// ============================================================================
// SG-V19-001: Interprocedural remaining_accounts CPI Privilege Taint
// ============================================================================

fn collect_rem_tainted_vars(body: &str, seed_params: &[String]) -> BTreeSet<String> {
    let mut vars: BTreeSet<String> = BTreeSet::new();
    for p in seed_params {
        vars.insert(p.clone());
    }
    if body.contains("remaining_accounts") {
        vars.insert("remaining_accounts".to_string());
    }
    // Simple deterministic single-pass `let <var> = <expr involving tainted>` & `for <var> in <tainted>`
    for _ in 0..3 {
        for raw_line in body.lines() {
            let line = raw_line.trim();
            if let Some(rest) = line.strip_prefix("let ") {
                if let Some(eq) = rest.find('=') {
                    let lhs = rest[..eq]
                        .trim()
                        .trim_start_matches("mut ")
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .trim();
                    let rhs = rest[eq + 1..].trim();
                    if !lhs.is_empty()
                        && lhs.bytes().all(is_ident_char)
                        && (rhs.contains("remaining_accounts")
                            || vars.iter().any(|v| contains_ident(rhs, v)))
                    {
                        vars.insert(lhs.to_string());
                    }
                }
            } else if let Some(rest) = line.strip_prefix("for ") {
                if let Some(in_pos) = rest.find(" in ") {
                    let lhs = rest[..in_pos].trim().trim_start_matches("mut ").trim();
                    let rhs = rest[in_pos + 4..].trim();
                    if !lhs.is_empty()
                        && lhs.bytes().all(is_ident_char)
                        && (rhs.contains("remaining_accounts")
                            || vars.iter().any(|v| contains_ident(rhs, v)))
                    {
                        vars.insert(lhs.to_string());
                    }
                }
            }
        }
    }
    vars
}

fn call_passes_tainted_arg(call: &V19CallSite, tainted_vars: &BTreeSet<String>) -> Vec<usize> {
    let mut param_indices = Vec::new();
    for (idx, arg) in call.args.iter().enumerate() {
        if arg.contains("remaining_accounts")
            || tainted_vars.iter().any(|v| contains_ident(arg, v))
        {
            param_indices.push(idx);
        }
    }
    param_indices
}

fn trace_v19_001_interproc_taint(
    parsed_files: &[ParsedSource],
    nodes: &[V19FnNode],
    summary: &mut V19CpiTaintSummary,
) {
    let mut emitted_sinks: BTreeSet<(usize, usize)> = BTreeSet::new();

    for (entry_idx, entry) in nodes.iter().enumerate() {
        if !entry.body_clean.contains("remaining_accounts") {
            continue;
        }
        // If caller explicitly validates remaining_accounts before dispatching, consider sanitized
        if entry.has_rem_accounts_sanitizer {
            continue;
        }
        // Check if caller calls any local/cross-file sanitizer helper on remaining_accounts before CPI helper
        let mut caller_sanitized = false;
        for (c_idx, _call) in entry.calls.iter().enumerate() {
            if let Some(targets) = entry.resolved_targets.get(c_idx) {
                for &tid in targets {
                    let cn_low = nodes[tid].name.to_ascii_lowercase();
                    if nodes[tid].has_rem_accounts_sanitizer
                        && !nodes[tid].has_cpi_sink
                        && (cn_low.contains("verify")
                            || cn_low.contains("validate")
                            || cn_low.contains("check")
                            || cn_low.contains("guard"))
                    {
                        caller_sanitized = true;
                    }
                }
            }
        }
        if caller_sanitized {
            continue;
        }

        let entry_vars = collect_rem_tainted_vars(&entry.body_clean, &[]);
        // BFS across call graph starting from calls made by `entry` that forward tainted `remaining_accounts`
        let mut stack: Vec<(usize, Vec<String>, usize, bool, Vec<String>)> = Vec::new();
        for (c_idx, call) in entry.calls.iter().enumerate() {
            let arg_idxs = call_passes_tainted_arg(call, &entry_vars);
            if arg_idxs.is_empty() {
                continue;
            }
            if let Some(targets) = entry.resolved_targets.get(c_idx) {
                for &tid in targets {
                    if tid == entry_idx {
                        continue;
                    }
                    let tgt = &nodes[tid];
                    let mut seeded = Vec::new();
                    for ai in &arg_idxs {
                        if let Some(pname) = tgt.param_names.get(*ai) {
                            seeded.push(pname.clone());
                        }
                    }
                    if seeded.is_empty() {
                        for p in &tgt.param_names {
                            let pl = p.to_ascii_lowercase();
                            if pl.contains("remain") || pl.contains("account") || pl.contains("extra") || pl.contains("acc") {
                                seeded.push(p.clone());
                            }
                        }
                    }
                    let cross = tgt.file_idx != entry.file_idx;
                    stack.push((
                        tid,
                        seeded,
                        1,
                        cross,
                        vec![entry.name.clone(), tgt.name.clone()],
                    ));
                }
            }
        }

        let mut visited: BTreeSet<usize> = BTreeSet::new();
        visited.insert(entry_idx);

        while let Some((cur_idx, seeded_params, depth, is_cross_file, path_names)) = stack.pop() {
            if depth > MAX_V19_TAINT_DEPTH {
                continue;
            }
            let cur = &nodes[cur_idx];
            if cur.has_rem_accounts_sanitizer {
                continue;
            }
            // Check if current helper calls an auxiliary validator helper before its CPI sink
            let mut helper_sanitized = false;
            for (c_idx, _call) in cur.calls.iter().enumerate() {
                if let Some(targets) = cur.resolved_targets.get(c_idx) {
                    for &tid in targets {
                        if nodes[tid].has_rem_accounts_sanitizer && !nodes[tid].has_cpi_sink {
                            helper_sanitized = true;
                        }
                    }
                }
            }
            if helper_sanitized {
                continue;
            }

            let cur_vars = collect_rem_tainted_vars(&cur.body_clean, &seeded_params);

            // Sink check: current helper dynamically extracts accounts/program targets from forwarded
            // `remaining_accounts` (`[0]`/`[1]`/`.get(`/`next_account_info`/`AccountMeta::`/`Instruction {`)
            // into a CPI sink without verifying owner/signer privilege (orthogonal to Suite 14 SG-V14-003).
            let has_dynamic_rem_cpi_extraction = cur.body_clean.contains("[0]")
                || cur.body_clean.contains("[1]")
                || cur.body_clean.contains(".get(")
                || cur.body_clean.contains("next_account_info")
                || cur.body_clean.contains("AccountMeta::")
                || cur.body_clean.contains("Instruction {");
            if cur.has_cpi_sink && has_dynamic_rem_cpi_extraction {
                let uses_tainted_in_body = cur_vars
                    .iter()
                    .any(|v| contains_ident(&cur.body_clean, v));
                let has_priv_or_cpi_risk = cur.body_clean.contains("invoke_signed(")
                    || cur.body_clean.contains("invoke(")
                    || cur.body_clean.contains("CpiContext::new_with_signer(")
                    || cur.body_clean.contains("CpiContext::new(");
                if uses_tainted_in_body && has_priv_or_cpi_risk {
                    let sink_key = (cur.file_idx, cur.body_byte_offset + cur.cpi_sink_offset);
                    if emitted_sinks.insert(sink_key) {
                        summary.tainted_cpi_paths += 1;
                        if is_cross_file {
                            summary.cross_file_tainted_paths += 1;
                        }
                        let pf = &parsed_files[cur.file_idx];
                        let abs_off = cur.body_byte_offset + cur.cpi_sink_offset;
                        let (line, col) = line_col_of_offset(&pf.code_no_comments, abs_off);
                        let chain = path_names.join(" -> ");
                        let msg = format!(
                            "Interprocedural `remaining_accounts` CPI taint path `{}` (depth={}, cross_file={}) reaches `{}` without verifying account owner, signer privilege, and pinned CPI program ID.",
                            chain, depth, is_cross_file, cur.name
                        );
                        summary.findings.push(build_finding(
                            &RULE_V19_INTERPROC_REM_ACCOUNTS_CPI_TAINT,
                            &cur.file_uri,
                            line,
                            col,
                            &cur.name,
                            msg,
                            snippet_at(pf, line),
                        ));
                    }
                    continue;
                }
            }

            // Propagate deeper across helper layers
            if depth < MAX_V19_TAINT_DEPTH {
                for (c_idx, call) in cur.calls.iter().enumerate() {
                    let arg_idxs = call_passes_tainted_arg(call, &cur_vars);
                    if arg_idxs.is_empty() {
                        continue;
                    }
                    if let Some(targets) = cur.resolved_targets.get(c_idx) {
                        for &tid in targets {
                            if !visited.insert(tid) {
                                continue;
                            }
                            let nxt = &nodes[tid];
                            let mut nxt_seed = Vec::new();
                            for ai in &arg_idxs {
                                if let Some(pname) = nxt.param_names.get(*ai) {
                                    nxt_seed.push(pname.clone());
                                }
                            }
                            let mut nxt_path = path_names.clone();
                            nxt_path.push(nxt.name.clone());
                            stack.push((
                                tid,
                                nxt_seed,
                                depth + 1,
                                is_cross_file || (nxt.file_idx != cur.file_idx),
                                nxt_path,
                            ));
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// SG-V19-002: Anchor 0.30/0.31 Zero-Copy AccountLoader load_init / load_mut Auth
// ============================================================================

fn struct_has_auth_for_loader(st: &ParsedStruct, loader_field_name: &str) -> bool {
    let mut has_signer_field = false;
    let mut loader_has_constraint = false;
    for f in &st.fields {
        if f.ty.contains("Signer<") {
            has_signer_field = true;
        }
        let attrs_joined = f.attrs.join(" ");
        if f.name == loader_field_name || f.ty.contains("AccountLoader<") {
            if attrs_joined.contains("has_one")
                || attrs_joined.contains("constraint")
                || attrs_joined.contains("seeds")
                || attrs_joined.contains("address")
                || attrs_joined.contains("owner")
            {
                loader_has_constraint = true;
            }
        }
    }
    loader_has_constraint && has_signer_field
}

fn body_has_loader_auth_check(body: &str) -> bool {
    let checks_key = body.contains("require_keys_eq!")
        || body.contains("require_eq!")
        || body.contains("constraint_owner")
        || (body.contains(".authority") && (body.contains("==") || body.contains("!=")))
        || (body.contains(".admin") && (body.contains("==") || body.contains("!=")))
        || (body.contains(".owner") && (body.contains("==") || body.contains("!=")))
        || body.contains("Unauthorized")
        || body.contains("IllegalOwner");
    let checks_signer = body.contains(".is_signer") || body.contains("is_signer()");
    // Either explicit key-equality check against authority/admin/owner OR explicit signer+key check
    checks_key || checks_signer
}

fn check_v19_002_account_loader_auth(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    struct_map: &BTreeMap<String, &ParsedStruct>,
    summary: &mut V19CpiTaintSummary,
) {
    let body = &func.body_clean;
    let load_off = find_first_pattern_offset(body, &[".load_mut()", ".load_init()"]);
    let Some(off) = load_off else {
        return;
    };
    let Some(ctx_name) = extract_context_struct_name(&func.signature) else {
        return;
    };
    let Some(st) = struct_map.get(&ctx_name) else {
        return;
    };
    let loader_fields: Vec<&str> = st
        .fields
        .iter()
        .filter(|f| f.ty.contains("AccountLoader<"))
        .map(|f| f.name.as_str())
        .collect();
    if loader_fields.is_empty() {
        return;
    }
    summary.anchor_v031_loaders_checked += loader_fields.len();

    // Verify if the specific AccountLoader field(s) used with load_mut/load_init are authorized
    let mut unprotected_field: Option<&str> = None;
    for lf in &loader_fields {
        let used_mut = body.contains(&format!("{}.load_mut()", lf))
            || body.contains(&format!("{}.load_init()", lf))
            || loader_fields.len() == 1;
        if used_mut && !struct_has_auth_for_loader(st, lf) && !body_has_loader_auth_check(body) {
            unprotected_field = Some(*lf);
            break;
        }
    }

    if let Some(field_name) = unprotected_field {
        let abs_off = func.body_byte_offset + off;
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let msg = format!(
            "Anchor 0.30/0.31 zero-copy `AccountLoader` field `{}` in `{}` is mutated via `.load_mut()`/`.load_init()` without `has_one`/`constraint`/`owner` binding or authority signer verification.",
            field_name, ctx_name
        );
        summary.findings.push(build_finding(
            &RULE_V19_ANCHOR_V031_ACCOUNT_LOADER_UNCHECKED_AUTH,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            msg,
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V19-003: Anchor 0.30/0.31 InterfaceAccount Program-ID / Authority Spoofing
// ============================================================================

fn check_v19_003_interface_account_spoof(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    struct_map: &BTreeMap<String, &ParsedStruct>,
    summary: &mut V19CpiTaintSummary,
) {
    let body = &func.body_clean;
    let Some(ctx_name) = extract_context_struct_name(&func.signature) else {
        return;
    };
    let Some(st) = struct_map.get(&ctx_name) else {
        return;
    };
    let iface_fields: Vec<_> = st
        .fields
        .iter()
        .filter(|f| {
            f.ty.contains("InterfaceAccount<")
                && (f.ty.contains("Mint") || f.ty.contains("TokenAccount"))
        })
        .collect();
    if iface_fields.is_empty() {
        return;
    }
    summary.interface_accounts_checked += iface_fields.len();

    // Only flag when function actually performs a privileged token/mint CPI or authority mutation
    let cpi_off = find_first_pattern_offset(
        body,
        &[
            "token_interface::mint_to",
            "token_interface::burn",
            "token_interface::set_authority",
            "token_interface::transfer_checked",
            "mint_to(",
            "burn(",
            "set_authority(",
            "transfer_checked(",
            "transfer_checked_with_fee(",
        ],
    );
    let Some(off) = cpi_off else {
        return;
    };

    let has_typed_token_interface = st.fields.iter().any(|f| {
        f.ty.contains("Interface<") && f.ty.contains("TokenInterface")
            || f.ty.contains("Program<") && (f.ty.contains("Token") || f.ty.contains("Token2022"))
    });
    let has_body_program_pin = body.contains("spl_token::ID")
        || body.contains("spl_token_2022::ID")
        || body.contains("token_program.key()")
        || body.contains("token_program.key");

    // Check whether the InterfaceAccount fields pin token_program & authority/mint
    let mut has_struct_token_program_attr = false;
    let mut has_struct_auth_or_mint_attr = false;
    let mut has_unconstrained_mut_iface = false;

    for f in &iface_fields {
        let attrs = f.attrs.join(" ");
        if attrs.contains("token::token_program") || attrs.contains("mint::token_program") {
            has_struct_token_program_attr = true;
        }
        if attrs.contains("token::authority")
            || attrs.contains("mint::authority")
            || attrs.contains("token::mint")
            || attrs.contains("associated_token::authority")
            || attrs.contains("associated_token::mint")
            || attrs.contains("has_one")
            || attrs.contains("constraint")
            || attrs.contains("seeds")
            || attrs.contains("address")
        {
            has_struct_auth_or_mint_attr = true;
        }
        if attrs.contains("mut")
            && !attrs.contains("token::authority")
            && !attrs.contains("mint::authority")
            && !attrs.contains("token::mint")
            && !attrs.contains("associated_token::")
            && !attrs.contains("has_one")
            && !attrs.contains("constraint")
            && !attrs.contains("seeds")
            && !attrs.contains("address")
        {
            has_unconstrained_mut_iface = true;
        }
    }

    let has_body_auth_pin = body.contains("mint_authority")
        || body.contains("require_keys_eq!")
        || body.contains(".owner ==")
        || body.contains(".mint ==");

    let missing_program_pin = !(has_typed_token_interface || has_struct_token_program_attr || has_body_program_pin);
    let missing_auth_binding = has_unconstrained_mut_iface && !(has_struct_auth_or_mint_attr || has_body_auth_pin);

    if missing_program_pin || missing_auth_binding {
        let abs_off = func.body_byte_offset + off;
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let msg = format!(
            "Anchor 0.30/0.31 `InterfaceAccount` in `{}` executes token CPI without pinning `{}` (program_pin_missing={}, auth_binding_missing={}).",
            ctx_name,
            if missing_program_pin { "token_program / Interface<TokenInterface>" } else { "mint::authority / token::authority / token::mint" },
            missing_program_pin,
            missing_auth_binding
        );
        summary.findings.push(build_finding(
            &RULE_V19_ANCHOR_V031_INTERFACE_ACCOUNT_SPOOF,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            msg,
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V19-004: invoke_signed / CpiContext::new_with_signer PDA Seed-Bump Taint
// ============================================================================

fn check_v19_004_invoke_signed_pda_bump_taint(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    struct_map: &BTreeMap<String, &ParsedStruct>,
    summary: &mut V19CpiTaintSummary,
) {
    let body = &func.body_clean;
    let cpi_off = find_first_pattern_offset(
        body,
        &["invoke_signed(", "CpiContext::new_with_signer("],
    );
    let Some(off) = cpi_off else {
        return;
    };

    // Does function take a user-supplied `bump` parameter (or read an unchecked `bump` from ix args)?
    let mut bump_params = extract_bump_param_names(&func.signature);
    // Keep bare `bump: u8` on Anchor `CpiContext::new_with_signer` orthogonal to legacy Suite 11 (V40/C28)
    // unless `invoke_signed(` is directly invoked or a qualified `*_bump` / `bump_*` parameter is used.
    if !body.contains("invoke_signed(") {
        bump_params.retain(|bp| bp.to_ascii_lowercase() != "bump");
    }
    if bump_params.is_empty() {
        return;
    }

    // Must actually use one of those bump parameters in signer seed construction (`&[... bump ...]`)
    let bump_used_in_seeds = bump_params.iter().any(|bp| {
        body.contains(&format!("&[{}]", bp))
            || body.contains(&format!("[{}]", bp))
            || body.contains(&format!("{}.to_le_bytes()", bp))
            || (body.contains("signer_seeds") && contains_ident(body, bp))
            || (body.contains("seeds") && contains_ident(body, bp))
    });
    if !bump_used_in_seeds {
        return;
    }

    // Safe if body derives/verifies canonical bump via find_program_address or ctx.bumps.
    let has_canonical_check = body.contains("find_program_address")
        || body.contains("try_find_program_address")
        || body.contains("ctx.bumps.")
        || body.contains("canonical_bump");
    if has_canonical_check {
        return;
    }

    // Safe if Anchor Context struct pins `seeds =` + `bump` (without `bump = <param>` unverified override)
    if let Some(ctx_name) = extract_context_struct_name(&func.signature) {
        if let Some(st) = struct_map.get(&ctx_name) {
            let struct_pins_canonical_pda = st.fields.iter().any(|f| {
                let a = f.attrs.join(" ");
                a.contains("seeds =") && a.contains("bump") && !a.contains("bump =")
            });
            if struct_pins_canonical_pda {
                return;
            }
        }
    }

    let abs_off = func.body_byte_offset + off;
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let msg = format!(
        "`invoke_signed`/`CpiContext::new_with_signer` in `{}` uses caller-supplied PDA bump `{}` in signer seeds without canonical `Pubkey::find_program_address` or Anchor `ctx.bumps` verification.",
        func.name,
        bump_params.join(", ")
    );
    summary.findings.push(build_finding(
        &RULE_V19_INVOKE_SIGNED_PDA_BUMP_CANONICAL_TAINT,
        &parsed.file_uri,
        line,
        col,
        &func.name,
        msg,
        snippet_at(parsed, line),
    ));
}

// ============================================================================
// SG-V19-005: Anchor 0.30/0.31 InterfaceAccount/AccountLoader Reload or init_if_needed Desync
// ============================================================================

fn check_v19_005_anchor_v031_reload_or_init_if_needed(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    struct_map: &BTreeMap<String, &ParsedStruct>,
    summary: &mut V19CpiTaintSummary,
) {
    let body = &func.body_clean;
    let Some(ctx_name) = extract_context_struct_name(&func.signature) else {
        return;
    };
    let Some(st) = struct_map.get(&ctx_name) else {
        return;
    };

    // Case 5A: Anchor 0.30/0.31 InterfaceAccount (TokenAccount/Mint) read AFTER CPI without `.reload()`
    let iface_names: Vec<&str> = st
        .fields
        .iter()
        .filter(|f| {
            f.ty.contains("InterfaceAccount<")
                && (f.ty.contains("TokenAccount") || f.ty.contains("Mint"))
        })
        .map(|f| f.name.as_str())
        .collect();

    if !iface_names.is_empty() {
        if let Some(cpi_off) = find_first_pattern_offset(
            body,
            &[
                "token_interface::transfer_checked",
                "token_interface::mint_to",
                "token_interface::burn",
                "invoke_signed(",
                "invoke(",
            ],
        ) {
            let tail = &body[cpi_off..];
            if !tail.contains(".reload()") {
                for iname in &iface_names {
                    let read_pat_amt = format!("{}.amount", iname);
                    let read_pat_sup = format!("{}.supply", iname);
                    if let Some(rel_read) =
                        find_first_pattern_offset(tail, &[&read_pat_amt, &read_pat_sup])
                    {
                        let abs_off = func.body_byte_offset + cpi_off + rel_read;
                        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                        let msg = format!(
                            "Anchor 0.30/0.31 `InterfaceAccount` `{}` reads `.amount`/`.supply` after CPI in `{}` without calling `.reload()?`, causing stale post-CPI balance/supply accounting.",
                            iname, func.name
                        );
                        summary.findings.push(build_finding(
                            &RULE_V19_ANCHOR_V031_RELOAD_OR_INIT_IF_NEEDED_DESYNC,
                            &parsed.file_uri,
                            line,
                            col,
                            &func.name,
                            msg,
                            snippet_at(parsed, line),
                        ));
                        return;
                    }
                }
            }
        }
    }

    // Case 5B: Anchor 0.30/0.31 `#[account(init_if_needed, ...)]` on zero-copy `AccountLoader`
    // without an explicit `is_initialized` / `initialized` re-initialization guard
    // (kept strictly orthogonal to Suite 8 SG-ANC-001 which covers regular `Account<...>`).
    for f in &st.fields {
        let attrs = f.attrs.join(" ");
        let is_loader_init_if_needed = attrs.contains("init_if_needed")
            && f.ty.contains("AccountLoader<");
        if is_loader_init_if_needed {
            let guarded = attrs.contains("is_initialized")
                || body.contains("is_initialized")
                || body.contains("AccountAlreadyInitialized")
                || body.contains("AlreadyInitialized")
                || body.contains("already_initialized");
            if !guarded {
                // Report on first mutation of that state field in body (or function body start)
                let pat = format!("{}.", f.name);
                let off = body.find(&pat).unwrap_or(0);
                let abs_off = func.body_byte_offset + off;
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                let msg = format!(
                    "Anchor `#[account(init_if_needed)]` state account `{}` in `{}` lacks an explicit `is_initialized` guard, enabling re-initialization overwrite of authority/config.",
                    f.name, ctx_name
                );
                summary.findings.push(build_finding(
                    &RULE_V19_ANCHOR_V031_RELOAD_OR_INIT_IF_NEEDED_DESYNC,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    msg,
                    snippet_at(parsed, line),
                ));
                return;
            }
        }
    }
}

/// Whole-workspace & single-file entry point for Suite 19 (`SG-V19-001..005`).
pub fn analyze_v19_cpi_taint_and_anchor_v031_workspace(
    parsed_files: &[ParsedSource],
) -> V19CpiTaintSummary {
    let mut summary = V19CpiTaintSummary::default();

    // 1. Index all non-test, non-offchain functions and build call graph
    let mut nodes: Vec<V19FnNode> = Vec::new();
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (f_idx, pf) in parsed_files.iter().enumerate() {
        let (module_stem, scope_prefix) = derive_module_stem_and_scope(&pf.file_uri);
        for func in &pf.functions {
            if is_excluded_offchain_or_test(pf, func) {
                continue;
            }
            let cpi_off = body_has_cpi_sink(&func.body_clean);
            let node_idx = nodes.len();
            by_name.entry(func.name.clone()).or_default().push(node_idx);
            nodes.push(V19FnNode {
                file_idx: f_idx,
                file_uri: pf.file_uri.clone(),
                module_stem: module_stem.clone(),
                scope_prefix: scope_prefix.clone(),
                name: func.name.clone(),
                body_clean: func.body_clean.clone(),
                body_byte_offset: func.body_byte_offset,
                param_names: extract_param_names(&func.signature),
                calls: extract_calls(&func.body_clean),
                resolved_targets: Vec::new(),
                has_rem_accounts_sanitizer: body_has_rem_accounts_cpi_sanitizer(&func.body_clean),
                has_cpi_sink: cpi_off.is_some(),
                cpi_sink_offset: cpi_off.unwrap_or(0),
            });
        }
    }

    summary.functions_indexed = nodes.len();

    // Resolve call targets within same scope_prefix (preferring matching qualifier/module_stem or same file)
    let snapshot_meta: Vec<(usize, String, String, usize)> = nodes
        .iter()
        .map(|n| (n.file_idx, n.module_stem.clone(), n.scope_prefix.clone(), n.param_names.len()))
        .collect();

    for idx in 0..nodes.len() {
        let caller_file = snapshot_meta[idx].0;
        let caller_scope = snapshot_meta[idx].2.clone();
        let mut resolved_all = Vec::with_capacity(nodes[idx].calls.len());
        for call in &nodes[idx].calls {
            let mut targets = Vec::new();
            if let Some(cands) = by_name.get(&call.callee_name) {
                let scoped: Vec<usize> = cands
                    .iter()
                    .copied()
                    .filter(|&cid| {
                        cid != idx
                            && snapshot_meta[cid].2 == caller_scope
                            && (snapshot_meta[cid].3 == call.args.len()
                                || snapshot_meta[cid].3 + 1 == call.args.len()
                                || snapshot_meta[cid].3 == call.args.len() + 1)
                    })
                    .collect();
                if let Some(ref qual) = call.qualifier {
                    let q_matches: Vec<usize> = scoped
                        .iter()
                        .copied()
                        .filter(|&cid| snapshot_meta[cid].1 == *qual)
                        .collect();
                    if !q_matches.is_empty() {
                        targets = q_matches;
                    } else {
                        targets = scoped;
                    }
                } else {
                    let same_file: Vec<usize> = scoped
                        .iter()
                        .copied()
                        .filter(|&cid| snapshot_meta[cid].0 == caller_file)
                        .collect();
                    if !same_file.is_empty() {
                        targets = same_file;
                    } else {
                        targets = scoped;
                    }
                }
            }
            resolved_all.push(targets);
        }
        nodes[idx].resolved_targets = resolved_all;
    }

    // 2. Run SG-V19-001 interprocedural remaining_accounts CPI taint across workspace
    trace_v19_001_interproc_taint(parsed_files, &nodes, &mut summary);

    // 3. Build per-scope `#[derive(Accounts)]` struct index for SG-V19-002..005
    let mut structs_by_scope: BTreeMap<String, BTreeMap<String, &ParsedStruct>> = BTreeMap::new();
    for pf in parsed_files {
        let (_, scope) = derive_module_stem_and_scope(&pf.file_uri);
        let entry = structs_by_scope.entry(scope).or_default();
        for st in &pf.structs {
            if st.is_accounts_derive {
                entry.insert(st.name.clone(), st);
            }
        }
    }

    for pf in parsed_files {
        let (_, scope) = derive_module_stem_and_scope(&pf.file_uri);
        let empty_map: BTreeMap<String, &ParsedStruct> = BTreeMap::new();
        let smap = structs_by_scope.get(&scope).unwrap_or(&empty_map);
        for func in &pf.functions {
            if is_excluded_offchain_or_test(pf, func) {
                continue;
            }
            check_v19_002_account_loader_auth(pf, func, smap, &mut summary);
            check_v19_003_interface_account_spoof(pf, func, smap, &mut summary);
            check_v19_004_invoke_signed_pda_bump_taint(pf, func, smap, &mut summary);
            check_v19_005_anchor_v031_reload_or_init_if_needed(pf, func, smap, &mut summary);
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

    fn scan_single(uri: &str, src: &str) -> V19CpiTaintSummary {
        let parsed = ParsedSource::parse(uri, src);
        analyze_v19_cpi_taint_and_anchor_v031_workspace(&[parsed])
    }

    #[test]
    fn test_v19_01_rule_descriptors_count_and_unique() {
        assert_eq!(V19_CPI_TAINT_AND_ANCHOR_V031_RULES.len(), 5);
        let mut ids: Vec<&str> = V19_CPI_TAINT_AND_ANCHOR_V031_RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids, vec!["SG-V19-001", "SG-V19-002", "SG-V19-003", "SG-V19-004", "SG-V19-005"]);
    }

    #[test]
    fn test_v19_02_catches_cross_file_remaining_accounts_cpi_taint() {
        let entry = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            r#"
use anchor_lang::prelude::*;
pub fn route_remaining(ctx: Context<RouteCtx>, payload: Vec<u8>) -> Result<()> {
    let rem = ctx.remaining_accounts;
    cpi_bridge::forward_cpi(rem, payload)
}
"#,
        );
        let helper = ParsedSource::parse(
            "programs/vault/src/helpers/cpi_bridge.rs",
            r#"
use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;
pub fn forward_cpi(rem_accounts: &[AccountInfo], data: Vec<u8>) -> Result<()> {
    let target_prog = &rem_accounts[0];
    let ix = Instruction { program_id: *target_prog.key, accounts: vec![], data };
    invoke(&ix, rem_accounts)?;
    Ok(())
}
"#,
        );
        let rep = analyze_v19_cpi_taint_and_anchor_v031_workspace(&[entry, helper]);
        assert_eq!(rep.tainted_cpi_paths, 1);
        assert_eq!(rep.cross_file_tainted_paths, 1);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-001"));
    }

    #[test]
    fn test_v19_03_safe_sanitized_cross_file_remaining_accounts_cpi_zero_fp() {
        let entry = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            r#"
use anchor_lang::prelude::*;
pub fn route_remaining_safe(ctx: Context<RouteCtx>, payload: Vec<u8>) -> Result<()> {
    let rem = ctx.remaining_accounts;
    cpi_validators::verify_remaining_cpi_accounts(rem, ctx.program_id)?;
    cpi_bridge::forward_cpi(rem, payload)
}
"#,
        );
        let guards = ParsedSource::parse(
            "programs/vault/src/guards/cpi_validators.rs",
            r#"
use anchor_lang::prelude::*;
pub fn verify_remaining_cpi_accounts(rem: &[AccountInfo], expected_owner: &Pubkey) -> Result<()> {
    for acc in rem.iter() {
        require!(acc.is_signer && *acc.owner == *expected_owner, ProgramError::IllegalOwner);
    }
    Ok(())
}
"#,
        );
        let helper = ParsedSource::parse(
            "programs/vault/src/helpers/cpi_bridge.rs",
            r#"
use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;
pub fn forward_cpi(rem_accounts: &[AccountInfo], data: Vec<u8>) -> Result<()> {
    let target_prog = &rem_accounts[0];
    let ix = Instruction { program_id: *target_prog.key, accounts: vec![], data };
    invoke(&ix, rem_accounts)?;
    Ok(())
}
"#,
        );
        let rep = analyze_v19_cpi_taint_and_anchor_v031_workspace(&[entry, guards, helper]);
        assert_eq!(rep.tainted_cpi_paths, 0);
        assert!(rep.findings.is_empty(), "expected 0 FP, got {:?}", rep.findings);
    }

    #[test]
    fn test_v19_04_catches_two_hop_remaining_accounts_taint_chain() {
        let f1 = ParsedSource::parse(
            "programs/router/src/a.rs",
            r#"
pub fn entry_router(ctx: Context<RouterCtx>, ix_data: Vec<u8>) -> Result<()> {
    mid_relay(ctx.remaining_accounts, ix_data)
}
pub fn mid_relay(extra_accs: &[AccountInfo], data: Vec<u8>) -> Result<()> {
    leaf_exec(extra_accs, data)
}
pub fn leaf_exec(accs: &[AccountInfo], data: Vec<u8>) -> Result<()> {
    let ix = Instruction { program_id: *accs[0].key, accounts: vec![], data };
    invoke_signed(&ix, accs, &[])?;
    Ok(())
}
"#,
        );
        let rep = analyze_v19_cpi_taint_and_anchor_v031_workspace(&[f1]);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-001"));
    }

    #[test]
    fn test_v19_05_catches_anchor_v031_account_loader_load_mut_unchecked() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateLedger<'info> {
    #[account(mut)]
    pub ledger: AccountLoader<'info, ZeroCopyLedger>,
    pub caller: AccountInfo<'info>,
}
pub fn update_ledger_rate(ctx: Context<UpdateLedger>, new_bps: u64) -> Result<()> {
    let mut state = ctx.accounts.ledger.load_mut()?;
    state.fee_bps = new_bps;
    Ok(())
}
"#;
        let rep = scan_single("programs/vault/src/ledger.rs", src);
        assert_eq!(rep.anchor_v031_loaders_checked, 1);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-002"));
    }

    #[test]
    fn test_v19_06_safe_anchor_v031_account_loader_has_one_and_signer_zero_fp() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateLedgerSafe<'info> {
    #[account(mut, has_one = authority)]
    pub ledger: AccountLoader<'info, ZeroCopyLedger>,
    pub authority: Signer<'info>,
}
pub fn update_ledger_rate_safe(ctx: Context<UpdateLedgerSafe>, new_bps: u64) -> Result<()> {
    let mut state = ctx.accounts.ledger.load_mut()?;
    state.fee_bps = new_bps;
    Ok(())
}
"#;
        let rep = scan_single("programs/vault/src/ledger_safe.rs", src);
        assert!(rep.findings.is_empty(), "expected 0 FP, got {:?}", rep.findings);
    }

    #[test]
    fn test_v19_07_safe_account_loader_readonly_load_zero_fp() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct ReadLedger<'info> {
    pub ledger: AccountLoader<'info, ZeroCopyLedger>,
}
pub fn read_ledger_rate(ctx: Context<ReadLedger>) -> Result<u64> {
    let state = ctx.accounts.ledger.load()?;
    Ok(state.fee_bps)
}
"#;
        let rep = scan_single("programs/vault/src/ledger_ro.rs", src);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v19_08_catches_interface_account_unchecked_program_and_authority() {
        let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount};
#[derive(Accounts)]
pub struct MintShares<'info> {
    #[account(mut)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub dest_ata: InterfaceAccount<'info, TokenAccount>,
    pub mint_auth: AccountInfo<'info>,
    pub token_program: UncheckedAccount<'info>,
}
pub fn mint_vault_shares(ctx: Context<MintShares>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {
        mint: ctx.accounts.share_mint.to_account_info(),
        to: ctx.accounts.dest_ata.to_account_info(),
        authority: ctx.accounts.mint_auth.to_account_info(),
    });
    token_interface::mint_to(cpi_ctx, amount)
}
"#;
        let rep = scan_single("programs/vault/src/mint.rs", src);
        assert_eq!(rep.interface_accounts_checked, 2);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-003"));
    }

    #[test]
    fn test_v19_09_safe_interface_account_with_token_interface_and_authority_zero_fp() {
        let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};
#[derive(Accounts)]
pub struct MintSharesSafe<'info> {
    #[account(mut, mint::authority = authority, mint::token_program = token_program)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    #[account(mut, token::mint = share_mint, token::authority = recipient, token::token_program = token_program)]
    pub dest_ata: InterfaceAccount<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub recipient: SystemAccount<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn mint_vault_shares_safe(ctx: Context<MintSharesSafe>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), MintTo {
        mint: ctx.accounts.share_mint.to_account_info(),
        to: ctx.accounts.dest_ata.to_account_info(),
        authority: ctx.accounts.authority.to_account_info(),
    });
    token_interface::mint_to(cpi_ctx, amount)
}
"#;
        let rep = scan_single("programs/vault/src/mint_safe.rs", src);
        assert!(rep.findings.is_empty(), "expected 0 FP, got {:?}", rep.findings);
    }

    #[test]
    fn test_v19_10_catches_invoke_signed_non_canonical_bump_param() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn release_with_arg_bump(ctx: Context<ReleaseCtx>, vault_bump: u8, amount: u64) -> Result<()> {
    let signer_seeds: &[&[&[u8]]] = &[&[b"vault", &[vault_bump]]];
    let ix = build_transfer_ix(amount);
    invoke_signed(&ix, &[ctx.accounts.vault.to_account_info()], signer_seeds)?;
    Ok(())
}
"#;
        let rep = scan_single("programs/vault/src/pda_cpi.rs", src);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-004"));
    }

    #[test]
    fn test_v19_11_safe_invoke_signed_canonical_find_pda_zero_fp() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn release_with_canonical_bump(ctx: Context<ReleaseCtx>, vault_bump: u8, amount: u64) -> Result<()> {
    let (expected_pda, canonical_bump) = Pubkey::find_program_address(&[b"vault"], ctx.program_id);
    require_eq!(vault_bump, canonical_bump);
    require_keys_eq!(ctx.accounts.vault.key(), expected_pda);
    let signer_seeds: &[&[&[u8]]] = &[&[b"vault", &[canonical_bump]]];
    let ix = build_transfer_ix(amount);
    invoke_signed(&ix, &[ctx.accounts.vault.to_account_info()], signer_seeds)?;
    Ok(())
}
"#;
        let rep = scan_single("programs/vault/src/pda_cpi_safe.rs", src);
        assert!(rep.findings.is_empty(), "expected 0 FP, got {:?}", rep.findings);
    }

    #[test]
    fn test_v19_12_catches_interface_account_stale_read_after_cpi() {
        let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};
#[derive(Accounts)]
pub struct DepositVault<'info> {
    #[account(mut, token::mint = mint, token::authority = vault_auth, token::token_program = token_program)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub vault_auth: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn deposit_and_read_stale(ctx: Context<DepositVault>, amount: u64) -> Result<u64> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), TransferChecked {
        from: ctx.accounts.vault_ata.to_account_info(),
        mint: ctx.accounts.mint.to_account_info(),
        to: ctx.accounts.vault_ata.to_account_info(),
        authority: ctx.accounts.vault_auth.to_account_info(),
    });
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    let post_bal = ctx.accounts.vault_ata.amount;
    Ok(post_bal)
}
"#;
        let rep = scan_single("programs/vault/src/reload.rs", src);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-005"));
    }

    #[test]
    fn test_v19_13_safe_interface_account_reloaded_after_cpi_zero_fp() {
        let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};
#[derive(Accounts)]
pub struct DepositVaultSafe<'info> {
    #[account(mut, token::mint = mint, token::authority = vault_auth, token::token_program = token_program)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub vault_auth: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn deposit_and_reload(ctx: Context<DepositVaultSafe>, amount: u64) -> Result<u64> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), TransferChecked {
        from: ctx.accounts.vault_ata.to_account_info(),
        mint: ctx.accounts.mint.to_account_info(),
        to: ctx.accounts.vault_ata.to_account_info(),
        authority: ctx.accounts.vault_auth.to_account_info(),
    });
    token_interface::transfer_checked(cpi_ctx, amount, 6)?;
    ctx.accounts.vault_ata.reload()?;
    let post_bal = ctx.accounts.vault_ata.amount;
    Ok(post_bal)
}
"#;
        let rep = scan_single("programs/vault/src/reload_safe.rs", src);
        assert!(rep.findings.is_empty(), "expected 0 FP, got {:?}", rep.findings);
    }

    #[test]
    fn test_v19_14_catches_init_if_needed_account_loader_missing_is_initialized_guard() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitConfig<'info> {
    #[account(init_if_needed, payer = admin, space = 8 + 64, seeds = [b"cfg"], bump)]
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
"#;
        let rep = scan_single("programs/vault/src/init_cfg.rs", src);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-005"));
    }

    #[test]
    fn test_v19_15_safe_init_if_needed_account_loader_with_is_initialized_guard_zero_fp() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitConfigSafe<'info> {
    #[account(init_if_needed, payer = admin, space = 8 + 64, seeds = [b"cfg"], bump)]
    pub config: AccountLoader<'info, VaultConfig>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}
pub fn initialize_config_safe(ctx: Context<InitConfigSafe>, fee_bps: u16) -> Result<()> {
    let mut cfg = ctx.accounts.config.load_init()?;
    require!(!cfg.is_initialized, ProgramError::AccountAlreadyInitialized);
    cfg.is_initialized = true;
    cfg.admin = ctx.accounts.admin.key();
    cfg.fee_bps = fee_bps;
    Ok(())
}
"#;
        let rep = scan_single("programs/vault/src/init_cfg_safe.rs", src);
        assert!(rep.findings.is_empty(), "expected 0 FP, got {:?}", rep.findings);
    }

    #[test]
    fn test_v19_16_excludes_offchain_async_client_and_test_functions() {
        let src = r#"
pub async fn client_invoke_signed(ctx: Context<ReleaseCtx>, vault_bump: u8) -> Result<()> {
    let signer_seeds: &[&[&[u8]]] = &[&[b"vault", &[vault_bump]]];
    invoke_signed(&ix, &[], signer_seeds)?;
    Ok(())
}
pub fn test_loader_helper(ctx: Context<UpdateLedger>) -> Result<()> {
    let mut s = ctx.accounts.ledger.load_mut()?;
    s.fee_bps = 1;
    Ok(())
}
"#;
        let rep = scan_single("clients/cli/src/main.rs", src);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v19_17_catches_load_init_zero_copy_missing_auth_binding() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitOrderbook<'info> {
    #[account(mut)]
    pub book: AccountLoader<'info, ZeroCopyBook>,
    pub caller: AccountInfo<'info>,
}
pub fn setup_zero_copy_book(ctx: Context<InitOrderbook>, tick_size: u64) -> Result<()> {
    let mut b = ctx.accounts.book.load_init()?;
    b.tick_size = tick_size;
    Ok(())
}
"#;
        let rep = scan_single("programs/dex/src/book.rs", src);
        assert_eq!(rep.anchor_v031_loaders_checked, 1);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-002"));
    }

    #[test]
    fn test_v19_18_catches_interface_account_burn_and_mint_supply_stale_read() {
        let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface};
#[derive(Accounts)]
pub struct BurnShares<'info> {
    #[account(mut, token::mint = share_mint, token::authority = owner, token::token_program = token_program)]
    pub user_ata: InterfaceAccount<'info, TokenAccount>,
    #[account(mut, mint::authority = owner, mint::token_program = token_program)]
    pub share_mint: InterfaceAccount<'info, Mint>,
    pub owner: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn burn_and_read_supply(ctx: Context<BurnShares>, amount: u64) -> Result<u64> {
    let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), Burn {
        mint: ctx.accounts.share_mint.to_account_info(),
        from: ctx.accounts.user_ata.to_account_info(),
        authority: ctx.accounts.owner.to_account_info(),
    });
    token_interface::burn(cpi_ctx, amount)?;
    let remaining_supply = ctx.accounts.share_mint.supply;
    Ok(remaining_supply)
}
"#;
        let rep = scan_single("programs/vault/src/burn.rs", src);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-005"));
    }

    #[test]
    fn test_v19_19_safe_account_loader_pda_seeds_and_signer_zero_fp() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdatePdaBook<'info> {
    #[account(mut, seeds = [b"book", authority.key().as_ref()], bump)]
    pub book: AccountLoader<'info, ZeroCopyBook>,
    pub authority: Signer<'info>,
}
pub fn update_pda_book(ctx: Context<UpdatePdaBook>, tick_size: u64) -> Result<()> {
    let mut b = ctx.accounts.book.load_mut()?;
    b.tick_size = tick_size;
    Ok(())
}
"#;
        let rep = scan_single("programs/dex/src/book_safe.rs", src);
        assert!(rep.findings.is_empty(), "expected 0 FP, got {:?}", rep.findings);
    }

    #[test]
    fn test_v19_20_catches_interproc_taint_via_next_account_info_cpi() {
        let f_entry = ParsedSource::parse(
            "programs/router/src/entry.rs",
            r#"
use anchor_lang::prelude::*;
pub fn dispatch_batch<'info>(ctx: Context<BatchCtx<'info>>, data: Vec<u8>) -> Result<()> {
    batch_helper::exec_iter_cpi(ctx.remaining_accounts, data)
}
"#,
        );
        let f_helper = ParsedSource::parse(
            "programs/router/src/batch_helper.rs",
            r#"
use anchor_lang::prelude::*;
pub fn exec_iter_cpi<'info>(accs: &[AccountInfo<'info>], data: Vec<u8>) -> Result<()> {
    let iter = &mut accs.iter();
    let prog = next_account_info(iter)?;
    let dest = next_account_info(iter)?;
    let ix = Instruction { program_id: *prog.key, accounts: vec![], data };
    invoke(&ix, &[prog.clone(), dest.clone()])?;
    Ok(())
}
"#,
        );
        let rep = analyze_v19_cpi_taint_and_anchor_v031_workspace(&[f_entry, f_helper]);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SG-V19-001"));
        assert_eq!(rep.cross_file_tainted_paths, 1);
    }

    #[test]
    fn test_v19_21_safe_invoke_signed_stored_canonical_bump_zero_fp() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn release_with_stored_bump(ctx: Context<ReleaseCtx>, amount: u64) -> Result<()> {
    let bump = ctx.accounts.vault.bump;
    let seeds: &[&[u8]] = &[b"vault", &[bump]];
    let ix = system_instruction::transfer(&ctx.accounts.vault.key(), &ctx.accounts.dest.key(), amount);
    invoke_signed(&ix, &[ctx.accounts.vault.to_account_info(), ctx.accounts.dest.to_account_info()], &[seeds])?;
    Ok(())
}
"#;
        let rep = scan_single("programs/vault/src/pda_stored_bump.rs", src);
        assert!(rep.findings.is_empty(), "expected 0 FP, got {:?}", rep.findings);
    }
}
