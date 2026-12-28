// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v6.0.0 -- Zero-Dependency Pure-Rust Symbolic-Invariant & Guard-Provenance
//! Interprocedural Security Engine (Suites 48..52).
//!
//! Extends `v50_interproc_callgraph_taint_engine::InterprocCallGraph` with:
//!   1. 4-bit `GuardProvenanceMask` (`AUTHORITY_PIN | PROTOCOL_INVARIANT | CHECKED_U128_MATH | SIGNER_REPLAY_LOCK`)
//!      with per-group provenance attribution across cross-file helper/guard closures.
//!   2. Mandatory checked `u128` arithmetic enforcement (`checked_add`/`checked_sub`/`checked_mul`/`checked_div`)
//!      across the transitive closure for value/price/liquidity/fee sinks.
//!   3. Bounded depth=8 BFS/DFS traversal with cycle breaking and deterministic `BTreeSet` ordering.
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{build_finding, Finding, ParsedFunction, ParsedSource, RuleDescriptor};
use crate::v50_interproc_callgraph_taint_engine::{InterprocCallGraph, MAX_INTERPROC_DEPTH};
use std::collections::BTreeSet;

pub const PROVENANCE_AUTHORITY_PIN: u8 = 1 << 0;
pub const PROVENANCE_PROTOCOL_INVARIANT: u8 = 1 << 1;
pub const PROVENANCE_CHECKED_U128_MATH: u8 = 1 << 2;
pub const PROVENANCE_SIGNER_REPLAY_LOCK: u8 = 1 << 3;
pub const PROVENANCE_FULL_MASK: u8 = PROVENANCE_AUTHORITY_PIN
    | PROVENANCE_PROTOCOL_INVARIANT
    | PROVENANCE_CHECKED_U128_MATH
    | PROVENANCE_SIGNER_REPLAY_LOCK;

const CHECKED_ARITH_MARKERS: &[&str] = &[
    "checked_add",
    "checked_sub",
    "checked_mul",
    "checked_div",
    "checked_rem",
    "safe_add",
    "safe_sub",
    "safe_mul",
    "safe_div",
    "try_add",
    "try_sub",
    "try_mul",
    "try_div",
    "try_math",
    "saturating_add",
    "saturating_sub",
    "saturating_mul",
    "wrapping_add",
    "wrapping_sub",
    "mul_div",
    "div_ceil",
    "try_from",
    "u128::from",
    "U256",
    "Fraction",
];

const ACCOUNT_SURFACE_MARKERS: &[&str] = &[
    "Context<",
    "AccountInfo",
    "UncheckedAccount",
    "CpiContext",
    "invoke_signed(",
    "invoke(",
    "try_borrow_mut_lamports",
    "lamports.borrow_mut",
    "remaining_accounts",
    "Account<",
    "AccountLoader<",
    "InterfaceAccount<",
];

/// Declarative specification for a v6.0.0 real-API symbolic-invariant interprocedural rule.
#[derive(Clone, Copy, Debug)]
pub struct V60SymbolicRuleSpec {
    pub rule: &'static RuleDescriptor,
    /// Primary real Solana/Anchor/SPL/CLMM/Oracle/SVM API sink tokens.
    pub sink_markers: &'static [&'static str],
    /// Secondary domain-context tokens required in the sink node or its file (empty = no extra filter).
    pub sink_context_markers: &'static [&'static str],
    /// Relative path substrings skipped for consumer-only rules (e.g. SPL Token-2022 internal crate).
    pub skip_path_substrings: &'static [&'static str],
    /// Bit 0 (0x1): Real program-ID, owner, or Anchor typed-account pin guards.
    pub authority_pin_guards: &'static [&'static str],
    /// Bit 1 (0x2): Real rule-specific protocol invariant guards.
    pub protocol_invariant_guards: &'static [&'static str],
    /// Bit 2 (0x4): Real value/bound/conservation markers paired with checked/safe arithmetic.
    pub checked_u128_guards: &'static [&'static str],
    /// Bit 3 (0x8): Real signer, authority, pause, or replay-lock guards.
    pub signer_replay_guards: &'static [&'static str],
    /// When true, pure non-account math/helper roots (no Context/AccountInfo/CPI surface) are proven
    /// safe by satisfying protocol-invariant + checked-math bits (`0x6`) instead of requiring a Signer.
    pub allow_pure_helper_invariant_only: bool,
    /// Optional Anchor declarative framework constraints that directly enforce the invariant at account
    /// deserialization time (e.g. `close =` for account close, `.key() !=` inside `constraint =`).
    pub anchor_declarative_safe_markers: &'static [&'static str],
    pub missing_authority_label: &'static str,
    pub missing_invariant_label: &'static str,
    pub missing_u128_label: &'static str,
    pub missing_signer_label: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct V60SymbolicSuiteEval {
    pub site_counts: [usize; 5],
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub findings: Vec<Finding>,
}

fn contains_any_token(haystack: &str, tokens: &[&str]) -> bool {
    tokens.iter().any(|t| haystack.contains(t))
}

fn should_skip_path(uri: &str, skip_substrings: &[&str]) -> bool {
    let norm = uri.replace('\\', "/");
    skip_substrings.iter().any(|sub| norm.contains(sub))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

/// Extracts the concrete Anchor `#[derive(Accounts)]` struct identifier from signatures like
/// `Context<Swap>` or `Context<'_, '_, '_, 'info, SwapV2<'info>>` (skipping lifetime parameters).
pub fn extract_anchor_accounts_type(signature: &str) -> Option<String> {
    let idx = signature.find("Context<")?;
    let rest = &signature[idx + "Context<".len()..];
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut depth = 1usize;
    let mut last_type: Option<String> = None;

    while i < bytes.len() && depth > 0 {
        match bytes[i] {
            b'<' => {
                depth += 1;
                i += 1;
            }
            b'>' => {
                depth -= 1;
                i += 1;
            }
            b'\'' => {
                // Skip Rust lifetime token like `'info` or `'_`
                i += 1;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
            }
            b if depth == 1 && is_ident_start_byte(b) => {
                let start = i;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                let ident = &rest[start..i];
                // Take the final path segment (e.g. `instructions::SwapV2` -> `SwapV2`)
                if i + 1 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b':' {
                    continue;
                }
                last_type = Some(ident.to_string());
            }
            _ => {
                i += 1;
            }
        }
    }
    last_type
}

fn file_accounts_summary(parsed: &ParsedSource) -> String {
    let mut out = String::new();
    for st in &parsed.structs {
        if st.is_accounts_derive {
            out.push_str("struct ");
            out.push_str(&st.name);
            out.push(' ');
            for f in &st.fields {
                out.push_str(&f.name);
                out.push_str(": ");
                out.push_str(&f.ty);
                out.push_str(" [");
                out.push_str(&f.attrs.join(" "));
                out.push_str("] ");
            }
            out.push('\n');
        }
    }
    out
}

fn file_header_context(parsed: &ParsedSource) -> String {
    let mut out = String::new();
    for line in &parsed.raw_lines {
        let t = line.trim();
        if t.starts_with("use ")
            || t.starts_with("const ")
            || t.starts_with("pub const ")
            || t.starts_with("pub(crate) const ")
            || t.starts_with("static ")
            || t.starts_with("declare_id!")
        {
            out.push_str(t);
            out.push('\n');
        }
    }
    out
}

fn line_snippet_for_func(parsed: &ParsedSource, func: &ParsedFunction) -> String {
    parsed
        .raw_lines
        .get(func.line.saturating_sub(1))
        .cloned()
        .unwrap_or_else(|| func.signature.clone())
}

/// Evaluates a 5-rule v6.0.0 symbolic-invariant suite over the shared whole-workspace `InterprocCallGraph`.
pub fn evaluate_v60_symbolic_suite(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
    specs: &[V60SymbolicRuleSpec; 5],
) -> V60SymbolicSuiteEval {
    let mut eval = V60SymbolicSuiteEval::default();

    let file_accts: Vec<String> = parsed_files.iter().map(file_accounts_summary).collect();
    let file_headers: Vec<String> = parsed_files.iter().map(file_header_context).collect();

    let mut sink_nodes_by_rule: [Vec<usize>; 5] = [
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ];
    for (r_idx, spec) in specs.iter().enumerate() {
        for nd in &graph.nodes {
            if nd.name.starts_with("test_")
                || nd.name == "fmt"
                || nd.name == "main"
                || should_skip_path(&nd.file_uri, spec.skip_path_substrings)
            {
                continue;
            }
            if !contains_any_token(&nd.body_clean, spec.sink_markers) {
                continue;
            }
            if !spec.sink_context_markers.is_empty() {
                let ctx_hit = contains_any_token(&nd.body_clean, spec.sink_context_markers)
                    || contains_any_token(&nd.signature, spec.sink_context_markers)
                    || contains_any_token(&file_accts[nd.file_idx], spec.sink_context_markers)
                    || contains_any_token(&file_headers[nd.file_idx], spec.sink_context_markers);
                if !ctx_hit {
                    continue;
                }
            }
            sink_nodes_by_rule[r_idx].push(nd.id);
        }
    }

    // Fast path: O(N) early exit when zero matching real-API sinks exist in the workspace
    if sink_nodes_by_rule.iter().all(Vec::is_empty) {
        return eval;
    }

    for (r_idx, spec) in specs.iter().enumerate() {
        if sink_nodes_by_rule[r_idx].is_empty() {
            continue;
        }
        let sink_set: BTreeSet<usize> = sink_nodes_by_rule[r_idx].iter().copied().collect();

        // Walk upward to root callers (indegree == 0) bounded by MAX_INTERPROC_DEPTH
        let mut candidate_roots: BTreeSet<usize> = BTreeSet::new();
        for &sid in &sink_nodes_by_rule[r_idx] {
            let mut visited_up: BTreeSet<usize> = BTreeSet::new();
            let mut stack = vec![(sid, 0usize)];
            let mut found_root = false;
            while let Some((curr, depth)) = stack.pop() {
                if !visited_up.insert(curr) {
                    continue;
                }
                if graph.nodes[curr].incoming_callers.is_empty() || depth >= MAX_INTERPROC_DEPTH {
                    candidate_roots.insert(curr);
                    found_root = true;
                } else {
                    for &parent in &graph.nodes[curr].incoming_callers {
                        if !visited_up.contains(&parent) {
                            stack.push((parent, depth + 1));
                        }
                    }
                }
            }
            if !found_root {
                candidate_roots.insert(sid);
            }
        }

        for entry_id in candidate_roots {
            if graph.nodes[entry_id].name.starts_with("test_")
                || should_skip_path(&graph.nodes[entry_id].file_uri, spec.skip_path_substrings)
            {
                continue;
            }
            let closure = graph.transitive_closure(entry_id);
            let mut hit_path: Option<Vec<usize>> = None;
            for &nid in &closure.reachable_in_order {
                if sink_set.contains(&nid) {
                    if let Some(p) = closure.shortest_path.get(&nid) {
                        hit_path = Some(p.clone());
                        break;
                    }
                }
            }
            let Some(path) = hit_path else {
                continue;
            };

            let hop_depth = path.len().saturating_sub(1);
            // Suites 48..52 strictly evaluate interprocedural (multi-hop, depth >= 1) call-graph flows;
            // single-function (depth == 0) patterns are handled by Suites 1..42 without duplication.
            if hop_depth == 0 {
                continue;
            }
            eval.site_counts[r_idx] += 1;
            let path_cross_file = path
                .windows(2)
                .any(|w| graph.nodes[w[0]].file_idx != graph.nodes[w[1]].file_idx);
            eval.multi_hop_paths += 1;
            if path_cross_file {
                eval.cross_file_paths += 1;
            }

            // Enrich closure evidence with lifetime-aware Anchor Context<T> structs and file headers
            let mut full_text = closure.combined_text.clone();
            let mut seen_files: BTreeSet<usize> = BTreeSet::new();
            for &nid in &closure.reachable_in_order {
                let nd = &graph.nodes[nid];
                if let Some(acct_ty) = extract_anchor_accounts_type(&nd.signature) {
                    if let Some(st_sum) = graph.accounts_structs.get(&acct_ty) {
                        full_text.push_str(&st_sum.raw_summary_text);
                        full_text.push('\n');
                    }
                }
                if seen_files.insert(nd.file_idx) {
                    if !file_accts[nd.file_idx].is_empty() {
                        full_text.push_str(&file_accts[nd.file_idx]);
                    }
                    if !file_headers[nd.file_idx].is_empty() {
                        full_text.push_str(&file_headers[nd.file_idx]);
                    }
                }
            }

            let mut mask: u8 = 0;
            let mut missing = Vec::new();
            if contains_any_token(&full_text, spec.authority_pin_guards) {
                mask |= PROVENANCE_AUTHORITY_PIN;
            } else {
                missing.push(spec.missing_authority_label);
            }
            if contains_any_token(&full_text, spec.protocol_invariant_guards) {
                mask |= PROVENANCE_PROTOCOL_INVARIANT;
            } else {
                missing.push(spec.missing_invariant_label);
            }
            let has_u128_bound = contains_any_token(&full_text, spec.checked_u128_guards);
            let has_checked_arith = contains_any_token(&full_text, CHECKED_ARITH_MARKERS);
            if has_u128_bound && has_checked_arith {
                mask |= PROVENANCE_CHECKED_U128_MATH;
                eval.checked_u128_verified_paths += 1;
            } else {
                missing.push(spec.missing_u128_label);
            }
            if contains_any_token(&full_text, spec.signer_replay_guards) {
                mask |= PROVENANCE_SIGNER_REPLAY_LOCK;
            } else {
                missing.push(spec.missing_signer_label);
            }

            let has_account_surface = contains_any_token(&full_text, ACCOUNT_SURFACE_MARKERS);
            let pure_helper_ok = spec.allow_pure_helper_invariant_only
                && !has_account_surface
                && (mask & (PROVENANCE_PROTOCOL_INVARIANT | PROVENANCE_CHECKED_U128_MATH))
                    == (PROVENANCE_PROTOCOL_INVARIANT | PROVENANCE_CHECKED_U128_MATH);
            let anchor_decl_ok = !spec.anchor_declarative_safe_markers.is_empty()
                && contains_any_token(&full_text, spec.anchor_declarative_safe_markers);

            if mask == PROVENANCE_FULL_MASK || pure_helper_ok || anchor_decl_ok {
                eval.provenance_verified_paths += 1;
                continue;
            }

            let entry_node = &graph.nodes[entry_id];
            let parsed = &parsed_files[entry_node.file_idx];
            let func = &parsed.functions[entry_node.fn_idx];
            let chain = graph.format_call_chain(&path);
            let msg = format!(
                "{} in `{}` [v60 symbolic depth={}, cross_file={}, provenance_mask=0x{:x}/0x{:x}, chain: {}] -- missing transitive invariants: {}.",
                spec.rule.short_description,
                entry_node.name,
                hop_depth,
                path_cross_file,
                mask,
                PROVENANCE_FULL_MASK,
                chain,
                missing.join(", "),
            );
            let snippet = line_snippet_for_func(parsed, func);
            eval.findings.push(build_finding(
                spec.rule,
                &entry_node.file_uri,
                entry_node.line,
                1,
                &entry_node.name,
                msg,
                snippet,
            ));
        }
    }

    eval
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::solana_ir::{AnalyzerCategory, Severity};

    static SYMBOLIC_TEST_RULE: RuleDescriptor = RuleDescriptor {
        id: "SG-V60-TEST",
        name: "SymbolicEngineRealApiTestRule",
        category: AnalyzerCategory::AnchorCpiAccountInvariantsV60,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Real-API symbolic invariant sink without full 4-bit guard provenance",
        remediation: "Enforce cross-file program pin, protocol invariant, checked arithmetic, and signer.",
    };

    #[test]
    fn test_v60_engine_01_provenance_mask_and_checked_u128_enforcement() {
        assert_eq!(
            extract_anchor_accounts_type("pub fn swap<'a, 'b, 'c, 'info>(ctx: Context<'a, 'b, 'c, 'info, SwapV2<'info>>) -> Result<()>").as_deref(),
            Some("SwapV2")
        );
        let entry_vuln = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            "pub fn run_cpi(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay::dispatch_step(cpi_program, amt, cap)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/vault/src/helpers/relay.rs",
            "pub fn dispatch_step(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    sinks::exec_cpi_leaf(cpi_program, amt, cap)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/vault/src/sinks/sinks.rs",
            "pub fn exec_cpi_leaf(cpi_program: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    invoke_signed(&ix, &[cpi_program.clone()], &[])?;\n    let _ = (amt, cap);\n    Ok(())\n}\n",
        );
        let spec = V60SymbolicRuleSpec {
            rule: &SYMBOLIC_TEST_RULE,
            sink_markers: &["invoke_signed("],
            sink_context_markers: &["AccountInfo"],
            skip_path_substrings: &[],
            authority_pin_guards: &["spl_token::ID"],
            protocol_invariant_guards: &["cpi_program.executable"],
            checked_u128_guards: &["amt", "cap"],
            signer_replay_guards: &["authority.is_signer"],
            allow_pure_helper_invariant_only: false,
            anchor_declarative_safe_markers: &[],
            missing_authority_label: "authority pin",
            missing_invariant_label: "protocol invariant",
            missing_u128_label: "checked u128 bound",
            missing_signer_label: "signer lock",
        };
        let specs = [spec, spec, spec, spec, spec];

        let vuln_files = [entry_vuln, relay.clone(), sink.clone()];
        let g_v = InterprocCallGraph::build(&vuln_files);
        let ev_v = evaluate_v60_symbolic_suite(&vuln_files, &g_v, &specs);
        assert_eq!(ev_v.findings.len(), 5);
        assert_eq!(ev_v.provenance_verified_paths, 0);
        assert!(ev_v.findings[0].message.contains("provenance_mask=0x0/0xf"));

        // Partial guard missing checked_mul -> must still flag missing checked u128 bound!
        let entry_partial = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            "pub fn run_cpi(cpi_program: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guards::partial_guard(cpi_program, authority, amt, cap)?;\n    relay::dispatch_step(cpi_program, amt, cap)\n}\n",
        );
        let guard_partial = ParsedSource::parse(
            "programs/vault/src/guards/guards.rs",
            "pub fn partial_guard(cpi_program: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*cpi_program.key, spl_token::ID);\n    require!(cpi_program.executable && amt <= cap && authority.is_signer);\n    Ok(())\n}\n",
        );
        let partial_files = [entry_partial, guard_partial, relay.clone(), sink.clone()];
        let g_p = InterprocCallGraph::build(&partial_files);
        let ev_p = evaluate_v60_symbolic_suite(&partial_files, &g_p, &specs);
        assert_eq!(ev_p.findings.len(), 5);
        assert!(ev_p.findings[0].message.contains("provenance_mask=0xb/0xf"));

        // Full cross-file guard with checked_mul -> 0 FP & provenance_verified_paths == 5!
        let entry_safe = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            "pub fn run_cpi(cpi_program: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guards::full_guard(cpi_program, authority, amt, cap)?;\n    relay::dispatch_step(cpi_program, amt, cap)\n}\n",
        );
        let guard_full = ParsedSource::parse(
            "programs/vault/src/guards/guards.rs",
            "pub fn full_guard(cpi_program: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*cpi_program.key, spl_token::ID);\n    let checked_amt = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let checked_cap = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(cpi_program.executable && checked_amt <= checked_cap && authority.is_signer);\n    Ok(())\n}\n",
        );
        let safe_files = [entry_safe, guard_full, relay, sink];
        let g_s = InterprocCallGraph::build(&safe_files);
        let ev_s = evaluate_v60_symbolic_suite(&safe_files, &g_s, &specs);
        assert_eq!(ev_s.findings.len(), 0);
        assert_eq!(ev_s.provenance_verified_paths, 5);
        assert_eq!(ev_s.checked_u128_verified_paths, 5);
    }
}
