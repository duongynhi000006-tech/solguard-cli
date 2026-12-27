// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v5.0.0 -- Zero-Dependency Pure-Rust Interprocedural Call-Graph,
//! Fixed-Point Transitive Guard Summary Propagation & Cross-Instruction Multi-Hop
//! Taint Analysis Engine (Suites 43..47).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic
//! `BTreeMap`/`BTreeSet` traversal with strict cycle breaking (`MAX_INTERPROC_DEPTH = 8`).

use crate::solana_ir::{build_finding, Finding, ParsedFunction, ParsedSource, RuleDescriptor};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_INTERPROC_DEPTH: usize = 8;

const RUST_CALL_KEYWORDS: &[&str] = &[
    "if", "for", "while", "match", "loop", "return", "let", "mut", "fn", "pub", "struct",
    "enum", "impl", "trait", "where", "use", "mod", "const", "static", "type", "as", "in",
    "ref", "move", "unsafe", "async", "await", "Some", "None", "Ok", "Err", "Vec", "Box",
    "u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128", "usize", "isize",
    "bool", "from", "into", "unwrap", "expect", "clone", "to_string", "len", "is_empty",
    "push", "pop", "iter", "collect", "map", "filter", "ok_or", "ok_or_else", "checked_add",
    "checked_sub", "checked_mul", "checked_div", "saturating_add", "saturating_sub",
    "saturating_mul", "min", "max",
];

#[derive(Clone, Debug)]
pub struct AccountsStructSummary {
    pub name: String,
    pub file_uri: String,
    pub line: usize,
    pub has_signer_field: bool,
    pub has_unchecked_account: bool,
    pub has_program_type: bool,
    pub has_pda_seeds_bump: bool,
    pub mut_account_count: usize,
    pub raw_summary_text: String,
}

#[derive(Clone, Debug)]
pub struct CallEdge {
    pub caller_id: usize,
    pub callee_id: usize,
    pub is_cross_file: bool,
}

#[derive(Clone, Debug)]
pub struct FnNode {
    pub id: usize,
    pub file_idx: usize,
    pub fn_idx: usize,
    pub file_uri: String,
    pub module_stem: String,
    pub name: String,
    pub line: usize,
    pub signature: String,
    pub body_clean: String,
    pub raw_calls: Vec<(Option<String>, String)>,
    pub resolved_callees: Vec<usize>,
    pub incoming_callers: Vec<usize>,
    pub accounts_struct: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct InterprocGraphMetrics {
    pub functions_indexed: usize,
    pub accounts_structs_indexed: usize,
    pub call_edges_resolved: usize,
    pub cross_file_edges_resolved: usize,
    pub max_call_depth: usize,
    pub cycles_broken: usize,
}

#[derive(Clone, Debug)]
pub struct InterprocCallGraph {
    pub nodes: Vec<FnNode>,
    pub edges: Vec<CallEdge>,
    pub accounts_structs: BTreeMap<String, AccountsStructSummary>,
    pub name_to_nodes: BTreeMap<String, Vec<usize>>,
    pub metrics: InterprocGraphMetrics,
}

#[derive(Clone, Debug)]
pub struct TransitiveClosure {
    pub entry_id: usize,
    pub reachable_in_order: Vec<usize>,
    pub shortest_path: BTreeMap<usize, Vec<usize>>,
    pub max_depth: usize,
    pub cross_file_hops: usize,
    pub cycles_broken: usize,
    pub combined_text: String,
}

/// Declarative specification for a multi-hop interprocedural taint rule evaluated over `InterprocCallGraph`.
#[derive(Clone, Copy, Debug)]
pub struct InterprocRuleSpec {
    pub rule: &'static RuleDescriptor,
    /// Sink function markers (called directly or transitively across >=0..8 hops).
    pub sink_markers: &'static [&'static str],
    /// Guard group 1 (e.g. pinned program-ID / domain / authority constant).
    pub guard_group_1: &'static [&'static str],
    /// Guard group 2 (e.g. protocol invariant / freshness / schema / proof check).
    pub guard_group_2: &'static [&'static str],
    /// Guard group 3 (e.g. checked u128 arithmetic / conservation / cap).
    pub guard_group_3: &'static [&'static str],
    /// Guard group 4 (e.g. signer / pause / single-use replay lock).
    pub guard_group_4: &'static [&'static str],
    pub missing_label_1: &'static str,
    pub missing_label_2: &'static str,
    pub missing_label_3: &'static str,
    pub missing_label_4: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct InterprocSuiteEval {
    pub site_counts: [usize; 5],
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub findings: Vec<Finding>,
}

fn module_stem_from_uri(uri: &str) -> String {
    let fname = uri.rsplit('/').next().unwrap_or(uri);
    fname.strip_suffix(".rs").unwrap_or(fname).to_string()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

/// Extracts `(optional_module_qualifier, callee_name)` pairs from comment/string-stripped Rust body.
pub fn extract_call_targets(body_clean: &str) -> Vec<(Option<String>, String)> {
    let bytes = body_clean.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut seen: BTreeSet<(Option<String>, String)> = BTreeSet::new();
    let mut i = 0usize;

    while i < n {
        if bytes[i] == b'(' && i > 0 {
            // Walk back skipping ASCII whitespace
            let mut end = i;
            while end > 0 && bytes[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            // Skip macro invocation `foo!(`
            if end > 0 && bytes[end - 1] == b'!' {
                i += 1;
                continue;
            }
            let mut start = end;
            while start > 0 && is_ident_byte(bytes[start - 1]) {
                start -= 1;
            }
            if start < end && is_ident_start_byte(bytes[start]) {
                // Skip method calls `obj.foo(` (preceded by single `.`)
                let mut prev = start;
                while prev > 0 && bytes[prev - 1].is_ascii_whitespace() {
                    prev -= 1;
                }
                if prev > 0 && bytes[prev - 1] == b'.' {
                    i += 1;
                    continue;
                }
                let callee = &body_clean[start..end];
                if !RUST_CALL_KEYWORDS.contains(&callee) {
                    // Check for `qualifier::callee(`
                    let mut qualifier: Option<String> = None;
                    if prev >= 2 && bytes[prev - 1] == b':' && bytes[prev - 2] == b':' {
                        let q_end = prev - 2;
                        let mut q_start = q_end;
                        while q_start > 0 && is_ident_byte(bytes[q_start - 1]) {
                            q_start -= 1;
                        }
                        if q_start < q_end && is_ident_start_byte(bytes[q_start]) {
                            let q = &body_clean[q_start..q_end];
                            if q != "self" && q != "super" && q != "crate" {
                                qualifier = Some(q.to_string());
                            }
                        }
                    }
                    let pair = (qualifier, callee.to_string());
                    if seen.insert(pair.clone()) {
                        out.push(pair);
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn extract_context_struct_name(signature: &str) -> Option<String> {
    let idx = signature.find("Context<")?;
    let rest = &signature[idx + "Context<".len()..];
    let bytes = rest.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() && !is_ident_start_byte(bytes[start]) {
        start += 1;
    }
    let mut end = start;
    while end < bytes.len() && is_ident_byte(bytes[end]) {
        end += 1;
    }
    if end > start {
        Some(rest[start..end].to_string())
    } else {
        None
    }
}

impl InterprocCallGraph {
    /// Builds a deterministic whole-workspace interprocedural call-graph & Accounts summary index.
    pub fn build(parsed_files: &[ParsedSource]) -> Self {
        let mut nodes: Vec<FnNode> = Vec::new();
        let mut name_to_nodes: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut accounts_structs: BTreeMap<String, AccountsStructSummary> = BTreeMap::new();

        for (file_idx, parsed) in parsed_files.iter().enumerate() {
            for st in &parsed.structs {
                if st.is_accounts_derive {
                    let mut has_signer_field = false;
                    let mut has_unchecked_account = false;
                    let mut has_program_type = false;
                    let mut has_pda_seeds_bump = false;
                    let mut mut_account_count = 0usize;
                    let mut raw_summary_text = format!("struct {} ", st.name);
                    for f in &st.fields {
                        let attr_joined = f.attrs.join(" ");
                        if f.ty.contains("Signer<") || attr_joined.contains("signer") {
                            has_signer_field = true;
                        }
                        if f.ty.contains("UncheckedAccount") || f.ty.contains("AccountInfo") {
                            has_unchecked_account = true;
                        }
                        if f.ty.contains("Program<") || f.ty.contains("Interface<") {
                            has_program_type = true;
                        }
                        if attr_joined.contains("seeds") && attr_joined.contains("bump") {
                            has_pda_seeds_bump = true;
                        }
                        if attr_joined.contains("mut") {
                            mut_account_count += 1;
                        }
                        raw_summary_text.push_str(&format!("{}: {} [{}] ", f.name, f.ty, attr_joined));
                    }
                    accounts_structs.insert(
                        st.name.clone(),
                        AccountsStructSummary {
                            name: st.name.clone(),
                            file_uri: parsed.file_uri.clone(),
                            line: st.line,
                            has_signer_field,
                            has_unchecked_account,
                            has_program_type,
                            has_pda_seeds_bump,
                            mut_account_count,
                            raw_summary_text,
                        },
                    );
                }
            }

            let stem = module_stem_from_uri(&parsed.file_uri);
            for (fn_idx, func) in parsed.functions.iter().enumerate() {
                let id = nodes.len();
                let raw_calls = extract_call_targets(&func.body_clean);
                let accounts_struct = extract_context_struct_name(&func.signature);
                name_to_nodes.entry(func.name.clone()).or_default().push(id);
                nodes.push(FnNode {
                    id,
                    file_idx,
                    fn_idx,
                    file_uri: parsed.file_uri.clone(),
                    module_stem: stem.clone(),
                    name: func.name.clone(),
                    line: func.line,
                    signature: func.signature.clone(),
                    body_clean: func.body_clean.clone(),
                    raw_calls,
                    resolved_callees: Vec::new(),
                    incoming_callers: Vec::new(),
                    accounts_struct,
                });
            }
        }

        // Resolve directed call edges (preferring module-stem match, then same-file, then unambiguous unique match)
        let mut edges: Vec<CallEdge> = Vec::new();
        let mut cross_file_edges_resolved = 0usize;
        let node_count = nodes.len();
        let mut adj_callees: Vec<Vec<usize>> = vec![Vec::new(); node_count];
        let mut adj_callers: Vec<Vec<usize>> = vec![Vec::new(); node_count];

        for caller_id in 0..node_count {
            let caller_file = nodes[caller_id].file_idx;
            let raw_calls = nodes[caller_id].raw_calls.clone();
            let mut added_targets: BTreeSet<usize> = BTreeSet::new();

            for (qual, callee_name) in raw_calls {
                let Some(cands) = name_to_nodes.get(&callee_name) else {
                    continue;
                };
                let target_opt: Option<usize> = if let Some(ref q) = qual {
                    cands
                        .iter()
                        .copied()
                        .find(|&cid| nodes[cid].module_stem == *q || nodes[cid].file_uri.contains(&format!("/{}.rs", q)))
                        .or_else(|| if cands.len() == 1 { Some(cands[0]) } else { None })
                } else {
                    cands
                        .iter()
                        .copied()
                        .find(|&cid| nodes[cid].file_idx == caller_file && cid != caller_id)
                        .or_else(|| if cands.len() == 1 { Some(cands[0]) } else { None })
                };

                if let Some(callee_id) = target_opt {
                    if added_targets.insert(callee_id) {
                        let is_cross_file = nodes[callee_id].file_idx != caller_file;
                        if is_cross_file {
                            cross_file_edges_resolved += 1;
                        }
                        adj_callees[caller_id].push(callee_id);
                        adj_callers[callee_id].push(caller_id);
                        edges.push(CallEdge {
                            caller_id,
                            callee_id,
                            is_cross_file,
                        });
                    }
                }
            }
        }

        for i in 0..node_count {
            adj_callees[i].sort_unstable();
            adj_callers[i].sort_unstable();
            nodes[i].resolved_callees = std::mem::take(&mut adj_callees[i]);
            nodes[i].incoming_callers = std::mem::take(&mut adj_callers[i]);
        }

        let mut graph = Self {
            nodes,
            edges,
            accounts_structs,
            name_to_nodes,
            metrics: InterprocGraphMetrics {
                functions_indexed: node_count,
                accounts_structs_indexed: 0,
                call_edges_resolved: 0,
                cross_file_edges_resolved,
                max_call_depth: 0,
                cycles_broken: 0,
            },
        };
        graph.metrics.accounts_structs_indexed = graph.accounts_structs.len();
        graph.metrics.call_edges_resolved = graph.edges.len();

        // Compute global max call depth & cycle count via bounded DFS over entry roots
        let mut global_max_depth = 0usize;
        let mut global_cycles = 0usize;
        for nid in 0..graph.nodes.len() {
            if graph.nodes[nid].resolved_callees.is_empty() {
                continue;
            }
            if !graph.nodes[nid].incoming_callers.is_empty() {
                continue;
            }
            let (d, c) = graph.measure_depth_and_cycles(nid);
            if d > global_max_depth {
                global_max_depth = d;
            }
            global_cycles += c;
        }
        // Also catch pure-cycle components with no zero-indegree root
        if global_cycles == 0 {
            let mut visited_all = vec![false; graph.nodes.len()];
            for nid in 0..graph.nodes.len() {
                if !visited_all[nid] && !graph.nodes[nid].resolved_callees.is_empty() {
                    let (d, c) = graph.measure_depth_and_cycles_mark(nid, &mut visited_all);
                    if d > global_max_depth {
                        global_max_depth = d;
                    }
                    global_cycles += c;
                }
            }
        }
        graph.metrics.max_call_depth = global_max_depth;
        graph.metrics.cycles_broken = global_cycles;
        graph
    }

    fn measure_depth_and_cycles(&self, start: usize) -> (usize, usize) {
        let mut on_stack: BTreeSet<usize> = BTreeSet::new();
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        self.dfs_measure(start, 0, &mut on_stack, &mut visited)
    }

    fn measure_depth_and_cycles_mark(&self, start: usize, global_vis: &mut [bool]) -> (usize, usize) {
        let mut on_stack: BTreeSet<usize> = BTreeSet::new();
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        let res = self.dfs_measure(start, 0, &mut on_stack, &mut visited);
        for v in visited {
            global_vis[v] = true;
        }
        res
    }

    fn dfs_measure(
        &self,
        curr: usize,
        depth: usize,
        on_stack: &mut BTreeSet<usize>,
        visited: &mut BTreeSet<usize>,
    ) -> (usize, usize) {
        visited.insert(curr);
        if depth >= MAX_INTERPROC_DEPTH {
            return (depth, 0);
        }
        on_stack.insert(curr);
        let mut max_d = depth;
        let mut cycles = 0usize;
        for &nxt in &self.nodes[curr].resolved_callees {
            if on_stack.contains(&nxt) {
                cycles += 1;
                continue;
            }
            if !visited.contains(&nxt) {
                let (d, c) = self.dfs_measure(nxt, depth + 1, on_stack, visited);
                if d > max_d {
                    max_d = d;
                }
                cycles += c;
            }
        }
        on_stack.remove(&curr);
        (max_d, cycles)
    }

    /// Computes fixed-point bounded-depth (`<= MAX_INTERPROC_DEPTH`) transitive reachability
    /// and aggregates all transitive guard evidence across `entry_id`, its `Context<T>` struct,
    /// and every helper/guard/sink reachable from `entry_id` across all workspace files.
    pub fn transitive_closure(&self, entry_id: usize) -> TransitiveClosure {
        let mut reachable_in_order: Vec<usize> = Vec::new();
        let mut shortest_path: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let mut queue: std::collections::VecDeque<(usize, Vec<usize>)> = std::collections::VecDeque::new();
        let mut cycles_broken = 0usize;
        let mut max_depth = 0usize;
        let mut cross_file_hops = 0usize;

        shortest_path.insert(entry_id, vec![entry_id]);
        queue.push_back((entry_id, vec![entry_id]));

        while let Some((curr, path)) = queue.pop_front() {
            reachable_in_order.push(curr);
            let depth = path.len().saturating_sub(1);
            if depth > max_depth {
                max_depth = depth;
            }
            if depth >= MAX_INTERPROC_DEPTH {
                continue;
            }
            let curr_file = self.nodes[curr].file_idx;
            for &nxt in &self.nodes[curr].resolved_callees {
                if path.contains(&nxt) {
                    cycles_broken += 1;
                    continue;
                }
                if !shortest_path.contains_key(&nxt) {
                    if self.nodes[nxt].file_idx != curr_file {
                        cross_file_hops += 1;
                    }
                    let mut next_path = path.clone();
                    next_path.push(nxt);
                    shortest_path.insert(nxt, next_path.clone());
                    queue.push_back((nxt, next_path));
                }
            }
        }

        let mut combined_text = String::with_capacity(2048);
        for &nid in &reachable_in_order {
            let nd = &self.nodes[nid];
            combined_text.push_str(&nd.signature);
            combined_text.push('\n');
            combined_text.push_str(&nd.body_clean);
            combined_text.push('\n');
            if let Some(ref st_name) = nd.accounts_struct {
                if let Some(st_sum) = self.accounts_structs.get(st_name) {
                    combined_text.push_str(&st_sum.raw_summary_text);
                    combined_text.push('\n');
                }
            }
        }

        TransitiveClosure {
            entry_id,
            reachable_in_order,
            shortest_path,
            max_depth,
            cross_file_hops,
            cycles_broken,
            combined_text,
        }
    }

    pub fn format_call_chain(&self, path: &[usize]) -> String {
        let mut parts = Vec::with_capacity(path.len());
        for &nid in path {
            parts.push(self.nodes[nid].name.as_str());
        }
        parts.join(" -> ")
    }
}

fn contains_any_token(haystack: &str, tokens: &[&str]) -> bool {
    tokens.iter().any(|t| haystack.contains(t))
}

fn line_snippet_for_func(parsed: &ParsedSource, func: &ParsedFunction) -> String {
    parsed
        .raw_lines
        .get(func.line.saturating_sub(1))
        .cloned()
        .unwrap_or_else(|| func.signature.clone())
}

/// Evaluates a 5-rule interprocedural suite over a shared `InterprocCallGraph`.
///
/// For each root/entry function (indegree == 0, or standalone function calling a sink marker directly
/// or transitively through `1..=8` helper hops across files):
/// 1. Locates the shortest reachable path from `entry` to a node containing any `sink_markers`.
/// 2. Aggregates transitive guard evidence across the ENTIRE closure reachable from `entry`
///    (including sibling cross-file `guards/*.rs` helpers invoked by `entry` or intermediate relays!).
/// 3. Emits a finding on `entry` with the exact multi-hop trace iff any required guard group is absent
///    across the whole transitive closure.
pub fn evaluate_interproc_suite(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
    specs: &[InterprocRuleSpec; 5],
) -> InterprocSuiteEval {
    let mut eval = InterprocSuiteEval::default();

    // Pre-identify candidate nodes that contain a sink marker for each rule
    let mut sink_nodes_by_rule: [Vec<usize>; 5] = [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for (r_idx, spec) in specs.iter().enumerate() {
        for nd in &graph.nodes {
            if contains_any_token(&nd.body_clean, spec.sink_markers) {
                sink_nodes_by_rule[r_idx].push(nd.id);
            }
        }
    }

    // Fast path: if zero sink markers exist anywhere in workspace, skip all closures (O(N) fast on real OSS repos!)
    if sink_nodes_by_rule.iter().all(Vec::is_empty) {
        return eval;
    }

    for (r_idx, spec) in specs.iter().enumerate() {
        if sink_nodes_by_rule[r_idx].is_empty() {
            continue;
        }
        let sink_set: BTreeSet<usize> = sink_nodes_by_rule[r_idx].iter().copied().collect();

        // Find root callers (indegree == 0) that can reach any sink node; fallback to sink node itself if cyclic/root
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

            eval.site_counts[r_idx] += 1;
            let hop_depth = path.len().saturating_sub(1);
            let path_cross_file = path.windows(2).any(|w| graph.nodes[w[0]].file_idx != graph.nodes[w[1]].file_idx);
            if hop_depth >= 1 {
                eval.multi_hop_paths += 1;
            }
            if path_cross_file {
                eval.cross_file_paths += 1;
            }

            let mut missing = Vec::new();
            if !contains_any_token(&closure.combined_text, spec.guard_group_1) {
                missing.push(spec.missing_label_1);
            }
            if !contains_any_token(&closure.combined_text, spec.guard_group_2) {
                missing.push(spec.missing_label_2);
            }
            if !contains_any_token(&closure.combined_text, spec.guard_group_3) {
                missing.push(spec.missing_label_3);
            }
            if !contains_any_token(&closure.combined_text, spec.guard_group_4) {
                missing.push(spec.missing_label_4);
            }

            if !missing.is_empty() {
                let entry_node = &graph.nodes[entry_id];
                let parsed = &parsed_files[entry_node.file_idx];
                let func = &parsed.functions[entry_node.fn_idx];
                let chain = graph.format_call_chain(&path);
                let msg = format!(
                    "{} in `{}` [interproc depth={}, cross_file={}, chain: {}] -- missing transitive guards: {}.",
                    spec.rule.short_description,
                    entry_node.name,
                    hop_depth,
                    path_cross_file,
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
    }

    eval
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::solana_ir::{AnalyzerCategory, Severity};

    static TEST_RULE: RuleDescriptor = RuleDescriptor {
        id: "SG-V50-TEST",
        name: "InterprocTestTaintRule",
        category: AnalyzerCategory::InterproceduralCpiTaint,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Test interprocedural multi-hop sink without transitive guard",
        remediation: "Call guard helper before sink.",
    };

    #[test]
    fn test_v50_engine_01_three_file_multi_hop_taint_and_cross_file_guard_sanitization() {
        let entry_vuln = ParsedSource::parse(
            "programs/v/src/instructions/entry.rs",
            "pub fn entry_exec(amt: u64) -> Result<()> {\n    relay::hop_one(amt)\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v/src/helpers/relay.rs",
            "pub fn hop_one(amt: u64) -> Result<()> {\n    sinks::deep_sink_v50_test(amt)\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v/src/sinks/sinks.rs",
            "pub fn deep_sink_v50_test(amt: u64) -> Result<()> {\n    raw_ip_sink_v50(amt)\n}\n",
        );
        let vuln_files = [entry_vuln, relay.clone(), sink.clone()];
        let g_vuln = InterprocCallGraph::build(&vuln_files);
        assert_eq!(g_vuln.metrics.functions_indexed, 3);
        assert_eq!(g_vuln.metrics.call_edges_resolved, 2);
        assert_eq!(g_vuln.metrics.cross_file_edges_resolved, 2);
        assert_eq!(g_vuln.metrics.max_call_depth, 2);
        assert_eq!(g_vuln.metrics.cycles_broken, 0);

        let spec = InterprocRuleSpec {
            rule: &TEST_RULE,
            sink_markers: &["raw_ip_sink_v50"],
            guard_group_1: &["EXPECTED_TEST_PROG_ID"],
            guard_group_2: &["test_inv_ok"],
            guard_group_3: &["checked_mul"],
            guard_group_4: &["is_signer"],
            missing_label_1: "prog_pin",
            missing_label_2: "inv",
            missing_label_3: "u128_math",
            missing_label_4: "signer",
        };
        let specs = [spec, spec, spec, spec, spec];
        let ev_v = evaluate_interproc_suite(&vuln_files, &g_vuln, &specs);
        assert_eq!(ev_v.findings.len(), 5);
        assert!(ev_v.findings[0].message.contains("depth=2, cross_file=true"));
        assert!(ev_v.findings[0].message.contains("entry_exec -> hop_one -> deep_sink_v50_test"));

        // Now add a 4th cross-file guard module invoked from entry -> 0 FP!
        let entry_safe = ParsedSource::parse(
            "programs/v/src/instructions/entry.rs",
            "pub fn entry_exec(amt: u64) -> Result<()> {\n    guards::check_all_v50(amt)?;\n    relay::hop_one(amt)\n}\n",
        );
        let guard = ParsedSource::parse(
            "programs/v/src/guards/guards.rs",
            "pub fn check_all_v50(amt: u64) -> Result<()> {\n    require_keys_eq!(*p.key, EXPECTED_TEST_PROG_ID);\n    let _ = u128::from(amt).checked_mul(1);\n    require!(test_inv_ok && auth.is_signer);\n    Ok(())\n}\n",
        );
        let safe_files = [entry_safe, guard, relay, sink];
        let g_safe = InterprocCallGraph::build(&safe_files);
        assert_eq!(g_safe.metrics.cross_file_edges_resolved, 3);
        let ev_s = evaluate_interproc_suite(&safe_files, &g_safe, &specs);
        assert_eq!(ev_s.findings.len(), 0);
    }

    #[test]
    fn test_v50_engine_02_mutual_recursion_cycle_breaker_terminates_cleanly() {
        let f_a = ParsedSource::parse(
            "programs/c/src/a.rs",
            "pub fn alpha(x: u64) -> u64 { b::beta(x) }\n",
        );
        let f_b = ParsedSource::parse(
            "programs/c/src/b.rs",
            "pub fn beta(x: u64) -> u64 { a::alpha(x) }\n",
        );
        let files = [f_a, f_b];
        let g = InterprocCallGraph::build(&files);
        assert_eq!(g.metrics.functions_indexed, 2);
        assert_eq!(g.metrics.call_edges_resolved, 2);
        assert_eq!(g.metrics.cross_file_edges_resolved, 2);
        assert!(g.metrics.cycles_broken >= 1);
        let cl = g.transitive_closure(0);
        assert!(cl.cycles_broken >= 1);
        assert_eq!(cl.reachable_in_order.len(), 2);
    }

    #[test]
    fn test_v50_engine_03_comments_and_strings_never_create_phantom_edges() {
        let src = ParsedSource::parse(
            "programs/c/src/clean.rs",
            "// fake_helper(1)\n/* nested /* fake_helper(2) */ */\npub fn caller() {\n    let _s = \"fake_helper(3)\";\n}\npub fn fake_helper(_x: u64) {}\n",
        );
        let files = [src];
        let g = InterprocCallGraph::build(&files);
        assert_eq!(g.metrics.functions_indexed, 2);
        assert_eq!(g.metrics.call_edges_resolved, 0);
    }

    #[test]
    fn test_v50_engine_04_accounts_struct_context_propagates_signer_across_files() {
        let structs = ParsedSource::parse(
            "programs/c/src/state.rs",
            "#[derive(Accounts)]\npub struct VaultCtx<'info> {\n    pub admin: Signer<'info>,\n    #[account(mut, seeds = [b\"v\"], bump)]\n    pub vault: Account<'info, Vault>,\n}\n",
        );
        let entry = ParsedSource::parse(
            "programs/c/src/entry.rs",
            "pub fn run(ctx: Context<VaultCtx>) -> Result<()> { Ok(()) }\n",
        );
        let files = [structs, entry];
        let g = InterprocCallGraph::build(&files);
        assert_eq!(g.metrics.accounts_structs_indexed, 1);
        let st = g.accounts_structs.get("VaultCtx").expect("VaultCtx indexed");
        assert!(st.has_signer_field);
        assert!(st.has_pda_seeds_bump);
        let cl = g.transitive_closure(0);
        assert!(cl.combined_text.contains("Signer<"));
    }

    #[test]
    fn test_v50_engine_05_depth_bound_enforced_at_max_interproc_depth() {
        let mut src = String::new();
        for i in 0..12 {
            if i < 11 {
                src.push_str(&format!("pub fn hop_{}() {{ hop_{}(); }}\n", i, i + 1));
            } else {
                src.push_str("pub fn hop_11() {}\n");
            }
        }
        let parsed = ParsedSource::parse("programs/c/src/chain.rs", &src);
        let files = [parsed];
        let g = InterprocCallGraph::build(&files);
        assert_eq!(g.metrics.max_call_depth, MAX_INTERPROC_DEPTH);
        let cl = g.transitive_closure(0);
        assert_eq!(cl.max_depth, MAX_INTERPROC_DEPTH);
    }
}
