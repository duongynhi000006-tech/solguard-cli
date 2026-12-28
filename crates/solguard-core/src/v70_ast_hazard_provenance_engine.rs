// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v7.0.0 -- Zero-Dependency Pure-Rust Structural AST-Hazard & 5-Bit Guard-Provenance
//! Interprocedural Security Engine (Suites 53..57).
//!
//! Architectural Leap atop `InterprocCallGraph` & `V60SymbolicGuardEngine`:
//!   1. **5-Bit `V70AstProvenanceMask` (`0x1f`)**:
//!        - Bit 0 (`0x01`): `V70_PROV_AUTHORITY_PIN`       (program-ID / owner / Anchor typed-account pin)
//!        - Bit 1 (`0x02`): `V70_PROV_PROTOCOL_INVARIANT`  (rule-specific Solana protocol invariant)
//!        - Bit 2 (`0x04`): `V70_PROV_CHECKED_U128_MATH`   (checked integer / fixed-point arithmetic bound)
//!        - Bit 3 (`0x08`): `V70_PROV_SIGNER_REPLAY_LOCK`  (signer / authority / replay lock)
//!        - Bit 4 (`0x10`): `V70_PROV_AST_HAZARD_FREE`     (structural Rust token-stream AST-hazard absence)
//!   2. **Non-Bypassable Structural AST-Hazard Lock**:
//!      Tokenizes comment/string-stripped Rust bodies into exact lexical tokens (`Ident`, `Number`, `Punct`)
//!      and inspects every function along the entry-to-sink path for concrete Solana AST hazards
//!      (e.g. `as f64`/`as f32` float math in financial/pricing paths, `.realloc(..., false)` skipping
//!      zero-init, deprecated unchecked `load_instruction_at(` / `load_current_index(`, silent error
//!      swallowing `.unwrap_or_default()`/`.unwrap_or(0)`, panicking `bytemuck::from_bytes(` /
//!      `borrow_mut_lamports_unchecked(`, unchecked narrowing casts `as u64`/`as i64`/`as u32`/`as u16`,
//!      `min_amount_out == 0`, `disable_cpi_guard(`, `unsafe {` / `transmute(`).
//!      Whenever ANY rule-specific AST hazard is present on the sink or path, `V70_PROV_AST_HAZARD_FREE`
//!      (`0x10`) is **unconditionally withheld** -- even if all 4 other provenance bits (`0x0f`), pure-helper
//!      markers, or Anchor declarative constraints are present (zero false-negative bypasses).
//!   3. **Wild Single-Function AST-Hazard Catching**:
//!      When `catch_single_fn_ast_hazard` is enabled and a concrete AST hazard co-occurs with a real-API
//!      sink inside a standalone function (`hop_depth == 0`), emits a finding directly without requiring
//!      a multi-hop wrapper.
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic `BTreeSet` ordering.

use crate::solana_ir::{build_finding, Finding, ParsedFunction, ParsedSource, RuleDescriptor};
use crate::v50_interproc_callgraph_taint_engine::{InterprocCallGraph, MAX_INTERPROC_DEPTH};
use crate::v60_symbolic_invariant_engine::extract_anchor_accounts_type;
use std::collections::BTreeSet;

pub const V70_PROV_AUTHORITY_PIN: u8 = 1 << 0;
pub const V70_PROV_PROTOCOL_INVARIANT: u8 = 1 << 1;
pub const V70_PROV_CHECKED_U128_MATH: u8 = 1 << 2;
pub const V70_PROV_SIGNER_REPLAY_LOCK: u8 = 1 << 3;
pub const V70_PROV_AST_HAZARD_FREE: u8 = 1 << 4;
pub const V70_PROV_FULL_MASK: u8 = V70_PROV_AUTHORITY_PIN
    | V70_PROV_PROTOCOL_INVARIANT
    | V70_PROV_CHECKED_U128_MATH
    | V70_PROV_SIGNER_REPLAY_LOCK
    | V70_PROV_AST_HAZARD_FREE;

const V70_CHECKED_ARITH_MARKERS: &[&str] = &[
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
    "floor_division",
    "try_from",
    "try_into",
    "try_borrow_data",
    "try_borrow_mut_data",
    "load_current_index_checked",
    "load_instruction_at_checked",
    "u128::from",
    "i128::from",
    "U256",
    "Fraction",
    "U68F60",
    "Decimal",
];

const V70_ACCOUNT_SURFACE_MARKERS: &[&str] = &[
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

/// Concrete structural Rust AST hazard kinds detected over exact comment/string-stripped token streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AstHazardKind {
    /// Floating-point cast or constructor (`as f64`, `as f32`, `f64::`, `f32::`) in on-chain value/pricing logic.
    FloatMathInFinancialPath,
    /// Silent error swallowing (`.unwrap_or_default()`, `.unwrap_or(0)`, `.unwrap_or(false)`, `.unwrap_or(true)`).
    SilentUnwrapOrFallback,
    /// Account `realloc(..., false)` explicitly omitting zero-initialization on grown bytes.
    UnzeroedReallocFalse,
    /// Deprecated unchecked `load_instruction_at(` or `load_current_index(` (vs `*_checked`).
    DeprecatedUncheckedSysvarLoad,
    /// Unchecked narrowing cast (`as u64`, `as i64`, `as u32`, `as i32`, `as u16`) losing high bits.
    UncheckedNarrowingCast,
    /// Panicking or unchecked raw zero-copy / Pinocchio access (`bytemuck::from_bytes(`, `from_bytes_mut(`, `borrow_mut_lamports_unchecked(`, `borrow_mut_data_unchecked(`).
    UncheckedZeroCopyRawAccess,
    /// Zero slippage floor literal (`min_amount_out == 0`, `min_amount_out: 0`, `other_amount_threshold == 0`).
    ZeroSlippageFloorLiteral,
    /// Disabling Token-2022 `CpiGuard` (`disable_cpi_guard(`) in an unguarded custody path.
    DisableCpiGuardCall,
    /// Explicit `unsafe {`, `transmute(`, `from_raw_parts`, or `set_len(` in on-chain program logic.
    UnsafeMemoryMutation,
    /// Non-canonical `create_program_address(` paired with silent fallback or raw user bump without `find_program_address`.
    NonCanonicalCreatePdaFallback,
}

impl AstHazardKind {
    pub fn label(self) -> &'static str {
        match self {
            AstHazardKind::FloatMathInFinancialPath => "ast_hazard:float_math_as_f64_f32",
            AstHazardKind::SilentUnwrapOrFallback => "ast_hazard:silent_unwrap_or_default_or_zero",
            AstHazardKind::UnzeroedReallocFalse => "ast_hazard:realloc_zero_init_false",
            AstHazardKind::DeprecatedUncheckedSysvarLoad => "ast_hazard:deprecated_unchecked_sysvar_load",
            AstHazardKind::UncheckedNarrowingCast => "ast_hazard:unchecked_narrowing_as_cast",
            AstHazardKind::UncheckedZeroCopyRawAccess => "ast_hazard:unchecked_zerocopy_raw_access",
            AstHazardKind::ZeroSlippageFloorLiteral => "ast_hazard:zero_min_amount_out_literal",
            AstHazardKind::DisableCpiGuardCall => "ast_hazard:disable_cpi_guard_call",
            AstHazardKind::UnsafeMemoryMutation => "ast_hazard:unsafe_block_or_transmute",
            AstHazardKind::NonCanonicalCreatePdaFallback => "ast_hazard:non_canonical_create_pda_fallback",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RustTok<'a> {
    Ident(&'a str),
    Number(&'a str),
    Punct(u8),
    DoubleColon,
    EqEq,
}

fn tokenize_rust_clean(src: &str) -> Vec<RustTok<'_>> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = Vec::with_capacity(n / 4);
    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(RustTok::Ident(&src[start..i]));
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(RustTok::Number(&src[start..i]));
            continue;
        }
        if b == b':' && i + 1 < n && bytes[i + 1] == b':' {
            out.push(RustTok::DoubleColon);
            i += 2;
            continue;
        }
        if b == b'=' && i + 1 < n && bytes[i + 1] == b'=' {
            out.push(RustTok::EqEq);
            i += 2;
            continue;
        }
        out.push(RustTok::Punct(b));
        i += 1;
    }
    out
}

fn has_float_math_tokens(toks: &[RustTok<'_>]) -> bool {
    for w in toks.windows(2) {
        match (&w[0], &w[1]) {
            (RustTok::Ident("as"), RustTok::Ident("f64" | "f32")) => return true,
            (RustTok::Ident("f64" | "f32"), RustTok::DoubleColon) => return true,
            _ => {}
        }
    }
    false
}

fn has_silent_unwrap_or_tokens(toks: &[RustTok<'_>]) -> bool {
    let n = toks.len();
    for i in 0..n {
        if let RustTok::Punct(b'.') = toks[i] {
            if i + 2 < n {
                if let (RustTok::Ident("unwrap_or_default"), RustTok::Punct(b'(')) =
                    (&toks[i + 1], &toks[i + 2])
                {
                    return true;
                }
                if let (RustTok::Ident("unwrap_or"), RustTok::Punct(b'(')) =
                    (&toks[i + 1], &toks[i + 2])
                {
                    if i + 4 < n {
                        match (&toks[i + 3], &toks[i + 4]) {
                            (RustTok::Number("0"), RustTok::Punct(b')'))
                            | (RustTok::Ident("false" | "true"), RustTok::Punct(b')')) => {
                                return true;
                            }
                            _ => {}
                        }
                    }
                    // Also detect `.unwrap_or(AccountState::Initialized)`
                    if i + 6 < n {
                        if let (
                            RustTok::Ident("AccountState"),
                            RustTok::DoubleColon,
                            RustTok::Ident("Initialized"),
                            RustTok::Punct(b')'),
                        ) = (&toks[i + 3], &toks[i + 4], &toks[i + 5], &toks[i + 6])
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn has_unzeroed_realloc_false_tokens(toks: &[RustTok<'_>]) -> bool {
    let n = toks.len();
    for i in 0..n {
        if let RustTok::Ident("realloc") = toks[i] {
            if i + 1 < n && toks[i + 1] == RustTok::Punct(b'(') {
                let mut depth = 1usize;
                let mut comma_count = 0usize;
                let mut j = i + 2;
                while j < n && depth > 0 {
                    match &toks[j] {
                        RustTok::Punct(b'(') => depth += 1,
                        RustTok::Punct(b')') => depth -= 1,
                        RustTok::Punct(b',') if depth == 1 => comma_count += 1,
                        RustTok::Ident("false") if depth == 1 && (comma_count == 1 || comma_count == 2) => return true,
                        _ => {}
                    }
                    j += 1;
                }
            }
        }
    }
    false
}

fn has_deprecated_sysvar_load_tokens(toks: &[RustTok<'_>]) -> bool {
    for i in 0..toks.len().saturating_sub(1) {
        if let (
            RustTok::Ident("load_instruction_at" | "load_current_index"),
            RustTok::Punct(b'('),
        ) = (&toks[i], &toks[i + 1])
        {
            // Method calls (`self.load_current_index()`, `loader.load_instruction_at(...)`)
            // wrap checked trait implementations, whereas deprecated Solana SDK functions are
            // free calls (`load_instruction_at(...)` or `instructions::load_instruction_at(...)`).
            let is_method_call = i > 0 && toks[i - 1] == RustTok::Punct(b'.');
            let is_trait_ufcs = i >= 2
                && toks[i - 1] == RustTok::DoubleColon
                && matches!(
                    toks[i - 2],
                    RustTok::Ident(s) if s.as_bytes().first().map(|b| b.is_ascii_uppercase()).unwrap_or(false)
                );
            if !is_method_call && !is_trait_ufcs {
                return true;
            }
        }
    }
    false
}

fn has_unchecked_narrowing_cast_tokens(toks: &[RustTok<'_>]) -> bool {
    for w in toks.windows(2) {
        if let (
            RustTok::Ident("as"),
            RustTok::Ident("u64" | "i64" | "u32" | "i32" | "u16"),
        ) = (&w[0], &w[1])
        {
            return true;
        }
    }
    false
}

fn has_unchecked_zerocopy_raw_tokens(toks: &[RustTok<'_>]) -> bool {
    let n = toks.len();
    let has_local_len_check = toks
        .iter()
        .any(|t| matches!(t, RustTok::Ident("size_of" | "len" | "data_len")));
    let has_local_disc_check = toks
        .iter()
        .any(|t| matches!(t, RustTok::Ident("discriminator" | "DISCRIMINATOR")));
    for i in 0..n {
        if i + 3 < n {
            if let (
                RustTok::Ident("bytemuck"),
                RustTok::DoubleColon,
                RustTok::Ident("from_bytes" | "from_bytes_mut"),
                RustTok::Punct(b'(') | RustTok::DoubleColon,
            ) = (&toks[i], &toks[i + 1], &toks[i + 2], &toks[i + 3])
            {
                // Bounded zero-copy loader helpers (e.g. Anchor/Drift `load_ref` and Orca
                // `load_tick_array_mut`) check both byte-length and 8-byte discriminator locally
                // before slicing into `bytemuck::from_bytes`. Flag only unbounded casts.
                if !(has_local_len_check && has_local_disc_check) {
                    return true;
                }
            }
        }
        if i + 1 < n {
            if let (
                RustTok::Ident("borrow_mut_lamports_unchecked" | "borrow_mut_data_unchecked"),
                RustTok::Punct(b'('),
            ) = (&toks[i], &toks[i + 1])
            {
                return true;
            }
        }
    }
    false
}

fn has_zero_slippage_literal_tokens(toks: &[RustTok<'_>]) -> bool {
    for w in toks.windows(3) {
        match (&w[0], &w[1], &w[2]) {
            (
                RustTok::Ident(
                    "min_amount_out" | "min_out" | "other_amount_threshold" | "quoted_out_amount",
                ),
                RustTok::EqEq | RustTok::Punct(b':') | RustTok::Punct(b'='),
                RustTok::Number("0"),
            ) => return true,
            _ => {}
        }
    }
    false
}

fn has_disable_cpi_guard_tokens(toks: &[RustTok<'_>]) -> bool {
    for w in toks.windows(2) {
        if let (RustTok::Ident("disable_cpi_guard"), RustTok::Punct(b'(')) = (&w[0], &w[1]) {
            return true;
        }
    }
    false
}

fn has_unsafe_mem_mutation_tokens(toks: &[RustTok<'_>]) -> bool {
    for w in toks.windows(2) {
        match (&w[0], &w[1]) {
            (RustTok::Ident("unsafe"), RustTok::Punct(b'{')) => return true,
            (
                RustTok::Ident("transmute" | "from_raw_parts" | "from_raw_parts_mut" | "set_len"),
                RustTok::Punct(b'('),
            ) => return true,
            _ => {}
        }
    }
    false
}

fn has_non_canonical_create_pda_tokens(toks: &[RustTok<'_>]) -> bool {
    let mut has_create = false;
    let mut has_find = false;
    for w in toks.windows(2) {
        if let (RustTok::Ident("create_program_address"), RustTok::Punct(b'(')) = (&w[0], &w[1]) {
            has_create = true;
        }
        if let (RustTok::Ident("find_program_address"), RustTok::Punct(b'(')) = (&w[0], &w[1]) {
            has_find = true;
        }
    }
    has_create && !has_find && has_silent_unwrap_or_tokens(toks)
}

/// Evaluates exact structural Rust token-stream AST hazards for a function body.
pub fn detect_ast_hazards_in_body(
    body_clean: &str,
    kinds: &[AstHazardKind],
) -> Vec<AstHazardKind> {
    if kinds.is_empty() {
        return Vec::new();
    }
    let toks = tokenize_rust_clean(body_clean);
    let mut hits = Vec::new();
    for &kind in kinds {
        let matched = match kind {
            AstHazardKind::FloatMathInFinancialPath => has_float_math_tokens(&toks),
            AstHazardKind::SilentUnwrapOrFallback => has_silent_unwrap_or_tokens(&toks),
            AstHazardKind::UnzeroedReallocFalse => has_unzeroed_realloc_false_tokens(&toks),
            AstHazardKind::DeprecatedUncheckedSysvarLoad => has_deprecated_sysvar_load_tokens(&toks),
            AstHazardKind::UncheckedNarrowingCast => has_unchecked_narrowing_cast_tokens(&toks),
            AstHazardKind::UncheckedZeroCopyRawAccess => has_unchecked_zerocopy_raw_tokens(&toks),
            AstHazardKind::ZeroSlippageFloorLiteral => has_zero_slippage_literal_tokens(&toks),
            AstHazardKind::DisableCpiGuardCall => has_disable_cpi_guard_tokens(&toks),
            AstHazardKind::UnsafeMemoryMutation => has_unsafe_mem_mutation_tokens(&toks),
            AstHazardKind::NonCanonicalCreatePdaFallback => {
                has_non_canonical_create_pda_tokens(&toks)
            }
        };
        if matched && !hits.contains(&kind) {
            hits.push(kind);
        }
    }
    hits
}

/// Declarative specification for a v7.0.0 real-API AST-Hazard + 5-Bit Provenance rule.
#[derive(Clone, Copy, Debug)]
pub struct V70AstRuleSpec {
    pub rule: &'static RuleDescriptor,
    /// Primary real Solana/Anchor/Pinocchio/Token-2022/DeFi/SVM API sink tokens.
    pub sink_markers: &'static [&'static str],
    /// Secondary domain-context tokens required in the sink node or its file.
    pub sink_context_markers: &'static [&'static str],
    /// Relative path substrings skipped for consumer-only rules.
    pub skip_path_substrings: &'static [&'static str],
    /// Bit 0 (0x01): Real program-ID, owner, or Anchor typed-account pin guards.
    pub authority_pin_guards: &'static [&'static str],
    /// Bit 1 (0x02): Real rule-specific protocol invariant guards.
    pub protocol_invariant_guards: &'static [&'static str],
    /// Bit 2 (0x04): Real value/bound/conservation markers paired with checked/safe arithmetic.
    pub checked_u128_guards: &'static [&'static str],
    /// Bit 3 (0x08): Real signer, authority, pause, or replay-lock guards.
    pub signer_replay_guards: &'static [&'static str],
    /// Bit 4 (0x10): Structural Rust AST hazard kinds that UNCONDITIONALLY withhold `AST_HAZARD_FREE`.
    pub forbidden_ast_hazards: &'static [AstHazardKind],
    /// When true, pure non-account math/helper roots satisfy `(0x02 | 0x04 | 0x10)` if AST-hazard-free.
    pub allow_pure_helper_invariant_only: bool,
    /// Optional Anchor declarative safe markers (STILL blocked if any AST hazard is present!).
    pub anchor_declarative_safe_markers: &'static [&'static str],
    /// When true, catches standalone single-function (`hop_depth == 0`) sinks if an explicit
    /// `forbidden_ast_hazards` pattern co-occurs inside that function body.
    pub catch_single_fn_ast_hazard: bool,
    pub missing_authority_label: &'static str,
    pub missing_invariant_label: &'static str,
    pub missing_u128_label: &'static str,
    pub missing_signer_label: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct V70AstSuiteEval {
    pub site_counts: [usize; 5],
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_5bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub findings: Vec<Finding>,
}

fn contains_any_token(haystack: &str, tokens: &[&str]) -> bool {
    tokens.iter().any(|t| haystack.contains(t))
}

/// Matches real-API sink markers with lexical identifier/method boundary discipline so bare
/// free-function calls (e.g. `load_current_index(`, `collect_reward(`) never falsely match
/// trait method calls (`self.load_current_index(`) or unrelated identifiers (`calculate_collect_reward(`).
fn contains_sink_marker(haystack: &str, markers: &[&str]) -> bool {
    let bytes = haystack.as_bytes();
    for &marker in markers {
        let mb = marker.as_bytes();
        if mb.is_empty() {
            continue;
        }
        let enforce_ident_start =
            (mb[0].is_ascii_alphabetic() || mb[0] == b'_') && !marker.contains('.');
        let is_free_fn_call = enforce_ident_start && !marker.contains("::") && marker.ends_with('(');
        let mut search_from = 0usize;
        while let Some(rel) = haystack[search_from..].find(marker) {
            let pos = search_from + rel;
            let prev = if pos > 0 { Some(bytes[pos - 1]) } else { None };
            let bad_ident_prefix = enforce_ident_start
                && matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == b'_');
            let bad_dot_prefix = is_free_fn_call && prev == Some(b'.');
            let bad_trait_ufcs = is_free_fn_call && pos >= 3 && prev == Some(b':') && bytes[pos - 2] == b':' && {
                let mut k = pos - 2;
                while k > 0 && (bytes[k - 1].is_ascii_alphanumeric() || bytes[k - 1] == b'_') {
                    k -= 1;
                }
                k < pos - 2 && bytes[k].is_ascii_uppercase()
            };
            if !bad_ident_prefix && !bad_dot_prefix && !bad_trait_ufcs {
                return true;
            }
            search_from = pos + 1;
        }
    }
    false
}

fn should_skip_path(uri: &str, skip_substrings: &[&str]) -> bool {
    let norm = uri.replace('\\', "/");
    skip_substrings.iter().any(|sub| norm.contains(sub))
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

/// Evaluates a 5-rule v7.0.0 AST-hazard & 5-bit provenance suite over `InterprocCallGraph`.
pub fn evaluate_v70_ast_suite(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
    specs: &[V70AstRuleSpec; 5],
) -> V70AstSuiteEval {
    let mut eval = V70AstSuiteEval::default();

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
            if !contains_sink_marker(&nd.body_clean, spec.sink_markers) {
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

    if sink_nodes_by_rule.iter().all(Vec::is_empty) {
        return eval;
    }

    for (r_idx, spec) in specs.iter().enumerate() {
        if sink_nodes_by_rule[r_idx].is_empty() {
            continue;
        }
        let sink_set: BTreeSet<usize> = sink_nodes_by_rule[r_idx].iter().copied().collect();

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
                || matches!(
                    graph.nodes[entry_id].name.as_str(),
                    "fmt" | "main" | "write_str" | "default"
                )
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

            // Detect structural AST hazards across the entry-to-sink path (including sink node)
            let mut ast_hazards: BTreeSet<AstHazardKind> = BTreeSet::new();
            for &pid in &path {
                for hz in detect_ast_hazards_in_body(
                    &graph.nodes[pid].body_clean,
                    spec.forbidden_ast_hazards,
                ) {
                    ast_hazards.insert(hz);
                }
            }
            // Also scan direct guard callees of entry_id for forbidden AST hazards so a fake guard
            // using float math or silent unwrap_or_default cannot pass 5-bit provenance.
            for &cid in &graph.nodes[entry_id].resolved_callees {
                for hz in detect_ast_hazards_in_body(
                    &graph.nodes[cid].body_clean,
                    spec.forbidden_ast_hazards,
                ) {
                    ast_hazards.insert(hz);
                }
            }

            let hop_depth = path.len().saturating_sub(1);
            if hop_depth == 0 {
                // Single-function sinks are only escalated by V7.0 when an explicit structural
                // AST hazard co-occurs with the real-API sink (zero duplication with Suites 1..42).
                if !(spec.catch_single_fn_ast_hazard && !ast_hazards.is_empty()) {
                    continue;
                }
            }

            eval.site_counts[r_idx] += 1;
            let path_cross_file = path
                .windows(2)
                .any(|w| graph.nodes[w[0]].file_idx != graph.nodes[w[1]].file_idx);
            if hop_depth >= 1 {
                eval.multi_hop_paths += 1;
                if path_cross_file {
                    eval.cross_file_paths += 1;
                }
            }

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
            let mut missing: Vec<String> = Vec::new();
            if contains_any_token(&full_text, spec.authority_pin_guards) {
                mask |= V70_PROV_AUTHORITY_PIN;
            } else {
                missing.push(spec.missing_authority_label.to_string());
            }
            if contains_any_token(&full_text, spec.protocol_invariant_guards) {
                mask |= V70_PROV_PROTOCOL_INVARIANT;
            } else {
                missing.push(spec.missing_invariant_label.to_string());
            }
            let has_u128_bound = contains_any_token(&full_text, spec.checked_u128_guards);
            let has_checked_arith = contains_any_token(&full_text, V70_CHECKED_ARITH_MARKERS);
            if has_u128_bound && has_checked_arith {
                mask |= V70_PROV_CHECKED_U128_MATH;
                eval.checked_u128_verified_paths += 1;
            } else {
                missing.push(spec.missing_u128_label.to_string());
            }
            if contains_any_token(&full_text, spec.signer_replay_guards) {
                mask |= V70_PROV_SIGNER_REPLAY_LOCK;
            } else {
                missing.push(spec.missing_signer_label.to_string());
            }

            // Bit 4 (0x10): NON-BYPASSABLE structural AST-hazard-free invariant!
            let ast_hazard_free = ast_hazards.is_empty();
            if ast_hazard_free {
                mask |= V70_PROV_AST_HAZARD_FREE;
            } else {
                eval.ast_hazard_blocked_paths += 1;
                for hz in &ast_hazards {
                    missing.push(hz.label().to_string());
                }
            }

            let has_account_surface = contains_any_token(&full_text, V70_ACCOUNT_SURFACE_MARKERS);
            let pure_helper_ok = ast_hazard_free
                && spec.allow_pure_helper_invariant_only
                && !has_account_surface
                && (mask & (V70_PROV_PROTOCOL_INVARIANT | V70_PROV_CHECKED_U128_MATH))
                    == (V70_PROV_PROTOCOL_INVARIANT | V70_PROV_CHECKED_U128_MATH);
            let anchor_decl_ok = ast_hazard_free
                && !spec.anchor_declarative_safe_markers.is_empty()
                && contains_any_token(&full_text, spec.anchor_declarative_safe_markers);

            if mask == V70_PROV_FULL_MASK || pure_helper_ok || anchor_decl_ok {
                eval.provenance_5bit_verified_paths += 1;
                continue;
            }

            let entry_node = &graph.nodes[entry_id];
            let parsed = &parsed_files[entry_node.file_idx];
            let func = &parsed.functions[entry_node.fn_idx];
            let chain = graph.format_call_chain(&path);
            let msg = format!(
                "{} in `{}` [v70 ast-provenance depth={}, cross_file={}, provenance_mask=0x{:02x}/0x{:02x}, ast_hazard_free={}, chain: {}] -- missing/blocked invariants: {}.",
                spec.rule.short_description,
                entry_node.name,
                hop_depth,
                path_cross_file,
                mask,
                V70_PROV_FULL_MASK,
                ast_hazard_free,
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

    static V70_ENGINE_TEST_RULE: RuleDescriptor = RuleDescriptor {
        id: "SG-V70-ENG-TEST",
        name: "V70AstHazardNonBypassableTestRule",
        category: AnalyzerCategory::PinocchioZeroCopyLayoutV70,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Real-API sink missing 5-bit provenance or containing structural AST hazard",
        remediation: "Eliminate AST hazard and enforce cross-file program pin, invariant, checked math, and signer.",
    };

    #[test]
    fn test_v70_engine_01_ast_hazard_withholds_provenance_even_with_all_4_bits_present() {
        let entry_bypass = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            "pub fn run_price(pool: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guards::all_four_guards(pool, authority, amt, cap)?;\n    relay::hop_price(pool, amt)\n}\n",
        );
        let guard_full = ParsedSource::parse(
            "programs/vault/src/guards/guards.rs",
            "pub fn all_four_guards(pool: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*pool.key, crate::ID);\n    let checked_amt = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let checked_cap = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(pool_epoch_fresh && checked_amt <= checked_cap && authority.is_signer);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/vault/src/helpers/relay.rs",
            "pub fn hop_price(pool: &AccountInfo, amt: u64) -> Result<()> {\n    sinks::sink_price(pool, amt)\n}\n",
        );
        // Sink has ALL 4 safe guards upstream, YET uses `as f64` float math!
        let sink_with_float = ParsedSource::parse(
            "programs/vault/src/sinks/sinks.rs",
            "pub fn sink_price(pool: &AccountInfo, amt: u64) -> Result<()> {\n    let approx = (amt as f64) * 1.01;\n    calc_msol_from_lamports(pool, approx as u64)?;\n    Ok(())\n}\n",
        );
        let sink_clean = ParsedSource::parse(
            "programs/vault/src/sinks/sinks.rs",
            "pub fn sink_price(pool: &AccountInfo, amt: u64) -> Result<()> {\n    // comment mentioning as f64 must NOT trigger token AST hazard!\n    calc_msol_from_lamports(pool, amt)?;\n    Ok(())\n}\n",
        );

        let spec = V70AstRuleSpec {
            rule: &V70_ENGINE_TEST_RULE,
            sink_markers: &["calc_msol_from_lamports("],
            sink_context_markers: &["AccountInfo"],
            skip_path_substrings: &[],
            authority_pin_guards: &["crate::ID"],
            protocol_invariant_guards: &["pool_epoch_fresh"],
            checked_u128_guards: &["amt", "cap"],
            signer_replay_guards: &["authority.is_signer"],
            forbidden_ast_hazards: &[AstHazardKind::FloatMathInFinancialPath],
            allow_pure_helper_invariant_only: false,
            anchor_declarative_safe_markers: &["pool_epoch_fresh"],
            catch_single_fn_ast_hazard: true,
            missing_authority_label: "authority pin",
            missing_invariant_label: "protocol invariant",
            missing_u128_label: "checked u128 bound",
            missing_signer_label: "signer lock",
        };
        let specs = [spec, spec, spec, spec, spec];

        // Bypass attempt: all 4 bits + declarative marker present, but `as f64` AST hazard MUST block!
        let bypass_files = [entry_bypass.clone(), guard_full.clone(), relay.clone(), sink_with_float];
        let g_b = InterprocCallGraph::build(&bypass_files);
        let ev_b = evaluate_v70_ast_suite(&bypass_files, &g_b, &specs);
        assert_eq!(ev_b.findings.len(), 5);
        assert_eq!(ev_b.provenance_5bit_verified_paths, 0);
        assert_eq!(ev_b.ast_hazard_blocked_paths, 5);
        assert!(ev_b.findings[0].message.contains("provenance_mask=0x0f/0x1f"));
        assert!(ev_b.findings[0].message.contains("ast_hazard_free=false"));
        assert!(ev_b.findings[0].message.contains("ast_hazard:float_math_as_f64_f32"));

        // Clean sink with comment mentioning `as f64` -> comment stripped -> 0 findings & 5-bit 0x1f verified!
        let clean_files = [entry_bypass, guard_full, relay, sink_clean];
        let g_c = InterprocCallGraph::build(&clean_files);
        let ev_c = evaluate_v70_ast_suite(&clean_files, &g_c, &specs);
        assert_eq!(ev_c.findings.len(), 0);
        assert_eq!(ev_c.provenance_5bit_verified_paths, 5);
        assert_eq!(ev_c.ast_hazard_blocked_paths, 0);
    }

    #[test]
    fn test_v70_engine_02_exact_token_ast_detectors_no_false_substring_triggers() {
        // Identifier `my_f64_buf` and `load_instruction_at_checked` and `realloc(n, true)` must NOT trigger
        let safe_body = "let my_f64_buf = load_instruction_at_checked(0, ix)?; acct.realloc(new_len, true)?;";
        let all_kinds = [
            AstHazardKind::FloatMathInFinancialPath,
            AstHazardKind::SilentUnwrapOrFallback,
            AstHazardKind::UnzeroedReallocFalse,
            AstHazardKind::DeprecatedUncheckedSysvarLoad,
            AstHazardKind::UncheckedNarrowingCast,
            AstHazardKind::UncheckedZeroCopyRawAccess,
            AstHazardKind::ZeroSlippageFloorLiteral,
            AstHazardKind::DisableCpiGuardCall,
            AstHazardKind::UnsafeMemoryMutation,
            AstHazardKind::NonCanonicalCreatePdaFallback,
        ];
        assert!(detect_ast_hazards_in_body(safe_body, &all_kinds).is_empty());

        // Real hazards MUST trigger exact kinds
        assert_eq!(
            detect_ast_hazards_in_body("acct.realloc(sz + 8, false)?;", &[AstHazardKind::UnzeroedReallocFalse]),
            vec![AstHazardKind::UnzeroedReallocFalse]
        );
        assert_eq!(
            detect_ast_hazards_in_body("let ix = load_instruction_at(0, sysvar)?;", &[AstHazardKind::DeprecatedUncheckedSysvarLoad]),
            vec![AstHazardKind::DeprecatedUncheckedSysvarLoad]
        );
        assert_eq!(
            detect_ast_hazards_in_body("let x = bytemuck::from_bytes::<State>(data);", &[AstHazardKind::UncheckedZeroCopyRawAccess]),
            vec![AstHazardKind::UncheckedZeroCopyRawAccess]
        );
        assert_eq!(
            detect_ast_hazards_in_body("let s = create_program_address(seeds, pid).unwrap_or_default();", &[AstHazardKind::NonCanonicalCreatePdaFallback]),
            vec![AstHazardKind::NonCanonicalCreatePdaFallback]
        );
    }
}
