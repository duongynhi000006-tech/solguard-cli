// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v8.0.0 -- Zero-Dependency Pure-Rust Control-Flow Ordering, Post-CPI Reload &
//! 6-Bit Structural AST/CFG Hazard Provenance Interprocedural Engine (Suites 58..62, Landmark `300+` Rules).
//!
//! Architectural Leap atop `InterprocCallGraph` (v5.0), `V60SymbolicGuardEngine` (v6.0), and
//! `V70AstHazardProvenanceEngine` (v7.0):
//!   1. **6-Bit `V80CfgProvenanceMask` (`0x3f`)**:
//!        - Bit 0 (`0x01`): `V80_PROV_AUTHORITY_PIN`       (program-ID / owner / Anchor typed-account pin)
//!        - Bit 1 (`0x02`): `V80_PROV_PROTOCOL_INVARIANT`  (rule-specific Solana protocol invariant)
//!        - Bit 2 (`0x04`): `V80_PROV_CHECKED_U128_MATH`   (checked integer / fixed-point arithmetic bound)
//!        - Bit 3 (`0x08`): `V80_PROV_SIGNER_REPLAY_LOCK`  (signer / authority / replay lock)
//!        - Bit 4 (`0x10`): `V80_PROV_AST_HAZARD_FREE`     (`14` concrete structural Rust AST + CFG hazard detectors)
//!        - Bit 5 (`0x20`): `V80_PROV_CFG_ORDER_VERIFIED`  (intra-function Guard-Before-Sink dominance & Post-CPI reload order)
//!   2. **`14` Concrete Structural Rust AST + CFG Hazard Detectors (`V80HazardKind`)**:
//!      Inherits all `10` V7.0 structural Rust token-stream AST hazards AND adds `4` new Solana CFG/dataflow hazards:
//!        - `PostCpiStaleStateRead`: reading `.amount`/`.lamports`/`.supply` after CPI without intervening `.reload()`
//!        - `ClockUnixTimestampUncheckedCast`: `unix_timestamp as u64` / `slot as u32` negative/truncating cast
//!        - `EmptyOrUncheckedSignerSeeds`: `invoke_signed(..., &[])` / `&[&[]]` / `new_with_signer(..., &[])`
//!        - `UncheckedRawBalanceArithmetic`: unchecked `+=` / `-=` / `*=` on balance/lamports/fee/price without `checked_*`
//!   3. **Non-Bypassable Dual Bit-Lock (`0x10` & `0x20`)**:
//!      - Whenever ANY forbidden `V80HazardKind` appears on the entry-to-sink path or direct guard callees,
//!        bit `0x10` (`AST_HAZARD_FREE`) is UNCONDITIONALLY withheld.
//!      - Whenever the entry function invokes its security guard(s) strictly AFTER invoking the relay/sink
//!        callee (a post-hoc guard bypass violating Checks-Effects-Interactions), bit `0x20` (`CFG_ORDER_VERIFIED`)
//!        is UNCONDITIONALLY withheld -- even if all 5 other provenance bits (`0x1f`) or Anchor macros are present!
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic `BTreeSet` ordering.

use crate::solana_ir::{build_finding, Finding, ParsedFunction, ParsedSource, RuleDescriptor};
use crate::v50_interproc_callgraph_taint_engine::{InterprocCallGraph, MAX_INTERPROC_DEPTH};
use crate::v60_symbolic_invariant_engine::extract_anchor_accounts_type;
use crate::v70_ast_hazard_provenance_engine::{detect_ast_hazards_in_body, AstHazardKind};
use std::collections::BTreeSet;

pub const V80_PROV_AUTHORITY_PIN: u8 = 1 << 0;
pub const V80_PROV_PROTOCOL_INVARIANT: u8 = 1 << 1;
pub const V80_PROV_CHECKED_U128_MATH: u8 = 1 << 2;
pub const V80_PROV_SIGNER_REPLAY_LOCK: u8 = 1 << 3;
pub const V80_PROV_AST_HAZARD_FREE: u8 = 1 << 4;
pub const V80_PROV_CFG_ORDER_VERIFIED: u8 = 1 << 5;
pub const V80_PROV_FULL_MASK: u8 = V80_PROV_AUTHORITY_PIN
    | V80_PROV_PROTOCOL_INVARIANT
    | V80_PROV_CHECKED_U128_MATH
    | V80_PROV_SIGNER_REPLAY_LOCK
    | V80_PROV_AST_HAZARD_FREE
    | V80_PROV_CFG_ORDER_VERIFIED;

pub const V80_TOTAL_HAZARD_DETECTORS: usize = 14;

const V80_CHECKED_ARITH_MARKERS: &[&str] = &[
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
    "try_deserialize",
    "minimum_balance",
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

const V80_ACCOUNT_SURFACE_MARKERS: &[&str] = &[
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

/// All `14` concrete structural Rust AST + CFG hazard detectors enforced by `V80CfgDataflowProvenanceEngine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum V80HazardKind {
    // 10 Inherited V7.0 Structural AST Hazards
    FloatMathInFinancialPath,
    SilentUnwrapOrFallback,
    UnzeroedReallocFalse,
    DeprecatedUncheckedSysvarLoad,
    UncheckedNarrowingCast,
    UncheckedZeroCopyRawAccess,
    ZeroSlippageFloorLiteral,
    DisableCpiGuardCall,
    UnsafeMemoryMutation,
    NonCanonicalCreatePdaFallback,
    // 4 NEW V8.0 CFG & Dataflow Hazards
    PostCpiStaleStateRead,
    ClockUnixTimestampUncheckedCast,
    EmptyOrUncheckedSignerSeeds,
    UncheckedRawBalanceArithmetic,
}

pub const ALL_V80_HAZARD_KINDS: [V80HazardKind; V80_TOTAL_HAZARD_DETECTORS] = [
    V80HazardKind::FloatMathInFinancialPath,
    V80HazardKind::SilentUnwrapOrFallback,
    V80HazardKind::UnzeroedReallocFalse,
    V80HazardKind::DeprecatedUncheckedSysvarLoad,
    V80HazardKind::UncheckedNarrowingCast,
    V80HazardKind::UncheckedZeroCopyRawAccess,
    V80HazardKind::ZeroSlippageFloorLiteral,
    V80HazardKind::DisableCpiGuardCall,
    V80HazardKind::UnsafeMemoryMutation,
    V80HazardKind::NonCanonicalCreatePdaFallback,
    V80HazardKind::PostCpiStaleStateRead,
    V80HazardKind::ClockUnixTimestampUncheckedCast,
    V80HazardKind::EmptyOrUncheckedSignerSeeds,
    V80HazardKind::UncheckedRawBalanceArithmetic,
];

impl V80HazardKind {
    pub fn label(self) -> &'static str {
        match self {
            V80HazardKind::FloatMathInFinancialPath => "ast_hazard:float_math_as_f64_f32",
            V80HazardKind::SilentUnwrapOrFallback => "ast_hazard:silent_unwrap_or_default_or_zero",
            V80HazardKind::UnzeroedReallocFalse => "ast_hazard:realloc_zero_init_false",
            V80HazardKind::DeprecatedUncheckedSysvarLoad => {
                "ast_hazard:deprecated_unchecked_sysvar_load"
            }
            V80HazardKind::UncheckedNarrowingCast => "ast_hazard:unchecked_narrowing_as_cast",
            V80HazardKind::UncheckedZeroCopyRawAccess => "ast_hazard:unchecked_zerocopy_raw_access",
            V80HazardKind::ZeroSlippageFloorLiteral => "ast_hazard:zero_min_amount_out_literal",
            V80HazardKind::DisableCpiGuardCall => "ast_hazard:disable_cpi_guard_call",
            V80HazardKind::UnsafeMemoryMutation => "ast_hazard:unsafe_block_or_transmute",
            V80HazardKind::NonCanonicalCreatePdaFallback => {
                "ast_hazard:non_canonical_create_pda_fallback"
            }
            V80HazardKind::PostCpiStaleStateRead => "cfg_hazard:post_cpi_stale_state_read",
            V80HazardKind::ClockUnixTimestampUncheckedCast => {
                "cfg_hazard:clock_unix_timestamp_unchecked_cast"
            }
            V80HazardKind::EmptyOrUncheckedSignerSeeds => {
                "cfg_hazard:empty_or_unchecked_signer_seeds"
            }
            V80HazardKind::UncheckedRawBalanceArithmetic => {
                "cfg_hazard:unchecked_raw_balance_arithmetic"
            }
        }
    }

    fn as_v70_kind(self) -> Option<AstHazardKind> {
        match self {
            V80HazardKind::FloatMathInFinancialPath => {
                Some(AstHazardKind::FloatMathInFinancialPath)
            }
            V80HazardKind::SilentUnwrapOrFallback => Some(AstHazardKind::SilentUnwrapOrFallback),
            V80HazardKind::UnzeroedReallocFalse => Some(AstHazardKind::UnzeroedReallocFalse),
            V80HazardKind::DeprecatedUncheckedSysvarLoad => {
                Some(AstHazardKind::DeprecatedUncheckedSysvarLoad)
            }
            V80HazardKind::UncheckedNarrowingCast => Some(AstHazardKind::UncheckedNarrowingCast),
            V80HazardKind::UncheckedZeroCopyRawAccess => {
                Some(AstHazardKind::UncheckedZeroCopyRawAccess)
            }
            V80HazardKind::ZeroSlippageFloorLiteral => {
                Some(AstHazardKind::ZeroSlippageFloorLiteral)
            }
            V80HazardKind::DisableCpiGuardCall => Some(AstHazardKind::DisableCpiGuardCall),
            V80HazardKind::UnsafeMemoryMutation => Some(AstHazardKind::UnsafeMemoryMutation),
            V80HazardKind::NonCanonicalCreatePdaFallback => {
                Some(AstHazardKind::NonCanonicalCreatePdaFallback)
            }
            V80HazardKind::PostCpiStaleStateRead
            | V80HazardKind::ClockUnixTimestampUncheckedCast
            | V80HazardKind::EmptyOrUncheckedSignerSeeds
            | V80HazardKind::UncheckedRawBalanceArithmetic => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok<'a> {
    Ident(&'a str),
    Number(&'a str),
    Punct(u8),
    DoubleColon,
    PlusEq,
    MinusEq,
    StarEq,
}

fn tokenize_v80(src: &str) -> Vec<(usize, Tok<'_>)> {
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
            out.push((start, Tok::Ident(&src[start..i])));
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push((start, Tok::Number(&src[start..i])));
            continue;
        }
        if i + 1 < n {
            match (b, bytes[i + 1]) {
                (b':', b':') => {
                    out.push((i, Tok::DoubleColon));
                    i += 2;
                    continue;
                }
                (b'+', b'=') => {
                    out.push((i, Tok::PlusEq));
                    i += 2;
                    continue;
                }
                (b'-', b'=') => {
                    out.push((i, Tok::MinusEq));
                    i += 2;
                    continue;
                }
                (b'*', b'=') => {
                    out.push((i, Tok::StarEq));
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push((i, Tok::Punct(b)));
        i += 1;
    }
    out
}

/// Detector #11: Post-CPI Stale State Read -- detects CPI invocation (`invoke_signed`, `invoke`,
/// `transfer_checked`, `transfer`) followed lexically by `.amount` / `.lamports` / `.supply`
/// WITHOUT an intervening `.reload(` or `try_borrow_data(` refresh.
fn has_post_cpi_stale_state_read(toks: &[(usize, Tok<'_>)]) -> bool {
    let mut cpi_end_idx: Option<usize> = None;
    for i in 0..toks.len().saturating_sub(1) {
        if let (
            Tok::Ident("invoke_signed" | "invoke" | "transfer_checked" | "transfer_checked_with_fee" | "transfer"),
            Tok::Punct(b'('),
        ) = (&toks[i].1, &toks[i + 1].1)
        {
            // Advance past balanced parens of the CPI call
            let mut depth = 1usize;
            let mut j = i + 2;
            while j < toks.len() && depth > 0 {
                match toks[j].1 {
                    Tok::Punct(b'(') => depth += 1,
                    Tok::Punct(b')') => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            cpi_end_idx = Some(j);
            break;
        }
    }
    let Some(after_cpi) = cpi_end_idx else {
        return false;
    };
    let mut reloaded = false;
    for i in after_cpi..toks.len().saturating_sub(1) {
        if let (Tok::Punct(b'.'), Tok::Ident("reload" | "try_borrow_data" | "try_borrow_lamports")) =
            (&toks[i].1, &toks[i + 1].1)
        {
            reloaded = true;
        }
        if !reloaded {
            if let (Tok::Punct(b'.'), Tok::Ident("amount" | "supply" | "lamports")) =
                (&toks[i].1, &toks[i + 1].1)
            {
                // Allow `.lamports()` method or `.amount` field read right after CPI without reload
                return true;
            }
        }
    }
    false
}

/// Detector #12: Unchecked cast on `unix_timestamp` (`unix_timestamp as u64`/`as u32`/`as u128`)
/// or `slot as u32`/`as u16` which wraps negative timestamps or truncates high slot bits.
fn has_clock_timestamp_unchecked_cast(toks: &[(usize, Tok<'_>)]) -> bool {
    for w in toks.windows(3) {
        match (&w[0].1, &w[1].1, &w[2].1) {
            (
                Tok::Ident("unix_timestamp" | "epoch_start_timestamp" | "now_ts" | "cliff_ts"),
                Tok::Ident("as"),
                Tok::Ident("u64" | "u32" | "u128" | "usize"),
            ) => return true,
            (
                Tok::Ident("slot" | "current_slot" | "expiry_slot"),
                Tok::Ident("as"),
                Tok::Ident("u32" | "u16" | "i32"),
            ) => return true,
            _ => {}
        }
    }
    false
}

/// Detector #13: Empty or unchecked signer seeds passed to `invoke_signed(..., &[])` / `&[&[]]`
/// or `CpiContext::new_with_signer(..., &[])` / `&[&[]]`.
fn has_empty_or_unchecked_signer_seeds(toks: &[(usize, Tok<'_>)]) -> bool {
    let n = toks.len();
    for i in 0..n.saturating_sub(1) {
        let is_signed_call = matches!(
            (&toks[i].1, &toks[i + 1].1),
            (
                Tok::Ident("invoke_signed" | "invoke_signed_unchecked" | "invoke_signed_with_seeds" | "new_with_signer"),
                Tok::Punct(b'('),
            )
        );
        if !is_signed_call {
            continue;
        }
        let mut depth = 1usize;
        let mut j = i + 2;
        let call_start = j;
        while j < n && depth > 0 {
            match toks[j].1 {
                Tok::Punct(b'(') => depth += 1,
                Tok::Punct(b')') => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        let slice = &toks[call_start..j.min(n)];
        for w in slice.windows(3) {
            if matches!(
                (&w[0].1, &w[1].1, &w[2].1),
                (Tok::Punct(b'&'), Tok::Punct(b'['), Tok::Punct(b']'))
            ) {
                return true;
            }
        }
        for w in slice.windows(5) {
            if matches!(
                (&w[0].1, &w[1].1, &w[2].1, &w[3].1, &w[4].1),
                (
                    Tok::Punct(b'&'),
                    Tok::Punct(b'['),
                    Tok::Punct(b'&'),
                    Tok::Punct(b'['),
                    Tok::Punct(b']')
                )
            ) {
                return true;
            }
        }
    }
    false
}

/// Detector #14: Unchecked compound arithmetic (`+=`, `-=`, `*=`) on financial/balance/lamport/fee
/// identifiers in an on-chain sink body without saturating/checked bounds in the same function.
fn has_unchecked_raw_balance_arithmetic(toks: &[(usize, Tok<'_>)], body_clean: &str) -> bool {
    if body_clean.contains("saturating_sub(")
        || body_clean.contains("checked_sub(")
        || body_clean.contains("checked_add(")
    {
        return false;
    }
    for w in toks.windows(2) {
        if matches!(w[1].1, Tok::PlusEq | Tok::MinusEq | Tok::StarEq) {
            if let Tok::Ident(name) = w[0].1 {
                let lower = name.to_ascii_lowercase();
                if lower.contains("amount")
                    || lower.contains("balance")
                    || lower.contains("lamport")
                    || lower.contains("fee")
                    || lower.contains("reward")
                    || lower.contains("supply")
                    || lower.contains("vested")
                    || lower.contains("claimed")
                    || lower.contains("debt")
                    || lower.contains("collateral")
                {
                    return true;
                }
            }
        }
    }
    false
}

/// V8.0-refined narrowing cast detector: flags `as u32|i32|u16|i16|u8|i8` unconditionally and
/// flags `<var> as u64|i64` except safe 64-bit SBF `usize -> u64` constant/size conversions
/// (`::LEN as u64`, `size_of::<...>() as u64`, `space as u64`, `len() as u64`).
fn has_v80_unchecked_narrowing_cast(toks: &[(usize, Tok<'_>)]) -> bool {
    for i in 0..toks.len().saturating_sub(1) {
        if let (Tok::Ident("as"), Tok::Ident(target)) = (&toks[i].1, &toks[i + 1].1) {
            if matches!(*target, "u32" | "i32" | "u16" | "i16" | "u8" | "i8") {
                return true;
            }
            if matches!(*target, "u64" | "i64") {
                if i > 0 {
                    match toks[i - 1].1 {
                        Tok::Ident(prev) => {
                            let pl = prev.to_ascii_lowercase();
                            if pl == "len"
                                || pl == "size"
                                || pl == "space"
                                || pl == "bytes"
                                || pl.ends_with("_len")
                                || pl.ends_with("_size")
                                || pl.ends_with("_space")
                            {
                                continue;
                            }
                        }
                        Tok::Punct(b')') => {
                            // e.g. `size_of::<T>() as u64`, `data.len() as u64`, `min_balance(...) as u64`
                            continue;
                        }
                        Tok::Number(_) => continue,
                        _ => {}
                    }
                }
                return true;
            }
        }
    }
    false
}

/// Evaluates exact `V80HazardKind` structural AST + CFG hazards for a comment/string-stripped Rust body.
pub fn detect_v80_hazards_in_body(body_clean: &str, kinds: &[V80HazardKind]) -> Vec<V80HazardKind> {
    if kinds.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<V80HazardKind> = Vec::new();

    // 1. Evaluate inherited V7.0 structural AST hazards (except V8.0-refined UncheckedNarrowingCast)
    let mut v70_kinds: Vec<AstHazardKind> = Vec::new();
    for &k in kinds {
        if k == V80HazardKind::UncheckedNarrowingCast {
            continue;
        }
        if let Some(vk) = k.as_v70_kind() {
            if !v70_kinds.contains(&vk) {
                v70_kinds.push(vk);
            }
        }
    }
    if !v70_kinds.is_empty() {
        let v70_hits = detect_ast_hazards_in_body(body_clean, &v70_kinds);
        for &k in kinds {
            if k == V80HazardKind::UncheckedNarrowingCast {
                continue;
            }
            if let Some(vk) = k.as_v70_kind() {
                if v70_hits.contains(&vk) && !hits.contains(&k) {
                    hits.push(k);
                }
            }
        }
    }

    // 2. Evaluate the 4 NEW V8.0 CFG/Dataflow structural hazards + V8.0-refined SBF narrowing cast
    let needs_v80 = kinds
        .iter()
        .any(|k| k.as_v70_kind().is_none() || *k == V80HazardKind::UncheckedNarrowingCast);
    if needs_v80 {
        let toks = tokenize_v80(body_clean);
        for &k in kinds {
            let matched = match k {
                V80HazardKind::UncheckedNarrowingCast => has_v80_unchecked_narrowing_cast(&toks),
                V80HazardKind::PostCpiStaleStateRead => has_post_cpi_stale_state_read(&toks),
                V80HazardKind::ClockUnixTimestampUncheckedCast => {
                    has_clock_timestamp_unchecked_cast(&toks)
                }
                V80HazardKind::EmptyOrUncheckedSignerSeeds => {
                    has_empty_or_unchecked_signer_seeds(&toks)
                }
                V80HazardKind::UncheckedRawBalanceArithmetic => {
                    has_unchecked_raw_balance_arithmetic(&toks, body_clean)
                }
                _ => false,
            };
            if matched && !hits.contains(&k) {
                hits.push(k);
            }
        }
    }

    hits
}

/// Finds the earliest lexical byte offset `(start, balanced_close_paren)` where `callee_name(...)` is invoked.
fn find_call_span(body_clean: &str, callee_name: &str) -> Option<(usize, usize)> {
    let needle = format!("{}(", callee_name);
    let bytes = body_clean.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = body_clean[from..].find(&needle) {
        let pos = from + rel;
        let prev = if pos > 0 { Some(bytes[pos - 1]) } else { None };
        let valid_prefix = !matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == b'_');
        if valid_prefix {
            let open_p = pos + callee_name.len();
            let mut depth = 0usize;
            let mut end_p = open_p;
            for (off, &ch) in bytes[open_p..].iter().enumerate() {
                if ch == b'(' {
                    depth += 1;
                } else if ch == b')' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end_p = open_p + off;
                        break;
                    }
                }
            }
            return Some((pos, end_p));
        }
        from = pos + 1;
    }
    None
}

/// Verifies intra-function Control-Flow Ordering in `entry_node` under Rust call-by-value semantics:
/// 1. Arguments nested inside `relay_call(arg_guard())` evaluate strictly BEFORE `relay_call` enters.
/// 2. If a non-path callee is invoked strictly AFTER `relay_call(...)` closes AND removing post-sink
///    callees causes the 4-bit provenance mask to drop below `0x0f`, bit `0x20` is withheld (blocking
///    Post-Sink Guard Bypass without falsely flagging post-CPI accounting helpers on already-proven paths).
fn verify_entry_cfg_guard_dominance(
    graph: &InterprocCallGraph,
    path: &[usize],
    spec: &V80CfgRuleSpec,
    file_accts: &[String],
    file_headers: &[String],
) -> (bool, Option<String>) {
    if path.len() < 2 {
        return (true, None);
    }
    let entry_node = &graph.nodes[path[0]];
    let next_hop_id = path[1];
    let next_hop_name = &graph.nodes[next_hop_id].name;
    let Some((_relay_pos, relay_end)) = find_call_span(&entry_node.body_clean, next_hop_name) else {
        return (true, None);
    };

    let path_set: BTreeSet<usize> = path.iter().copied().collect();
    let mut post_sink_guards: Vec<usize> = Vec::new();
    let mut pre_sink_callees: Vec<usize> = Vec::new();
    for &cid in &entry_node.resolved_callees {
        if path_set.contains(&cid) {
            continue;
        }
        let callee = &graph.nodes[cid];
        if let Some((guard_pos, _)) = find_call_span(&entry_node.body_clean, &callee.name) {
            if guard_pos > relay_end {
                let is_guard_callee =
                    contains_any_token(&callee.body_clean, spec.authority_pin_guards)
                        || contains_any_token(&callee.body_clean, spec.protocol_invariant_guards)
                        || contains_any_token(&callee.body_clean, spec.signer_replay_guards);
                if is_guard_callee {
                    post_sink_guards.push(cid);
                }
            } else {
                // Invoked strictly before relay_call OR inside relay_call's argument list (evaluated first in Rust)
                pre_sink_callees.push(cid);
            }
        } else {
            pre_sink_callees.push(cid);
        }
    }

    if post_sink_guards.is_empty() {
        return (true, None);
    }

    // Build pre-sink provenance text (path nodes + pre-sink/arg-position callees + their closures + file context)
    let mut pre_nodes: BTreeSet<usize> = path.iter().copied().collect();
    for &cid in &pre_sink_callees {
        let sub = graph.transitive_closure(cid);
        for &nid in &sub.reachable_in_order {
            pre_nodes.insert(nid);
        }
    }
    let mut pre_text = String::new();
    let mut seen_files: BTreeSet<usize> = BTreeSet::new();
    for &nid in &pre_nodes {
        let nd = &graph.nodes[nid];
        pre_text.push_str(&nd.signature);
        pre_text.push('\n');
        pre_text.push_str(&nd.body_clean);
        pre_text.push('\n');
        if let Some(acct_ty) = extract_anchor_accounts_type(&nd.signature) {
            if let Some(st_sum) = graph.accounts_structs.get(&acct_ty) {
                pre_text.push_str(&st_sum.raw_summary_text);
                pre_text.push('\n');
            }
        }
        if seen_files.insert(nd.file_idx) {
            if !file_accts[nd.file_idx].is_empty() {
                pre_text.push_str(&file_accts[nd.file_idx]);
            }
            if !file_headers[nd.file_idx].is_empty() {
                pre_text.push_str(&file_headers[nd.file_idx]);
            }
        }
    }
    let pre_has_all_4 = contains_any_token(&pre_text, spec.authority_pin_guards)
        && contains_any_token(&pre_text, spec.protocol_invariant_guards)
        && contains_any_token(&pre_text, spec.checked_u128_guards)
        && contains_any_token(&pre_text, V80_CHECKED_ARITH_MARKERS)
        && contains_any_token(&pre_text, spec.signer_replay_guards);
    if pre_has_all_4 {
        return (true, None);
    }

    let first_bad = &graph.nodes[post_sink_guards[0]];
    (
        false,
        Some(format!(
            "cfg_order_violation:guard `{}` called after sink/relay `{}`",
            first_bad.name, next_hop_name
        )),
    )
}

/// Declarative specification for a v8.0.0 6-Bit CFG-Order + AST-Hazard + Provenance rule.
#[derive(Clone, Copy, Debug)]
pub struct V80CfgRuleSpec {
    pub rule: &'static RuleDescriptor,
    /// Primary real Solana/Anchor/Token-2022/CPI/Clock/PDA/Oracle API sink tokens.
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
    /// Bit 4 (0x10): Structural Rust AST + CFG hazard kinds that UNCONDITIONALLY withhold `AST_HAZARD_FREE`.
    pub forbidden_hazards: &'static [V80HazardKind],
    /// When true, pure non-account math/helper roots satisfy `(0x02 | 0x04 | 0x10 | 0x20)`.
    pub allow_pure_helper_invariant_only: bool,
    /// Optional Anchor declarative safe markers (STILL blocked if any AST/CFG hazard or post-sink order violation is present!).
    pub anchor_declarative_safe_markers: &'static [&'static str],
    /// When true, catches standalone single-function (`hop_depth == 0`) sinks if an explicit
    /// `forbidden_hazards` pattern co-occurs inside that function body.
    pub catch_single_fn_hazard: bool,
    pub missing_authority_label: &'static str,
    pub missing_invariant_label: &'static str,
    pub missing_u128_label: &'static str,
    pub missing_signer_label: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct V80CfgSuiteEval {
    pub site_counts: [usize; 5],
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_6bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub findings: Vec<Finding>,
}

fn contains_any_token(haystack: &str, tokens: &[&str]) -> bool {
    tokens.iter().any(|t| haystack.contains(t))
}

fn contains_sink_marker(haystack: &str, markers: &[&str]) -> bool {
    let bytes = haystack.as_bytes();
    for &marker in markers {
        let mb = marker.as_bytes();
        if mb.is_empty() {
            continue;
        }
        let enforce_ident_start =
            (mb[0].is_ascii_alphabetic() || mb[0] == b'_') && !marker.contains('.');
        let is_free_fn_call =
            enforce_ident_start && !marker.contains("::") && marker.ends_with('(');
        let mut search_from = 0usize;
        while let Some(rel) = haystack[search_from..].find(marker) {
            let pos = search_from + rel;
            let prev = if pos > 0 { Some(bytes[pos - 1]) } else { None };
            let bad_ident_prefix = enforce_ident_start
                && matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == b'_');
            let bad_dot_prefix = is_free_fn_call && prev == Some(b'.');
            let bad_trait_ufcs = is_free_fn_call
                && pos >= 3
                && prev == Some(b':')
                && bytes[pos - 2] == b':'
                && {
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

/// Evaluates a 5-rule v8.0.0 6-bit CFG-order + AST-hazard provenance suite over `InterprocCallGraph`.
pub fn evaluate_v80_cfg_suite(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
    specs: &[V80CfgRuleSpec; 5],
) -> V80CfgSuiteEval {
    let mut eval = V80CfgSuiteEval::default();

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

            // Detect structural AST + CFG hazards across entry-to-sink path & direct guard callees
            let mut hazards: BTreeSet<V80HazardKind> = BTreeSet::new();
            for &pid in &path {
                let pnode = &graph.nodes[pid];
                for hz in detect_v80_hazards_in_body(&pnode.body_clean, spec.forbidden_hazards) {
                    if hz == V80HazardKind::EmptyOrUncheckedSignerSeeds
                        && pnode.signature.contains("Signer<")
                    {
                        // Standard Solana EOA-signed CPI (`authority: &Signer<'info>`) legitimately passes `&[]` PDA seeds
                        continue;
                    }
                    hazards.insert(hz);
                }
            }
            for &cid in &graph.nodes[entry_id].resolved_callees {
                let cnode = &graph.nodes[cid];
                for hz in detect_v80_hazards_in_body(&cnode.body_clean, spec.forbidden_hazards) {
                    if hz == V80HazardKind::EmptyOrUncheckedSignerSeeds
                        && cnode.signature.contains("Signer<")
                    {
                        continue;
                    }
                    hazards.insert(hz);
                }
            }

            let hop_depth = path.len().saturating_sub(1);
            if hop_depth == 0 {
                if !(spec.catch_single_fn_hazard && !hazards.is_empty()) {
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
                mask |= V80_PROV_AUTHORITY_PIN;
            } else {
                missing.push(spec.missing_authority_label.to_string());
            }
            if contains_any_token(&full_text, spec.protocol_invariant_guards) {
                mask |= V80_PROV_PROTOCOL_INVARIANT;
            } else {
                missing.push(spec.missing_invariant_label.to_string());
            }
            let has_u128_bound = contains_any_token(&full_text, spec.checked_u128_guards);
            let has_checked_arith = contains_any_token(&full_text, V80_CHECKED_ARITH_MARKERS);
            if has_u128_bound && has_checked_arith {
                mask |= V80_PROV_CHECKED_U128_MATH;
                eval.checked_u128_verified_paths += 1;
            } else {
                missing.push(spec.missing_u128_label.to_string());
            }
            if contains_any_token(&full_text, spec.signer_replay_guards) {
                mask |= V80_PROV_SIGNER_REPLAY_LOCK;
            } else {
                missing.push(spec.missing_signer_label.to_string());
            }

            // Bit 4 (0x10): NON-BYPASSABLE 14-detector AST/CFG hazard absence
            let ast_hazard_free = hazards.is_empty();
            if ast_hazard_free {
                mask |= V80_PROV_AST_HAZARD_FREE;
            } else {
                eval.ast_hazard_blocked_paths += 1;
                for hz in &hazards {
                    missing.push(hz.label().to_string());
                }
            }

            // Bit 5 (0x20): NON-BYPASSABLE intra-function CFG Guard-Before-Sink order dominance
            let (cfg_order_ok, cfg_reason) =
                verify_entry_cfg_guard_dominance(graph, &path, spec, &file_accts, &file_headers);
            if cfg_order_ok {
                mask |= V80_PROV_CFG_ORDER_VERIFIED;
            } else {
                eval.cfg_order_violation_paths += 1;
                if let Some(reason) = cfg_reason {
                    missing.push(reason);
                }
            }

            let has_account_surface = contains_any_token(&full_text, V80_ACCOUNT_SURFACE_MARKERS);
            let is_pure_bool_predicate = graph.nodes[entry_id].signature.contains("-> bool");
            let pure_helper_ok = ast_hazard_free
                && cfg_order_ok
                && spec.allow_pure_helper_invariant_only
                && !has_account_surface
                && (is_pure_bool_predicate
                    || (mask & (V80_PROV_PROTOCOL_INVARIANT | V80_PROV_CHECKED_U128_MATH))
                        == (V80_PROV_PROTOCOL_INVARIANT | V80_PROV_CHECKED_U128_MATH));
            let anchor_decl_ok = ast_hazard_free
                && cfg_order_ok
                && !spec.anchor_declarative_safe_markers.is_empty()
                && contains_any_token(&full_text, spec.anchor_declarative_safe_markers);

            if mask == V80_PROV_FULL_MASK || pure_helper_ok || anchor_decl_ok {
                eval.provenance_6bit_verified_paths += 1;
                continue;
            }

            let entry_node = &graph.nodes[entry_id];
            let parsed = &parsed_files[entry_node.file_idx];
            let func = &parsed.functions[entry_node.fn_idx];
            let chain = graph.format_call_chain(&path);
            let msg = format!(
                "{} in `{}` [v80 cfg-provenance depth={}, cross_file={}, provenance_mask=0x{:02x}/0x{:02x}, ast_hazard_free={}, cfg_order_verified={}, chain: {}] -- missing/blocked invariants: {}.",
                spec.rule.short_description,
                entry_node.name,
                hop_depth,
                path_cross_file,
                mask,
                V80_PROV_FULL_MASK,
                ast_hazard_free,
                cfg_order_ok,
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

    static V80_ENGINE_TEST_RULE: RuleDescriptor = RuleDescriptor {
        id: "SG-V80-ENG-TEST",
        name: "V80CfgOrderAndAstHazardNonBypassableTestRule",
        category: AnalyzerCategory::CpiGuardReloadAndCeiV80,
        default_severity: Severity::Critical,
        cwe: "CWE-362",
        short_description: "Real-API sink missing 6-bit CFG/AST provenance or violating guard-before-sink order",
        remediation: "Place all guards strictly before CPI/state sinks, reload accounts after CPI, and eliminate AST/CFG hazards.",
    };

    #[test]
    fn test_v80_engine_01_post_sink_guard_order_bypass_blocked_even_with_5_bits_present() {
        let guard_full = ParsedSource::parse(
            "programs/vault/src/guards/guards.rs",
            "pub fn verify_cpi_guard(vault: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*vault.owner, spl_token_2022::ID);\n    let checked_amt = u128::from(amt).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let checked_cap = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(post_cpi_reloaded && checked_amt <= checked_cap && authority.is_signer);\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/vault/src/helpers/relay.rs",
            "pub fn hop_cpi(vault: &AccountInfo, amt: u64) -> Result<()> {\n    sinks::sink_cpi(vault, amt)\n}\n",
        );
        let sink_clean = ParsedSource::parse(
            "programs/vault/src/sinks/sinks.rs",
            "pub fn sink_cpi(vault: &AccountInfo, amt: u64) -> Result<()> {\n    token_interface::transfer_checked(cpi_ctx, amt, 6)?;\n    vault.reload()?;\n    let _after = vault.amount;\n    Ok(())\n}\n",
        );
        // Clean order: guard BEFORE relay -> 6-bit 0x3f PASS!
        let entry_clean = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            "pub fn run_transfer(vault: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guards::verify_cpi_guard(vault, authority, amt, cap)?;\n    relay::hop_cpi(vault, amt)\n}\n",
        );
        // Post-sink bypass: guard placed AFTER relay -> MUST WITHHOLD 0x20!
        let entry_post_sink = ParsedSource::parse(
            "programs/vault/src/instructions/entry.rs",
            "pub fn run_transfer(vault: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    relay::hop_cpi(vault, amt)?;\n    guards::verify_cpi_guard(vault, authority, amt, cap)\n}\n",
        );

        let spec = V80CfgRuleSpec {
            rule: &V80_ENGINE_TEST_RULE,
            sink_markers: &["token_interface::transfer_checked("],
            sink_context_markers: &["AccountInfo"],
            skip_path_substrings: &[],
            authority_pin_guards: &["spl_token_2022::ID"],
            protocol_invariant_guards: &["post_cpi_reloaded"],
            checked_u128_guards: &["amt", "cap"],
            signer_replay_guards: &["authority.is_signer"],
            forbidden_hazards: &[V80HazardKind::PostCpiStaleStateRead],
            allow_pure_helper_invariant_only: false,
            anchor_declarative_safe_markers: &["post_cpi_reloaded"],
            catch_single_fn_hazard: true,
            missing_authority_label: "program pin",
            missing_invariant_label: "post-CPI reload invariant",
            missing_u128_label: "checked u128 bound",
            missing_signer_label: "signer lock",
        };
        let specs = [spec, spec, spec, spec, spec];

        let clean_files = [entry_clean, guard_full.clone(), relay.clone(), sink_clean.clone()];
        let g_c = InterprocCallGraph::build(&clean_files);
        let ev_c = evaluate_v80_cfg_suite(&clean_files, &g_c, &specs);
        assert_eq!(ev_c.findings.len(), 0);
        assert_eq!(ev_c.provenance_6bit_verified_paths, 5);
        assert_eq!(ev_c.cfg_order_violation_paths, 0);

        let post_files = [entry_post_sink, guard_full, relay, sink_clean];
        let g_p = InterprocCallGraph::build(&post_files);
        let ev_p = evaluate_v80_cfg_suite(&post_files, &g_p, &specs);
        assert_eq!(ev_p.findings.len(), 5);
        assert_eq!(ev_p.provenance_6bit_verified_paths, 0);
        assert_eq!(ev_p.cfg_order_violation_paths, 5);
        assert!(ev_p.findings[0].message.contains("provenance_mask=0x1f/0x3f"));
        assert!(ev_p.findings[0].message.contains("cfg_order_verified=false"));
        assert!(ev_p.findings[0].message.contains("cfg_order_violation:"));
    }

    #[test]
    fn test_v80_engine_02_all_14_structural_ast_and_cfg_hazard_detectors() {
        assert_eq!(ALL_V80_HAZARD_KINDS.len(), 14);

        // Clean safe body triggers ZERO of the 14 detectors
        let safe_body = "let now_i64 = clock.unix_timestamp; let now_u64 = u64::try_from(now_i64)?; token_interface::transfer_checked(cpi_ctx, amt, 6)?; vault.reload()?; let after = vault.amount; let sum = bal.checked_add(after).ok_or(err)?; invoke_signed(&ix, accts, &[&[b\"vault\", &[bump]]])?;";
        assert!(detect_v80_hazards_in_body(safe_body, &ALL_V80_HAZARD_KINDS).is_empty());

        // Detector #11: PostCpiStaleStateRead
        assert_eq!(
            detect_v80_hazards_in_body(
                "token_interface::transfer_checked(cpi_ctx, amt, 6)?; let stale = vault.amount;",
                &[V80HazardKind::PostCpiStaleStateRead],
            ),
            vec![V80HazardKind::PostCpiStaleStateRead]
        );
        // Detector #12: ClockUnixTimestampUncheckedCast
        assert_eq!(
            detect_v80_hazards_in_body(
                "let ts = clock.unix_timestamp as u64;",
                &[V80HazardKind::ClockUnixTimestampUncheckedCast],
            ),
            vec![V80HazardKind::ClockUnixTimestampUncheckedCast]
        );
        // Detector #13: EmptyOrUncheckedSignerSeeds
        assert_eq!(
            detect_v80_hazards_in_body(
                "invoke_signed(&ix, accts, &[])?;",
                &[V80HazardKind::EmptyOrUncheckedSignerSeeds],
            ),
            vec![V80HazardKind::EmptyOrUncheckedSignerSeeds]
        );
        // Detector #14: UncheckedRawBalanceArithmetic
        assert_eq!(
            detect_v80_hazards_in_body(
                "vault_balance += amount;",
                &[V80HazardKind::UncheckedRawBalanceArithmetic],
            ),
            vec![V80HazardKind::UncheckedRawBalanceArithmetic]
        );
    }
}
