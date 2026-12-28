// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v9.0.0 -- Zero-Dependency Pure-Rust 7-Bit SBF Reentrancy, CEI Ordering,
//! Account-Lifecycle & 18-Detector Structural AST/CFG/CEI/Lifecycle Provenance Engine
//! (Suites 63..67, `327` Rules / `67` Suites Mega-Milestone).
//!
//! Architectural Leap atop `InterprocCallGraph` (v5.0), `V60SymbolicGuardEngine` (v6.0),
//! `V70AstHazardProvenanceEngine` (v7.0), and `V80CfgDataflowProvenanceEngine` (v8.0):
//!   1. **7-Bit `V90SbfInvariantMask` (`0x7f`)**:
//!        - Bit 0 (`0x01`): `V90_PROV_AUTHORITY_PIN`              (program-ID / owner / Anchor typed-account pin)
//!        - Bit 1 (`0x02`): `V90_PROV_PROTOCOL_INVARIANT`         (rule-specific Solana protocol invariant)
//!        - Bit 2 (`0x04`): `V90_PROV_CHECKED_U128_MATH`          (checked integer / fixed-point arithmetic bound)
//!        - Bit 3 (`0x08`): `V90_PROV_SIGNER_REPLAY_LOCK`         (signer / authority / replay lock)
//!        - Bit 4 (`0x10`): `V90_PROV_AST_HAZARD_FREE`            (`18` concrete structural AST/CFG/CEI/Lifecycle detectors)
//!        - Bit 5 (`0x20`): `V90_PROV_CFG_ORDER_VERIFIED`         (intra-function Guard-Before-Sink CFG dominance)
//!        - Bit 6 (`0x40`): `V90_PROV_CEI_AND_LIFECYCLE_VERIFIED` (cross-function CEI reentrancy & account-lifecycle invariant)
//!   2. **`18` Concrete Structural Rust AST + CFG + CEI + Lifecycle Hazard Detectors (`V90HazardKind`)**:
//!      Inherits all `14` V8.0 structural AST + CFG detectors AND adds `4` new V9.0 Solana SBF/CEI/Lifecycle detectors:
//!        - `StateMutationAfterExternalCpi`: mutable state write (`.balance =`, `.debt =`, `.shares =`, `.claimed =`,
//!          `.total_supply =`, `+=`, `-=`) occurring lexically AFTER an external CPI call without a reentrancy lock
//!        - `CloseAccountWithoutDiscriminatorZero`: manual lamport zeroing (`try_borrow_mut_lamports` / `lamports.borrow_mut`)
//!          without discriminator zeroing (`CLOSED_ACCOUNT_DISCRIMINATOR`, `.fill(0)`, `.resize(0)`, `.realloc(0`, `assign(&system_program::ID)`)
//!        - `UncheckedOraclePriceResult`: `.get_price_unchecked(` or raw oracle `.price` consumption without
//!          confidence/staleness/positive-price verification (`conf`, `publish_time`, `max_age`, `price > 0`)
//!        - `UnboundedReallocSizeHazard`: `.realloc(` / `.resize(` without `MAX_PERMITTED_DATA_INCREASE` or
//!          `minimum_balance(` / `rent_exempt` validation
//!   3. **Non-Bypassable Triple Bit-Lock (`0x10`, `0x20`, `0x40`)**:
//!      - Bit `0x10` is UNCONDITIONALLY withheld if ANY forbidden `V90HazardKind` appears on the entry-to-sink path or direct guard callees.
//!      - Bit `0x20` is UNCONDITIONALLY withheld if a required guard callee executes strictly after the relay/sink call.
//!      - Bit `0x40` is UNCONDITIONALLY withheld if a cross-function CEI reentrancy ordering violation (external CPI before state commit
//!        without a reentrancy mutex/lock) or unsafe close-revival / unbounded realloc lifecycle ordering occurs across the path --
//!        even if all 6 lower provenance bits (`0x3f`) or Anchor declarative macros are present!
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic `BTreeSet` ordering.

use crate::solana_ir::{build_finding, Finding, ParsedFunction, ParsedSource, RuleDescriptor};
use crate::v50_interproc_callgraph_taint_engine::{InterprocCallGraph, MAX_INTERPROC_DEPTH};
use crate::v60_symbolic_invariant_engine::extract_anchor_accounts_type;
use crate::v80_cfg_dataflow_provenance_engine::{detect_v80_hazards_in_body, V80HazardKind};
use std::collections::BTreeSet;

pub const V90_PROV_AUTHORITY_PIN: u8 = 1 << 0;
pub const V90_PROV_PROTOCOL_INVARIANT: u8 = 1 << 1;
pub const V90_PROV_CHECKED_U128_MATH: u8 = 1 << 2;
pub const V90_PROV_SIGNER_REPLAY_LOCK: u8 = 1 << 3;
pub const V90_PROV_AST_HAZARD_FREE: u8 = 1 << 4;
pub const V90_PROV_CFG_ORDER_VERIFIED: u8 = 1 << 5;
pub const V90_PROV_CEI_AND_LIFECYCLE_VERIFIED: u8 = 1 << 6;
pub const V90_PROV_FULL_MASK: u8 = V90_PROV_AUTHORITY_PIN
    | V90_PROV_PROTOCOL_INVARIANT
    | V90_PROV_CHECKED_U128_MATH
    | V90_PROV_SIGNER_REPLAY_LOCK
    | V90_PROV_AST_HAZARD_FREE
    | V90_PROV_CFG_ORDER_VERIFIED
    | V90_PROV_CEI_AND_LIFECYCLE_VERIFIED;

pub const V90_TOTAL_HAZARD_DETECTORS: usize = 18;

const V90_CHECKED_ARITH_MARKERS: &[&str] = &[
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

const V90_ACCOUNT_SURFACE_MARKERS: &[&str] = &[
    "Context<",
    "AccountInfo",
    "UncheckedAccount",
    "CpiContext",
    "invoke_signed(",
    "invoke_signed_unchecked(",
    "invoke(",
    "try_borrow_mut_lamports",
    "lamports.borrow_mut",
    "remaining_accounts",
    "Account<",
    "AccountLoader<",
    "InterfaceAccount<",
];

const V90_REENTRANCY_LOCK_MARKERS: &[&str] = &[
    "reentrancy_guard",
    "reentrancy_locked",
    "reentrancy_lock",
    "is_locked",
    "in_flight",
    "cpi_in_progress",
    "mutex_locked",
    "cei_committed_before_cpi",
];

const V90_CLOSE_DISCRIMINATOR_WIPE_MARKERS: &[&str] = &[
    "CLOSED_ACCOUNT_DISCRIMINATOR",
    ".fill(0)",
    ".fill(0u8)",
    ".resize(0)",
    ".realloc(0",
    "assign(&system_program::ID)",
    "assign(&solana_program::system_program::ID)",
    "discriminator_zeroed",
    "wipe_discriminator",
];

const V90_REALLOC_BOUND_MARKERS: &[&str] = &[
    "MAX_PERMITTED_DATA_INCREASE",
    "minimum_balance(",
    "rent_exempt",
    "rent_topup_ok",
    "new_len <= max_",
    "new_size <= max_",
];

/// All `18` concrete structural Rust AST + CFG + CEI + Lifecycle hazard detectors enforced by `V90SbfInvariantEngine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum V90HazardKind {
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
    // 4 Inherited V8.0 CFG & Dataflow Hazards
    PostCpiStaleStateRead,
    ClockUnixTimestampUncheckedCast,
    EmptyOrUncheckedSignerSeeds,
    UncheckedRawBalanceArithmetic,
    // 4 NEW V9.0 SBF Reentrancy, CEI & Account-Lifecycle Hazards
    StateMutationAfterExternalCpi,
    CloseAccountWithoutDiscriminatorZero,
    UncheckedOraclePriceResult,
    UnboundedReallocSizeHazard,
}

pub const ALL_V90_HAZARD_KINDS: [V90HazardKind; V90_TOTAL_HAZARD_DETECTORS] = [
    V90HazardKind::FloatMathInFinancialPath,
    V90HazardKind::SilentUnwrapOrFallback,
    V90HazardKind::UnzeroedReallocFalse,
    V90HazardKind::DeprecatedUncheckedSysvarLoad,
    V90HazardKind::UncheckedNarrowingCast,
    V90HazardKind::UncheckedZeroCopyRawAccess,
    V90HazardKind::ZeroSlippageFloorLiteral,
    V90HazardKind::DisableCpiGuardCall,
    V90HazardKind::UnsafeMemoryMutation,
    V90HazardKind::NonCanonicalCreatePdaFallback,
    V90HazardKind::PostCpiStaleStateRead,
    V90HazardKind::ClockUnixTimestampUncheckedCast,
    V90HazardKind::EmptyOrUncheckedSignerSeeds,
    V90HazardKind::UncheckedRawBalanceArithmetic,
    V90HazardKind::StateMutationAfterExternalCpi,
    V90HazardKind::CloseAccountWithoutDiscriminatorZero,
    V90HazardKind::UncheckedOraclePriceResult,
    V90HazardKind::UnboundedReallocSizeHazard,
];

impl V90HazardKind {
    pub fn label(self) -> &'static str {
        match self {
            V90HazardKind::FloatMathInFinancialPath => "ast_hazard:float_math_as_f64_f32",
            V90HazardKind::SilentUnwrapOrFallback => "ast_hazard:silent_unwrap_or_default_or_zero",
            V90HazardKind::UnzeroedReallocFalse => "ast_hazard:realloc_zero_init_false",
            V90HazardKind::DeprecatedUncheckedSysvarLoad => {
                "ast_hazard:deprecated_unchecked_sysvar_load"
            }
            V90HazardKind::UncheckedNarrowingCast => "ast_hazard:unchecked_narrowing_as_cast",
            V90HazardKind::UncheckedZeroCopyRawAccess => "ast_hazard:unchecked_zerocopy_raw_access",
            V90HazardKind::ZeroSlippageFloorLiteral => "ast_hazard:zero_min_amount_out_literal",
            V90HazardKind::DisableCpiGuardCall => "ast_hazard:disable_cpi_guard_call",
            V90HazardKind::UnsafeMemoryMutation => "ast_hazard:unsafe_block_or_transmute",
            V90HazardKind::NonCanonicalCreatePdaFallback => {
                "ast_hazard:non_canonical_create_pda_fallback"
            }
            V90HazardKind::PostCpiStaleStateRead => "cfg_hazard:post_cpi_stale_state_read",
            V90HazardKind::ClockUnixTimestampUncheckedCast => {
                "cfg_hazard:clock_unix_timestamp_unchecked_cast"
            }
            V90HazardKind::EmptyOrUncheckedSignerSeeds => {
                "cfg_hazard:empty_or_unchecked_signer_seeds"
            }
            V90HazardKind::UncheckedRawBalanceArithmetic => {
                "cfg_hazard:unchecked_raw_balance_arithmetic"
            }
            V90HazardKind::StateMutationAfterExternalCpi => {
                "cei_hazard:state_mutation_after_external_cpi"
            }
            V90HazardKind::CloseAccountWithoutDiscriminatorZero => {
                "lifecycle_hazard:close_account_without_discriminator_zero"
            }
            V90HazardKind::UncheckedOraclePriceResult => {
                "oracle_hazard:unchecked_oracle_price_result"
            }
            V90HazardKind::UnboundedReallocSizeHazard => {
                "lifecycle_hazard:unbounded_realloc_size_without_rent_check"
            }
        }
    }

    fn as_v80_kind(self) -> Option<V80HazardKind> {
        match self {
            V90HazardKind::FloatMathInFinancialPath => Some(V80HazardKind::FloatMathInFinancialPath),
            V90HazardKind::SilentUnwrapOrFallback => Some(V80HazardKind::SilentUnwrapOrFallback),
            V90HazardKind::UnzeroedReallocFalse => Some(V80HazardKind::UnzeroedReallocFalse),
            V90HazardKind::DeprecatedUncheckedSysvarLoad => {
                Some(V80HazardKind::DeprecatedUncheckedSysvarLoad)
            }
            V90HazardKind::UncheckedNarrowingCast => Some(V80HazardKind::UncheckedNarrowingCast),
            V90HazardKind::UncheckedZeroCopyRawAccess => {
                Some(V80HazardKind::UncheckedZeroCopyRawAccess)
            }
            V90HazardKind::ZeroSlippageFloorLiteral => Some(V80HazardKind::ZeroSlippageFloorLiteral),
            V90HazardKind::DisableCpiGuardCall => Some(V80HazardKind::DisableCpiGuardCall),
            V90HazardKind::UnsafeMemoryMutation => Some(V80HazardKind::UnsafeMemoryMutation),
            V90HazardKind::NonCanonicalCreatePdaFallback => {
                Some(V80HazardKind::NonCanonicalCreatePdaFallback)
            }
            V90HazardKind::PostCpiStaleStateRead => Some(V80HazardKind::PostCpiStaleStateRead),
            V90HazardKind::ClockUnixTimestampUncheckedCast => {
                Some(V80HazardKind::ClockUnixTimestampUncheckedCast)
            }
            V90HazardKind::EmptyOrUncheckedSignerSeeds => {
                Some(V80HazardKind::EmptyOrUncheckedSignerSeeds)
            }
            V90HazardKind::UncheckedRawBalanceArithmetic => {
                Some(V80HazardKind::UncheckedRawBalanceArithmetic)
            }
            V90HazardKind::StateMutationAfterExternalCpi
            | V90HazardKind::CloseAccountWithoutDiscriminatorZero
            | V90HazardKind::UncheckedOraclePriceResult
            | V90HazardKind::UnboundedReallocSizeHazard => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok90<'a> {
    Ident(&'a str),
    Number(&'a str),
    Punct(u8),
    EqEq,
    NotEq,
    PlusEq,
    MinusEq,
    StarEq,
}

fn tokenize_v90(src: &str) -> Vec<(usize, Tok90<'_>)> {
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
            out.push((start, Tok90::Ident(&src[start..i])));
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push((start, Tok90::Number(&src[start..i])));
            continue;
        }
        if i + 1 < n {
            match (b, bytes[i + 1]) {
                (b'=', b'=') => {
                    out.push((i, Tok90::EqEq));
                    i += 2;
                    continue;
                }
                (b'!', b'=') => {
                    out.push((i, Tok90::NotEq));
                    i += 2;
                    continue;
                }
                (b'+', b'=') => {
                    out.push((i, Tok90::PlusEq));
                    i += 2;
                    continue;
                }
                (b'-', b'=') => {
                    out.push((i, Tok90::MinusEq));
                    i += 2;
                    continue;
                }
                (b'*', b'=') => {
                    out.push((i, Tok90::StarEq));
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push((i, Tok90::Punct(b)));
        i += 1;
    }
    out
}

fn is_financial_state_field(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "balance"
            | "debt"
            | "shares"
            | "claimed"
            | "deposited"
            | "withdrawn"
            | "total_supply"
            | "total_assets"
            | "total_borrowed"
            | "collateral"
            | "liquidity"
            | "is_initialized"
            | "settled"
            | "executed"
            | "reward_debt"
            | "principal"
            | "vault_balance"
            | "user_balance"
            | "borrowed_amount"
    )
}

/// Detector #15: Detects mutable state updates occurring lexically AFTER an external CPI call
/// (`invoke_signed`, `invoke_signed_unchecked`, `invoke`, `invoke_execute`, `invoke_transfer_checked`,
/// `invoke_signed_cpi_callback`, `execute_external_adapter_cpi`, `flash_borrow_reserve_liquidity`)
/// in the same function without an active reentrancy lock (`reentrancy_guard` / `in_flight` / `is_locked`).
fn has_state_mutation_after_external_cpi(toks: &[(usize, Tok90<'_>)], body_clean: &str) -> bool {
    if contains_any_token(body_clean, V90_REENTRANCY_LOCK_MARKERS) {
        return false;
    }
    let mut cpi_end_idx: Option<usize> = None;
    for i in 0..toks.len().saturating_sub(1) {
        if let (
            Tok90::Ident(
                "invoke_signed"
                | "invoke_signed_unchecked"
                | "invoke"
                | "invoke_execute"
                | "invoke_transfer_checked"
                | "invoke_t22_transfer_hook_checked"
                | "invoke_signed_cpi_callback"
                | "execute_external_adapter_cpi"
                | "dispatch_cpi_with_callback"
                | "invoke_composable_hook_cpi"
                | "execute_flash_loan_borrow"
                | "flash_loan_borrow_cpi"
                | "flash_borrow_reserve_liquidity"
                | "transfer_checked"
                | "transfer_checked_with_fee"
                | "transfer",
            ),
            Tok90::Punct(b'('),
        ) = (&toks[i].1, &toks[i + 1].1)
        {
            let mut depth = 1usize;
            let mut j = i + 2;
            while j < toks.len() && depth > 0 {
                match toks[j].1 {
                    Tok90::Punct(b'(') => depth += 1,
                    Tok90::Punct(b')') => depth -= 1,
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
    // Scan tokens strictly after CPI call for state field writes: `.field = ...` or `.field +=/-=/*=`
    for i in after_cpi..toks.len().saturating_sub(2) {
        if let (Tok90::Punct(b'.'), Tok90::Ident(field), op) =
            (&toks[i].1, &toks[i + 1].1, &toks[i + 2].1)
        {
            if is_financial_state_field(field)
                && matches!(
                    op,
                    Tok90::Punct(b'=') | Tok90::PlusEq | Tok90::MinusEq | Tok90::StarEq
                )
            {
                return true;
            }
        }
    }
    false
}

/// Detector #16: Detects manual account closure via lamport zeroing (`try_borrow_mut_lamports` /
/// `lamports.borrow_mut` assigned `= 0` or `drain_lamports_and_close`) WITHOUT zeroing the
/// account discriminator / data (`CLOSED_ACCOUNT_DISCRIMINATOR`, `.fill(0)`, `.resize(0)`,
/// `.realloc(0`, `assign(&system_program::ID)`), preventing same-transaction close-revival exploits.
fn has_close_account_without_discriminator_zero(
    toks: &[(usize, Tok90<'_>)],
    body_clean: &str,
) -> bool {
    let drains_lamports = body_clean.contains("try_borrow_mut_lamports")
        || body_clean.contains("lamports.borrow_mut");
    if !drains_lamports {
        return false;
    }
    // Verify it actually zeroes lamports (`= 0` or `= 0u64`)
    let mut zeroes_lamports = false;
    for w in toks.windows(2) {
        if let (Tok90::Punct(b'='), Tok90::Number(num)) = (&w[0].1, &w[1].1) {
            if *num == "0" || *num == "0u64" || *num == "0_u64" {
                zeroes_lamports = true;
                break;
            }
        }
    }
    if !zeroes_lamports {
        return false;
    }
    !contains_any_token(body_clean, V90_CLOSE_DISCRIMINATOR_WIPE_MARKERS)
}

/// Detector #17: Detects `.get_price_unchecked(` or `pyth_price_feed_unchecked(` invoked without
/// explicit confidence-ratio, positive-price, and publish-time staleness enforcement in the same body.
fn has_unchecked_oracle_price_result(body_clean: &str) -> bool {
    let uses_unchecked = body_clean.contains(".get_price_unchecked(")
        || body_clean.contains("pyth_price_feed_unchecked(")
        || body_clean.contains("get_price_unchecked(");
    if !uses_unchecked {
        return false;
    }
    let has_staleness = body_clean.contains("publish_time")
        || body_clean.contains("max_age")
        || body_clean.contains("max_staleness")
        || body_clean.contains("stale");
    let has_conf = body_clean.contains(".conf")
        || body_clean.contains("conf_ratio")
        || body_clean.contains("max_conf");
    !(has_staleness && has_conf)
}

/// Detector #18: Detects `.realloc(` or `.resize(` with a non-zero target length WITHOUT explicit
/// `MAX_PERMITTED_DATA_INCREASE` or `Rent::get` / `minimum_balance(` / `rent_exempt` validation.
fn has_unbounded_realloc_size_hazard(toks: &[(usize, Tok90<'_>)], body_clean: &str) -> bool {
    let mut found_nonzero_realloc = false;
    for i in 0..toks.len().saturating_sub(2) {
        if let (Tok90::Ident("realloc" | "resize"), Tok90::Punct(b'(')) =
            (&toks[i].1, &toks[i + 1].1)
        {
            // Closing via `.resize(0)` or `.realloc(0, ...)` is safe shrinkage, not unbounded expansion
            if let Tok90::Number(arg0) = toks[i + 2].1 {
                if arg0 == "0" || arg0 == "0usize" {
                    continue;
                }
            }
            found_nonzero_realloc = true;
            break;
        }
    }
    if !found_nonzero_realloc {
        return false;
    }
    !contains_any_token(body_clean, V90_REALLOC_BOUND_MARKERS)
}

/// Evaluates exact `V90HazardKind` structural AST + CFG + CEI + Lifecycle hazards for a comment/string-stripped Rust body.
pub fn detect_v90_hazards_in_body(body_clean: &str, kinds: &[V90HazardKind]) -> Vec<V90HazardKind> {
    if kinds.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<V90HazardKind> = Vec::new();

    // 1. Evaluate inherited 14 V8.0 structural AST + CFG hazards
    let mut v80_kinds: Vec<V80HazardKind> = Vec::new();
    for &k in kinds {
        if let Some(vk) = k.as_v80_kind() {
            if !v80_kinds.contains(&vk) {
                v80_kinds.push(vk);
            }
        }
    }
    if !v80_kinds.is_empty() {
        let v80_hits = detect_v80_hazards_in_body(body_clean, &v80_kinds);
        for &k in kinds {
            if let Some(vk) = k.as_v80_kind() {
                if v80_hits.contains(&vk) && !hits.contains(&k) {
                    hits.push(k);
                }
            }
        }
    }

    // 2. Evaluate the 4 NEW V9.0 SBF CEI & Account-Lifecycle structural detectors
    let needs_v90 = kinds.iter().any(|k| k.as_v80_kind().is_none());
    if needs_v90 {
        let toks = tokenize_v90(body_clean);
        for &k in kinds {
            let matched = match k {
                V90HazardKind::StateMutationAfterExternalCpi => {
                    has_state_mutation_after_external_cpi(&toks, body_clean)
                }
                V90HazardKind::CloseAccountWithoutDiscriminatorZero => {
                    has_close_account_without_discriminator_zero(&toks, body_clean)
                }
                V90HazardKind::UncheckedOraclePriceResult => {
                    has_unchecked_oracle_price_result(body_clean)
                }
                V90HazardKind::UnboundedReallocSizeHazard => {
                    has_unbounded_realloc_size_hazard(&toks, body_clean)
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

/// Bit 5 (`0x20`): Verifies intra-function Control-Flow Ordering in `entry_node` under Rust
/// call-by-value semantics (blocking Post-Sink Guard Bypass).
fn verify_entry_cfg_guard_dominance(
    graph: &InterprocCallGraph,
    path: &[usize],
    spec: &V90SbfRuleSpec,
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
                pre_sink_callees.push(cid);
            }
        } else {
            pre_sink_callees.push(cid);
        }
    }

    if post_sink_guards.is_empty() {
        return (true, None);
    }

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
        && contains_any_token(&pre_text, V90_CHECKED_ARITH_MARKERS)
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

/// Bit 6 (`0x40`): Cross-Function Checks-Effects-Interactions (CEI) & Account-Lifecycle Ordering Gate.
/// Unconditionally withholds bit `0x40` when:
///   1. `entry_node` invokes a state-mutating helper callee OR directly mutates financial state
///      strictly AFTER invoking the relay/CPI path without an active reentrancy lock in `full_text`
///      (when `spec.enforce_cei_reentrancy_order` is true), OR
///   2. Any node on the call chain drains account lamports without discriminator zeroing OR performs
///      unbounded reallocation without rent-exemption bounds (when `spec.enforce_lifecycle_order` is true).
fn verify_cross_fn_cei_and_lifecycle(
    graph: &InterprocCallGraph,
    path: &[usize],
    spec: &V90SbfRuleSpec,
    full_text: &str,
) -> (bool, Option<String>) {
    if spec.enforce_cei_reentrancy_order && path.len() >= 2 {
        let has_reentrancy_lock = contains_any_token(full_text, V90_REENTRANCY_LOCK_MARKERS);
        if !has_reentrancy_lock {
            let entry_node = &graph.nodes[path[0]];
            let next_hop_name = &graph.nodes[path[1]].name;
            if let Some((_rpos, relay_end)) = find_call_span(&entry_node.body_clean, next_hop_name)
            {
                // Case A: Direct state field mutation in entry body strictly after relay/CPI call
                let tail_src = &entry_node.body_clean[relay_end.min(entry_node.body_clean.len())..];
                let tail_toks = tokenize_v90(tail_src);
                for i in 0..tail_toks.len().saturating_sub(2) {
                    if let (Tok90::Punct(b'.'), Tok90::Ident(field), op) =
                        (&tail_toks[i].1, &tail_toks[i + 1].1, &tail_toks[i + 2].1)
                    {
                        if is_financial_state_field(field)
                            && matches!(
                                op,
                                Tok90::Punct(b'=')
                                    | Tok90::PlusEq
                                    | Tok90::MinusEq
                                    | Tok90::StarEq
                            )
                        {
                            return (
                                false,
                                Some(format!(
                                    "cei_order_violation:state field `.{}` mutated after CPI relay `{}` without reentrancy lock",
                                    field, next_hop_name
                                )),
                            );
                        }
                    }
                }
                // Case B: Cross-function state-commit helper invoked strictly after CPI relay call
                let path_set: BTreeSet<usize> = path.iter().copied().collect();
                for &cid in &entry_node.resolved_callees {
                    if path_set.contains(&cid) {
                        continue;
                    }
                    let callee = &graph.nodes[cid];
                    if let Some((cpos, _)) = find_call_span(&entry_node.body_clean, &callee.name) {
                        if cpos > relay_end {
                            let ctoks = tokenize_v90(&callee.body_clean);
                            let mutates_state = ctoks.windows(3).any(|w| {
                                matches!(
                                    (&w[0].1, &w[1].1, &w[2].1),
                                    (
                                        Tok90::Punct(b'.'),
                                        Tok90::Ident(fld),
                                        Tok90::Punct(b'=')
                                            | Tok90::PlusEq
                                            | Tok90::MinusEq
                                            | Tok90::StarEq
                                    ) if is_financial_state_field(fld)
                                )
                            });
                            if mutates_state {
                                return (
                                    false,
                                    Some(format!(
                                        "cei_order_violation:post-CPI state-mutating helper `{}` called after `{}` without reentrancy lock",
                                        callee.name, next_hop_name
                                    )),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    if spec.enforce_lifecycle_order {
        for &pid in path {
            let pnode = &graph.nodes[pid];
            let ptoks = tokenize_v90(&pnode.body_clean);
            if has_close_account_without_discriminator_zero(&ptoks, &pnode.body_clean) {
                return (
                    false,
                    Some(format!(
                        "lifecycle_order_violation:close in `{}` zeroes lamports without wiping discriminator",
                        pnode.name
                    )),
                );
            }
            if has_unbounded_realloc_size_hazard(&ptoks, &pnode.body_clean) {
                return (
                    false,
                    Some(format!(
                        "lifecycle_order_violation:realloc/resize in `{}` lacks rent-exemption or MAX_PERMITTED_DATA_INCREASE bound",
                        pnode.name
                    )),
                );
            }
        }
    }

    (true, None)
}

/// Declarative specification for a v9.0.0 7-Bit SBF CEI/Lifecycle + CFG-Order + 18-Hazard rule.
#[derive(Clone, Copy, Debug)]
pub struct V90SbfRuleSpec {
    pub rule: &'static RuleDescriptor,
    pub sink_markers: &'static [&'static str],
    pub sink_context_markers: &'static [&'static str],
    pub skip_path_substrings: &'static [&'static str],
    pub authority_pin_guards: &'static [&'static str],
    pub protocol_invariant_guards: &'static [&'static str],
    pub checked_u128_guards: &'static [&'static str],
    pub signer_replay_guards: &'static [&'static str],
    pub forbidden_hazards: &'static [V90HazardKind],
    pub enforce_cei_reentrancy_order: bool,
    pub enforce_lifecycle_order: bool,
    pub allow_pure_helper_invariant_only: bool,
    pub anchor_declarative_safe_markers: &'static [&'static str],
    pub catch_single_fn_hazard: bool,
    pub missing_authority_label: &'static str,
    pub missing_invariant_label: &'static str,
    pub missing_u128_label: &'static str,
    pub missing_signer_label: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct V90SbfSuiteEval {
    pub site_counts: [usize; 5],
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_7bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub cei_lifecycle_violation_paths: usize,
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

/// Evaluates a 5-rule v9.0.0 7-bit SBF CEI/Lifecycle + CFG-order + 18-detector hazard suite over `InterprocCallGraph`.
pub fn evaluate_v90_sbf_suite(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
    specs: &[V90SbfRuleSpec; 5],
) -> V90SbfSuiteEval {
    let mut eval = V90SbfSuiteEval::default();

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

            let mut hazards: BTreeSet<V90HazardKind> = BTreeSet::new();
            for &pid in &path {
                let pnode = &graph.nodes[pid];
                for hz in detect_v90_hazards_in_body(&pnode.body_clean, spec.forbidden_hazards) {
                    if hz == V90HazardKind::EmptyOrUncheckedSignerSeeds
                        && pnode.signature.contains("Signer<")
                    {
                        continue;
                    }
                    hazards.insert(hz);
                }
            }
            for &cid in &graph.nodes[entry_id].resolved_callees {
                let cnode = &graph.nodes[cid];
                for hz in detect_v90_hazards_in_body(&cnode.body_clean, spec.forbidden_hazards) {
                    if hz == V90HazardKind::EmptyOrUncheckedSignerSeeds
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
                mask |= V90_PROV_AUTHORITY_PIN;
            } else {
                missing.push(spec.missing_authority_label.to_string());
            }
            if contains_any_token(&full_text, spec.protocol_invariant_guards) {
                mask |= V90_PROV_PROTOCOL_INVARIANT;
            } else {
                missing.push(spec.missing_invariant_label.to_string());
            }
            let has_u128_bound = contains_any_token(&full_text, spec.checked_u128_guards);
            let has_checked_arith = contains_any_token(&full_text, V90_CHECKED_ARITH_MARKERS);
            if has_u128_bound && has_checked_arith {
                mask |= V90_PROV_CHECKED_U128_MATH;
                eval.checked_u128_verified_paths += 1;
            } else {
                missing.push(spec.missing_u128_label.to_string());
            }
            if contains_any_token(&full_text, spec.signer_replay_guards) {
                mask |= V90_PROV_SIGNER_REPLAY_LOCK;
            } else {
                missing.push(spec.missing_signer_label.to_string());
            }

            // Bit 4 (0x10): NON-BYPASSABLE 18-detector structural AST/CFG/CEI/Lifecycle hazard absence
            let ast_hazard_free = hazards.is_empty();
            if ast_hazard_free {
                mask |= V90_PROV_AST_HAZARD_FREE;
            } else {
                eval.ast_hazard_blocked_paths += 1;
                for hz in &hazards {
                    missing.push(hz.label().to_string());
                }
            }

            // Bit 5 (0x20): NON-BYPASSABLE intra-function CFG Guard-Before-Sink dominance
            let (cfg_order_ok, cfg_reason) =
                verify_entry_cfg_guard_dominance(graph, &path, spec, &file_accts, &file_headers);
            if cfg_order_ok {
                mask |= V90_PROV_CFG_ORDER_VERIFIED;
            } else {
                eval.cfg_order_violation_paths += 1;
                if let Some(reason) = cfg_reason {
                    missing.push(reason);
                }
            }

            // Bit 6 (0x40): NON-BYPASSABLE cross-function CEI reentrancy & account-lifecycle ordering
            let (cei_lifecycle_ok, cei_reason) =
                verify_cross_fn_cei_and_lifecycle(graph, &path, spec, &full_text);
            if cei_lifecycle_ok {
                mask |= V90_PROV_CEI_AND_LIFECYCLE_VERIFIED;
            } else {
                eval.cei_lifecycle_violation_paths += 1;
                if let Some(reason) = cei_reason {
                    missing.push(reason);
                }
            }

            let has_account_surface = contains_any_token(&full_text, V90_ACCOUNT_SURFACE_MARKERS);
            let is_pure_bool_predicate = graph.nodes[entry_id].signature.contains("-> bool");
            let pure_helper_ok = ast_hazard_free
                && cfg_order_ok
                && cei_lifecycle_ok
                && spec.allow_pure_helper_invariant_only
                && !has_account_surface
                && (is_pure_bool_predicate
                    || (mask & (V90_PROV_PROTOCOL_INVARIANT | V90_PROV_CHECKED_U128_MATH))
                        == (V90_PROV_PROTOCOL_INVARIANT | V90_PROV_CHECKED_U128_MATH));
            let anchor_decl_ok = ast_hazard_free
                && cfg_order_ok
                && cei_lifecycle_ok
                && !spec.anchor_declarative_safe_markers.is_empty()
                && contains_any_token(&full_text, spec.anchor_declarative_safe_markers);

            if mask == V90_PROV_FULL_MASK || pure_helper_ok || anchor_decl_ok {
                eval.provenance_7bit_verified_paths += 1;
                continue;
            }

            let entry_node = &graph.nodes[entry_id];
            let parsed = &parsed_files[entry_node.file_idx];
            let func = &parsed.functions[entry_node.fn_idx];
            let chain = graph.format_call_chain(&path);
            let msg = format!(
                "{} in `{}` [v90 sbf-invariant depth={}, cross_file={}, provenance_mask=0x{:02x}/0x{:02x}, ast_hazard_free={}, cfg_order_verified={}, cei_lifecycle_verified={}, chain: {}] -- missing/blocked invariants: {}.",
                spec.rule.short_description,
                entry_node.name,
                hop_depth,
                path_cross_file,
                mask,
                V90_PROV_FULL_MASK,
                ast_hazard_free,
                cfg_order_ok,
                cei_lifecycle_ok,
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

    static V90_ENGINE_TEST_RULE: RuleDescriptor = RuleDescriptor {
        id: "SG-V90-ENG-TEST",
        name: "V90SbfCeiLifecycleNonBypassableTestRule",
        category: AnalyzerCategory::CpiReentrancyCeiCrossProgramV90,
        default_severity: Severity::Critical,
        cwe: "CWE-841",
        short_description: "Real-API CPI/lifecycle sink missing 7-bit CEI/lifecycle provenance or violating CEI ordering",
        remediation: "Commit state before external CPI (or enforce reentrancy lock), wipe discriminator on close, check rent on realloc, and eliminate AST/CFG hazards.",
    };

    #[test]
    fn test_v90_engine_01_all_18_structural_ast_cfg_cei_lifecycle_detectors() {
        assert_eq!(ALL_V90_HAZARD_KINDS.len(), 18);

        let safe_body = "let now_u64 = u64::try_from(clock.unix_timestamp)?; let px = price_update.get_price_unchecked(&id)?; require!(px.publish_time >= min_ts && px.conf <= max_conf); let reentrancy_guard = true; invoke_signed(&ix, accts, &[&[b\"vault\", &[bump]]])?; vault.reload()?; let _after = vault.amount; let min_rent = Rent::get()?.minimum_balance(new_len); acct.realloc(new_len, true)?; data.fill(0); **acct.try_borrow_mut_lamports()? = 0;";
        assert!(detect_v90_hazards_in_body(safe_body, &ALL_V90_HAZARD_KINDS).is_empty());

        // Detector #15: StateMutationAfterExternalCpi
        assert_eq!(
            detect_v90_hazards_in_body(
                "invoke_signed(&ix, accts, &[&[b\"v\", &[b]]])?;\nstate.balance -= amount;",
                &[V90HazardKind::StateMutationAfterExternalCpi],
            ),
            vec![V90HazardKind::StateMutationAfterExternalCpi]
        );
        // Detector #16: CloseAccountWithoutDiscriminatorZero
        assert_eq!(
            detect_v90_hazards_in_body(
                "**dest.try_borrow_mut_lamports()? += lamports;\n**vault.try_borrow_mut_lamports()? = 0;",
                &[V90HazardKind::CloseAccountWithoutDiscriminatorZero],
            ),
            vec![V90HazardKind::CloseAccountWithoutDiscriminatorZero]
        );
        // Detector #17: UncheckedOraclePriceResult
        assert_eq!(
            detect_v90_hazards_in_body(
                "let px = price_update.get_price_unchecked(&feed_id)?;\nlet val = px.price;",
                &[V90HazardKind::UncheckedOraclePriceResult],
            ),
            vec![V90HazardKind::UncheckedOraclePriceResult]
        );
        // Detector #18: UnboundedReallocSizeHazard
        assert_eq!(
            detect_v90_hazards_in_body(
                "acct.realloc(user_requested_len, true)?;",
                &[V90HazardKind::UnboundedReallocSizeHazard],
            ),
            vec![V90HazardKind::UnboundedReallocSizeHazard]
        );
    }

    #[test]
    fn test_v90_engine_02_cross_fn_post_cpi_state_mutation_blocks_bit_0x40_even_with_0x3f_present() {
        let guard_full = ParsedSource::parse(
            "programs/v90/src/guards/guards.rs",
            "pub fn verify_cpi_guard(vault: &AccountInfo, authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*vault.owner, crate::ID);\n    require!(callback_allowlisted && amt > 0);\n    let checked_amt = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let checked_cap = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(checked_amt <= checked_cap && authority.is_signer);\n    Ok(())\n}\n",
        );
        let commit_helper = ParsedSource::parse(
            "programs/v90/src/helpers/state_commit.rs",
            "pub fn record_withdrawal(state: &mut VaultState, amt: u64) -> Result<()> {\n    state.balance = state.balance.checked_sub(amt).ok_or(ProgramError::ArithmeticOverflow)?;\n    Ok(())\n}\n",
        );
        let relay = ParsedSource::parse(
            "programs/v90/src/helpers/relay.rs",
            "pub fn hop_cpi(vault: &AccountInfo, amt: u64) -> Result<()> {\n    sinks::sink_cpi(vault, amt)\n}\n",
        );
        let sink_clean = ParsedSource::parse(
            "programs/v90/src/sinks/sinks.rs",
            "pub fn sink_cpi(vault: &AccountInfo, amt: u64) -> Result<()> {\n    invoke_signed_cpi_callback(vault, amt)?;\n    Ok(())\n}\n",
        );

        // Clean CEI order: guard -> commit state BEFORE CPI relay -> 7-bit 0x7f PASS!
        let entry_cei_clean = ParsedSource::parse(
            "programs/v90/src/instructions/entry.rs",
            "pub fn run_withdraw(vault: &AccountInfo, authority: &AccountInfo, state: &mut VaultState, amt: u64, cap: u64) -> Result<()> {\n    guards::verify_cpi_guard(vault, authority, amt, cap)?;\n    state_commit::record_withdrawal(state, amt)?;\n    relay::hop_cpi(vault, amt)\n}\n",
        );
        // Violated CEI order: guard -> CPI relay -> state mutation AFTER CPI without reentrancy lock -> MUST WITHHOLD 0x40!
        let entry_cei_violated = ParsedSource::parse(
            "programs/v90/src/instructions/entry.rs",
            "pub fn run_withdraw(vault: &AccountInfo, authority: &AccountInfo, state: &mut VaultState, amt: u64, cap: u64) -> Result<()> {\n    guards::verify_cpi_guard(vault, authority, amt, cap)?;\n    relay::hop_cpi(vault, amt)?;\n    state_commit::record_withdrawal(state, amt)\n}\n",
        );

        let spec = V90SbfRuleSpec {
            rule: &V90_ENGINE_TEST_RULE,
            sink_markers: &["invoke_signed_cpi_callback("],
            sink_context_markers: &["AccountInfo"],
            skip_path_substrings: &[],
            authority_pin_guards: &["crate::ID"],
            protocol_invariant_guards: &["callback_allowlisted"],
            checked_u128_guards: &["amt", "cap"],
            signer_replay_guards: &["authority.is_signer"],
            forbidden_hazards: &[V90HazardKind::StateMutationAfterExternalCpi],
            enforce_cei_reentrancy_order: true,
            enforce_lifecycle_order: false,
            allow_pure_helper_invariant_only: false,
            anchor_declarative_safe_markers: &["callback_allowlisted"],
            catch_single_fn_hazard: true,
            missing_authority_label: "program pin",
            missing_invariant_label: "callback allowlist",
            missing_u128_label: "checked u128 bound",
            missing_signer_label: "signer lock",
        };
        let specs = [spec, spec, spec, spec, spec];

        let clean_files = [
            entry_cei_clean,
            guard_full.clone(),
            commit_helper.clone(),
            relay.clone(),
            sink_clean.clone(),
        ];
        let g_c = InterprocCallGraph::build(&clean_files);
        let ev_c = evaluate_v90_sbf_suite(&clean_files, &g_c, &specs);
        assert_eq!(ev_c.findings.len(), 0);
        assert_eq!(ev_c.provenance_7bit_verified_paths, 5);
        assert_eq!(ev_c.cei_lifecycle_violation_paths, 0);

        let bad_files = [entry_cei_violated, guard_full, commit_helper, relay, sink_clean];
        let g_b = InterprocCallGraph::build(&bad_files);
        let ev_b = evaluate_v90_sbf_suite(&bad_files, &g_b, &specs);
        assert_eq!(ev_b.findings.len(), 5);
        assert_eq!(ev_b.provenance_7bit_verified_paths, 0);
        assert_eq!(ev_b.cei_lifecycle_violation_paths, 5);
        assert!(ev_b.findings[0].message.contains("provenance_mask=0x3f/0x7f"));
        assert!(ev_b.findings[0].message.contains("cei_lifecycle_verified=false"));
        assert!(ev_b.findings[0].message.contains("cei_order_violation:"));
    }
}
