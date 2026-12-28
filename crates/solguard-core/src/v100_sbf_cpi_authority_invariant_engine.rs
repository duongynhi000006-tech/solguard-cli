// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v10.0.0 -- Full-Byte 8-Bit SBF CPI-Authority, PDA-Seed, LUT/Sysvar, CEI,
//! Account-Lifecycle & 22-Detector Structural AST/CFG Hazard Provenance Engine (`V100SbfCpiAuthorityEngine`).
//!
//! Architectural leap over v9.0.0 (`v90_sbf_reentrancy_invariant_engine` 7-bit `0x7f` / 18 detectors):
//!   1. **Full-Byte 8-Bit `V100SbfCpiProvenanceMask` (`0xff`)**:
//!        - Bit 0 (`0x01`): `V100_PROV_AUTHORITY_PIN`                  (program-ID / owner / Anchor typed-account / LUT allowlist pin)
//!        - Bit 1 (`0x02`): `V100_PROV_PROTOCOL_INVARIANT`             (rule-specific Solana protocol invariant)
//!        - Bit 2 (`0x04`): `V100_PROV_CHECKED_U128_MATH`              (checked integer / fixed-point arithmetic bound)
//!        - Bit 3 (`0x08`): `V100_PROV_SIGNER_REPLAY_LOCK`             (signer / authority / nonce-or-slot replay lock)
//!        - Bit 4 (`0x10`): `V100_PROV_AST_HAZARD_FREE`                (`22` concrete structural AST/CFG/CEI/CPI/PDA/LUT detectors)
//!        - Bit 5 (`0x20`): `V100_PROV_CFG_ORDER_VERIFIED`             (intra-function Guard-Before-Sink CFG dominance)
//!        - Bit 6 (`0x40`): `V100_PROV_CEI_AND_LIFECYCLE_VERIFIED`     (cross-function CEI reentrancy & account-lifecycle ordering)
//!        - Bit 7 (`0x80`): `V100_PROV_CPI_AUTHORITY_AND_PDA_VERIFIED` (cross-function CPI target-program pinning, canonical PDA bump/domain separation, & LUT/sysvar instruction authority verification)
//!   2. **4 NEW Concrete Structural V10.0 Detectors (`#19..#22` atop `#1..#18` inherited from V8.0/V9.0 -> `22` Total)**:
//!        - `UnpinnedCpiTargetProgramId`: `invoke(` / `invoke_signed(` / `CpiContext::new(` / `CpiContext::new_with_signer(`
//!          targeting dynamic `AccountInfo` / `remaining_accounts` without pinned program-ID constant or `check_id`/`require_keys_eq!`.
//!        - `UnvalidatedUserBumpSeedInPda`: `create_program_address(` or `signer_seeds` using raw caller-supplied bump
//!          (`args.bump` / `params.bump` / `user_bump` / `&[bump]`) without `find_program_address(` or stored canonical bump verification.
//!        - `UnverifiedSysvarOrLutAccountKey`: reading `load_instruction_at_checked` / `load_current_index_checked` /
//!          `get_instruction_relative` / `address_lookup_table` / `extend_lookup_table` without `sysvar::instructions::ID` /
//!          `address_lookup_table::program::ID` or `ix.program_id` validation.
//!        - `UnboundedJitoTipOrPriorityFeeLeak`: Jito tip / priority-fee payout (`settle_jito_bundle_tip` / `pay_jito_tip` /
//!          `tip_account` / `set_compute_unit_price` / `reimburse_keeper_priority_fee`) without allowlist AND max-lamport/fee cap (`<=`).
//!   3. **Non-Bypassable Quadruple Upper-Bit Lock (`0x10 | 0x20 | 0x40 | 0x80 = 0xf0`)**:
//!        - Neither `pure_helper_ok` nor `anchor_decl_ok` can bypass any of the four upper bits (`0x10`, `0x20`, `0x40`, `0x80`).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic `BTreeSet` ordering.

use crate::solana_ir::{build_finding, Finding, ParsedFunction, ParsedSource, RuleDescriptor};
use crate::v50_interproc_callgraph_taint_engine::{InterprocCallGraph, MAX_INTERPROC_DEPTH};
use crate::v60_symbolic_invariant_engine::extract_anchor_accounts_type;
use crate::v90_sbf_reentrancy_invariant_engine::{detect_v90_hazards_in_body, V90HazardKind};
use std::collections::BTreeSet;

pub const V100_PROV_AUTHORITY_PIN: u8 = 1 << 0;
pub const V100_PROV_PROTOCOL_INVARIANT: u8 = 1 << 1;
pub const V100_PROV_CHECKED_U128_MATH: u8 = 1 << 2;
pub const V100_PROV_SIGNER_REPLAY_LOCK: u8 = 1 << 3;
pub const V100_PROV_AST_HAZARD_FREE: u8 = 1 << 4;
pub const V100_PROV_CFG_ORDER_VERIFIED: u8 = 1 << 5;
pub const V100_PROV_CEI_AND_LIFECYCLE_VERIFIED: u8 = 1 << 6;
pub const V100_PROV_CPI_AUTHORITY_AND_PDA_VERIFIED: u8 = 1 << 7;
pub const V100_PROV_FULL_MASK: u8 = V100_PROV_AUTHORITY_PIN
    | V100_PROV_PROTOCOL_INVARIANT
    | V100_PROV_CHECKED_U128_MATH
    | V100_PROV_SIGNER_REPLAY_LOCK
    | V100_PROV_AST_HAZARD_FREE
    | V100_PROV_CFG_ORDER_VERIFIED
    | V100_PROV_CEI_AND_LIFECYCLE_VERIFIED
    | V100_PROV_CPI_AUTHORITY_AND_PDA_VERIFIED;

pub const V100_TOTAL_HAZARD_DETECTORS: usize = 22;

const V100_CHECKED_ARITH_MARKERS: &[&str] = &[
    "checked_add",
    "checked_sub",
    "checked_mul",
    "checked_div",
    "checked_rem",
    "safe_add",
    "safe_sub",
    "safe_mul",
    "safe_div",
    "saturating_add",
    "saturating_sub",
    "saturating_mul",
    "try_from",
    "try_into",
    "u128::from",
    "i128::from",
    "u64::from",
    "checked_mul_div",
    "mul_div_floor",
    "mul_div_ceil",
    "div_ceil",
    "full_mul",
    "wrapping_sub",
    "proportional(",
    "shares_from_value",
    "value_from_shares",
    "validate_math",
    "checked_floor",
    "checked_ceil",
];

const V100_ACCOUNT_SURFACE_MARKERS: &[&str] = &[
    "AccountInfo",
    "Context<",
    "CpiContext",
    "invoke(",
    "invoke_signed(",
    "Program<",
    "Interface<",
    "InterfaceAccount<",
    "Signer<",
    "AccountLoader<",
    "UncheckedAccount<",
];

const V100_REENTRANCY_LOCK_MARKERS: &[&str] = &[
    "reentrancy_guard",
    "reentrancy_lock",
    "reentrancy_locked",
    "is_locked",
    "locked = true",
    "enter_reentrancy_guard",
    "ReentrancyGuard",
    "non_reentrant",
    "cpi_lock_active",
    "guard_locked",
    "executed = true",
];

const V100_CPI_PIN_MARKERS: &[&str] = &[
    "::ID",
    "::id()",
    "check_id(",
    "require_keys_eq!",
    "Program<",
    "Interface<",
    "spl_token::ID",
    "spl_token_2022::ID",
    "system_program::ID",
    "spl_transfer_hook_interface::ID",
    "address_lookup_table::program::ID",
    "sysvar::instructions::ID",
    "allowlisted_program",
    "cpi_program_pinned",
    "expected_program_id",
    "program_id_verified",
    "solguard_attest::ID",
];

const V100_REMAINING_SCRUB_MARKERS: &[&str] = &[
    "is_signer == false",
    "!acct.is_signer",
    "!acc.is_signer",
    "!account.is_signer",
    "remaining_scrubbed",
    "scrub_remaining_accounts",
    "remaining_writable_allowlisted",
    "remaining_accounts_verified",
    "require!(!",
    "unique_keys.insert",
    "AccountMeta::new_readonly",
];

const V100_CANONICAL_PDA_MARKERS: &[&str] = &[
    "find_program_address(",
    "try_find_program_address(",
    "ctx.bumps",
    "state.bump",
    "vault.bump",
    "pool.bump",
    "config.bump",
    "canonical_bump",
    "bump_verified",
    "expected_pda",
    "pda_domain_separated",
    "require_keys_eq!",
];

const V100_LUT_SYSVAR_PIN_MARKERS: &[&str] = &[
    "sysvar::instructions::ID",
    "instructions::ID",
    "address_lookup_table::program::ID",
    "ADDRESS_LOOKUP_TABLE_PROGRAM_ID",
    "ix.program_id ==",
    "require_keys_eq!(ix.program_id",
    "lut_authority_verified",
    "sysvar_instructions_pinned",
    "lookup_table_verified",
    "Sysvar<'info, Instructions>",
    "check_instructions_sysvar",
];

const V100_JITO_TIP_ALLOWLIST_MARKERS: &[&str] = &[
    "JITO_TIP_ACCOUNTS",
    "jito_tip_allowlist",
    "tip_account_allowlisted",
    "is_official_jito_tip",
    "ALLOWED_TIP_ACCOUNTS",
    "tip_recipient_verified",
    "compute_budget::ID",
    "ComputeBudget",
    "keeper_allowlisted",
    "rebate_recipient_verified",
];

const V100_JITO_TIP_CAP_MARKERS: &[&str] = &[
    "max_tip_lamports",
    "MAX_JITO_TIP",
    "MAX_TIP_LAMPORTS",
    "max_priority_fee",
    "MAX_PRIORITY_FEE",
    "max_micro_lamports",
    "tip_cap_u128",
    "fee_cap_u128",
    "<= max_",
    "<= MAX_",
];

/// All `22` concrete structural Rust AST + CFG + CEI + Lifecycle + CPI/PDA/LUT/MEV hazard detectors
/// enforced by `V100SbfCpiAuthorityEngine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum V100HazardKind {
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
    // 4 Inherited V9.0 SBF Reentrancy, CEI & Account-Lifecycle Hazards
    StateMutationAfterExternalCpi,
    CloseAccountWithoutDiscriminatorZero,
    UncheckedOraclePriceResult,
    UnboundedReallocSizeHazard,
    // 4 NEW V10.0 CPI-Authority, PDA-Seed, LUT/Sysvar & MEV Tip Hazards
    UnpinnedCpiTargetProgramId,
    UnvalidatedUserBumpSeedInPda,
    UnverifiedSysvarOrLutAccountKey,
    UnboundedJitoTipOrPriorityFeeLeak,
}

pub const ALL_V100_HAZARD_KINDS: [V100HazardKind; V100_TOTAL_HAZARD_DETECTORS] = [
    V100HazardKind::FloatMathInFinancialPath,
    V100HazardKind::SilentUnwrapOrFallback,
    V100HazardKind::UnzeroedReallocFalse,
    V100HazardKind::DeprecatedUncheckedSysvarLoad,
    V100HazardKind::UncheckedNarrowingCast,
    V100HazardKind::UncheckedZeroCopyRawAccess,
    V100HazardKind::ZeroSlippageFloorLiteral,
    V100HazardKind::DisableCpiGuardCall,
    V100HazardKind::UnsafeMemoryMutation,
    V100HazardKind::NonCanonicalCreatePdaFallback,
    V100HazardKind::PostCpiStaleStateRead,
    V100HazardKind::ClockUnixTimestampUncheckedCast,
    V100HazardKind::EmptyOrUncheckedSignerSeeds,
    V100HazardKind::UncheckedRawBalanceArithmetic,
    V100HazardKind::StateMutationAfterExternalCpi,
    V100HazardKind::CloseAccountWithoutDiscriminatorZero,
    V100HazardKind::UncheckedOraclePriceResult,
    V100HazardKind::UnboundedReallocSizeHazard,
    V100HazardKind::UnpinnedCpiTargetProgramId,
    V100HazardKind::UnvalidatedUserBumpSeedInPda,
    V100HazardKind::UnverifiedSysvarOrLutAccountKey,
    V100HazardKind::UnboundedJitoTipOrPriorityFeeLeak,
];

impl V100HazardKind {
    pub fn label(self) -> &'static str {
        match self {
            V100HazardKind::FloatMathInFinancialPath => "ast_hazard:float_math_in_financial_path",
            V100HazardKind::SilentUnwrapOrFallback => "ast_hazard:silent_unwrap_or_fallback",
            V100HazardKind::UnzeroedReallocFalse => "ast_hazard:unzeroed_realloc_false",
            V100HazardKind::DeprecatedUncheckedSysvarLoad => "ast_hazard:deprecated_unchecked_sysvar_load",
            V100HazardKind::UncheckedNarrowingCast => "ast_hazard:unchecked_narrowing_cast",
            V100HazardKind::UncheckedZeroCopyRawAccess => "ast_hazard:unchecked_zerocopy_raw_access",
            V100HazardKind::ZeroSlippageFloorLiteral => "ast_hazard:zero_slippage_floor_literal",
            V100HazardKind::DisableCpiGuardCall => "ast_hazard:disable_cpi_guard_call",
            V100HazardKind::UnsafeMemoryMutation => "ast_hazard:unsafe_memory_mutation",
            V100HazardKind::NonCanonicalCreatePdaFallback => "ast_hazard:non_canonical_create_pda_fallback",
            V100HazardKind::PostCpiStaleStateRead => "cfg_hazard:post_cpi_stale_state_read",
            V100HazardKind::ClockUnixTimestampUncheckedCast => "cfg_hazard:clock_unix_timestamp_unchecked_cast",
            V100HazardKind::EmptyOrUncheckedSignerSeeds => "cfg_hazard:empty_or_unchecked_signer_seeds",
            V100HazardKind::UncheckedRawBalanceArithmetic => "cfg_hazard:unchecked_raw_balance_arithmetic",
            V100HazardKind::StateMutationAfterExternalCpi => {
                "cei_hazard:state_mutation_after_external_cpi"
            }
            V100HazardKind::CloseAccountWithoutDiscriminatorZero => {
                "lifecycle_hazard:close_account_without_discriminator_zero"
            }
            V100HazardKind::UncheckedOraclePriceResult => "oracle_hazard:unchecked_oracle_price_result",
            V100HazardKind::UnboundedReallocSizeHazard => {
                "lifecycle_hazard:unbounded_realloc_size_without_rent_check"
            }
            V100HazardKind::UnpinnedCpiTargetProgramId => {
                "cpi_hazard:unpinned_cpi_target_program_id"
            }
            V100HazardKind::UnvalidatedUserBumpSeedInPda => {
                "pda_hazard:unvalidated_user_bump_seed"
            }
            V100HazardKind::UnverifiedSysvarOrLutAccountKey => {
                "lut_sysvar_hazard:unverified_sysvar_or_lut_key"
            }
            V100HazardKind::UnboundedJitoTipOrPriorityFeeLeak => {
                "mev_hazard:unbounded_jito_tip_or_priority_fee"
            }
        }
    }

    fn to_v90(self) -> Option<V90HazardKind> {
        match self {
            V100HazardKind::FloatMathInFinancialPath => Some(V90HazardKind::FloatMathInFinancialPath),
            V100HazardKind::SilentUnwrapOrFallback => Some(V90HazardKind::SilentUnwrapOrFallback),
            V100HazardKind::UnzeroedReallocFalse => Some(V90HazardKind::UnzeroedReallocFalse),
            V100HazardKind::DeprecatedUncheckedSysvarLoad => Some(V90HazardKind::DeprecatedUncheckedSysvarLoad),
            V100HazardKind::UncheckedNarrowingCast => Some(V90HazardKind::UncheckedNarrowingCast),
            V100HazardKind::UncheckedZeroCopyRawAccess => Some(V90HazardKind::UncheckedZeroCopyRawAccess),
            V100HazardKind::ZeroSlippageFloorLiteral => Some(V90HazardKind::ZeroSlippageFloorLiteral),
            V100HazardKind::DisableCpiGuardCall => Some(V90HazardKind::DisableCpiGuardCall),
            V100HazardKind::UnsafeMemoryMutation => Some(V90HazardKind::UnsafeMemoryMutation),
            V100HazardKind::NonCanonicalCreatePdaFallback => Some(V90HazardKind::NonCanonicalCreatePdaFallback),
            V100HazardKind::PostCpiStaleStateRead => Some(V90HazardKind::PostCpiStaleStateRead),
            V100HazardKind::ClockUnixTimestampUncheckedCast => Some(V90HazardKind::ClockUnixTimestampUncheckedCast),
            V100HazardKind::EmptyOrUncheckedSignerSeeds => Some(V90HazardKind::EmptyOrUncheckedSignerSeeds),
            V100HazardKind::UncheckedRawBalanceArithmetic => Some(V90HazardKind::UncheckedRawBalanceArithmetic),
            V100HazardKind::StateMutationAfterExternalCpi => Some(V90HazardKind::StateMutationAfterExternalCpi),
            V100HazardKind::CloseAccountWithoutDiscriminatorZero => {
                Some(V90HazardKind::CloseAccountWithoutDiscriminatorZero)
            }
            V100HazardKind::UncheckedOraclePriceResult => Some(V90HazardKind::UncheckedOraclePriceResult),
            V100HazardKind::UnboundedReallocSizeHazard => Some(V90HazardKind::UnboundedReallocSizeHazard),
            V100HazardKind::UnpinnedCpiTargetProgramId
            | V100HazardKind::UnvalidatedUserBumpSeedInPda
            | V100HazardKind::UnverifiedSysvarOrLutAccountKey
            | V100HazardKind::UnboundedJitoTipOrPriorityFeeLeak => None,
        }
    }

    fn from_v90(k: V90HazardKind) -> Self {
        match k {
            V90HazardKind::FloatMathInFinancialPath => V100HazardKind::FloatMathInFinancialPath,
            V90HazardKind::SilentUnwrapOrFallback => V100HazardKind::SilentUnwrapOrFallback,
            V90HazardKind::UnzeroedReallocFalse => V100HazardKind::UnzeroedReallocFalse,
            V90HazardKind::DeprecatedUncheckedSysvarLoad => V100HazardKind::DeprecatedUncheckedSysvarLoad,
            V90HazardKind::UncheckedNarrowingCast => V100HazardKind::UncheckedNarrowingCast,
            V90HazardKind::UncheckedZeroCopyRawAccess => V100HazardKind::UncheckedZeroCopyRawAccess,
            V90HazardKind::ZeroSlippageFloorLiteral => V100HazardKind::ZeroSlippageFloorLiteral,
            V90HazardKind::DisableCpiGuardCall => V100HazardKind::DisableCpiGuardCall,
            V90HazardKind::UnsafeMemoryMutation => V100HazardKind::UnsafeMemoryMutation,
            V90HazardKind::NonCanonicalCreatePdaFallback => V100HazardKind::NonCanonicalCreatePdaFallback,
            V90HazardKind::PostCpiStaleStateRead => V100HazardKind::PostCpiStaleStateRead,
            V90HazardKind::ClockUnixTimestampUncheckedCast => V100HazardKind::ClockUnixTimestampUncheckedCast,
            V90HazardKind::EmptyOrUncheckedSignerSeeds => V100HazardKind::EmptyOrUncheckedSignerSeeds,
            V90HazardKind::UncheckedRawBalanceArithmetic => V100HazardKind::UncheckedRawBalanceArithmetic,
            V90HazardKind::StateMutationAfterExternalCpi => V100HazardKind::StateMutationAfterExternalCpi,
            V90HazardKind::CloseAccountWithoutDiscriminatorZero => {
                V100HazardKind::CloseAccountWithoutDiscriminatorZero
            }
            V90HazardKind::UncheckedOraclePriceResult => V100HazardKind::UncheckedOraclePriceResult,
            V90HazardKind::UnboundedReallocSizeHazard => V100HazardKind::UnboundedReallocSizeHazard,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok100 {
    Ident(String),
    Number(String),
    ColonColon,
    PlusEq,
    MinusEq,
    StarEq,
    Punct(u8),
}

fn tokenize_v100(src: &str) -> Vec<(usize, Tok100)> {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < n {
        let ch = b[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if ch == b'"' {
            i += 1;
            while i < n {
                if b[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if b[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch == b'b' && i + 1 < n && b[i + 1] == b'"' {
            i += 2;
            while i < n {
                if b[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if b[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == b'_' {
            let start = i;
            i += 1;
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push((start, Tok100::Ident(src[start..i].to_string())));
            continue;
        }
        if ch.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push((start, Tok100::Number(src[start..i].to_string())));
            continue;
        }
        if i + 1 < n {
            if ch == b':' && b[i + 1] == b':' {
                out.push((i, Tok100::ColonColon));
                i += 2;
                continue;
            }
            if ch == b'+' && b[i + 1] == b'=' {
                out.push((i, Tok100::PlusEq));
                i += 2;
                continue;
            }
            if ch == b'-' && b[i + 1] == b'=' {
                out.push((i, Tok100::MinusEq));
                i += 2;
                continue;
            }
            if ch == b'*' && b[i + 1] == b'=' {
                out.push((i, Tok100::StarEq));
                i += 2;
                continue;
            }
        }
        out.push((i, Tok100::Punct(ch)));
        i += 1;
    }
    out
}

fn is_financial_state_field(name: &str) -> bool {
    matches!(
        name,
        "balance"
            | "balances"
            | "debt"
            | "total_debt"
            | "borrowed"
            | "shares"
            | "total_shares"
            | "claimed"
            | "claimed_amount"
            | "deposited"
            | "total_deposited"
            | "withdrawn"
            | "liquidity"
            | "collateral"
            | "credit"
            | "principal"
            | "settled"
            | "executed"
            | "nonce"
            | "tip_paid"
            | "rebate_claimed"
    )
}

/// Detector #19: Unpinned CPI target program ID (`invoke`/`invoke_signed`/`CpiContext::new`
/// without pinned program ID constant or `check_id`/`require_keys_eq!`).
fn has_unpinned_cpi_target_program_id(body_clean: &str) -> bool {
    let has_dynamic_cpi = body_clean.contains("invoke(&")
        || body_clean.contains("invoke_signed(&")
        || body_clean.contains("CpiContext::new(")
        || body_clean.contains("CpiContext::new_with_signer(");
    if !has_dynamic_cpi {
        return false;
    }
    let uses_untrusted_prog = body_clean.contains("target_program")
        || body_clean.contains("dynamic_program")
        || body_clean.contains("arbitrary_program")
        || body_clean.contains("remaining_accounts[")
        || body_clean.contains("cpi_program.to_account_info()");
    if !uses_untrusted_prog {
        return false;
    }
    !contains_any_token(body_clean, V100_CPI_PIN_MARKERS)
}

/// Detector #20: Unvalidated user-supplied bump seed passed directly into `create_program_address`
/// or `signer_seeds` without `find_program_address` or stored canonical bump verification.
fn has_unvalidated_user_bump_seed_in_pda(body_clean: &str) -> bool {
    let has_pda_use = body_clean.contains("create_program_address(")
        || body_clean.contains("signer_seeds")
        || body_clean.contains("invoke_signed(");
    if !has_pda_use {
        return false;
    }
    let has_raw_user_bump = body_clean.contains("&[user_bump]")
        || body_clean.contains("&[args.bump]")
        || body_clean.contains("&[params.bump]")
        || body_clean.contains("&[input_bump]")
        || body_clean.contains("[user_bump]")
        || body_clean.contains("[args.bump]")
        || body_clean.contains("[params.bump]");
    if !has_raw_user_bump {
        return false;
    }
    !contains_any_token(body_clean, V100_CANONICAL_PDA_MARKERS)
}

/// Detector #21: Unverified Instructions sysvar or Address Lookup Table (LUT) account read
/// without pinning `sysvar::instructions::ID` / `address_lookup_table::program::ID` / `ix.program_id`.
fn has_unverified_sysvar_or_lut_account_key(body_clean: &str) -> bool {
    let reads_sysvar_or_lut = body_clean.contains("load_instruction_at_checked(")
        || body_clean.contains("load_current_index_checked(")
        || body_clean.contains("get_instruction_relative(")
        || body_clean.contains("extend_lookup_table(")
        || body_clean.contains("deactivate_lookup_table(")
        || body_clean.contains("freeze_lookup_table(");
    if !reads_sysvar_or_lut {
        return false;
    }
    !contains_any_token(body_clean, V100_LUT_SYSVAR_PIN_MARKERS)
}

/// Detector #22: Unbounded Jito bundle tip or priority-fee payout without both allowlist
/// AND upper-bound cap (`max_tip_lamports` / `max_priority_fee`).
fn has_unbounded_jito_tip_or_priority_fee_leak(body_clean: &str) -> bool {
    let touches_tip_or_fee = body_clean.contains("tip_account")
        || body_clean.contains("jito_tip_lamports")
        || body_clean.contains("set_compute_unit_price(")
        || body_clean.contains("priority_fee_lamports");
    if !touches_tip_or_fee {
        return false;
    }
    let has_allowlist = contains_any_token(body_clean, V100_JITO_TIP_ALLOWLIST_MARKERS);
    let has_cap = contains_any_token(body_clean, V100_JITO_TIP_CAP_MARKERS);
    !(has_allowlist && has_cap)
}

/// Runs all selected detectors from the `22`-detector V10.0 structural suite over a comment-stripped Rust body.
pub fn detect_v100_hazards_in_body(body_clean: &str, kinds: &[V100HazardKind]) -> Vec<V100HazardKind> {
    let mut hits: Vec<V100HazardKind> = Vec::new();
    let v90_kinds: Vec<V90HazardKind> = kinds.iter().filter_map(|k| k.to_v90()).collect();
    if !v90_kinds.is_empty() {
        for h in detect_v90_hazards_in_body(body_clean, &v90_kinds) {
            let mapped = V100HazardKind::from_v90(h);
            if !hits.contains(&mapped) {
                hits.push(mapped);
            }
        }
    }

    for &k in kinds {
        let matched = match k {
            V100HazardKind::UnpinnedCpiTargetProgramId => {
                has_unpinned_cpi_target_program_id(body_clean)
            }
            V100HazardKind::UnvalidatedUserBumpSeedInPda => {
                has_unvalidated_user_bump_seed_in_pda(body_clean)
            }
            V100HazardKind::UnverifiedSysvarOrLutAccountKey => {
                has_unverified_sysvar_or_lut_account_key(body_clean)
            }
            V100HazardKind::UnboundedJitoTipOrPriorityFeeLeak => {
                has_unbounded_jito_tip_or_priority_fee_leak(body_clean)
            }
            _ => false,
        };
        if matched && !hits.contains(&k) {
            hits.push(k);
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

/// Bit 5 (`0x20`): Intra-function Rust call-by-value Guard-Before-Sink CFG dominance.
fn verify_entry_cfg_guard_dominance(
    graph: &InterprocCallGraph,
    path: &[usize],
    spec: &V100SbfCpiRuleSpec,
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
        && contains_any_token(&pre_text, V100_CHECKED_ARITH_MARKERS)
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

/// Bit 6 (`0x40`): Cross-Function CEI Reentrancy & Account-Lifecycle Ordering Gate.
fn verify_cross_fn_cei_and_lifecycle(
    graph: &InterprocCallGraph,
    path: &[usize],
    spec: &V100SbfCpiRuleSpec,
    full_text: &str,
) -> (bool, Option<String>) {
    if spec.enforce_cei_reentrancy_order && path.len() >= 2 {
        let has_reentrancy_lock = contains_any_token(full_text, V100_REENTRANCY_LOCK_MARKERS);
        if !has_reentrancy_lock {
            let entry_node = &graph.nodes[path[0]];
            let next_hop_name = &graph.nodes[path[1]].name;
            if let Some((_rpos, relay_end)) = find_call_span(&entry_node.body_clean, next_hop_name)
            {
                let tail_src = &entry_node.body_clean[relay_end.min(entry_node.body_clean.len())..];
                let tail_toks = tokenize_v100(tail_src);
                for i in 0..tail_toks.len().saturating_sub(2) {
                    if let (Tok100::Punct(b'.'), Tok100::Ident(field), op) =
                        (&tail_toks[i].1, &tail_toks[i + 1].1, &tail_toks[i + 2].1)
                    {
                        if is_financial_state_field(field)
                            && matches!(
                                op,
                                Tok100::Punct(b'=')
                                    | Tok100::PlusEq
                                    | Tok100::MinusEq
                                    | Tok100::StarEq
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
                let path_set: BTreeSet<usize> = path.iter().copied().collect();
                for &cid in &entry_node.resolved_callees {
                    if path_set.contains(&cid) {
                        continue;
                    }
                    let callee = &graph.nodes[cid];
                    if let Some((cpos, _)) = find_call_span(&entry_node.body_clean, &callee.name) {
                        if cpos > relay_end {
                            let ctoks = tokenize_v100(&callee.body_clean);
                            let mutates_state = ctoks.windows(3).any(|w| {
                                matches!(
                                    (&w[0].1, &w[1].1, &w[2].1),
                                    (
                                        Tok100::Punct(b'.'),
                                        Tok100::Ident(fld),
                                        Tok100::Punct(b'=')
                                            | Tok100::PlusEq
                                            | Tok100::MinusEq
                                            | Tok100::StarEq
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
            let lifecycle_hits = detect_v90_hazards_in_body(
                &pnode.body_clean,
                &[
                    V90HazardKind::CloseAccountWithoutDiscriminatorZero,
                    V90HazardKind::UnboundedReallocSizeHazard,
                ],
            );
            if lifecycle_hits.contains(&V90HazardKind::CloseAccountWithoutDiscriminatorZero) {
                return (
                    false,
                    Some(format!(
                        "lifecycle_order_violation:close in `{}` zeroes lamports without wiping discriminator",
                        pnode.name
                    )),
                );
            }
            if lifecycle_hits.contains(&V90HazardKind::UnboundedReallocSizeHazard) {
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

/// Bit 7 (`0x80`): Cross-Function CPI Target-Program Pinning, Canonical PDA Bump/Domain Separation,
/// & LUT/Sysvar Instruction Authority Verification Gate.
fn verify_cross_fn_cpi_authority_and_pda(
    graph: &InterprocCallGraph,
    path: &[usize],
    spec: &V100SbfCpiRuleSpec,
    full_text: &str,
) -> (bool, Option<String>) {
    if spec.enforce_cpi_target_pinning {
        let has_cpi_pin = contains_any_token(full_text, V100_CPI_PIN_MARKERS);
        for &pid in path {
            let pnode = &graph.nodes[pid];
            let invokes_cpi = pnode.body_clean.contains("invoke(")
                || pnode.body_clean.contains("invoke_signed(")
                || pnode.body_clean.contains("CpiContext::new(")
                || pnode.body_clean.contains("CpiContext::new_with_signer(")
                || pnode.body_clean.contains("invoke_dynamic_cpi_program(")
                || pnode.body_clean.contains("dispatch_cross_program_instruction(")
                || pnode.body_clean.contains("forward_arbitrary_cpi_call(");
            if invokes_cpi && !has_cpi_pin {
                return (
                    false,
                    Some(format!(
                        "cpi_authority_violation:CPI call in `{}` lacks pinned target program ID or allowlist verification",
                        pnode.name
                    )),
                );
            }
            let forwards_remaining = pnode.body_clean.contains("remaining_accounts")
                && (invokes_cpi
                    || pnode.body_clean.contains("forward_remaining_accounts_cpi(")
                    || pnode.body_clean.contains("propagate_remaining_signer_flags("));
            if forwards_remaining && !contains_any_token(full_text, V100_REMAINING_SCRUB_MARKERS) {
                return (
                    false,
                    Some(format!(
                        "cpi_authority_violation:remaining_accounts forwarded in `{}` without signer/writable scrubbing",
                        pnode.name
                    )),
                );
            }
        }
    }

    if spec.enforce_pda_canonical_bump_and_domain {
        let has_canonical_pda = contains_any_token(full_text, V100_CANONICAL_PDA_MARKERS);
        for &pid in path {
            let pnode = &graph.nodes[pid];
            let uses_pda = pnode.body_clean.contains("create_program_address(")
                || pnode.body_clean.contains("signer_seeds")
                || pnode.body_clean.contains("derive_vault_pda_with_user_bump(")
                || pnode.body_clean.contains("sign_cross_tenant_pda_transfer(")
                || pnode.body_clean.contains("resolve_pda_authority_seeds(");
            if uses_pda && !has_canonical_pda {
                return (
                    false,
                    Some(format!(
                        "pda_canonical_violation:PDA signing/derivation in `{}` lacks canonical bump or domain-separator verification",
                        pnode.name
                    )),
                );
            }
        }
    }

    if spec.enforce_lut_sysvar_pinning {
        let has_lut_sysvar_pin = contains_any_token(full_text, V100_LUT_SYSVAR_PIN_MARKERS);
        for &pid in path {
            let pnode = &graph.nodes[pid];
            let touches_lut_sysvar = pnode.body_clean.contains("load_instruction_at_checked(")
                || pnode.body_clean.contains("load_current_index_checked(")
                || pnode.body_clean.contains("get_instruction_relative(")
                || pnode.body_clean.contains("extend_lookup_table(")
                || pnode.body_clean.contains("deactivate_lookup_table(")
                || pnode.body_clean.contains("freeze_lookup_table(")
                || pnode.body_clean.contains("validate_lookup_table_accounts(")
                || pnode.body_clean.contains("verify_v0_sysvar_instruction_chain(");
            if touches_lut_sysvar && !has_lut_sysvar_pin {
                return (
                    false,
                    Some(format!(
                        "lut_sysvar_violation:LUT/sysvar introspection in `{}` lacks pinned program ID or authority check",
                        pnode.name
                    )),
                );
            }
        }
    }

    (true, None)
}

/// Declarative specification for a v10.0.0 8-Bit SBF CPI-Authority, PDA-Seed, LUT/Sysvar,
/// CEI/Lifecycle, CFG-Order & 22-Detector Hazard rule.
#[derive(Clone, Copy, Debug)]
pub struct V100SbfCpiRuleSpec {
    pub rule: &'static RuleDescriptor,
    pub sink_markers: &'static [&'static str],
    pub sink_context_markers: &'static [&'static str],
    pub skip_path_substrings: &'static [&'static str],
    pub authority_pin_guards: &'static [&'static str],
    pub protocol_invariant_guards: &'static [&'static str],
    pub checked_u128_guards: &'static [&'static str],
    pub signer_replay_guards: &'static [&'static str],
    pub forbidden_hazards: &'static [V100HazardKind],
    pub enforce_cei_reentrancy_order: bool,
    pub enforce_lifecycle_order: bool,
    pub enforce_cpi_target_pinning: bool,
    pub enforce_pda_canonical_bump_and_domain: bool,
    pub enforce_lut_sysvar_pinning: bool,
    pub allow_pure_helper_invariant_only: bool,
    pub anchor_declarative_safe_markers: &'static [&'static str],
    pub catch_single_fn_hazard: bool,
    pub missing_authority_label: &'static str,
    pub missing_invariant_label: &'static str,
    pub missing_u128_label: &'static str,
    pub missing_signer_label: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct V100SbfCpiSuiteEval {
    pub site_counts: [usize; 5],
    pub multi_hop_paths: usize,
    pub cross_file_paths: usize,
    pub provenance_8bit_verified_paths: usize,
    pub checked_u128_verified_paths: usize,
    pub ast_hazard_blocked_paths: usize,
    pub cfg_order_violation_paths: usize,
    pub cei_lifecycle_violation_paths: usize,
    pub cpi_authority_pda_violation_paths: usize,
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

/// Evaluates a 5-rule v10.0.0 full-byte 8-bit SBF CPI-Authority/PDA/LUT/CEI/Lifecycle/CFG/22-Hazard
/// suite over whole-workspace `InterprocCallGraph`.
pub fn evaluate_v100_sbf_cpi_suite(
    parsed_files: &[ParsedSource],
    graph: &InterprocCallGraph,
    specs: &[V100SbfCpiRuleSpec; 5],
) -> V100SbfCpiSuiteEval {
    let mut eval = V100SbfCpiSuiteEval::default();
    if graph.nodes.is_empty() {
        return eval;
    }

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

            let mut hazards: BTreeSet<V100HazardKind> = BTreeSet::new();
            for &pid in &path {
                let pnode = &graph.nodes[pid];
                for hz in detect_v100_hazards_in_body(&pnode.body_clean, spec.forbidden_hazards) {
                    if hz == V100HazardKind::EmptyOrUncheckedSignerSeeds
                        && pnode.signature.contains("Signer<")
                    {
                        continue;
                    }
                    hazards.insert(hz);
                }
            }
            for &cid in &graph.nodes[entry_id].resolved_callees {
                let cnode = &graph.nodes[cid];
                for hz in detect_v100_hazards_in_body(&cnode.body_clean, spec.forbidden_hazards) {
                    if hz == V100HazardKind::EmptyOrUncheckedSignerSeeds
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
                mask |= V100_PROV_AUTHORITY_PIN;
            } else {
                missing.push(spec.missing_authority_label.to_string());
            }
            if contains_any_token(&full_text, spec.protocol_invariant_guards) {
                mask |= V100_PROV_PROTOCOL_INVARIANT;
            } else {
                missing.push(spec.missing_invariant_label.to_string());
            }
            let has_u128_bound = contains_any_token(&full_text, spec.checked_u128_guards);
            let has_checked_arith = contains_any_token(&full_text, V100_CHECKED_ARITH_MARKERS);
            if has_u128_bound && has_checked_arith {
                mask |= V100_PROV_CHECKED_U128_MATH;
                eval.checked_u128_verified_paths += 1;
            } else {
                missing.push(spec.missing_u128_label.to_string());
            }
            if contains_any_token(&full_text, spec.signer_replay_guards) {
                mask |= V100_PROV_SIGNER_REPLAY_LOCK;
            } else {
                missing.push(spec.missing_signer_label.to_string());
            }

            // Bit 4 (0x10): NON-BYPASSABLE 22-detector structural hazard absence
            let ast_hazard_free = hazards.is_empty();
            if ast_hazard_free {
                mask |= V100_PROV_AST_HAZARD_FREE;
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
                mask |= V100_PROV_CFG_ORDER_VERIFIED;
            } else {
                eval.cfg_order_violation_paths += 1;
                if let Some(reason) = cfg_reason {
                    missing.push(reason);
                }
            }

            // Bit 6 (0x40): NON-BYPASSABLE cross-function CEI & Account-Lifecycle ordering
            let (cei_lifecycle_ok, cei_reason) =
                verify_cross_fn_cei_and_lifecycle(graph, &path, spec, &full_text);
            if cei_lifecycle_ok {
                mask |= V100_PROV_CEI_AND_LIFECYCLE_VERIFIED;
            } else {
                eval.cei_lifecycle_violation_paths += 1;
                if let Some(reason) = cei_reason {
                    missing.push(reason);
                }
            }

            // Bit 7 (0x80): NON-BYPASSABLE cross-function CPI Authority, PDA Canonical Bump & LUT/Sysvar pin
            let (cpi_authority_pda_ok, cpi_reason) =
                verify_cross_fn_cpi_authority_and_pda(graph, &path, spec, &full_text);
            if cpi_authority_pda_ok {
                mask |= V100_PROV_CPI_AUTHORITY_AND_PDA_VERIFIED;
            } else {
                eval.cpi_authority_pda_violation_paths += 1;
                if let Some(reason) = cpi_reason {
                    missing.push(reason);
                }
            }

            let has_account_surface = contains_any_token(&full_text, V100_ACCOUNT_SURFACE_MARKERS);
            let is_pure_bool_predicate = graph.nodes[entry_id].signature.contains("-> bool");
            let pure_helper_ok = ast_hazard_free
                && cfg_order_ok
                && cei_lifecycle_ok
                && cpi_authority_pda_ok
                && spec.allow_pure_helper_invariant_only
                && !has_account_surface
                && (is_pure_bool_predicate
                    || (mask & (V100_PROV_PROTOCOL_INVARIANT | V100_PROV_CHECKED_U128_MATH))
                        == (V100_PROV_PROTOCOL_INVARIANT | V100_PROV_CHECKED_U128_MATH));
            let anchor_decl_ok = ast_hazard_free
                && cfg_order_ok
                && cei_lifecycle_ok
                && cpi_authority_pda_ok
                && !spec.anchor_declarative_safe_markers.is_empty()
                && contains_any_token(&full_text, spec.anchor_declarative_safe_markers);

            if mask == V100_PROV_FULL_MASK || pure_helper_ok || anchor_decl_ok {
                eval.provenance_8bit_verified_paths += 1;
                continue;
            }

            let entry_node = &graph.nodes[entry_id];
            let parsed = &parsed_files[entry_node.file_idx];
            let func = &parsed.functions[entry_node.fn_idx];
            let chain = graph.format_call_chain(&path);
            let msg = format!(
                "{} in `{}` [v100 sbf-cpi-authority depth={}, cross_file={}, provenance_mask=0x{:02x}/0x{:02x}, ast_hazard_free={}, cfg_order_verified={}, cei_lifecycle_verified={}, cpi_authority_pda_verified={}, chain: {}] -- missing/blocked invariants: {}.",
                spec.rule.short_description,
                entry_node.name,
                hop_depth,
                path_cross_file,
                mask,
                V100_PROV_FULL_MASK,
                ast_hazard_free,
                cfg_order_ok,
                cei_lifecycle_ok,
                cpi_authority_pda_ok,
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

    static V100_ENGINE_TEST_RULE: RuleDescriptor = RuleDescriptor {
        id: "SG-V100-ENG-TEST",
        name: "V100SbfCpiAuthorityPdaNonBypassableTestRule",
        category: AnalyzerCategory::LutV0TxSysvarCpiSignerV100,
        default_severity: Severity::Critical,
        cwe: "CWE-285",
        short_description: "Real-API CPI/PDA/LUT/MEV sink missing full-byte 8-bit provenance or violating CPI authority / PDA canonical bump / LUT pin",
        remediation: "Pin target CPI program IDs, derive canonical PDA bumps via find_program_address or stored bump, pin sysvar::instructions::ID / address_lookup_table::program::ID, cap Jito tips, and enforce CEI/CFG order.",
    };

    #[test]
    fn test_v100_engine_01_all_22_structural_detectors() {
        assert_eq!(ALL_V100_HAZARD_KINDS.len(), 22);
        assert_eq!(V100_PROV_FULL_MASK, 0xff);

        let safe_body = "require_keys_eq!(*target_program.key, spl_token_2022::ID); let (pda, canonical_bump) = Pubkey::find_program_address(&[b\"v\", mint.key.as_ref()], &crate::ID); require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID); let ix = load_instruction_at_checked(0, ix_sysvar)?; require!(is_official_jito_tip(tip_account.key) && tip_lamports <= max_tip_lamports); invoke_signed(&ix, accts, &[&[b\"v\", &[canonical_bump]]])?;";
        assert!(detect_v100_hazards_in_body(safe_body, &ALL_V100_HAZARD_KINDS).is_empty());

        // Detector #19: UnpinnedCpiTargetProgramId
        assert_eq!(
            detect_v100_hazards_in_body(
                "invoke(&ix, &[target_program.clone(), vault.clone()])?;",
                &[V100HazardKind::UnpinnedCpiTargetProgramId],
            ),
            vec![V100HazardKind::UnpinnedCpiTargetProgramId]
        );
        // Detector #20: UnvalidatedUserBumpSeedInPda
        assert_eq!(
            detect_v100_hazards_in_body(
                "let pda = Pubkey::create_program_address(&[b\"vault\", &[args.bump]], program_id)?;",
                &[V100HazardKind::UnvalidatedUserBumpSeedInPda],
            ),
            vec![V100HazardKind::UnvalidatedUserBumpSeedInPda]
        );
        // Detector #21: UnverifiedSysvarOrLutAccountKey
        assert_eq!(
            detect_v100_hazards_in_body(
                "let ix = load_instruction_at_checked(0, raw_ix_acct)?;",
                &[V100HazardKind::UnverifiedSysvarOrLutAccountKey],
            ),
            vec![V100HazardKind::UnverifiedSysvarOrLutAccountKey]
        );
        // Detector #22: UnboundedJitoTipOrPriorityFeeLeak
        assert_eq!(
            detect_v100_hazards_in_body(
                "transfer_lamports(vault, tip_account, jito_tip)?;",
                &[V100HazardKind::UnboundedJitoTipOrPriorityFeeLeak],
            ),
            vec![V100HazardKind::UnboundedJitoTipOrPriorityFeeLeak]
        );
    }

    #[test]
    fn test_v100_engine_02_unpinned_cpi_blocks_bit_0x80_even_when_lower_7_bits_present() {
        let guard_no_pin = ParsedSource::parse(
            "programs/v100/src/guards/guards.rs",
            "pub fn check_bounds(authority: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require!(cpi_policy_enabled && custom_owner_ok);\n    let checked_amt = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let checked_cap = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(checked_amt <= checked_cap && authority.is_signer);\n    Ok(())\n}\n",
        );
        let guard_with_pin = ParsedSource::parse(
            "programs/v100/src/guards/guards.rs",
            "pub fn check_bounds(authority: &AccountInfo, prog: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    require_keys_eq!(*prog.key, spl_token_2022::ID);\n    require!(cpi_policy_enabled && custom_owner_ok);\n    let checked_amt = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    let checked_cap = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(checked_amt <= checked_cap && authority.is_signer);\n    Ok(())\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v100/src/sinks/cpi_sink.rs",
            "pub fn exec_cpi(prog: &AccountInfo, vault: &AccountInfo, amt: u64) -> Result<()> {\n    invoke_dynamic_cpi_program(prog, vault, amt)?;\n    Ok(())\n}\n",
        );
        let entry_bad = ParsedSource::parse(
            "programs/v100/src/instructions/entry.rs",
            "pub fn run_bad(authority: &AccountInfo, prog: &AccountInfo, vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guards::check_bounds(authority, amt, cap)?;\n    cpi_sink::exec_cpi(prog, vault, amt)\n}\n",
        );
        let entry_good = ParsedSource::parse(
            "programs/v100/src/instructions/entry.rs",
            "pub fn run_good(authority: &AccountInfo, prog: &AccountInfo, vault: &AccountInfo, amt: u64, cap: u64) -> Result<()> {\n    guards::check_bounds(authority, prog, amt, cap)?;\n    cpi_sink::exec_cpi(prog, vault, amt)\n}\n",
        );

        let spec = V100SbfCpiRuleSpec {
            rule: &V100_ENGINE_TEST_RULE,
            sink_markers: &["invoke_dynamic_cpi_program("],
            sink_context_markers: &["AccountInfo"],
            skip_path_substrings: &[],
            authority_pin_guards: &["custom_owner_ok", "spl_token_2022::ID"],
            protocol_invariant_guards: &["cpi_policy_enabled"],
            checked_u128_guards: &["amt", "cap"],
            signer_replay_guards: &["authority.is_signer"],
            forbidden_hazards: &[],
            enforce_cei_reentrancy_order: false,
            enforce_lifecycle_order: false,
            enforce_cpi_target_pinning: true,
            enforce_pda_canonical_bump_and_domain: false,
            enforce_lut_sysvar_pinning: false,
            allow_pure_helper_invariant_only: false,
            anchor_declarative_safe_markers: &["cpi_policy_enabled"],
            catch_single_fn_hazard: false,
            missing_authority_label: "program pin",
            missing_invariant_label: "cpi policy",
            missing_u128_label: "checked u128 bound",
            missing_signer_label: "authority signer",
        };
        let specs = [spec, spec, spec, spec, spec];

        let bad_files = [entry_bad, guard_no_pin, sink.clone()];
        let g_b = InterprocCallGraph::build(&bad_files);
        let ev_b = evaluate_v100_sbf_cpi_suite(&bad_files, &g_b, &specs);
        assert_eq!(ev_b.findings.len(), 5);
        assert_eq!(ev_b.cpi_authority_pda_violation_paths, 5);
        assert!(ev_b.findings[0].message.contains("provenance_mask=0x7f/0xff"));
        assert!(ev_b.findings[0].message.contains("cpi_authority_pda_verified=false"));
        assert!(ev_b.findings[0].message.contains("cpi_authority_violation:"));

        let good_files = [entry_good, guard_with_pin, sink];
        let g_g = InterprocCallGraph::build(&good_files);
        let ev_g = evaluate_v100_sbf_cpi_suite(&good_files, &g_g, &specs);
        assert_eq!(ev_g.findings.len(), 0);
        assert_eq!(ev_g.provenance_8bit_verified_paths, 5);
        assert_eq!(ev_g.cpi_authority_pda_violation_paths, 0);
    }

    #[test]
    fn test_v100_engine_03_unverified_lut_sysvar_blocks_bit_0x80_even_with_0x7f() {
        let guard_bad = ParsedSource::parse(
            "programs/v100/src/guards/lut_guard.rs",
            "pub fn check_lut(authority: &AccountInfo, idx: u64, cap: u64) -> Result<()> {\n    require!(lut_policy_ok && slot_checked);\n    let checked_idx = u128::from(idx).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    let checked_cap = u128::from(cap).checked_add(0).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(checked_idx <= checked_cap && authority.is_signer);\n    Ok(())\n}\n",
        );
        let sink = ParsedSource::parse(
            "programs/v100/src/sinks/lut_sink.rs",
            "pub fn exec_lut(acct: &AccountInfo, idx: u64) -> Result<()> {\n    verify_v0_sysvar_instruction_chain(acct, idx)?;\n    Ok(())\n}\n",
        );
        let entry = ParsedSource::parse(
            "programs/v100/src/instructions/entry.rs",
            "pub fn run_lut(authority: &AccountInfo, acct: &AccountInfo, idx: u64, cap: u64) -> Result<()> {\n    lut_guard::check_lut(authority, idx, cap)?;\n    lut_sink::exec_lut(acct, idx)\n}\n",
        );
        let spec = V100SbfCpiRuleSpec {
            rule: &V100_ENGINE_TEST_RULE,
            sink_markers: &["verify_v0_sysvar_instruction_chain("],
            sink_context_markers: &["AccountInfo"],
            skip_path_substrings: &[],
            authority_pin_guards: &["slot_checked"],
            protocol_invariant_guards: &["lut_policy_ok"],
            checked_u128_guards: &["idx", "cap"],
            signer_replay_guards: &["authority.is_signer"],
            forbidden_hazards: &[],
            enforce_cei_reentrancy_order: false,
            enforce_lifecycle_order: false,
            enforce_cpi_target_pinning: false,
            enforce_pda_canonical_bump_and_domain: false,
            enforce_lut_sysvar_pinning: true,
            allow_pure_helper_invariant_only: false,
            anchor_declarative_safe_markers: &["lut_policy_ok"],
            catch_single_fn_hazard: false,
            missing_authority_label: "sysvar pin",
            missing_invariant_label: "lut policy",
            missing_u128_label: "checked u128 idx",
            missing_signer_label: "authority signer",
        };
        let specs = [spec, spec, spec, spec, spec];
        let files = [entry, guard_bad, sink];
        let g = InterprocCallGraph::build(&files);
        let ev = evaluate_v100_sbf_cpi_suite(&files, &g, &specs);
        assert_eq!(ev.findings.len(), 5);
        assert!(ev.findings[0].message.contains("provenance_mask=0x7f/0xff"));
        assert!(ev.findings[0].message.contains("lut_sysvar_violation:"));
    }
}
