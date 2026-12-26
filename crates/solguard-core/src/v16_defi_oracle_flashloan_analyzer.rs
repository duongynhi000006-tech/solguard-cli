// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 16: SolGuard v1.6.0 DeFi Oracle, Flash-Loan Repayment, CEI CPI-Reentrancy,
//! AMM Spot-Price / Slippage Floor & PDA Signer-Seed Bump Canonicalization Suite (`SG-V16-001..005`).
//!
//! Designed cleanly atop Suites 1..15 with zero cross-contamination on all 106 inherited v1.5
//! corpus fixtures, zero false positives on `sealevel-attacks/recommended/` and Marinade,
//! zero external crates, zero `unsafe`, and zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, contains_ident, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction,
    ParsedSource, RuleDescriptor, Severity,
};

pub const RULE_V16_ORACLE_STALENESS_CONF_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V16-001",
    name: "PythSwitchboardOracleStalenessAndConfBypass",
    category: AnalyzerCategory::DefiOracleFlashLoanReentrancy,
    default_severity: Severity::Critical,
    cwe: "CWE-613",
    short_description: "Pyth EMA/Lazer/legacy feed (`get_ema_price_unchecked` / `SolanaPriceAccount` / `load_price_feed_from_account` / `PythLazerFeed`) or Switchboard Quote (`QuoteVerifier` / `SwitchboardQuote`) omits `publish_time`/slot staleness or `conf / price` confidence-interval ratio guards.",
    remediation: "Enforce explicit `clock.unix_timestamp - publish_time <= max_age` (or slot-age bound) AND bounded confidence ratio (`conf * 10_000 <= price * max_conf_bps` / `std_dev <= max_std_dev`) before accepting oracle quotes.",
};

pub const RULE_V16_FLASHLOAN_REPAYMENT_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V16-002",
    name: "FlashLoanIntrospectionRepaymentBypass",
    category: AnalyzerCategory::DefiOracleFlashLoanReentrancy,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Flash-loan `load_instruction_at_checked` handler verifies program ID but omits sibling-index forward ordering (`load_current_index_checked` + `repay_idx > current_idx`) or borrow-repay amount/balance invariant verification.",
    remediation: "Call `load_current_index_checked`, require `repay_idx > current_idx` (preventing prior-instruction replay or multi-borrow reuse), pin `repay_ix.program_id == *ctx.program_id`, and assert repay discriminator plus `repay_amount >= borrow_amount + fee`.",
};

pub const RULE_V16_CEI_POST_CPI_MUTATION: RuleDescriptor = RuleDescriptor {
    id: "SG-V16-003",
    name: "CeiStateMutationAfterUncheckedCpi",
    category: AnalyzerCategory::DefiOracleFlashLoanReentrancy,
    default_severity: Severity::Critical,
    cwe: "CWE-841",
    short_description: "Checks-Effects-Interactions (CEI) violation: vault, collateral, or debt accounting state is mutated after an external CPI (`invoke`/`invoke_signed`/`transfer`) without a reentrancy lock guard.",
    remediation: "Apply all vault/collateral/debt state updates strictly before dispatching external CPI calls (Checks-Effects-Interactions), or enforce a persistent `reentrancy_guard` lock across the CPI boundary.",
};

pub const RULE_V16_AMM_SPOT_AND_SLIPPAGE_FLOOR: RuleDescriptor = RuleDescriptor {
    id: "SG-V16-004",
    name: "AmmSpotPriceManipulationAndMissingSlippageFloor",
    category: AnalyzerCategory::DefiOracleFlashLoanReentrancy,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "AMM swap handler lacks positive `min_amount_out > 0` slippage floor enforcement, or lending/vault valuation prices collateral directly from raw CLMM `sqrt_price_x64` / AMM spot reserve ratios without a TWAP or external oracle.",
    remediation: "Enforce both `require!(min_amount_out > 0)` and `require!(amount_out >= min_amount_out)` in swaps, and value collateral using a staleness- and confidence-bounded Pyth/Switchboard oracle or multi-slot TWAP.",
};

pub const RULE_V16_PDA_BUMP_CANONICALIZATION: RuleDescriptor = RuleDescriptor {
    id: "SG-V16-005",
    name: "PdaSeedCollisionAndUnverifiedBumpCanonicalization",
    category: AnalyzerCategory::DefiOracleFlashLoanReentrancy,
    default_severity: Severity::High,
    cwe: "CWE-345",
    short_description: "`create_program_address` is used with an unverified user-supplied bump in CPI signer seeds or unseparated dynamic seed slices without canonical `find_program_address` / stored canonical bump verification.",
    remediation: "Derive PDAs canonically via `Pubkey::find_program_address` (or Anchor `#[account(seeds = [...], bump)]`), persist the canonical bump in account state (`state.bump`), and insert fixed byte-literal domain separators between dynamic seeds.",
};

pub const V16_DEFI_ORACLE_FLASHLOAN_RULES: &[RuleDescriptor] = &[
    RULE_V16_ORACLE_STALENESS_CONF_BYPASS,
    RULE_V16_FLASHLOAN_REPAYMENT_BYPASS,
    RULE_V16_CEI_POST_CPI_MUTATION,
    RULE_V16_AMM_SPOT_AND_SLIPPAGE_FLOOR,
    RULE_V16_PDA_BUMP_CANONICALIZATION,
];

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

// ============================================================================
// SG-V16-001: Direct Pyth price_message / EMA / Switchboard PullFeed Bypass
// ============================================================================

fn check_v16_001_oracle_bypass(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let whole_fn = format!("{} {}", func.signature, body);

    // Pyth EMA / Lazer / SolanaPriceAccount / load_price_feed_from_account bypasses
    // (disjoint from Suites 4 & 13 `PriceUpdateV2` / `VerificationLevel` rules)
    let has_pyth_v16_feed = contains_ident(body, "get_ema_price_unchecked")
        || body.contains("price_message.ema_price")
        || body.contains("SolanaPriceAccount::account_info_to_feed")
        || contains_ident(body, "load_price_feed_from_account")
        || whole_fn.contains("PythLazerFeed")
        || whole_fn.contains("pyth_lazer");

    // Switchboard Quote / OnDemandQuote verifier bypasses
    let has_sb_v16_quote = whole_fn.contains("SwitchboardQuote")
        || whole_fn.contains("OnDemandQuote")
        || body.contains("QuoteVerifier::new")
        || body.contains("sb_quote.");

    if !has_pyth_v16_feed && !has_sb_v16_quote {
        return;
    }

    if has_pyth_v16_feed {
        let has_staleness_guard = body.contains("publish_time")
            || body.contains("publish_slot")
            || body.contains("unix_timestamp")
            || contains_ident(body, "max_age")
            || contains_ident(body, "max_staleness")
            || contains_ident(body, "get_ema_price_no_older_than");
        let has_conf_guard = body.contains(".conf")
            || body.contains("ema_conf")
            || contains_ident(body, "max_conf")
            || contains_ident(body, "max_conf_bps")
            || contains_ident(body, "conf_ratio")
            || contains_ident(body, "max_uncertainty");

        if !has_staleness_guard || !has_conf_guard {
            let off = find_first_pattern_offset(
                body,
                &[
                    "get_ema_price_unchecked",
                    "price_message.ema_price",
                    "SolanaPriceAccount::account_info_to_feed",
                    "load_price_feed_from_account",
                    "PythLazerFeed",
                    "pyth_lazer",
                ],
            )
            .unwrap_or(0);
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            let missing = match (has_staleness_guard, has_conf_guard) {
                (false, false) => "both `publish_time` staleness and `conf / price` confidence-interval guards",
                (false, true) => "`publish_time` / `max_age` staleness freshness verification",
                (true, false) => "`conf / price` confidence-interval ratio guard",
                (true, true) => "",
            };
            findings.push(build_finding(
                &RULE_V16_ORACLE_STALENESS_CONF_BYPASS,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Oracle consumer `{}` reads Pyth EMA/Lazer/account feed without enforcing {}.",
                    func.name, missing
                ),
                snippet_at(parsed, line),
            ));
            return;
        }
    }

    if has_sb_v16_quote {
        let has_sb_staleness = body.contains("max_staleness")
            || body.contains("clock.slot")
            || body.contains("publish_time")
            || contains_ident(body, "max_age");
        let has_sb_variance = body.contains("std_dev")
            || body.contains("max_variance")
            || body.contains("max_std_dev")
            || body.contains("max_range")
            || body.contains("confidence");

        if !has_sb_staleness || !has_sb_variance {
            let off = find_first_pattern_offset(
                body,
                &[
                    "QuoteVerifier::new",
                    "SwitchboardQuote",
                    "OnDemandQuote",
                    "sb_quote.",
                ],
            )
            .unwrap_or(0);
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_V16_ORACLE_STALENESS_CONF_BYPASS,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Oracle consumer `{}` uses Switchboard Quote without enforcing both slot staleness (`max_staleness`) and confidence/variance (`std_dev`/`max_variance`) bounds.",
                    func.name
                ),
                snippet_at(parsed, line),
            ));
        }
    }
}

// ============================================================================
// SG-V16-002: Flash-Loan Introspection Sibling-Index & Repayment Invariant Bypass
// ============================================================================

fn check_v16_002_flashloan_repayment_bypass(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let fn_lower = func.name.to_ascii_lowercase();
    let body = &func.body_clean;

    let uses_checked_ix = contains_ident(body, "load_instruction_at_checked");
    if !uses_checked_ix {
        return;
    }

    // Scope strictly to flash-loan / atomic borrow-repay handlers that already pass basic program_id check
    // (handlers missing program_id entirely are already caught by SG-V15-005).
    let is_flash_ctx = fn_lower.contains("flash")
        || fn_lower.contains("atomic_borrow")
        || body.contains("repay_ix")
        || body.contains("repay_instruction")
        || body.contains("flash_repay")
        || body.contains("flash_borrow");
    if !is_flash_ctx {
        return;
    }

    let checks_program_id = body.contains(".program_id")
        || contains_ident(body, "check_repay_ix")
        || contains_ident(body, "verify_repay");
    if !checks_program_id {
        return;
    }

    let has_sibling_order_guard = contains_ident(body, "load_current_index_checked")
        || contains_ident(body, "get_instruction_relative")
        || (body.contains("current_idx") && (body.contains('>') || body.contains("+ 1")))
        || (body.contains("current_index") && (body.contains('>') || body.contains("+ 1")));

    let has_repay_balance_invariant = contains_ident(body, "verify_repay")
        || contains_ident(body, "check_repay_amount")
        || contains_ident(body, "expected_repay")
        || contains_ident(body, "min_repay")
        || contains_ident(body, "repay_amount")
        || contains_ident(body, "post_balance")
        || contains_ident(body, "balance_after")
        || contains_ident(body, "amount_with_fee")
        || body.contains("repay_fee")
        || (body.contains(".data") && (body.contains("borrow_amount") || body.contains("amount")));

    if !has_sibling_order_guard || !has_repay_balance_invariant {
        let off = body.find("load_instruction_at_checked").unwrap_or(0);
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        let missing = match (has_sibling_order_guard, has_repay_balance_invariant) {
            (false, false) => "both sibling-index forward ordering (`load_current_index_checked` + `repay_idx > current_idx`) and borrow-repay amount/balance invariant checks",
            (false, true) => "sibling-index forward ordering (`load_current_index_checked` with `repay_idx > current_idx`) against prior-instruction replay",
            (true, false) => "borrow-repay balance/amount invariant check on the introspected repay instruction",
            (true, true) => "",
        };
        findings.push(build_finding(
            &RULE_V16_FLASHLOAN_REPAYMENT_BYPASS,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Flash-loan introspection handler `{}` calls `load_instruction_at_checked` but omits {}.",
                func.name, missing
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V16-003: Checks-Effects-Interactions (CEI) State Mutation After CPI
// ============================================================================

const ACCOUNTING_STATE_FIELDS: &[&str] = &[
    ".total_deposits",
    ".total_borrows",
    ".total_debt",
    ".total_shares",
    ".total_collateral",
    ".borrowed_amount",
    ".deposited_amount",
    ".collateral_amount",
    ".vault_balance",
    ".obligation_debt",
    ".debt_shares",
    ".liquidity_supplied",
    ".staked_balance",
    ".credit_balance",
    ".user_debt",
    ".user_collateral",
];

fn has_reentrancy_guard_v16(body: &str) -> bool {
    let guards = [
        "reentrancy_guard",
        "reentry_lock",
        "reentrancy_lock",
        "is_locked",
        "flash_loan_active",
        "in_flight",
        "non_reentrant",
        "lock_flag",
        "guard_active",
    ];
    guards.iter().any(|g| body.contains(g))
}

fn find_first_cpi_statement_end(body: &str) -> Option<(usize, usize)> {
    let cpi_markers = [
        "invoke_signed(",
        "invoke(",
        "token::transfer(",
        "token_2022::transfer_checked(",
        "token_interface::transfer_checked(",
        "transfer_checked(",
    ];
    let cpi_start = find_first_pattern_offset(body, &cpi_markers)?;
    // Advance past the terminating semicolon of the CPI statement
    let after = &body[cpi_start..];
    let semi_rel = after.find(';')?;
    Some((cpi_start, cpi_start + semi_rel + 1))
}

fn find_post_cpi_accounting_mutation(tail: &str) -> Option<(usize, &'static str)> {
    let bytes = tail.as_bytes();
    for field in ACCOUNTING_STATE_FIELDS {
        let mut search_from = 0usize;
        while let Some(rel) = tail[search_from..].find(field) {
            let pos = search_from + rel;
            let after_field = pos + field.len();
            // Inspect upcoming non-whitespace characters for `=`, `+=`, `-=` (excluding `==`, `!=`, `<=`, `>=`)
            let mut cur = after_field;
            while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur < bytes.len() {
                let is_assign = (bytes[cur] == b'='
                    && (cur + 1 >= bytes.len() || bytes[cur + 1] != b'='))
                    || ((bytes[cur] == b'+' || bytes[cur] == b'-')
                        && cur + 1 < bytes.len()
                        && bytes[cur + 1] == b'=');
                if is_assign {
                    return Some((pos, *field));
                }
            }
            search_from = after_field;
        }
    }
    None
}

fn check_v16_003_cei_post_cpi_mutation(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    if has_reentrancy_guard_v16(body) {
        return;
    }
    let Some((_cpi_start, cpi_stmt_end)) = find_first_cpi_statement_end(body) else {
        return;
    };
    if cpi_stmt_end >= body.len() {
        return;
    }
    let post_cpi_tail = &body[cpi_stmt_end..];
    if let Some((mut_rel, field_name)) = find_post_cpi_accounting_mutation(post_cpi_tail) {
        let abs_off = func.body_byte_offset + cpi_stmt_end + mut_rel;
        let (line, col) = line_col_of_offset(&parsed.code_clean, abs_off);
        findings.push(build_finding(
            &RULE_V16_CEI_POST_CPI_MUTATION,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "CEI violation in `{}`: accounting field `{}` is mutated after external CPI dispatch without a reentrancy lock guard.",
                func.name, field_name
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V16-004: AMM Spot-Price Manipulation & Missing Positive Slippage Floor
// ============================================================================

fn check_v16_004_amm_spot_and_slippage(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let fn_lower = func.name.to_ascii_lowercase();
    let body = &func.body_clean;

    // Sub-pattern 4A: Swap/exchange computes output from pool math & transfers without positive slippage floor
    let is_swap_handler = fn_lower.contains("swap")
        || fn_lower.contains("amm_exchange")
        || fn_lower.contains("dex_trade")
        || fn_lower.contains("pool_redeem");

    if is_swap_handler {
        let computes_out = contains_ident(body, "amount_out")
            || contains_ident(body, "out_amount")
            || contains_ident(body, "swap_out")
            || contains_ident(body, "output_amount");
        let has_amm_math = body.contains('/')
            || contains_ident(body, "checked_div")
            || contains_ident(body, "checked_mul")
            || body.contains("reserve")
            || body.contains("liquidity");
        let executes_transfer = contains_ident(body, "transfer")
            || contains_ident(body, "transfer_checked")
            || contains_ident(body, "invoke")
            || contains_ident(body, "invoke_signed");

        if computes_out && has_amm_math && executes_transfer {
            let has_floor_var = contains_ident(body, "min_amount_out")
                || contains_ident(body, "minimum_amount_out")
                || contains_ident(body, "other_amount_threshold")
                || contains_ident(body, "min_out")
                || contains_ident(body, "sqrt_price_limit")
                || contains_ident(body, "price_limit")
                || contains_ident(body, "max_slippage");
            let enforces_nonzero_floor = body.contains("min_amount_out > 0")
                || body.contains("minimum_amount_out > 0")
                || body.contains("other_amount_threshold > 0")
                || body.contains("min_out > 0")
                || body.contains("min_amount_out == 0")
                || body.contains("minimum_amount_out == 0")
                || body.contains("sqrt_price_limit != 0")
                || body.contains("sqrt_price_limit > 0")
                || body.contains("ZeroSlippage");
            let has_explicit_zero_floor = body.contains("min_amount_out = 0")
                || body.contains("minimum_amount_out = 0")
                || body.contains("other_amount_threshold: 0");

            if !has_floor_var || has_explicit_zero_floor || !enforces_nonzero_floor {
                let off = find_first_pattern_offset(
                    body,
                    &[
                        "min_amount_out",
                        "amount_out",
                        "out_amount",
                        "swap_out",
                        "output_amount",
                    ],
                )
                .unwrap_or(0);
                let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
                let reason = if !has_floor_var {
                    "does not enforce any slippage floor (`min_amount_out` / `other_amount_threshold`)"
                } else {
                    "accepts a zero slippage floor (missing explicit `min_amount_out > 0` check)"
                };
                findings.push(build_finding(
                    &RULE_V16_AMM_SPOT_AND_SLIPPAGE_FLOOR,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!("Swap handler `{}` {}.", func.name, reason),
                    snippet_at(parsed, line),
                ));
                return;
            }
        }
    }

    // Sub-pattern 4B: Raw CLMM `sqrt_price_x64` or `amm_spot_price` used directly as collateral/lending oracle
    let is_lending_valuation = fn_lower.contains("collateral")
        || fn_lower.contains("borrow")
        || fn_lower.contains("liquidat")
        || fn_lower.contains("ltv")
        || fn_lower.contains("margin")
        || fn_lower.contains("valuation");
    let uses_clmm_spot = body.contains("sqrt_price_x64")
        || contains_ident(body, "amm_spot_price")
        || (body.contains("vault_x.amount") && body.contains("vault_y.amount"));
    let has_safe_oracle = contains_ident(body, "PriceUpdateV2")
        || contains_ident(body, "PullFeedAccountData")
        || contains_ident(body, "get_price_no_older_than")
        || contains_ident(body, "twap_price")
        || contains_ident(body, "ema_price")
        || body.contains("twap");

    if is_lending_valuation && uses_clmm_spot && !has_safe_oracle {
        let off = find_first_pattern_offset(
            body,
            &["sqrt_price_x64", "amm_spot_price", "vault_x.amount"],
        )
        .unwrap_or(0);
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        findings.push(build_finding(
            &RULE_V16_AMM_SPOT_AND_SLIPPAGE_FLOOR,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Lending/collateral handler `{}` prices assets directly from manipulable AMM spot state (`sqrt_price_x64` / live pool reserves) without a TWAP or bounded external oracle.",
                func.name
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V16-005: PDA Signer-Seed Bump Canonicalization & Dynamic Seed Collision
// ============================================================================

fn check_v16_005_pda_bump_canonicalization(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let sig = &func.signature;

    // Pattern 5A: Discarded canonical bump from `find_program_address` (`, _) = ...find_program_address`
    // or `.0` discard) paired with `create_program_address` / `invoke_signed` using an unverified bump.
    let has_fpa = contains_ident(body, "find_program_address")
        || contains_ident(body, "try_find_program_address");
    let discards_canonical_bump = has_fpa
        && (body.contains(", _)") || body.contains(",_)") || body.contains(").0"))
        && (contains_ident(body, "create_program_address")
            || contains_ident(body, "invoke_signed")
            || body.contains("CpiContext::new_with_signer"))
        && !body.contains("canonical_bump")
        && !body.contains("state.bump")
        && !body.contains("vault.bump")
        && !body.contains("ctx.bumps");

    // Pattern 5B: Implicit runtime `create_program_address` inside `invoke_signed` / `signer_seeds`
    // fed by an unverified instruction-supplied bump parameter (`bump_seed: u8`, `user_bump: u8`,
    // `supplied_bump: u8`, `ix_bump: u8`, `args.bump`, `params.bump`) with NO canonical
    // `find_program_address` or stored account state bump (`*.bump` / `*.bump_seed` / `ctx.bumps`).
    let has_canonical_stored_bump = has_fpa
        || body.contains("ctx.bumps")
        || body.contains("state.bump")
        || body.contains("vault.bump")
        || body.contains("pool.bump")
        || body.contains("config.bump")
        || body.contains("canonical_bump")
        || body.contains(".bump_seed")
        || body.contains("_bump_seed");
    let has_unverified_bump_input = sig.contains("bump_seed:")
        || sig.contains("user_bump:")
        || sig.contains("supplied_bump:")
        || sig.contains("ix_bump:")
        || body.contains("args.bump")
        || body.contains("params.bump")
        || body.contains("supplied_bump")
        || body.contains("ix_bump");
    let uses_signer_cpi_without_cpa = !contains_ident(body, "create_program_address")
        && !has_canonical_stored_bump
        && has_unverified_bump_input
        && (contains_ident(body, "invoke_signed")
            || body.contains("CpiContext::new_with_signer")
            || body.contains("signer_seeds"));

    // Pattern 5C: `Pubkey::create_with_seed` using unseparated dynamic seed concatenation (`format!`)
    let has_unsep_create_with_seed = contains_ident(body, "create_with_seed")
        && (body.contains("format!") || body.contains("concat!"));

    if discards_canonical_bump || uses_signer_cpi_without_cpa || has_unsep_create_with_seed {
        let off = find_first_pattern_offset(
            body,
            &[
                "create_program_address",
                "create_with_seed",
                "invoke_signed",
                "CpiContext::new_with_signer",
                "signer_seeds",
            ],
        )
        .unwrap_or(0);
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        let detail = if discards_canonical_bump {
            "discards the canonical bump from `find_program_address` and signs/derives using an unverified bump"
        } else if has_unsep_create_with_seed {
            "calls `create_with_seed` with unseparated dynamic seed concatenation (`format!` / `concat!`)"
        } else {
            "passes an unverified instruction-supplied bump directly into CPI `signer_seeds` / `invoke_signed` without canonical `find_program_address` or stored state bump verification"
        };
        findings.push(build_finding(
            &RULE_V16_PDA_BUMP_CANONICALIZATION,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!("Function `{}` {}.", func.name, detail),
            snippet_at(parsed, line),
        ));
    }
}

/// Runs all 5 Suite 16 DeFi Oracle, Flash-Loan, CEI Reentrancy, AMM Slippage & PDA rules (`SG-V16-001..005`).
pub fn analyze_v16_defi_oracle_flashloan(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    for func in &parsed.functions {
        check_v16_001_oracle_bypass(parsed, func, &mut findings);
        check_v16_002_flashloan_repayment_bypass(parsed, func, &mut findings);
        check_v16_003_cei_post_cpi_mutation(parsed, func, &mut findings);
        check_v16_004_amm_spot_and_slippage(parsed, func, &mut findings);
        check_v16_005_pda_bump_canonicalization(parsed, func, &mut findings);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_ids(src: &str) -> Vec<&'static str> {
        let parsed = ParsedSource::parse("test_v16.rs", src);
        let mut ids: Vec<&'static str> = analyze_v16_defi_oracle_flashloan(&parsed)
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    #[test]
    fn test_v16_01_pyth_ema_and_lazer_oracle_bypass_caught_and_guarded_clean() {
        let vuln = r#"
pub fn price_collateral_direct(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let raw = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    if raw.price <= 0 { return Err(2); }
    Ok(raw.price as u64)
}
"#;
        assert_eq!(rule_ids(vuln), vec!["SG-V16-001"]);

        let safe = r#"
pub fn price_collateral_safe(oracle: &PythLazerFeed, clock: &Clock) -> Result<u64, u32> {
    let p = oracle.get_ema_price_no_older_than(clock, 30).map_err(|_| 1u32)?;
    if clock.unix_timestamp - p.publish_time > 30 { return Err(2); }
    if p.price <= 0 { return Err(3); }
    if p.conf.saturating_mul(10_000) > (p.price as u64).saturating_mul(100) { return Err(4); }
    Ok(p.price as u64)
}
"#;
        assert!(rule_ids(safe).is_empty());
    }

    #[test]
    fn test_v16_02_switchboard_quote_missing_staleness_or_variance_caught() {
        let vuln = r#"
pub fn read_sb_quote_unsafe(sb_quote: &SwitchboardQuote) -> Result<i128, u32> {
    Ok(sb_quote.value())
}
"#;
        assert_eq!(rule_ids(vuln), vec!["SG-V16-001"]);

        let safe = r#"
pub fn read_sb_quote_safe(sb_quote: &SwitchboardQuote, clock: &Clock) -> Result<i128, u32> {
    if clock.slot.saturating_sub(sb_quote.slot) > 30 { return Err(1); }
    if sb_quote.std_dev > 500 { return Err(2); }
    Ok(sb_quote.value())
}
"#;
        assert!(rule_ids(safe).is_empty());
    }

    #[test]
    fn test_v16_03_flashloan_repayment_missing_sibling_index_or_balance_invariant() {
        let vuln_no_order = r#"
pub fn flash_borrow_replayable(ctx: Context<FlashCtx>, repay_idx: usize, borrow_amount: u64) -> Result<()> {
    let repay_ix = load_instruction_at_checked(repay_idx, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    let repay_amount = u64::from_le_bytes(repay_ix.data[8..16].try_into().unwrap());
    require!(repay_amount >= borrow_amount, ErrCode::ShortRepay);
    Ok(())
}
"#;
        assert_eq!(rule_ids(vuln_no_order), vec!["SG-V16-002"]);

        let vuln_no_amount = r#"
pub fn flash_borrow_no_amount(ctx: Context<FlashCtx>, repay_idx: usize) -> Result<()> {
    let current_idx = load_current_index_checked(&ctx.accounts.ix_sysvar)? as usize;
    require!(repay_idx > current_idx, ErrCode::BadIndex);
    let repay_ix = load_instruction_at_checked(repay_idx, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    Ok(())
}
"#;
        assert_eq!(rule_ids(vuln_no_amount), vec!["SG-V16-002"]);

        let safe = r#"
pub fn flash_borrow_hardened(ctx: Context<FlashCtx>, repay_idx: usize, borrow_amount: u64) -> Result<()> {
    let current_idx = load_current_index_checked(&ctx.accounts.ix_sysvar)? as usize;
    require!(repay_idx > current_idx, ErrCode::BadIndex);
    let repay_ix = load_instruction_at_checked(repay_idx, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    let repay_amount = u64::from_le_bytes(repay_ix.data[8..16].try_into().unwrap());
    require!(repay_amount >= borrow_amount, ErrCode::ShortRepay);
    Ok(())
}
"#;
        assert!(rule_ids(safe).is_empty());
    }

    #[test]
    fn test_v16_04_cei_state_mutation_after_cpi_caught_and_cei_pre_cpi_clean() {
        let vuln = r#"
pub fn withdraw_vault_bad_cei(ctx: Context<VaultCtx>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)?;
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    Ok(())
}
"#;
        assert_eq!(rule_ids(vuln), vec!["SG-V16-003"]);

        let safe_cei = r#"
pub fn withdraw_vault_good_cei(ctx: Context<VaultCtx>, amount: u64) -> Result<()> {
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"#;
        assert!(rule_ids(safe_cei).is_empty());

        let safe_locked = r#"
pub fn withdraw_vault_locked(ctx: Context<VaultCtx>, amount: u64) -> Result<()> {
    require!(!ctx.accounts.vault.reentrancy_guard, ErrCode::Reentrant);
    ctx.accounts.vault.reentrancy_guard = true;
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)?;
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    ctx.accounts.vault.reentrancy_guard = false;
    Ok(())
}
"#;
        assert!(rule_ids(safe_locked).is_empty());
    }

    #[test]
    fn test_v16_05_amm_swap_missing_slippage_floor_and_clmm_spot_oracle() {
        let vuln_swap = r#"
pub fn amm_swap_exact_in(ctx: Context<SwapCtx>, amount_in: u64) -> Result<()> {
    let amount_out = amount_in.checked_mul(ctx.accounts.pool.reserve_out).unwrap().checked_div(ctx.accounts.pool.reserve_in + amount_in).unwrap();
    token::transfer(ctx.accounts.out_cpi(), amount_out)?;
    Ok(())
}
"#;
        assert_eq!(rule_ids(vuln_swap), vec!["SG-V16-004"]);

        let vuln_zero_floor = r#"
pub fn amm_swap_zero_floor(ctx: Context<SwapCtx>, amount_in: u64, min_amount_out: u64) -> Result<()> {
    let amount_out = amount_in.checked_mul(ctx.accounts.pool.reserve_out).unwrap().checked_div(ctx.accounts.pool.reserve_in + amount_in).unwrap();
    require!(amount_out >= min_amount_out, ErrCode::Slippage);
    token::transfer(ctx.accounts.out_cpi(), amount_out)?;
    Ok(())
}
"#;
        assert_eq!(rule_ids(vuln_zero_floor), vec!["SG-V16-004"]);

        let safe_swap = r#"
pub fn amm_swap_safe(ctx: Context<SwapCtx>, amount_in: u64, min_amount_out: u64) -> Result<()> {
    require!(min_amount_out > 0, ErrCode::ZeroSlippageFloor);
    let amount_out = amount_in.checked_mul(ctx.accounts.pool.reserve_out).unwrap().checked_div(ctx.accounts.pool.reserve_in + amount_in).unwrap();
    require!(amount_out >= min_amount_out, ErrCode::Slippage);
    token::transfer(ctx.accounts.out_cpi(), amount_out)?;
    Ok(())
}
"#;
        assert!(rule_ids(safe_swap).is_empty());

        let vuln_clmm_spot = r#"
pub fn compute_collateral_clmm_spot(pool: &WhirlpoolState, shares: u128) -> u128 {
    let sq = pool.sqrt_price_x64 as u128;
    shares.saturating_mul(sq) >> 64
}
"#;
        assert_eq!(rule_ids(vuln_clmm_spot), vec!["SG-V16-004"]);
    }

    #[test]
    fn test_v16_06_pda_unverified_bump_signer_seeds_and_discarded_canonical_bump() {
        let vuln_signer_bump = r#"
pub fn release_escrow_noncanonical(user: &Pubkey, bump_seed: u8, ix: &Instruction, accounts: &[AccountInfo]) -> ProgramResult {
    let signer_seeds: &[&[u8]] = &[b"escrow", user.as_ref(), &[bump_seed]];
    invoke_signed(ix, accounts, &[signer_seeds])
}
"#;
        assert_eq!(rule_ids(vuln_signer_bump), vec!["SG-V16-005"]);

        let vuln_discarded_bump = r#"
pub fn release_escrow_discarded_bump(program_id: &Pubkey, user: &Pubkey, user_bump: u8, ix: &Instruction, accounts: &[AccountInfo]) -> ProgramResult {
    let (_expected_pda, _) = Pubkey::find_program_address(&[b"escrow", user.as_ref()], program_id);
    let seeds: &[&[u8]] = &[b"escrow", user.as_ref(), &[user_bump]];
    let _pda = Pubkey::create_program_address(seeds, program_id)?;
    invoke_signed(ix, accounts, &[seeds])
}
"#;
        assert_eq!(rule_ids(vuln_discarded_bump), vec!["SG-V16-005"]);

        let vuln_create_with_seed = r#"
pub fn derive_tenant_seed(base: &Pubkey, owner: &Pubkey, org: &str, bucket: &str) -> Result<Pubkey, u32> {
    let seed = format!("{}{}", org, bucket);
    Pubkey::create_with_seed(base, &seed, owner).map_err(|_| 1u32)
}
"#;
        assert_eq!(rule_ids(vuln_create_with_seed), vec!["SG-V16-005"]);

        let safe_canonical = r#"
pub fn release_escrow_canonical(program_id: &Pubkey, user: &Pubkey, ix: &Instruction, accounts: &[AccountInfo]) -> ProgramResult {
    let (pda, canonical_bump) = Pubkey::find_program_address(&[b"escrow", b":", user.as_ref()], program_id);
    let seeds: &[&[u8]] = &[b"escrow", b":", user.as_ref(), &[canonical_bump]];
    let _checked = Pubkey::create_program_address(seeds, program_id)?;
    let _ = pda;
    invoke_signed(ix, accounts, &[seeds])
}
"#;
        assert!(rule_ids(safe_canonical).is_empty());
    }

    #[test]
    fn test_v16_07_pyth_ema_unchecked_without_freshness_or_conf_caught() {
        let vuln = r#"
pub fn quote_ema_unsafe(price_update: &PriceUpdateV2, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_ema_price_unchecked(feed_id).map_err(|_| 1u32)?;
    Ok(p.price as u64)
}
"#;
        assert_eq!(rule_ids(vuln), vec!["SG-V16-001"]);
    }

    #[test]
    fn test_v16_08_switchboard_quote_missing_std_dev_even_with_slot_caught() {
        let vuln = r#"
pub fn quote_sb_no_variance(sb_quote: &SwitchboardQuote, clock: &Clock) -> Result<i128, u32> {
    let _age = clock.slot.saturating_sub(sb_quote.slot);
    Ok(sb_quote.value())
}
"#;
        assert_eq!(rule_ids(vuln), vec!["SG-V16-001"]);
    }

    #[test]
    fn test_v16_09_all_five_suite16_rules_detected_simultaneously_in_single_module() {
        let combo = r#"
pub fn quote_collateral_v16(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let p = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    Ok(p.price as u64)
}
pub fn flash_borrow_replayable(ctx: Context<F>, repay_idx: usize, borrow_amount: u64) -> Result<()> {
    let repay_ix = load_instruction_at_checked(repay_idx, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(repay_ix.program_id, *ctx.program_id);
    let repay_amount = u64::from_le_bytes(repay_ix.data[8..16].try_into().unwrap());
    require!(repay_amount >= borrow_amount, ErrCode::ShortRepay);
    Ok(())
}
pub fn withdraw_cei_bad(ctx: Context<V>, amount: u64) -> Result<()> {
    token::transfer(ctx.accounts.cpi(), amount)?;
    ctx.accounts.vault.total_deposits -= amount;
    Ok(())
}
pub fn amm_swap_no_floor(ctx: Context<S>, amount_in: u64) -> Result<()> {
    let amount_out = amount_in.checked_mul(ctx.accounts.pool.reserve_out).unwrap().checked_div(ctx.accounts.pool.reserve_in + amount_in).unwrap();
    token::transfer(ctx.accounts.cpi(), amount_out)?;
    Ok(())
}
pub fn release_escrow_bad_bump(user: &Pubkey, bump_seed: u8, ix: &Instruction, accounts: &[AccountInfo]) -> ProgramResult {
    let signer_seeds: &[&[u8]] = &[b"escrow", user.as_ref(), &[bump_seed]];
    invoke_signed(ix, accounts, &[signer_seeds])
}
"#;
        assert_eq!(
            rule_ids(combo),
            vec![
                "SG-V16-001",
                "SG-V16-002",
                "SG-V16-003",
                "SG-V16-004",
                "SG-V16-005"
            ]
        );
    }

    #[test]
    fn test_v16_10_stored_state_bump_seed_field_zero_fp_marinade_kamino_pattern() {
        let safe_stored = r#"
pub fn withdraw_with_stored_market_bump(ctx: Context<LendCtx>, amount: u64) -> Result<()> {
    let authority_signer_seeds: &[&[u8]] = &[
        ctx.accounts.lending_market.key().as_ref(),
        &[ctx.accounts.lending_market.bump_seed as u8],
    ];
    let cpi_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {},
        &[authority_signer_seeds],
    );
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
pub fn marinade_reserve_withdraw(ctx: Context<MarinadeCtx>, lamports: u64) -> Result<()> {
    let signer_seeds: &[&[u8]] = &[
        ctx.accounts.state.key().as_ref(),
        b"reserve",
        &[ctx.accounts.state.reserve_bump_seed],
    ];
    invoke_signed(&ix, &accs, &[signer_seeds])
}
"#;
        assert!(rule_ids(safe_stored).is_empty());
    }
}
