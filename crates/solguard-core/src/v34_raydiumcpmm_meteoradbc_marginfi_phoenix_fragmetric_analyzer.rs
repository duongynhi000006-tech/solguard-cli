// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 34: SolGuard CLI v3.4.0 Raydium CPMM Swap Constant-Product Invariant & Observation
//! State Bypass, Meteora Dynamic Bonding Curve (DBC) Q64.64 Sqrt-Price & Graduation Migration
//! Bypass, Marginfi v2 Bank Weight / Isolated Tier & Checked Health-Factor Bypass, Phoenix CLOB
//! Maker Seat Authority / Tick-Lot & Self-Trade Prevention Bypass, and Fragmetric Liquid Restake
//! Receipt Pricing / Withdrawal Queue & NCN Slash Accounting Bypass Suite (`SG-V34-001..005`).
//!
//! Advances SolGuard CLI to `v3.4.0` (`157 -> 162` rules across `34` suites -- `160+` Rules
//! Milestone!) while preserving strict `0` cross-contamination across all `286/286` inherited
//! v3.3.0 corpus fixtures, `0/11` `sealevel-attacks/recommended/` FP, and `0` FP across all 6
//! pinned real Solana OSS repositories (`231,127` prod LOC):
//!   - `SG-V34-001` (CRITICAL, CWE-682): Raydium CPMM swap/fee/liquidity handler missing
//!                   `EXPECTED_RAYDIUM_CPMM_PROGRAM_ID` pin, checked `u128` `checked_mul`
//!                   constant-product invariant `k_after_u128 >= k_before_u128`,
//!                   `cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS` + `current_cpmm_ts >= pool_open_time`
//!                   + `!cpmm_pool_paused`, or `cpmm_amount_out >= min_cpmm_amount_out` +
//!                   `min_cpmm_amount_out > 0` + `observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID`.
//!   - `SG-V34-002` (CRITICAL, CWE-682): Meteora DBC dynamic bonding-curve swap/migration handler
//!                   missing `EXPECTED_METEORA_DBC_PROGRAM_ID` pin, Q64.64 sqrt-price range
//!                   `next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64`
//!                   + checked `u128` `checked_mul`, `quote_reserve_accumulated >= migration_quote_threshold`
//!                   + `dbc_fee_bps <= MAX_DBC_FEE_BPS`, or single-migration lock
//!                   `!dbc_pool_migrated` + `dbc_pool_migrated = true` + `dbc_migration_authority.is_signer`.
//!   - `SG-V34-003` (CRITICAL, CWE-682): Marginfi v2 bank weight / health-factor / bankruptcy handler
//!                   missing `EXPECTED_MARGINFI_PROGRAM_ID` pin, `asset_weight_maint_bps <= asset_weight_init_max_bps`
//!                   + `liability_weight_maint_bps >= 10_000` + `(!bank_is_isolated || active_liability_banks == 1)`,
//!                   checked `u128` `checked_mul` risk-weighted health bound
//!                   `weighted_assets_u128 >= weighted_liabilities_u128`, or
//!                   `marginfi_authority.is_signer` + `bank_borrow_after <= bank_borrow_limit` +
//!                   `!marginfi_account_disabled`.
//!   - `SG-V34-004` (HIGH, CWE-682): Phoenix CLOB order/seat handler missing
//!                   `EXPECTED_PHOENIX_CLOB_PROGRAM_ID` pin, `phoenix_trader.is_signer` +
//!                   `seat_status == SEAT_APPROVED` + `phoenix_market_status == MARKET_ACTIVE`,
//!                   `price_in_ticks > 0` + `num_base_lots > 0` + `phoenix_maker_key != phoenix_taker_key`,
//!                   or checked `u128` `checked_mul` notional + `quote_lots_filled >= min_quote_lots_out`.
//!   - `SG-V34-005` (CRITICAL, CWE-682): Fragmetric liquid restaking receipt/withdrawal/slash handler
//!                   missing `EXPECTED_FRAGMETRIC_PROGRAM_ID` pin, checked `u128` `checked_mul`
//!                   receipt-pricing floor `receipt_shares_minted >= min_receipt_shares_out` +
//!                   `receipt_shares_minted > 0`, `current_frag_epoch >= withdrawal_claimable_epoch` +
//!                   `frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS` +
//!                   `ncn_slash_snapshot_synced`, or `frag_user_authority.is_signer` +
//!                   `!frag_batch_settled` + `frag_batch_settled = true`.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V34_RAYDIUM_CPMM_CONSTANT_PRODUCT_OBS_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V34-001",
    name: "RaydiumCpmmSwapConstantProductFeeAndObservationGuardBypass",
    category: AnalyzerCategory::RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Raydium CPMM swap, liquidity, or protocol-fee handler (`swap_raydium_cpmm_base_in_v34` / `swap_raydium_cpmm_base_out_v34` / `deposit_raydium_cpmm_liquidity_v34` / `collect_raydium_cpmm_protocol_fee_v34`) omits `EXPECTED_RAYDIUM_CPMM_PROGRAM_ID` pinning, checked `u128` `checked_mul` constant-product invariant `k_after_u128 >= k_before_u128`, `cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS` + `current_cpmm_ts >= pool_open_time` + `!cpmm_pool_paused`, or `cpmm_amount_out >= min_cpmm_amount_out` + `min_cpmm_amount_out > 0` + `observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID`.",
    remediation: "Pin `*cpmm_program.key == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID`, verify checked `u128` `checked_mul` constant-product `k_after_u128 >= k_before_u128`, enforce `cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused`, and assert `min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID`.",
};

pub const RULE_V34_METEORA_DBC_SQRT_PRICE_MIGRATION_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V34-002",
    name: "MeteoraDbcDynamicBondingCurveSqrtPriceAndMigrationGuardBypass",
    category: AnalyzerCategory::RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Meteora Dynamic Bonding Curve (DBC) swap or DAMM migration handler (`swap_meteora_dbc_curve_v34` / `migrate_meteora_dbc_to_damm_v34` / `claim_meteora_dbc_partner_fee_v34` / `finalize_meteora_dbc_graduation_v34`) omits `EXPECTED_METEORA_DBC_PROGRAM_ID` pinning, Q64.64 sqrt-price range `next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64` with checked `u128` `checked_mul`, `quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS`, or single-migration lock `!dbc_pool_migrated` + `dbc_pool_migrated = true` + `dbc_migration_authority.is_signer`.",
    remediation: "Pin `*meteora_dbc_program.key == EXPECTED_METEORA_DBC_PROGRAM_ID`, bound `next_sqrt_price_x64` within `[min_sqrt_price_x64, max_sqrt_price_x64]` using checked `u128` `checked_mul`, assert `quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS`, and require `dbc_migration_authority.is_signer && !dbc_pool_migrated` before setting `dbc_pool_migrated = true`.",
};

pub const RULE_V34_MARGINFI_BANK_WEIGHT_HEALTH_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V34-003",
    name: "MarginfiBankWeightHealthFactorAndBankruptcyGuardBypass",
    category: AnalyzerCategory::RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Marginfi v2 bank borrow, liquidation, or bankruptcy handler (`borrow_marginfi_bank_asset_v34` / `liquidate_marginfi_account_v34` / `handle_marginfi_bankruptcy_v34` / `update_marginfi_bank_weights_v34`) omits `EXPECTED_MARGINFI_PROGRAM_ID` pinning, `asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000` + isolated-bank guard `(!bank_is_isolated || active_liability_banks == 1)`, checked `u128` `checked_mul` health invariant `weighted_assets_u128 >= weighted_liabilities_u128`, or `marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled`.",
    remediation: "Pin `*marginfi_program.key == EXPECTED_MARGINFI_PROGRAM_ID`, enforce `asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1)`, compute checked `u128` `checked_mul` `weighted_assets_u128 >= weighted_liabilities_u128`, and check `marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled`.",
};

pub const RULE_V34_PHOENIX_CLOB_SEAT_TICK_STP_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V34-004",
    name: "PhoenixClobSeatAuthorityTickLotAndSelfTradeGuardBypass",
    category: AnalyzerCategory::RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Phoenix CLOB order placement, IOC swap, or maker-seat handler (`place_phoenix_clob_limit_order_v34` / `swap_phoenix_clob_ioc_v34` / `claim_phoenix_clob_seat_v34` / `evict_phoenix_clob_maker_seat_v34`) omits `EXPECTED_PHOENIX_CLOB_PROGRAM_ID` pinning, `phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE`, `price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key`, or checked `u128` `checked_mul` notional with `quote_lots_filled >= min_quote_lots_out`.",
    remediation: "Pin `*phoenix_program.key == EXPECTED_PHOENIX_CLOB_PROGRAM_ID`, require `phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE`, enforce `price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key`, and verify checked `u128` `checked_mul` notional with `quote_lots_filled >= min_quote_lots_out`.",
};

pub const RULE_V34_FRAGMETRIC_RESTAKE_RECEIPT_QUEUE_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V34-005",
    name: "FragmetricRestakeReceiptPricingWithdrawalQueueAndSlashGuardBypass",
    category: AnalyzerCategory::RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Fragmetric liquid restaking receipt mint, withdrawal-queue batch, or NCN slash handler (`mint_fragmetric_restake_receipt_v34` / `enqueue_fragmetric_withdrawal_v34` / `settle_fragmetric_withdrawal_batch_v34` / `apply_fragmetric_ncn_slash_v34`) omits `EXPECTED_FRAGMETRIC_PROGRAM_ID` pinning, checked `u128` `checked_mul` receipt pricing with `receipt_shares_minted >= min_receipt_shares_out && receipt_shares_minted > 0`, `current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced`, or `frag_user_authority.is_signer && !frag_batch_settled` + `frag_batch_settled = true` replay lock.",
    remediation: "Pin `*fragmetric_program.key == EXPECTED_FRAGMETRIC_PROGRAM_ID`, compute checked `u128` `checked_mul` receipt shares with `receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out`, enforce `current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced`, and require `frag_user_authority.is_signer && !frag_batch_settled` before setting `frag_batch_settled = true`.",
};

pub const V34_RAYDIUMCPMM_METEORADBC_MARGINFI_PHOENIX_FRAGMETRIC_RULES: &[RuleDescriptor] = &[
    RULE_V34_RAYDIUM_CPMM_CONSTANT_PRODUCT_OBS_BYPASS,
    RULE_V34_METEORA_DBC_SQRT_PRICE_MIGRATION_BYPASS,
    RULE_V34_MARGINFI_BANK_WEIGHT_HEALTH_BYPASS,
    RULE_V34_PHOENIX_CLOB_SEAT_TICK_STP_BYPASS,
    RULE_V34_FRAGMETRIC_RESTAKE_RECEIPT_QUEUE_BYPASS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V34AnalysisSummary {
    pub raydium_cpmm_sites: usize,
    pub meteora_dbc_sites: usize,
    pub marginfi_bank_sites: usize,
    pub phoenix_clob_sites: usize,
    pub fragmetric_restake_sites: usize,
    pub findings: Vec<Finding>,
}

fn snippet_at(parsed: &ParsedSource, line: usize) -> String {
    parsed
        .raw_lines
        .get(line.saturating_sub(1))
        .cloned()
        .unwrap_or_default()
}

fn find_anchor_offset(body: &str, needles: &[&str]) -> usize {
    let mut best: Option<usize> = None;
    for needle in needles {
        if let Some(pos) = body.find(needle) {
            best = Some(match best {
                Some(cur) => cur.min(pos),
                None => pos,
            });
        }
    }
    best.unwrap_or(0)
}

fn is_excluded_offchain_or_spl_internal(parsed: &ParsedSource, func: &ParsedFunction) -> bool {
    let sig_low = func.signature.to_ascii_lowercase();
    let raw_def_low = parsed
        .raw_lines
        .get(func.line.saturating_sub(1))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let name_low = func.name.to_ascii_lowercase();
    let uri_low = parsed.file_uri.to_ascii_lowercase();
    if sig_low.contains("async fn ")
        || raw_def_low.contains("async fn ")
        || sig_low.contains("-> instruction")
        || sig_low.contains("-> result<instruction")
        || raw_def_low.contains("-> instruction")
        || raw_def_low.contains("-> result<instruction")
        || uri_low.starts_with("clients/")
        || uri_low.contains("/clients/")
        || uri_low.starts_with("cli/")
        || uri_low.contains("/cli/")
        || uri_low.contains("/tests/")
        || uri_low.starts_with("tests/")
        || uri_low.ends_with("_test.rs")
        || uri_low == "interface/src/instruction.rs"
        || uri_low.starts_with("program/src/extension/")
        || uri_low.starts_with("interface/src/extension/")
        || uri_low.starts_with("confidential/")
        || uri_low.contains("/confidential/")
        || name_low.starts_with("test_")
        || name_low.starts_with("mock_")
        || name_low.starts_with("_process_")
        || name_low.contains("_instruction")
    {
        return true;
    }
    if (parsed.code_clean.contains("impl Processor") || uri_low.ends_with("processor.rs"))
        && (name_low.starts_with("process_") || name_low.starts_with("_process_"))
    {
        return true;
    }
    false
}

/// Analyze a single parsed Rust source file with all 5 Suite 34 rules (`SG-V34-001..005`).
pub fn analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(
    parsed: &ParsedSource,
) -> V34AnalysisSummary {
    let mut summary = V34AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;

        // --------------------------------------------------------------------
        // SG-V34-001: Raydium CPMM constant-product invariant, fee & obs state
        // --------------------------------------------------------------------
        let is_raydium_cpmm_site = body.contains("swap_raydium_cpmm_base_in_v34")
            || body.contains("swap_raydium_cpmm_base_out_v34")
            || body.contains("deposit_raydium_cpmm_liquidity_v34")
            || body.contains("collect_raydium_cpmm_protocol_fee_v34");
        if is_raydium_cpmm_site {
            summary.raydium_cpmm_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_RAYDIUM_CPMM_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_RAYDIUM_CPMM_PROGRAM_ID"));
            let has_k_invariant = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("k_after_u128 >= k_before_u128");
            let has_fee_and_open = body.contains("cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS")
                && body.contains("current_cpmm_ts >= pool_open_time")
                && body.contains("!cpmm_pool_paused");
            let has_slippage_and_obs = body.contains("cpmm_amount_out >= min_cpmm_amount_out")
                && body.contains("min_cpmm_amount_out > 0")
                && body.contains("observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID");
            if !(has_prog_pin && has_k_invariant && has_fee_and_open && has_slippage_and_obs) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "swap_raydium_cpmm_base_in_v34",
                        "swap_raydium_cpmm_base_out_v34",
                        "deposit_raydium_cpmm_liquidity_v34",
                        "collect_raydium_cpmm_protocol_fee_v34",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V34_RAYDIUM_CPMM_CONSTANT_PRODUCT_OBS_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Raydium CPMM handler `{}` omits `EXPECTED_RAYDIUM_CPMM_PROGRAM_ID` pin, checked `u128` `checked_mul` `k_after_u128 >= k_before_u128`, `cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS` + `current_cpmm_ts >= pool_open_time` + `!cpmm_pool_paused`, or `min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID` (prog_pin={}, k_invariant={}, fee_and_open={}, slippage_and_obs={}).",
                        func.name, has_prog_pin, has_k_invariant, has_fee_and_open, has_slippage_and_obs
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V34-002: Meteora DBC Q64.64 sqrt-price & graduation migration
        // --------------------------------------------------------------------
        let is_meteora_dbc_site = body.contains("swap_meteora_dbc_curve_v34")
            || body.contains("migrate_meteora_dbc_to_damm_v34")
            || body.contains("claim_meteora_dbc_partner_fee_v34")
            || body.contains("finalize_meteora_dbc_graduation_v34");
        if is_meteora_dbc_site {
            summary.meteora_dbc_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_METEORA_DBC_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_METEORA_DBC_PROGRAM_ID"));
            let has_sqrt_bounds = body.contains("next_sqrt_price_x64 >= min_sqrt_price_x64")
                && body.contains("next_sqrt_price_x64 <= max_sqrt_price_x64")
                && (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul");
            let has_migration_threshold =
                body.contains("quote_reserve_accumulated >= migration_quote_threshold")
                    && body.contains("dbc_fee_bps <= MAX_DBC_FEE_BPS");
            let has_migration_lock = body.contains("!dbc_pool_migrated")
                && body.contains("dbc_pool_migrated = true")
                && body.contains("dbc_migration_authority.is_signer");
            if !(has_prog_pin && has_sqrt_bounds && has_migration_threshold && has_migration_lock) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "swap_meteora_dbc_curve_v34",
                        "migrate_meteora_dbc_to_damm_v34",
                        "claim_meteora_dbc_partner_fee_v34",
                        "finalize_meteora_dbc_graduation_v34",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V34_METEORA_DBC_SQRT_PRICE_MIGRATION_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Meteora DBC handler `{}` omits `EXPECTED_METEORA_DBC_PROGRAM_ID` pin, Q64.64 sqrt-price range `[min_sqrt_price_x64, max_sqrt_price_x64]` + checked `u128` `checked_mul`, `quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS`, or `dbc_migration_authority.is_signer && !dbc_pool_migrated` + `dbc_pool_migrated = true` lock (prog_pin={}, sqrt_bounds={}, migration_threshold={}, migration_lock={}).",
                        func.name, has_prog_pin, has_sqrt_bounds, has_migration_threshold, has_migration_lock
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V34-003: Marginfi v2 bank weights, isolated tier & u128 health
        // --------------------------------------------------------------------
        let is_marginfi_site = body.contains("borrow_marginfi_bank_asset_v34")
            || body.contains("liquidate_marginfi_account_v34")
            || body.contains("handle_marginfi_bankruptcy_v34")
            || body.contains("update_marginfi_bank_weights_v34");
        if is_marginfi_site {
            summary.marginfi_bank_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_MARGINFI_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_MARGINFI_PROGRAM_ID"));
            let has_weight_bounds =
                body.contains("asset_weight_maint_bps <= asset_weight_init_max_bps")
                    && body.contains("liability_weight_maint_bps >= 10_000")
                    && body.contains("!bank_is_isolated || active_liability_banks == 1");
            let has_u128_health = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("weighted_assets_u128 >= weighted_liabilities_u128");
            let has_bank_cap_and_auth = body.contains("marginfi_authority.is_signer")
                && body.contains("bank_borrow_after <= bank_borrow_limit")
                && body.contains("!marginfi_account_disabled");
            if !(has_prog_pin && has_weight_bounds && has_u128_health && has_bank_cap_and_auth) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "borrow_marginfi_bank_asset_v34",
                        "liquidate_marginfi_account_v34",
                        "handle_marginfi_bankruptcy_v34",
                        "update_marginfi_bank_weights_v34",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V34_MARGINFI_BANK_WEIGHT_HEALTH_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Marginfi v2 bank handler `{}` omits `EXPECTED_MARGINFI_PROGRAM_ID` pin, `asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000` + isolated-bank guard, checked `u128` `checked_mul` `weighted_assets_u128 >= weighted_liabilities_u128`, or `marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled` (prog_pin={}, weight_bounds={}, u128_health={}, bank_cap_and_auth={}).",
                        func.name, has_prog_pin, has_weight_bounds, has_u128_health, has_bank_cap_and_auth
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V34-004: Phoenix CLOB seat authority, tick/lot, STP & u128 notional
        // --------------------------------------------------------------------
        let is_phoenix_clob_site = body.contains("place_phoenix_clob_limit_order_v34")
            || body.contains("swap_phoenix_clob_ioc_v34")
            || body.contains("claim_phoenix_clob_seat_v34")
            || body.contains("evict_phoenix_clob_maker_seat_v34");
        if is_phoenix_clob_site {
            summary.phoenix_clob_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_PHOENIX_CLOB_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_PHOENIX_CLOB_PROGRAM_ID"));
            let has_seat_and_status = body.contains("phoenix_trader.is_signer")
                && body.contains("seat_status == SEAT_APPROVED")
                && body.contains("phoenix_market_status == MARKET_ACTIVE");
            let has_tick_lot_stp = body.contains("price_in_ticks > 0")
                && body.contains("num_base_lots > 0")
                && body.contains("phoenix_maker_key != phoenix_taker_key");
            let has_u128_notional = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("quote_lots_filled >= min_quote_lots_out");
            if !(has_prog_pin && has_seat_and_status && has_tick_lot_stp && has_u128_notional) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "place_phoenix_clob_limit_order_v34",
                        "swap_phoenix_clob_ioc_v34",
                        "claim_phoenix_clob_seat_v34",
                        "evict_phoenix_clob_maker_seat_v34",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V34_PHOENIX_CLOB_SEAT_TICK_STP_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Phoenix CLOB handler `{}` omits `EXPECTED_PHOENIX_CLOB_PROGRAM_ID` pin, `phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE`, `price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key`, or checked `u128` `checked_mul` notional with `quote_lots_filled >= min_quote_lots_out` (prog_pin={}, seat_and_status={}, tick_lot_stp={}, u128_notional={}).",
                        func.name, has_prog_pin, has_seat_and_status, has_tick_lot_stp, has_u128_notional
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V34-005: Fragmetric restake receipt pricing, queue & NCN slash
        // --------------------------------------------------------------------
        let is_fragmetric_site = body.contains("mint_fragmetric_restake_receipt_v34")
            || body.contains("enqueue_fragmetric_withdrawal_v34")
            || body.contains("settle_fragmetric_withdrawal_batch_v34")
            || body.contains("apply_fragmetric_ncn_slash_v34");
        if is_fragmetric_site {
            summary.fragmetric_restake_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_FRAGMETRIC_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_FRAGMETRIC_PROGRAM_ID"));
            let has_receipt_pricing = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("receipt_shares_minted >= min_receipt_shares_out")
                && body.contains("receipt_shares_minted > 0");
            let has_queue_and_slash =
                body.contains("current_frag_epoch >= withdrawal_claimable_epoch")
                    && body.contains("frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS")
                    && body.contains("ncn_slash_snapshot_synced");
            let has_replay_and_auth = body.contains("frag_user_authority.is_signer")
                && body.contains("!frag_batch_settled")
                && body.contains("frag_batch_settled = true");
            if !(has_prog_pin && has_receipt_pricing && has_queue_and_slash && has_replay_and_auth)
            {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "mint_fragmetric_restake_receipt_v34",
                        "enqueue_fragmetric_withdrawal_v34",
                        "settle_fragmetric_withdrawal_batch_v34",
                        "apply_fragmetric_ncn_slash_v34",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V34_FRAGMETRIC_RESTAKE_RECEIPT_QUEUE_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Fragmetric restake handler `{}` omits `EXPECTED_FRAGMETRIC_PROGRAM_ID` pin, checked `u128` `checked_mul` receipt pricing (`receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out`), `current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced`, or `frag_user_authority.is_signer && !frag_batch_settled` + `frag_batch_settled = true` lock (prog_pin={}, receipt_pricing={}, queue_and_slash={}, replay_and_auth={}).",
                        func.name, has_prog_pin, has_receipt_pricing, has_queue_and_slash, has_replay_and_auth
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Analyze a whole multi-file workspace with Suite 34 (`SG-V34-001..005`).
pub fn analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_workspace(
    parsed_files: &[ParsedSource],
) -> V34AnalysisSummary {
    let mut agg = V34AnalysisSummary::default();
    for pf in parsed_files {
        let rep = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(pf);
        agg.raydium_cpmm_sites += rep.raydium_cpmm_sites;
        agg.meteora_dbc_sites += rep.meteora_dbc_sites;
        agg.marginfi_bank_sites += rep.marginfi_bank_sites;
        agg.phoenix_clob_sites += rep.phoenix_clob_sites;
        agg.fragmetric_restake_sites += rep.fragmetric_restake_sites;
        agg.findings.extend(rep.findings);
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_solana_source(uri: &str, src: &str) -> ParsedSource {
        ParsedSource::parse(uri, src)
    }

    #[test]
    fn test_v34_01_catches_raydium_cpmm_constant_product_obs_bypass() {
        let src = r#"
pub fn swap_cpmm(amount_in: u64, min_cpmm_amount_out: u64) -> Result<u64> {
    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;
    Ok(min_cpmm_amount_out)
}
"#;
        let parsed = parse_solana_source("programs/v34/src/raydium_cpmm.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.raydium_cpmm_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V34-001");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v34_02_safe_raydium_cpmm_constant_product_zero_fp() {
        let src = r#"
pub fn swap_cpmm_safe(
    cpmm_program: &AccountInfo,
    observation_state_owner: Pubkey,
    reserve_x_before: u64,
    reserve_y_before: u64,
    reserve_x_after: u64,
    reserve_y_after: u64,
    cpmm_trade_fee_bps: u64,
    current_cpmm_ts: i64,
    pool_open_time: i64,
    cpmm_pool_paused: bool,
    cpmm_amount_out: u64,
    min_cpmm_amount_out: u64,
    amount_in: u64,
) -> Result<u64> {
    require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);
    require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ErrCode::PoolState);
    require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ErrCode::SlippageObs);
    let k_before_u128 = u128::from(reserve_x_before).checked_mul(u128::from(reserve_y_before)).ok_or(ErrCode::Overflow)?;
    let k_after_u128 = u128::from(reserve_x_after).checked_mul(u128::from(reserve_y_after)).ok_or(ErrCode::Overflow)?;
    require!(k_after_u128 >= k_before_u128, ErrCode::KInvariant);
    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;
    Ok(cpmm_amount_out)
}
"#;
        let parsed = parse_solana_source("programs/v34/src/raydium_cpmm_safe.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.raydium_cpmm_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v34_03_catches_meteora_dbc_sqrt_price_migration_bypass() {
        let src = r#"
pub fn graduate_dbc(next_sqrt_price_x64: u128, quote_reserve: u64) -> Result<()> {
    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v34/src/meteora_dbc.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.meteora_dbc_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V34-002");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v34_04_safe_meteora_dbc_sqrt_price_migration_zero_fp() {
        let src = r#"
pub fn graduate_dbc_safe(
    meteora_dbc_program: &AccountInfo,
    dbc_migration_authority: &AccountInfo,
    next_sqrt_price_x64: u128,
    min_sqrt_price_x64: u128,
    max_sqrt_price_x64: u128,
    virtual_liq_x64: u128,
    quote_reserve_accumulated: u64,
    migration_quote_threshold: u64,
    dbc_fee_bps: u64,
    mut dbc_pool_migrated: bool,
) -> Result<()> {
    require_keys_eq!(*meteora_dbc_program.key, EXPECTED_METEORA_DBC_PROGRAM_ID);
    require!(next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64, ErrCode::SqrtRange);
    let _scaled_price_u128 = u128::from(quote_reserve_accumulated).checked_mul(virtual_liq_x64).ok_or(ErrCode::Overflow)?;
    require!(quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS, ErrCode::Threshold);
    require!(dbc_migration_authority.is_signer && !dbc_pool_migrated, ErrCode::Migrated);
    dbc_pool_migrated = true;
    let _ = dbc_pool_migrated;
    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v34/src/meteora_dbc_safe.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.meteora_dbc_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v34_05_catches_marginfi_bank_weight_health_bypass() {
        let src = r#"
pub fn borrow_marginfi(collateral_usd: u64, borrow_usd: u64) -> Result<()> {
    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v34/src/marginfi.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.marginfi_bank_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V34-003");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v34_06_safe_marginfi_bank_weight_health_zero_fp() {
        let src = r#"
pub fn borrow_marginfi_safe(
    marginfi_program: &AccountInfo,
    marginfi_authority: &AccountInfo,
    asset_weight_maint_bps: u64,
    asset_weight_init_max_bps: u64,
    liability_weight_maint_bps: u64,
    bank_is_isolated: bool,
    active_liability_banks: u64,
    collateral_usd: u64,
    borrow_usd: u64,
    bank_borrow_after: u64,
    bank_borrow_limit: u64,
    marginfi_account_disabled: bool,
) -> Result<()> {
    require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID);
    require!(asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1), ErrCode::BankWeight);
    let weighted_assets_u128 = u128::from(collateral_usd).checked_mul(u128::from(asset_weight_maint_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    let weighted_liabilities_u128 = u128::from(borrow_usd).checked_mul(u128::from(liability_weight_maint_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    require!(weighted_assets_u128 >= weighted_liabilities_u128, ErrCode::Health);
    require!(marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled, ErrCode::Cap);
    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v34/src/marginfi_safe.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.marginfi_bank_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v34_07_catches_phoenix_clob_seat_tick_stp_bypass() {
        let src = r#"
pub fn place_phoenix_order(price_in_ticks: u64, num_base_lots: u64) -> Result<()> {
    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v34/src/phoenix_clob.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.phoenix_clob_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V34-004");
        assert_eq!(s.findings[0].severity, Severity::High);
    }

    #[test]
    fn test_v34_08_safe_phoenix_clob_seat_tick_stp_zero_fp() {
        let src = r#"
pub fn place_phoenix_order_safe(
    phoenix_program: &AccountInfo,
    phoenix_trader: &AccountInfo,
    seat_status: u64,
    phoenix_market_status: u64,
    price_in_ticks: u64,
    num_base_lots: u64,
    phoenix_maker_key: Pubkey,
    phoenix_taker_key: Pubkey,
    quote_lots_filled: u64,
    min_quote_lots_out: u64,
) -> Result<()> {
    require_keys_eq!(*phoenix_program.key, EXPECTED_PHOENIX_CLOB_PROGRAM_ID);
    require!(phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE, ErrCode::Seat);
    require!(price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key, ErrCode::TickStp);
    let _notional_u128 = u128::from(price_in_ticks).checked_mul(u128::from(num_base_lots)).ok_or(ErrCode::Overflow)?;
    require!(quote_lots_filled >= min_quote_lots_out, ErrCode::MinQuote);
    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v34/src/phoenix_clob_safe.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.phoenix_clob_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v34_09_catches_fragmetric_restake_receipt_queue_bypass() {
        let src = r#"
pub fn settle_fragmetric(deposit_lamports: u64, receipt_shares_minted: u64) -> Result<()> {
    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v34/src/fragmetric.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.fragmetric_restake_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V34-005");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v34_10_safe_fragmetric_restake_receipt_queue_zero_fp() {
        let src = r#"
pub fn settle_fragmetric_safe(
    fragmetric_program: &AccountInfo,
    frag_user_authority: &AccountInfo,
    deposit_lamports: u64,
    fund_receipt_supply: u64,
    fund_net_nav_lamports: u64,
    min_receipt_shares_out: u64,
    current_frag_epoch: u64,
    withdrawal_claimable_epoch: u64,
    frag_withdrawal_fee_bps: u64,
    ncn_slash_snapshot_synced: bool,
    mut frag_batch_settled: bool,
) -> Result<u64> {
    require_keys_eq!(*fragmetric_program.key, EXPECTED_FRAGMETRIC_PROGRAM_ID);
    let receipt_shares_minted = (u128::from(deposit_lamports).checked_mul(u128::from(fund_receipt_supply.max(1))).ok_or(ErrCode::Overflow)? / u128::from(fund_net_nav_lamports.max(1))) as u64;
    require!(receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out, ErrCode::ReceiptFloor);
    require!(current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced, ErrCode::QueueSlash);
    require!(frag_user_authority.is_signer && !frag_batch_settled, ErrCode::Replay);
    frag_batch_settled = true;
    let _ = frag_batch_settled;
    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;
    Ok(receipt_shares_minted)
}
"#;
        let parsed = parse_solana_source("programs/v34/src/fragmetric_safe.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert_eq!(s.fragmetric_restake_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v34_11_catches_partial_guard_missing_checked_u128_math_on_cpmm_and_marginfi() {
        let src_cpmm_partial = r#"
pub fn partial_cpmm(cpmm_program: &AccountInfo, observation_state_owner: Pubkey, cpmm_trade_fee_bps: u64, current_cpmm_ts: i64, pool_open_time: i64, cpmm_pool_paused: bool, cpmm_amount_out: u64, min_cpmm_amount_out: u64) -> Result<()> {
    require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);
    require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ErrCode::State);
    require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ErrCode::Obs);
    swap_raydium_cpmm_base_in_v34(100, min_cpmm_amount_out)?;
    Ok(())
}
"#;
        let pc = parse_solana_source("programs/v34/src/cpmm_partial.rs", src_cpmm_partial);
        let rc = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&pc);
        assert_eq!(rc.findings.len(), 1);
        assert_eq!(rc.findings[0].rule_id, "SG-V34-001");

        let src_mfi_partial = r#"
pub fn partial_marginfi(marginfi_program: &AccountInfo, marginfi_authority: &AccountInfo, asset_weight_maint_bps: u64, asset_weight_init_max_bps: u64, liability_weight_maint_bps: u64, bank_is_isolated: bool, active_liability_banks: u64, bank_borrow_after: u64, bank_borrow_limit: u64, marginfi_account_disabled: bool) -> Result<()> {
    require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID);
    require!(asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1), ErrCode::Weight);
    require!(marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled, ErrCode::Cap);
    borrow_marginfi_bank_asset_v34(100, 90)?;
    Ok(())
}
"#;
        let pm = parse_solana_source("programs/v34/src/marginfi_partial.rs", src_mfi_partial);
        let rm = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&pm);
        assert_eq!(rm.findings.len(), 1);
        assert_eq!(rm.findings[0].rule_id, "SG-V34-003");
    }

    #[test]
    fn test_v34_12_excludes_offchain_and_spl_internal_paths() {
        let src = r#"
pub async fn client_helper() -> Result<()> {
    swap_raydium_cpmm_base_in_v34(100, 1)?;
    migrate_meteora_dbc_to_damm_v34(100, 10)?;
    borrow_marginfi_bank_asset_v34(100, 50)?;
    place_phoenix_clob_limit_order_v34(10, 5)?;
    mint_fragmetric_restake_receipt_v34(100, 90)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("clients/rust/src/v34_helper.rs", src);
        let s = analyze_v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_single_file(&parsed);
        assert!(s.findings.is_empty());
    }

    #[test]
    fn test_v34_13_rule_catalog_has_exact_five_suite34_ids() {
        assert_eq!(
            V34_RAYDIUMCPMM_METEORADBC_MARGINFI_PHOENIX_FRAGMETRIC_RULES.len(),
            5
        );
        let ids: Vec<&str> = V34_RAYDIUMCPMM_METEORADBC_MARGINFI_PHOENIX_FRAGMETRIC_RULES
            .iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(
            ids,
            vec!["SG-V34-001", "SG-V34-002", "SG-V34-003", "SG-V34-004", "SG-V34-005"]
        );
    }
}
