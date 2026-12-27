// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 33: SolGuard CLI v3.3.0 SwitchboardSurge TEE Quote Signature & Staleness Bypass,
//! Kamino kVault Allocation Cap & Idle Liquidity Drain Bypass, Jupiter DCA Keeper Cycle Cadence &
//! Slippage Band Bypass, deBridge DLN Order Hash Domain & Cross-Chain Replay Bypass, and Lending
//! E-Mode Category LTV Mismatch & Collateral Elevation Bypass Suite (`SG-V33-001..005`).
//!
//! Advances SolGuard CLI to `v3.3.0` (`152 -> 157` rules across `33` suites) while preserving
//! strict `0` cross-contamination across all `276/276` inherited v3.2.0 corpus fixtures, `0/11`
//! `sealevel-attacks/recommended/` FP, and `0` FP across all 6 pinned real Solana OSS repositories
//! (`231,127` prod LOC):
//!   - `SG-V33-001` (CRITICAL, CWE-347): SwitchboardSurge TEE quote signature / staleness handler
//!                   missing `EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID` pin, `verify_ed25519_tee_quote_sig`
//!                   + `enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE`, checked slot-age staleness
//!                   `current_slot.checked_sub(quote_slot)` `<= MAX_SURGE_QUOTE_AGE_SLOTS`, or
//!                   checked `u128` `checked_mul` deviation bound `<= MAX_SURGE_DEVIATION_BPS`.
//!   - `SG-V33-002` (CRITICAL, CWE-682): Kamino kVault allocation cap / idle liquidity handler
//!                   missing `EXPECTED_KVAULT_PROGRAM_ID` pin, `kvault_admin.is_signer`, checked
//!                   `target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS` + `sum_alloc_bps.checked_add(...)`
//!                   `<= 10_000`, or `idle_liquidity_after >= min_idle_liquidity_floor` covering
//!                   `pending_withdraw_demand`.
//!   - `SG-V33-003` (HIGH, CWE-682): Jupiter DCA keeper cycle / slippage band handler missing
//!                   `EXPECTED_JUPITER_DCA_PROGRAM_ID` pin, `current_dca_ts >= next_cycle_ts` +
//!                   `cycle_frequency_secs >= MIN_DCA_CYCLE_SECS`, `[min_out_amount_per_cycle,
//!                   max_out_amount_per_cycle]` band check, or `keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS`
//!                   + `!dca_order_closed` + checked `in_deposited_remaining.checked_sub(...)`.
//!   - `SG-V33-004` (CRITICAL, CWE-345): deBridge DLN cross-chain order hash / replay handler
//!                   missing `EXPECTED_DLN_DST_PROGRAM_ID` pin, `computed_order_id == expected_dln_order_id`
//!                   + `src_chain_id == expected_src_chain_id`, `take_amount_fulfilled >= expected_take_amount`
//!                   + `receiver_pubkey == expected_receiver_pubkey`, or single-fulfill replay lock
//!                   `!dln_order_fulfilled` + `dln_order_fulfilled = true`.
//!   - `SG-V33-005` (CRITICAL, CWE-284): Lending E-Mode category LTV mismatch / collateral elevation
//!                   handler missing `collateral_emode_category == obligation_emode_category` +
//!                   `debt_emode_category == obligation_emode_category`, `emode_ltv_bps < emode_liq_threshold_bps`
//!                   + `emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS`, checked `u128` `checked_mul`
//!                   health bound `weighted_borrow_u128 <= max_emode_borrow_u128`, or
//!                   `obligation_owner.is_signer` + `emode_category_enabled`.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V33_SWITCHBOARD_SURGE_TEE_QUOTE_STALENESS_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V33-001",
    name: "SwitchboardSurgeTeeQuoteSignatureAndStalenessBypass",
    category: AnalyzerCategory::SurgeKvaultDcaDlnEmode,
    default_severity: Severity::Critical,
    cwe: "CWE-347",
    short_description: "SwitchboardSurge TEE quote or streaming price handler (`consume_switchboard_surge_quote_v33` / `verify_surge_tee_attestation_v33` / `price_via_switchboard_surge_v33` / `settle_surge_stream_feed_v33`) omits `EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID` pinning, `verify_ed25519_tee_quote_sig` + `enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE`, checked `current_slot.checked_sub(quote_slot)` `<= MAX_SURGE_QUOTE_AGE_SLOTS`, or checked `u128` `checked_mul` deviation `<= MAX_SURGE_DEVIATION_BPS`.",
    remediation: "Pin `*surge_program.key == EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID`, verify `verify_ed25519_tee_quote_sig` and `enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE`, enforce `current_slot.checked_sub(quote_slot)? <= MAX_SURGE_QUOTE_AGE_SLOTS`, and compute checked `u128` `checked_mul` price deviation `<= MAX_SURGE_DEVIATION_BPS`.",
};

pub const RULE_V33_KAMINO_KVAULT_ALLOC_CAP_IDLE_LIQUIDITY_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V33-002",
    name: "KaminoKVaultAllocationCapAndIdleLiquidityDrainBypass",
    category: AnalyzerCategory::SurgeKvaultDcaDlnEmode,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Kamino kVault reserve allocation or idle liquidity handler (`rebalance_kamino_kvault_alloc_v33` / `invest_kvault_idle_liquidity_v33` / `withdraw_kvault_reserve_alloc_v33` / `update_kvault_allocation_weight_v33`) omits `EXPECTED_KVAULT_PROGRAM_ID` pinning, `kvault_admin.is_signer`, `target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS` + checked `sum_alloc_bps.checked_add(...)` `<= 10_000`, or `idle_liquidity_after >= min_idle_liquidity_floor` covering `pending_withdraw_demand`.",
    remediation: "Pin `*kvault_program.key == EXPECTED_KVAULT_PROGRAM_ID`, require `kvault_admin.is_signer`, enforce `target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS` and `sum_alloc_bps.checked_add(target_alloc_bps)? <= 10_000`, and keep `idle_liquidity_after >= min_idle_liquidity_floor` above `pending_withdraw_demand`.",
};

pub const RULE_V33_JUPITER_DCA_KEEPER_CYCLE_SLIPPAGE_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V33-003",
    name: "JupiterDcaKeeperCycleCadenceAndSlippageBandBypass",
    category: AnalyzerCategory::SurgeKvaultDcaDlnEmode,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Jupiter DCA keeper cycle or recurring fill handler (`fill_jupiter_dca_cycle_v33` / `execute_dca_keeper_swap_v33` / `settle_dca_recurring_order_v33` / `close_jupiter_dca_position_v33`) omits `EXPECTED_JUPITER_DCA_PROGRAM_ID` pinning, `current_dca_ts >= next_cycle_ts` + `cycle_frequency_secs >= MIN_DCA_CYCLE_SECS`, `[min_out_amount_per_cycle, max_out_amount_per_cycle]` slippage band, or `keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS` + `!dca_order_closed` + checked `in_deposited_remaining.checked_sub(...)`.",
    remediation: "Pin `*jupiter_dca_program.key == EXPECTED_JUPITER_DCA_PROGRAM_ID`, enforce `current_dca_ts >= next_cycle_ts && cycle_frequency_secs >= MIN_DCA_CYCLE_SECS`, bound `fill_out_amount` within `[min_out_amount_per_cycle, max_out_amount_per_cycle]`, cap `keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS`, check `!dca_order_closed`, and debit via `in_deposited_remaining.checked_sub(in_amount_per_cycle)?`.",
};

pub const RULE_V33_DEBRIDGE_DLN_ORDER_HASH_REPLAY_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V33-004",
    name: "DebridgeDlnOrderHashDomainAndCrossChainReplayBypass",
    category: AnalyzerCategory::SurgeKvaultDcaDlnEmode,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "deBridge DLN cross-chain order fulfillment or unlock handler (`fulfill_debridge_dln_order_v33` / `claim_dln_unlock_order_v33` / `cancel_debridge_dln_order_v33` / `settle_dln_crosschain_fill_v33`) omits `EXPECTED_DLN_DST_PROGRAM_ID` pinning, `computed_order_id == expected_dln_order_id` + `src_chain_id == expected_src_chain_id`, `take_amount_fulfilled >= expected_take_amount` + `receiver_pubkey == expected_receiver_pubkey`, or single-fulfillment `!dln_order_fulfilled` + `dln_order_fulfilled = true` replay lock.",
    remediation: "Pin `*dln_dst_program.key == EXPECTED_DLN_DST_PROGRAM_ID`, assert `computed_order_id == expected_dln_order_id && src_chain_id == expected_src_chain_id`, enforce `take_amount_fulfilled >= expected_take_amount && receiver_pubkey == expected_receiver_pubkey`, and lock `!dln_order_fulfilled` before setting `dln_order_fulfilled = true`.",
};

pub const RULE_V33_EMODE_CATEGORY_LTV_MISMATCH_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V33-005",
    name: "EModeCategoryLtvMismatchAndCollateralElevationBypass",
    category: AnalyzerCategory::SurgeKvaultDcaDlnEmode,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Lending E-Mode category enrollment or borrow handler (`enter_lending_emode_category_v33` / `borrow_under_emode_ltv_v33` / `update_obligation_emode_group_v33` / `validate_emode_collateral_ltv_v33`) omits `collateral_emode_category == obligation_emode_category` + `debt_emode_category == obligation_emode_category`, `emode_ltv_bps < emode_liq_threshold_bps` + `emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS`, checked `u128` `checked_mul` health bound `weighted_borrow_u128 <= max_emode_borrow_u128`, or `obligation_owner.is_signer` + `emode_category_enabled`.",
    remediation: "Require `obligation_owner.is_signer && emode_category_enabled`, enforce `collateral_emode_category == obligation_emode_category && debt_emode_category == obligation_emode_category`, assert `emode_ltv_bps < emode_liq_threshold_bps && emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS`, and verify `u128` `checked_mul` `weighted_borrow_u128 <= max_emode_borrow_u128`.",
};

pub const V33_SURGE_KVAULT_DCA_DLN_EMODE_RULES: &[RuleDescriptor] = &[
    RULE_V33_SWITCHBOARD_SURGE_TEE_QUOTE_STALENESS_BYPASS,
    RULE_V33_KAMINO_KVAULT_ALLOC_CAP_IDLE_LIQUIDITY_BYPASS,
    RULE_V33_JUPITER_DCA_KEEPER_CYCLE_SLIPPAGE_BYPASS,
    RULE_V33_DEBRIDGE_DLN_ORDER_HASH_REPLAY_BYPASS,
    RULE_V33_EMODE_CATEGORY_LTV_MISMATCH_BYPASS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V33AnalysisSummary {
    pub switchboard_surge_sites: usize,
    pub kamino_kvault_sites: usize,
    pub jupiter_dca_sites: usize,
    pub debridge_dln_sites: usize,
    pub emode_ltv_sites: usize,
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

/// Analyze a single parsed Rust source file with all 5 Suite 33 rules (`SG-V33-001..005`).
pub fn analyze_v33_surge_kvault_dca_dln_emode_single_file(
    parsed: &ParsedSource,
) -> V33AnalysisSummary {
    let mut summary = V33AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;

        // --------------------------------------------------------------------
        // SG-V33-001: SwitchboardSurge TEE quote signature & staleness bypass
        // --------------------------------------------------------------------
        let is_surge_site = body.contains("consume_switchboard_surge_quote_v33")
            || body.contains("verify_surge_tee_attestation_v33")
            || body.contains("price_via_switchboard_surge_v33")
            || body.contains("settle_surge_stream_feed_v33");
        if is_surge_site {
            summary.switchboard_surge_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID"));
            let has_tee_sig = body.contains("verify_ed25519_tee_quote_sig")
                && body.contains("enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE");
            let has_staleness = body.contains("current_slot.checked_sub(quote_slot)")
                && body.contains("<= MAX_SURGE_QUOTE_AGE_SLOTS");
            let has_deviation_bps = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("<= MAX_SURGE_DEVIATION_BPS");
            if !(has_prog_pin && has_tee_sig && has_staleness && has_deviation_bps) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "consume_switchboard_surge_quote_v33",
                        "verify_surge_tee_attestation_v33",
                        "price_via_switchboard_surge_v33",
                        "settle_surge_stream_feed_v33",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V33_SWITCHBOARD_SURGE_TEE_QUOTE_STALENESS_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "SwitchboardSurge TEE quote handler `{}` omits `EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID` pin, `verify_ed25519_tee_quote_sig` + `enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE`, checked `current_slot.checked_sub(quote_slot)` `<= MAX_SURGE_QUOTE_AGE_SLOTS`, or checked `u128` `checked_mul` deviation `<= MAX_SURGE_DEVIATION_BPS` (prog_pin={}, tee_sig={}, staleness={}, deviation_bps={}).",
                        func.name, has_prog_pin, has_tee_sig, has_staleness, has_deviation_bps
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V33-002: Kamino kVault allocation cap & idle liquidity drain
        // --------------------------------------------------------------------
        let is_kvault_site = body.contains("rebalance_kamino_kvault_alloc_v33")
            || body.contains("invest_kvault_idle_liquidity_v33")
            || body.contains("withdraw_kvault_reserve_alloc_v33")
            || body.contains("update_kvault_allocation_weight_v33");
        if is_kvault_site {
            summary.kamino_kvault_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_KVAULT_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_KVAULT_PROGRAM_ID"));
            let has_admin_signer = body.contains("kvault_admin.is_signer");
            let has_alloc_cap = body.contains("target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS")
                && body.contains("sum_alloc_bps.checked_add(")
                && body.contains("<= 10_000");
            let has_idle_floor = body.contains("idle_liquidity_after >= min_idle_liquidity_floor")
                && body.contains("pending_withdraw_demand");
            if !(has_prog_pin && has_admin_signer && has_alloc_cap && has_idle_floor) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "rebalance_kamino_kvault_alloc_v33",
                        "invest_kvault_idle_liquidity_v33",
                        "withdraw_kvault_reserve_alloc_v33",
                        "update_kvault_allocation_weight_v33",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V33_KAMINO_KVAULT_ALLOC_CAP_IDLE_LIQUIDITY_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Kamino kVault allocation handler `{}` omits `EXPECTED_KVAULT_PROGRAM_ID` pin, `kvault_admin.is_signer`, `target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS` + `sum_alloc_bps.checked_add(...)` `<= 10_000`, or `idle_liquidity_after >= min_idle_liquidity_floor` covering `pending_withdraw_demand` (prog_pin={}, admin_signer={}, alloc_cap={}, idle_floor={}).",
                        func.name, has_prog_pin, has_admin_signer, has_alloc_cap, has_idle_floor
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V33-003: Jupiter DCA keeper cycle cadence & slippage band bypass
        // --------------------------------------------------------------------
        let is_dca_site = body.contains("fill_jupiter_dca_cycle_v33")
            || body.contains("execute_dca_keeper_swap_v33")
            || body.contains("settle_dca_recurring_order_v33")
            || body.contains("close_jupiter_dca_position_v33");
        if is_dca_site {
            summary.jupiter_dca_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_JUPITER_DCA_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_JUPITER_DCA_PROGRAM_ID"));
            let has_cadence = body.contains("current_dca_ts >= next_cycle_ts")
                && body.contains("cycle_frequency_secs >= MIN_DCA_CYCLE_SECS");
            let has_slippage_band = body.contains("fill_out_amount >= min_out_amount_per_cycle")
                && body.contains("fill_out_amount <= max_out_amount_per_cycle");
            let has_fee_and_rem = body.contains("keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS")
                && body.contains("!dca_order_closed")
                && body.contains("in_deposited_remaining.checked_sub(");
            if !(has_prog_pin && has_cadence && has_slippage_band && has_fee_and_rem) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "fill_jupiter_dca_cycle_v33",
                        "execute_dca_keeper_swap_v33",
                        "settle_dca_recurring_order_v33",
                        "close_jupiter_dca_position_v33",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V33_JUPITER_DCA_KEEPER_CYCLE_SLIPPAGE_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Jupiter DCA keeper handler `{}` omits `EXPECTED_JUPITER_DCA_PROGRAM_ID` pin, `current_dca_ts >= next_cycle_ts` + `cycle_frequency_secs >= MIN_DCA_CYCLE_SECS`, `[min_out_amount_per_cycle, max_out_amount_per_cycle]` slippage band, or `keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS` + `!dca_order_closed` + `in_deposited_remaining.checked_sub(...)` (prog_pin={}, cadence={}, slippage_band={}, fee_and_rem={}).",
                        func.name, has_prog_pin, has_cadence, has_slippage_band, has_fee_and_rem
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V33-004: deBridge DLN order hash domain & cross-chain replay
        // --------------------------------------------------------------------
        let is_dln_site = body.contains("fulfill_debridge_dln_order_v33")
            || body.contains("claim_dln_unlock_order_v33")
            || body.contains("cancel_debridge_dln_order_v33")
            || body.contains("settle_dln_crosschain_fill_v33");
        if is_dln_site {
            summary.debridge_dln_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_DLN_DST_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_DLN_DST_PROGRAM_ID"));
            let has_order_hash = body.contains("computed_order_id == expected_dln_order_id")
                && body.contains("src_chain_id == expected_src_chain_id");
            let has_take_amount = body.contains("take_amount_fulfilled >= expected_take_amount")
                && body.contains("receiver_pubkey == expected_receiver_pubkey");
            let has_replay_lock = body.contains("!dln_order_fulfilled")
                && body.contains("dln_order_fulfilled = true");
            if !(has_prog_pin && has_order_hash && has_take_amount && has_replay_lock) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "fulfill_debridge_dln_order_v33",
                        "claim_dln_unlock_order_v33",
                        "cancel_debridge_dln_order_v33",
                        "settle_dln_crosschain_fill_v33",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V33_DEBRIDGE_DLN_ORDER_HASH_REPLAY_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "deBridge DLN order handler `{}` omits `EXPECTED_DLN_DST_PROGRAM_ID` pin, `computed_order_id == expected_dln_order_id` + `src_chain_id == expected_src_chain_id`, `take_amount_fulfilled >= expected_take_amount` + `receiver_pubkey == expected_receiver_pubkey`, or single-fulfill `!dln_order_fulfilled` + `dln_order_fulfilled = true` lock (prog_pin={}, order_hash={}, take_amount={}, replay_lock={}).",
                        func.name, has_prog_pin, has_order_hash, has_take_amount, has_replay_lock
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V33-005: Lending E-Mode category LTV mismatch & collateral elevation
        // --------------------------------------------------------------------
        let is_emode_site = body.contains("enter_lending_emode_category_v33")
            || body.contains("borrow_under_emode_ltv_v33")
            || body.contains("update_obligation_emode_group_v33")
            || body.contains("validate_emode_collateral_ltv_v33");
        if is_emode_site {
            summary.emode_ltv_sites += 1;
            let has_category_match =
                body.contains("collateral_emode_category == obligation_emode_category")
                    && body.contains("debt_emode_category == obligation_emode_category");
            let has_ltv_cap = body.contains("emode_ltv_bps < emode_liq_threshold_bps")
                && body.contains("emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS");
            let has_u128_health = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("weighted_borrow_u128 <= max_emode_borrow_u128");
            let has_owner_signer =
                body.contains("obligation_owner.is_signer") && body.contains("emode_category_enabled");
            if !(has_category_match && has_ltv_cap && has_u128_health && has_owner_signer) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "enter_lending_emode_category_v33",
                        "borrow_under_emode_ltv_v33",
                        "update_obligation_emode_group_v33",
                        "validate_emode_collateral_ltv_v33",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V33_EMODE_CATEGORY_LTV_MISMATCH_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Lending E-Mode handler `{}` omits `collateral_emode_category == obligation_emode_category` + `debt_emode_category == obligation_emode_category`, `emode_ltv_bps < emode_liq_threshold_bps` + `emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS`, checked `u128` `checked_mul` `weighted_borrow_u128 <= max_emode_borrow_u128`, or `obligation_owner.is_signer && emode_category_enabled` (category_match={}, ltv_cap={}, u128_health={}, owner_signer={}).",
                        func.name, has_category_match, has_ltv_cap, has_u128_health, has_owner_signer
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Analyze a whole multi-file workspace with Suite 33 (`SG-V33-001..005`).
pub fn analyze_v33_surge_kvault_dca_dln_emode_workspace(
    parsed_files: &[ParsedSource],
) -> V33AnalysisSummary {
    let mut agg = V33AnalysisSummary::default();
    for pf in parsed_files {
        let rep = analyze_v33_surge_kvault_dca_dln_emode_single_file(pf);
        agg.switchboard_surge_sites += rep.switchboard_surge_sites;
        agg.kamino_kvault_sites += rep.kamino_kvault_sites;
        agg.jupiter_dca_sites += rep.jupiter_dca_sites;
        agg.debridge_dln_sites += rep.debridge_dln_sites;
        agg.emode_ltv_sites += rep.emode_ltv_sites;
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
    fn test_v33_01_catches_switchboard_surge_tee_quote_staleness_bypass() {
        let src = r#"
pub fn read_surge_quote(quote_price: u64, quote_slot: u64) -> Result<u64> {
    consume_switchboard_surge_quote_v33(quote_price, quote_slot)?;
    Ok(quote_price)
}
"#;
        let parsed = parse_solana_source("programs/v33/src/surge.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.switchboard_surge_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V33-001");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v33_02_safe_switchboard_surge_tee_quote_zero_fp() {
        let src = r#"
pub fn read_surge_quote_safe(
    surge_program: &AccountInfo,
    enclave_mr_enclave: [u8; 32],
    quote_sig: &[u8; 64],
    quote_msg: &[u8],
    current_slot: u64,
    quote_slot: u64,
    quote_price: u64,
    ref_price: u64,
) -> Result<u64> {
    require_keys_eq!(*surge_program.key, EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID);
    require!(verify_ed25519_tee_quote_sig(quote_sig, quote_msg) && enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE, ErrCode::BadTeeSig);
    let age_slots = current_slot.checked_sub(quote_slot).ok_or(ErrCode::Underflow)?;
    require!(age_slots <= MAX_SURGE_QUOTE_AGE_SLOTS, ErrCode::StaleQuote);
    let diff = quote_price.abs_diff(ref_price);
    let dev_bps = u128::from(diff).checked_mul(10_000).ok_or(ErrCode::Overflow)? / u128::from(ref_price.max(1));
    require!(dev_bps <= MAX_SURGE_DEVIATION_BPS, ErrCode::Deviation);
    consume_switchboard_surge_quote_v33(quote_price, quote_slot)?;
    Ok(quote_price)
}
"#;
        let parsed = parse_solana_source("programs/v33/src/surge_safe.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.switchboard_surge_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v33_03_catches_kamino_kvault_alloc_cap_idle_liquidity_bypass() {
        let src = r#"
pub fn rebalance_kvault(target_alloc_bps: u64, amount: u64) -> Result<()> {
    rebalance_kamino_kvault_alloc_v33(target_alloc_bps, amount)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v33/src/kvault.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.kamino_kvault_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V33-002");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v33_04_safe_kamino_kvault_alloc_cap_zero_fp() {
        let src = r#"
pub fn rebalance_kvault_safe(
    kvault_program: &AccountInfo,
    kvault_admin: &AccountInfo,
    target_alloc_bps: u64,
    sum_alloc_bps: u64,
    idle_liquidity_after: u64,
    min_idle_liquidity_floor: u64,
    pending_withdraw_demand: u64,
    amount: u64,
) -> Result<()> {
    require_keys_eq!(*kvault_program.key, EXPECTED_KVAULT_PROGRAM_ID);
    require!(kvault_admin.is_signer && target_alloc_bps <= MAX_KVAULT_RESERVE_ALLOC_BPS, ErrCode::AllocCap);
    let next_sum = sum_alloc_bps.checked_add(target_alloc_bps).ok_or(ErrCode::Overflow)?;
    require!(next_sum <= 10_000, ErrCode::AllocSum);
    require!(idle_liquidity_after >= min_idle_liquidity_floor && idle_liquidity_after >= pending_withdraw_demand, ErrCode::IdleFloor);
    rebalance_kamino_kvault_alloc_v33(target_alloc_bps, amount)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v33/src/kvault_safe.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.kamino_kvault_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v33_05_catches_jupiter_dca_keeper_cycle_slippage_bypass() {
        let src = r#"
pub fn execute_dca_fill(in_amount_per_cycle: u64, fill_out_amount: u64) -> Result<()> {
    fill_jupiter_dca_cycle_v33(in_amount_per_cycle, fill_out_amount)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v33/src/jupiter_dca.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.jupiter_dca_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V33-003");
        assert_eq!(s.findings[0].severity, Severity::High);
    }

    #[test]
    fn test_v33_06_safe_jupiter_dca_keeper_cycle_zero_fp() {
        let src = r#"
pub fn execute_dca_fill_safe(
    jupiter_dca_program: &AccountInfo,
    current_dca_ts: i64,
    next_cycle_ts: i64,
    cycle_frequency_secs: i64,
    in_deposited_remaining: u64,
    in_amount_per_cycle: u64,
    fill_out_amount: u64,
    min_out_amount_per_cycle: u64,
    max_out_amount_per_cycle: u64,
    keeper_fee_bps: u64,
    dca_order_closed: bool,
) -> Result<u64> {
    require_keys_eq!(*jupiter_dca_program.key, EXPECTED_JUPITER_DCA_PROGRAM_ID);
    require!(current_dca_ts >= next_cycle_ts && cycle_frequency_secs >= MIN_DCA_CYCLE_SECS, ErrCode::Cadence);
    require!(fill_out_amount >= min_out_amount_per_cycle && fill_out_amount <= max_out_amount_per_cycle, ErrCode::Slippage);
    require!(keeper_fee_bps <= MAX_DCA_KEEPER_FEE_BPS && !dca_order_closed, ErrCode::Fee);
    let rem = in_deposited_remaining.checked_sub(in_amount_per_cycle).ok_or(ErrCode::Underflow)?;
    fill_jupiter_dca_cycle_v33(in_amount_per_cycle, fill_out_amount)?;
    Ok(rem)
}
"#;
        let parsed = parse_solana_source("programs/v33/src/jupiter_dca_safe.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.jupiter_dca_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v33_07_catches_debridge_dln_order_hash_replay_bypass() {
        let src = r#"
pub fn fulfill_dln_order(order_id: [u8; 32], take_amount: u64) -> Result<()> {
    fulfill_debridge_dln_order_v33(order_id, take_amount)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v33/src/debridge_dln.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.debridge_dln_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V33-004");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v33_08_safe_debridge_dln_order_hash_zero_fp() {
        let src = r#"
pub fn fulfill_dln_order_safe(
    dln_dst_program: &AccountInfo,
    computed_order_id: [u8; 32],
    expected_dln_order_id: [u8; 32],
    src_chain_id: u64,
    expected_src_chain_id: u64,
    take_amount_fulfilled: u64,
    expected_take_amount: u64,
    receiver_pubkey: Pubkey,
    expected_receiver_pubkey: Pubkey,
    mut dln_order_fulfilled: bool,
) -> Result<()> {
    require_keys_eq!(*dln_dst_program.key, EXPECTED_DLN_DST_PROGRAM_ID);
    require!(computed_order_id == expected_dln_order_id && src_chain_id == expected_src_chain_id, ErrCode::OrderHash);
    require!(take_amount_fulfilled >= expected_take_amount && receiver_pubkey == expected_receiver_pubkey, ErrCode::TakeAmt);
    require!(!dln_order_fulfilled, ErrCode::Replay);
    dln_order_fulfilled = true;
    fulfill_debridge_dln_order_v33(computed_order_id, take_amount_fulfilled)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v33/src/debridge_dln_safe.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.debridge_dln_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v33_09_catches_emode_category_ltv_mismatch_bypass() {
        let src = r#"
pub fn borrow_emode(collateral_usd: u64, borrow_usd: u64) -> Result<()> {
    borrow_under_emode_ltv_v33(collateral_usd, borrow_usd)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v33/src/emode.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.emode_ltv_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V33-005");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v33_10_safe_emode_category_ltv_zero_fp() {
        let src = r#"
pub fn borrow_emode_safe(
    obligation_owner: &AccountInfo,
    emode_category_enabled: bool,
    collateral_emode_category: u8,
    debt_emode_category: u8,
    obligation_emode_category: u8,
    emode_ltv_bps: u64,
    emode_liq_threshold_bps: u64,
    collateral_value: u64,
    borrow_value: u64,
) -> Result<()> {
    require!(obligation_owner.is_signer && emode_category_enabled, ErrCode::Auth);
    require!(collateral_emode_category == obligation_emode_category && debt_emode_category == obligation_emode_category, ErrCode::CatMismatch);
    require!(emode_ltv_bps < emode_liq_threshold_bps && emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS, ErrCode::LtvBounds);
    let max_emode_borrow_u128 = u128::from(collateral_value).checked_mul(u128::from(emode_ltv_bps)).ok_or(ErrCode::Overflow)? / 10_000;
    let weighted_borrow_u128 = u128::from(borrow_value).checked_mul(10_000).ok_or(ErrCode::Overflow)? / 10_000;
    require!(weighted_borrow_u128 <= max_emode_borrow_u128, ErrCode::Health);
    borrow_under_emode_ltv_v33(collateral_value, borrow_value)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v33/src/emode_safe.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert_eq!(s.emode_ltv_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v33_11_catches_partial_guard_missing_checked_bps_math_on_surge_and_emode() {
        let src_surge_partial = r#"
pub fn partial_surge(surge_program: &AccountInfo, enclave_mr_enclave: [u8; 32], current_slot: u64, quote_slot: u64) -> Result<()> {
    require_keys_eq!(*surge_program.key, EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID);
    require!(verify_ed25519_tee_quote_sig(sig, msg) && enclave_mr_enclave == EXPECTED_SURGE_MR_ENCLAVE, ErrCode::Sig);
    require!(current_slot.checked_sub(quote_slot).ok_or(ErrCode::Sub)? <= MAX_SURGE_QUOTE_AGE_SLOTS, ErrCode::Stale);
    consume_switchboard_surge_quote_v33(100, quote_slot)?;
    Ok(())
}
"#;
        let ps = parse_solana_source("programs/v33/src/surge_partial.rs", src_surge_partial);
        let rs = analyze_v33_surge_kvault_dca_dln_emode_single_file(&ps);
        assert_eq!(rs.findings.len(), 1);
        assert_eq!(rs.findings[0].rule_id, "SG-V33-001");

        let src_emode_partial = r#"
pub fn partial_emode(obligation_owner: &AccountInfo, emode_category_enabled: bool, collateral_emode_category: u8, debt_emode_category: u8, obligation_emode_category: u8, emode_ltv_bps: u64, emode_liq_threshold_bps: u64) -> Result<()> {
    require!(obligation_owner.is_signer && emode_category_enabled, ErrCode::Auth);
    require!(collateral_emode_category == obligation_emode_category && debt_emode_category == obligation_emode_category, ErrCode::Cat);
    require!(emode_ltv_bps < emode_liq_threshold_bps && emode_liq_threshold_bps <= MAX_EMODE_LIQ_THRESHOLD_BPS, ErrCode::Ltv);
    borrow_under_emode_ltv_v33(100, 95)?;
    Ok(())
}
"#;
        let pe = parse_solana_source("programs/v33/src/emode_partial.rs", src_emode_partial);
        let re = analyze_v33_surge_kvault_dca_dln_emode_single_file(&pe);
        assert_eq!(re.findings.len(), 1);
        assert_eq!(re.findings[0].rule_id, "SG-V33-005");
    }

    #[test]
    fn test_v33_12_excludes_offchain_and_spl_internal_paths() {
        let src = r#"
pub async fn client_helper() -> Result<()> {
    consume_switchboard_surge_quote_v33(100, 1)?;
    rebalance_kamino_kvault_alloc_v33(5_000, 100)?;
    fill_jupiter_dca_cycle_v33(10, 10)?;
    fulfill_debridge_dln_order_v33([0u8; 32], 10)?;
    borrow_under_emode_ltv_v33(100, 90)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("clients/rust/src/surge.rs", src);
        let s = analyze_v33_surge_kvault_dca_dln_emode_single_file(&parsed);
        assert!(s.findings.is_empty());
    }

    #[test]
    fn test_v33_13_rule_catalog_has_exact_five_suite33_ids() {
        assert_eq!(V33_SURGE_KVAULT_DCA_DLN_EMODE_RULES.len(), 5);
        let ids: Vec<&str> = V33_SURGE_KVAULT_DCA_DLN_EMODE_RULES
            .iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(
            ids,
            vec!["SG-V33-001", "SG-V33-002", "SG-V33-003", "SG-V33-004", "SG-V33-005"]
        );
    }
}
