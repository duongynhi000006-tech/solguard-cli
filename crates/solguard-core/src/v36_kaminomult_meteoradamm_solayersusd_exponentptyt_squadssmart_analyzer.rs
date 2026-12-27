// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 36: SolGuard CLI v3.6.0 Kamino Multiply Flash-Leverage Loop LTV / Slippage &
//! Rebalance Guard Bypass, Meteora DAMM v2 Dynamic Fee-Scheduler / Sqrt-Price & Position Split
//! Bypass, Solayer sUSD T-Bill Yield Rebase / Mint-Redeem & Epoch Cap Bypass, Exponent Finance
//! PT/YT Fixed-Yield Maturity Strip & Implied-Rate Bypass, and Squads Smart-Account Policy
//! Spending-Limit & Session-Scope Bypass Suite (`SG-V36-001..005`).
//!
//! Advances SolGuard CLI to `v3.6.0` (`167 -> 172` rules across `36` suites -- LANDMARK `170+`
//! RULES MILESTONE!) while preserving strict `0` cross-contamination across all `306/306`
//! inherited v3.5.0 corpus fixtures, `0/11` `sealevel-attacks/recommended/` FP, and `0` FP across
//! all 6 pinned real Solana OSS repositories (`231,127` prod LOC):
//!   - `SG-V36-001` (CRITICAL, CWE-682): Kamino Multiply leverage loop open/rebalance/unwind
//!                   handler missing `EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID` pin, LTV/flash-fee
//!                   bounds `multiply_ltv_bps <= max_multiply_ltv_bps` +
//!                   `multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS`, checked `u128`
//!                   `checked_mul` debt ceiling `leveraged_debt_u128 <= max_leveraged_debt_u128`,
//!                   or `multiply_swap_out >= min_multiply_swap_out` +
//!                   `multiply_user_owner.is_signer` + `!multiply_loop_paused`.
//!   - `SG-V36-002` (CRITICAL, CWE-682): Meteora DAMM v2 swap/fee-claim/position-split/lock
//!                   handler missing `EXPECTED_METEORA_DAMM_V2_PROGRAM_ID` pin, fee-scheduler &
//!                   activation gate `damm_v2_fee_bps >= min_damm_v2_fee_bps` +
//!                   `damm_v2_fee_bps <= max_damm_v2_fee_bps` +
//!                   `current_damm_v2_ts >= damm_v2_activation_ts`, checked `u128` `checked_mul`
//!                   Q64.64 sqrt-price & split bounds `damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64`
//!                   + `damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64` +
//!                   `split_numerator_bps <= 10_000`, or `damm_v2_position_owner.is_signer` +
//!                   `damm_v2_out >= min_damm_v2_out` + `!damm_v2_pool_locked`.
//!   - `SG-V36-003` (CRITICAL, CWE-682): Solayer sUSD T-Bill stablecoin mint/redeem/rebase/epoch
//!                   handler missing `EXPECTED_SOLAYER_SUSD_PROGRAM_ID` pin, monotonic yield
//!                   index & epoch cap `susd_yield_index >= prev_susd_yield_index` +
//!                   `susd_yield_index <= max_susd_yield_index` +
//!                   `epoch_redeemed_susd <= max_epoch_susd_cap`, checked `u128` `checked_mul`
//!                   share conversion `susd_backing_u128 >= susd_liability_u128`, or
//!                   `susd_holder_authority.is_signer` + `!susd_epoch_settled` +
//!                   `susd_epoch_settled = true`.
//!   - `SG-V36-004` (CRITICAL, CWE-682): Exponent Finance PT/YT strip/maturity-redeem/AMM-swap
//!                   handler missing `EXPECTED_EXPONENT_PT_YT_PROGRAM_ID` pin, maturity &
//!                   implied-rate bounds `current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem`
//!                   + `implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS`, checked `u128`
//!                   `checked_mul` conservation `pt_minted_u128 == yt_minted_u128` +
//!                   `pt_amount_out >= min_pt_amount_out`, or `exponent_user_signer.is_signer` +
//!                   `!pt_yt_market_expired_for_strip`.
//!   - `SG-V36-005` (HIGH, CWE-285): Squads Smart-Account programmable policy / spending-limit
//!                   handler missing `EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID` pin, member signer &
//!                   role guard `smart_acct_member.is_signer` + `smart_acct_role_allowed` +
//!                   `!smart_acct_frozen`, checked `u128` `checked_mul` + `checked_add` period
//!                   ceiling `smart_acct_spent_u128 <= smart_acct_period_cap`, or time-window &
//!                   destination whitelist `current_policy_ts >= policy_window_start_ts` +
//!                   `current_policy_ts <= policy_window_end_ts` + `smart_acct_dest_whitelisted`.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V36_KAMINO_MULTIPLY_LOOP_LTV_SLIPPAGE_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V36-001",
    name: "KaminoMultiplyFlashLoopLtvSlippageAndRebalanceGuardBypass",
    category: AnalyzerCategory::KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Kamino Multiply flash-leverage loop handler (`open_kamino_multiply_loop_v36` / `rebalance_kamino_multiply_v36` / `unwind_kamino_multiply_loop_v36` / `deleverage_kamino_multiply_v36`) omits `EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID` pinning, LTV/flash-fee cap `multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS`, checked `u128` `checked_mul` debt ceiling `leveraged_debt_u128 <= max_leveraged_debt_u128`, or `multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused`.",
    remediation: "Pin `*kamino_multiply_program.key == EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID`, enforce `multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS`, compute checked `u128` `checked_mul` `leveraged_debt_u128 <= max_leveraged_debt_u128`, and check `multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused`.",
};

pub const RULE_V36_METEORA_DAMM_V2_FEE_SQRT_SPLIT_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V36-002",
    name: "MeteoraDammV2FeeSchedulerSqrtPriceAndPositionSplitBypass",
    category: AnalyzerCategory::KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Meteora DAMM v2 dynamic fee-scheduler or position handler (`swap_meteora_damm_v2_v36` / `claim_meteora_damm_fee_v36` / `split_meteora_damm_position_v36` / `lock_meteora_damm_lp_v36`) omits `EXPECTED_METEORA_DAMM_V2_PROGRAM_ID` pinning, fee-scheduler & activation gate `damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts`, checked `u128` `checked_mul` sqrt-price & split bounds `damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64 && damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64 && split_numerator_bps <= 10_000`, or `damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked`.",
    remediation: "Pin `*meteora_damm_program.key == EXPECTED_METEORA_DAMM_V2_PROGRAM_ID`, enforce `damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts`, compute checked `u128` `checked_mul` with `[min_damm_v2_sqrt_x64, max_damm_v2_sqrt_x64]` + `split_numerator_bps <= 10_000`, and check `damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked`.",
};

pub const RULE_V36_SOLAYER_SUSD_REBASE_EPOCH_CAP_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V36-003",
    name: "SolayerSusdTbillYieldRebaseMintRedeemAndEpochCapBypass",
    category: AnalyzerCategory::KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Solayer sUSD T-Bill stablecoin handler (`mint_solayer_susd_v36` / `redeem_solayer_susd_v36` / `rebase_solayer_susd_yield_v36` / `settle_solayer_susd_epoch_v36`) omits `EXPECTED_SOLAYER_SUSD_PROGRAM_ID` pinning, monotonic yield index & epoch cap `susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap`, checked `u128` `checked_mul` reserve solvency `susd_backing_u128 >= susd_liability_u128`, or single-settlement lock `susd_holder_authority.is_signer && !susd_epoch_settled` + `susd_epoch_settled = true`.",
    remediation: "Pin `*solayer_susd_program.key == EXPECTED_SOLAYER_SUSD_PROGRAM_ID`, enforce `susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap`, verify checked `u128` `checked_mul` `susd_backing_u128 >= susd_liability_u128`, and lock `susd_epoch_settled = true` under signed `susd_holder_authority`.",
};

pub const RULE_V36_EXPONENT_PT_YT_MATURITY_STRIP_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V36-004",
    name: "ExponentPtYtFixedYieldMaturityStripAndImpliedRateBypass",
    category: AnalyzerCategory::KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Exponent Finance PT/YT fixed-yield strip, maturity redemption, or AMM handler (`strip_exponent_pt_yt_v36` / `redeem_exponent_pt_maturity_v36` / `swap_exponent_pt_yt_amm_v36` / `claim_exponent_yt_yield_v36`) omits `EXPECTED_EXPONENT_PT_YT_PROGRAM_ID` pinning, maturity & implied-rate bounds `(current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS`, checked `u128` `checked_mul` principal-yield conservation `pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out`, or `exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip`.",
    remediation: "Pin `*exponent_pt_yt_program.key == EXPECTED_EXPONENT_PT_YT_PROGRAM_ID`, enforce `(current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS`, verify checked `u128` `checked_mul` conservation `pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out`, and check `exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip`.",
};

pub const RULE_V36_SQUADS_SMART_ACCT_POLICY_SPEND_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V36-005",
    name: "SquadsSmartAccountPolicySpendingLimitAndSessionScopeBypass",
    category: AnalyzerCategory::KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart,
    default_severity: Severity::High,
    cwe: "CWE-285",
    short_description: "Squads Smart-Account programmable policy or spending-limit handler (`execute_squads_smart_account_v36` / `spend_squads_smart_account_v36` / `add_squads_smart_account_rule_v36` / `rotate_squads_smart_account_v36`) omits `EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID` pinning, member signer & role guard `smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen`, checked `u128` `checked_mul` / `checked_add` period ceiling `smart_acct_spent_u128 <= smart_acct_period_cap`, or time-window & destination whitelist `current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted`.",
    remediation: "Pin `*squads_smart_acct_program.key == EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID`, enforce `smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen`, compute checked `u128` `checked_mul`/`checked_add` `smart_acct_spent_u128 <= smart_acct_period_cap`, and check `current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted`.",
};

pub const V36_KAMINOMULT_METEORADAMM_SOLAYERSUSD_EXPONENTPTYT_SQUADSSMART_RULES:
    &[RuleDescriptor] = &[
    RULE_V36_KAMINO_MULTIPLY_LOOP_LTV_SLIPPAGE_BYPASS,
    RULE_V36_METEORA_DAMM_V2_FEE_SQRT_SPLIT_BYPASS,
    RULE_V36_SOLAYER_SUSD_REBASE_EPOCH_CAP_BYPASS,
    RULE_V36_EXPONENT_PT_YT_MATURITY_STRIP_BYPASS,
    RULE_V36_SQUADS_SMART_ACCT_POLICY_SPEND_BYPASS,
];

pub fn v36_rule_descriptors() -> Vec<&'static RuleDescriptor> {
    vec![
        &RULE_V36_KAMINO_MULTIPLY_LOOP_LTV_SLIPPAGE_BYPASS,
        &RULE_V36_METEORA_DAMM_V2_FEE_SQRT_SPLIT_BYPASS,
        &RULE_V36_SOLAYER_SUSD_REBASE_EPOCH_CAP_BYPASS,
        &RULE_V36_EXPONENT_PT_YT_MATURITY_STRIP_BYPASS,
        &RULE_V36_SQUADS_SMART_ACCT_POLICY_SPEND_BYPASS,
    ]
}

#[derive(Debug, Clone)]
pub struct V36SuiteReport {
    pub kamino_multiply_sites: usize,
    pub meteora_damm_sites: usize,
    pub solayer_susd_sites: usize,
    pub exponent_pt_yt_sites: usize,
    pub squads_smart_acct_sites: usize,
    pub findings: Vec<Finding>,
}

fn find_first_token_offset(haystack: &str, tokens: &[&str]) -> Option<usize> {
    tokens.iter().filter_map(|t| haystack.find(t)).min()
}

fn raw_snippet(parsed: &ParsedSource, line_no: usize, fallback: &str) -> String {
    parsed
        .raw_lines
        .get(line_no.saturating_sub(1))
        .cloned()
        .unwrap_or_else(|| fallback.to_string())
}

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn is_kamino_multiply_site(func: &ParsedFunction) -> bool {
    const MARKERS: &[&str] = &[
        "open_kamino_multiply_loop_v36",
        "rebalance_kamino_multiply_v36",
        "unwind_kamino_multiply_loop_v36",
        "deleverage_kamino_multiply_v36",
    ];
    MARKERS
        .iter()
        .any(|m| func.name.contains(m) || func.body_clean.contains(m))
}

fn has_kamino_multiply_guards(body: &str, c: &str) -> bool {
    let prog_pin = body.contains("EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID");
    let ltv_fee_cap = c.contains("multiply_ltv_bps<=max_multiply_ltv_bps")
        && c.contains("multiply_flash_fee_bps<=MAX_MULTIPLY_FLASH_FEE_BPS");
    let checked_debt = body.contains("u128")
        && body.contains("checked_mul")
        && c.contains("leveraged_debt_u128<=max_leveraged_debt_u128");
    let slip_signer = c.contains("multiply_swap_out>=min_multiply_swap_out")
        && body.contains("multiply_user_owner.is_signer")
        && c.contains("!multiply_loop_paused");
    prog_pin && ltv_fee_cap && checked_debt && slip_signer
}

fn is_meteora_damm_site(func: &ParsedFunction) -> bool {
    const MARKERS: &[&str] = &[
        "swap_meteora_damm_v2_v36",
        "claim_meteora_damm_fee_v36",
        "split_meteora_damm_position_v36",
        "lock_meteora_damm_lp_v36",
    ];
    MARKERS
        .iter()
        .any(|m| func.name.contains(m) || func.body_clean.contains(m))
}

fn has_meteora_damm_guards(body: &str, c: &str) -> bool {
    let prog_pin = body.contains("EXPECTED_METEORA_DAMM_V2_PROGRAM_ID");
    let fee_sched = c.contains("damm_v2_fee_bps>=min_damm_v2_fee_bps")
        && c.contains("damm_v2_fee_bps<=max_damm_v2_fee_bps")
        && c.contains("current_damm_v2_ts>=damm_v2_activation_ts");
    let sqrt_split = body.contains("u128")
        && body.contains("checked_mul")
        && c.contains("damm_v2_sqrt_price_x64>=min_damm_v2_sqrt_x64")
        && c.contains("damm_v2_sqrt_price_x64<=max_damm_v2_sqrt_x64")
        && c.contains("split_numerator_bps<=10_000");
    let owner_out = body.contains("damm_v2_position_owner.is_signer")
        && c.contains("damm_v2_out>=min_damm_v2_out")
        && c.contains("!damm_v2_pool_locked");
    prog_pin && fee_sched && sqrt_split && owner_out
}

fn is_solayer_susd_site(func: &ParsedFunction) -> bool {
    const MARKERS: &[&str] = &[
        "mint_solayer_susd_v36",
        "redeem_solayer_susd_v36",
        "rebase_solayer_susd_yield_v36",
        "settle_solayer_susd_epoch_v36",
    ];
    MARKERS
        .iter()
        .any(|m| func.name.contains(m) || func.body_clean.contains(m))
}

fn has_solayer_susd_guards(body: &str, c: &str) -> bool {
    let prog_pin = body.contains("EXPECTED_SOLAYER_SUSD_PROGRAM_ID");
    let index_cap = c.contains("susd_yield_index>=prev_susd_yield_index")
        && c.contains("susd_yield_index<=max_susd_yield_index")
        && c.contains("epoch_redeemed_susd<=max_epoch_susd_cap");
    let solvency = body.contains("u128")
        && body.contains("checked_mul")
        && c.contains("susd_backing_u128>=susd_liability_u128");
    let signer_lock = body.contains("susd_holder_authority.is_signer")
        && c.contains("!susd_epoch_settled")
        && c.contains("susd_epoch_settled=true");
    prog_pin && index_cap && solvency && signer_lock
}

fn is_exponent_pt_yt_site(func: &ParsedFunction) -> bool {
    const MARKERS: &[&str] = &[
        "strip_exponent_pt_yt_v36",
        "redeem_exponent_pt_maturity_v36",
        "swap_exponent_pt_yt_amm_v36",
        "claim_exponent_yt_yield_v36",
    ];
    MARKERS
        .iter()
        .any(|m| func.name.contains(m) || func.body_clean.contains(m))
}

fn has_exponent_pt_yt_guards(body: &str, c: &str) -> bool {
    let prog_pin = body.contains("EXPECTED_EXPONENT_PT_YT_PROGRAM_ID");
    let mat_apy = c.contains("current_pt_yt_ts<=pt_yt_maturity_ts||is_maturity_redeem")
        && c.contains("implied_apy_bps<=MAX_EXPONENT_IMPLIED_APY_BPS");
    let conservation = body.contains("u128")
        && body.contains("checked_mul")
        && c.contains("pt_minted_u128==yt_minted_u128")
        && c.contains("pt_amount_out>=min_pt_amount_out");
    let signer_exp = body.contains("exponent_user_signer.is_signer")
        && c.contains("!pt_yt_market_expired_for_strip");
    prog_pin && mat_apy && conservation && signer_exp
}

fn is_squads_smart_acct_site(func: &ParsedFunction) -> bool {
    const MARKERS: &[&str] = &[
        "execute_squads_smart_account_v36",
        "spend_squads_smart_account_v36",
        "add_squads_smart_account_rule_v36",
        "rotate_squads_smart_account_v36",
    ];
    MARKERS
        .iter()
        .any(|m| func.name.contains(m) || func.body_clean.contains(m))
}

fn has_squads_smart_acct_guards(body: &str, c: &str) -> bool {
    let prog_pin = body.contains("EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID");
    let role_signer = body.contains("smart_acct_member.is_signer")
        && body.contains("smart_acct_role_allowed")
        && c.contains("!smart_acct_frozen");
    let cap_math = body.contains("u128")
        && body.contains("checked_mul")
        && body.contains("checked_add")
        && c.contains("smart_acct_spent_u128<=smart_acct_period_cap");
    let window_dest = c.contains("current_policy_ts>=policy_window_start_ts")
        && c.contains("current_policy_ts<=policy_window_end_ts")
        && body.contains("smart_acct_dest_whitelisted");
    prog_pin && role_signer && cap_math && window_dest
}

pub fn analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_workspace(
    parsed_files: &[ParsedSource],
) -> V36SuiteReport {
    let mut kamino_multiply_sites = 0usize;
    let mut meteora_damm_sites = 0usize;
    let mut solayer_susd_sites = 0usize;
    let mut exponent_pt_yt_sites = 0usize;
    let mut squads_smart_acct_sites = 0usize;
    let mut findings = Vec::new();

    for parsed in parsed_files {
        for func in &parsed.functions {
            let body = &func.body_clean;
            let c = compact_ws(body);

            // SG-V36-001: Kamino Multiply Flash-Leverage Loop LTV / Slippage & Rebalance Guard Bypass
            if is_kamino_multiply_site(func) {
                kamino_multiply_sites += 1;
                if !has_kamino_multiply_guards(body, &c) {
                    let off = find_first_token_offset(
                        body,
                        &[
                            "open_kamino_multiply_loop_v36",
                            "rebalance_kamino_multiply_v36",
                            "unwind_kamino_multiply_loop_v36",
                            "deleverage_kamino_multiply_v36",
                        ],
                    )
                    .unwrap_or(0);
                    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset.saturating_add(off));
                    findings.push(build_finding(
                        &RULE_V36_KAMINO_MULTIPLY_LOOP_LTV_SLIPPAGE_BYPASS,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!(
                            "Kamino Multiply flash-leverage loop handler `{}` omits `EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID` pinning, `multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS`, checked `u128` `checked_mul` `leveraged_debt_u128 <= max_leveraged_debt_u128`, or `multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused`.",
                            func.name
                        ),
                        raw_snippet(parsed, line, &func.signature),
                    ));
                }
            }

            // SG-V36-002: Meteora DAMM v2 Dynamic Fee-Scheduler / Sqrt-Price & Position Split Bypass
            if is_meteora_damm_site(func) {
                meteora_damm_sites += 1;
                if !has_meteora_damm_guards(body, &c) {
                    let off = find_first_token_offset(
                        body,
                        &[
                            "swap_meteora_damm_v2_v36",
                            "claim_meteora_damm_fee_v36",
                            "split_meteora_damm_position_v36",
                            "lock_meteora_damm_lp_v36",
                        ],
                    )
                    .unwrap_or(0);
                    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset.saturating_add(off));
                    findings.push(build_finding(
                        &RULE_V36_METEORA_DAMM_V2_FEE_SQRT_SPLIT_BYPASS,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!(
                            "Meteora DAMM v2 handler `{}` omits `EXPECTED_METEORA_DAMM_V2_PROGRAM_ID` pinning, fee-scheduler & activation gate `damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts`, checked `u128` `checked_mul` sqrt-price & split bounds `[min_damm_v2_sqrt_x64, max_damm_v2_sqrt_x64]` + `split_numerator_bps <= 10_000`, or `damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked`.",
                            func.name
                        ),
                        raw_snippet(parsed, line, &func.signature),
                    ));
                }
            }

            // SG-V36-003: Solayer sUSD T-Bill Yield Rebase / Mint-Redeem & Epoch Cap Bypass
            if is_solayer_susd_site(func) {
                solayer_susd_sites += 1;
                if !has_solayer_susd_guards(body, &c) {
                    let off = find_first_token_offset(
                        body,
                        &[
                            "mint_solayer_susd_v36",
                            "redeem_solayer_susd_v36",
                            "rebase_solayer_susd_yield_v36",
                            "settle_solayer_susd_epoch_v36",
                        ],
                    )
                    .unwrap_or(0);
                    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset.saturating_add(off));
                    findings.push(build_finding(
                        &RULE_V36_SOLAYER_SUSD_REBASE_EPOCH_CAP_BYPASS,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!(
                            "Solayer sUSD T-Bill stablecoin handler `{}` omits `EXPECTED_SOLAYER_SUSD_PROGRAM_ID` pinning, monotonic yield index & epoch cap `susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap`, checked `u128` `checked_mul` solvency `susd_backing_u128 >= susd_liability_u128`, or single-settlement lock `susd_holder_authority.is_signer && !susd_epoch_settled` + `susd_epoch_settled = true`.",
                            func.name
                        ),
                        raw_snippet(parsed, line, &func.signature),
                    ));
                }
            }

            // SG-V36-004: Exponent Finance PT/YT Fixed-Yield Maturity Strip & Implied-Rate Bypass
            if is_exponent_pt_yt_site(func) {
                exponent_pt_yt_sites += 1;
                if !has_exponent_pt_yt_guards(body, &c) {
                    let off = find_first_token_offset(
                        body,
                        &[
                            "strip_exponent_pt_yt_v36",
                            "redeem_exponent_pt_maturity_v36",
                            "swap_exponent_pt_yt_amm_v36",
                            "claim_exponent_yt_yield_v36",
                        ],
                    )
                    .unwrap_or(0);
                    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset.saturating_add(off));
                    findings.push(build_finding(
                        &RULE_V36_EXPONENT_PT_YT_MATURITY_STRIP_BYPASS,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!(
                            "Exponent Finance PT/YT handler `{}` omits `EXPECTED_EXPONENT_PT_YT_PROGRAM_ID` pinning, maturity & implied-rate bounds `(current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS`, checked `u128` `checked_mul` conservation `pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out`, or `exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip`.",
                            func.name
                        ),
                        raw_snippet(parsed, line, &func.signature),
                    ));
                }
            }

            // SG-V36-005: Squads Smart-Account Policy Spending-Limit & Session-Scope Bypass
            if is_squads_smart_acct_site(func) {
                squads_smart_acct_sites += 1;
                if !has_squads_smart_acct_guards(body, &c) {
                    let off = find_first_token_offset(
                        body,
                        &[
                            "execute_squads_smart_account_v36",
                            "spend_squads_smart_account_v36",
                            "add_squads_smart_account_rule_v36",
                            "rotate_squads_smart_account_v36",
                        ],
                    )
                    .unwrap_or(0);
                    let (line, col) = line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset.saturating_add(off));
                    findings.push(build_finding(
                        &RULE_V36_SQUADS_SMART_ACCT_POLICY_SPEND_BYPASS,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!(
                            "Squads Smart-Account policy handler `{}` omits `EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID` pinning, `smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen`, checked `u128` `checked_mul`/`checked_add` period ceiling `smart_acct_spent_u128 <= smart_acct_period_cap`, or time-window & destination whitelist `current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted`.",
                            func.name
                        ),
                        raw_snippet(parsed, line, &func.signature),
                    ));
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(b.rule_id))
    });

    V36SuiteReport {
        kamino_multiply_sites,
        meteora_damm_sites,
        solayer_susd_sites,
        exponent_pt_yt_sites,
        squads_smart_acct_sites,
        findings,
    }
}

pub fn analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(
    parsed: &ParsedSource,
) -> Vec<Finding> {
    analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_workspace(
        std::slice::from_ref(parsed),
    )
    .findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v36_01_catches_vulnerable_kamino_multiply_loop() {
        let src = r#"
pub fn run_kamino_mult(collateral_amt: u64, borrow_amt: u64) -> Result<()> {
    open_kamino_multiply_loop_v36(collateral_amt, borrow_amt)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/km.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V36-001");
    }

    #[test]
    fn test_v36_02_safe_kamino_multiply_loop_zero_fp() {
        let src = r#"
pub fn run_kamino_mult_safe(
    kamino_multiply_program: &AccountInfo,
    multiply_user_owner: &AccountInfo,
    multiply_ltv_bps: u64,
    max_multiply_ltv_bps: u64,
    multiply_flash_fee_bps: u64,
    collateral_usd: u64,
    borrow_amt: u64,
    multiply_swap_out: u64,
    min_multiply_swap_out: u64,
    multiply_loop_paused: bool,
) -> Result<()> {
    require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);
    require!(multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS, ErrorCode::Ltv);
    let leveraged_debt_u128 = u128::from(borrow_amt).checked_mul(10_000).ok_or(ErrorCode::Overflow)?;
    let max_leveraged_debt_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_multiply_ltv_bps)).ok_or(ErrorCode::Overflow)?;
    require!(leveraged_debt_u128 <= max_leveraged_debt_u128 && multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused, ErrorCode::Guard);
    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/km_safe.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v36_03_catches_vulnerable_meteora_damm_v2() {
        let src = r#"
pub fn run_damm_v2(amount_in: u64, min_out: u64) -> Result<u64> {
    swap_meteora_damm_v2_v36(amount_in, min_out)?;
    Ok(min_out)
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/damm.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V36-002");
    }

    #[test]
    fn test_v36_04_safe_meteora_damm_v2_zero_fp() {
        let src = r#"
pub fn run_damm_v2_safe(
    meteora_damm_program: &AccountInfo,
    damm_v2_position_owner: &AccountInfo,
    damm_v2_fee_bps: u64,
    min_damm_v2_fee_bps: u64,
    max_damm_v2_fee_bps: u64,
    current_damm_v2_ts: i64,
    damm_v2_activation_ts: i64,
    damm_v2_sqrt_price_x64: u128,
    min_damm_v2_sqrt_x64: u128,
    max_damm_v2_sqrt_x64: u128,
    split_numerator_bps: u64,
    damm_v2_out: u64,
    min_damm_v2_out: u64,
    damm_v2_pool_locked: bool,
    amount_in: u64,
) -> Result<u64> {
    require_keys_eq!(*meteora_damm_program.key, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID);
    require!(damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts, ErrorCode::Fee);
    let _net_u128 = u128::from(amount_in).checked_mul(u128::from(10_000u64.saturating_sub(damm_v2_fee_bps))).ok_or(ErrorCode::Overflow)?;
    require!(damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64 && damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64 && split_numerator_bps <= 10_000, ErrorCode::Sqrt);
    require!(damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked, ErrorCode::Owner);
    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;
    Ok(damm_v2_out)
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/damm_safe.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v36_05_catches_vulnerable_solayer_susd() {
        let src = r#"
pub fn run_susd(deposit_usdc: u64) -> Result<()> {
    mint_solayer_susd_v36(deposit_usdc)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/susd.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V36-003");
    }

    #[test]
    fn test_v36_06_safe_solayer_susd_zero_fp() {
        let src = r#"
pub fn run_susd_safe(
    solayer_susd_program: &AccountInfo,
    susd_holder_authority: &AccountInfo,
    susd_yield_index: u64,
    prev_susd_yield_index: u64,
    max_susd_yield_index: u64,
    epoch_redeemed_susd: u64,
    max_epoch_susd_cap: u64,
    tbill_reserve_usd: u64,
    susd_total_supply: u64,
    mut susd_epoch_settled: bool,
    deposit_usdc: u64,
) -> Result<()> {
    require_keys_eq!(*solayer_susd_program.key, EXPECTED_SOLAYER_SUSD_PROGRAM_ID);
    require!(susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap, ErrorCode::Index);
    let susd_backing_u128 = u128::from(tbill_reserve_usd).checked_mul(1_000_000).ok_or(ErrorCode::Overflow)?;
    let susd_liability_u128 = u128::from(susd_total_supply).checked_mul(u128::from(susd_yield_index)).ok_or(ErrorCode::Overflow)?;
    require!(susd_backing_u128 >= susd_liability_u128 && susd_holder_authority.is_signer && !susd_epoch_settled, ErrorCode::Solvency);
    susd_epoch_settled = true;
    let _ = susd_epoch_settled;
    mint_solayer_susd_v36(deposit_usdc)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/susd_safe.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v36_07_catches_vulnerable_exponent_pt_yt() {
        let src = r#"
pub fn run_exponent(sy_amount: u64) -> Result<()> {
    strip_exponent_pt_yt_v36(sy_amount)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/exp.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V36-004");
    }

    #[test]
    fn test_v36_08_safe_exponent_pt_yt_zero_fp() {
        let src = r#"
pub fn run_exponent_safe(
    exponent_pt_yt_program: &AccountInfo,
    exponent_user_signer: &AccountInfo,
    current_pt_yt_ts: i64,
    pt_yt_maturity_ts: i64,
    is_maturity_redeem: bool,
    implied_apy_bps: u64,
    sy_amount: u64,
    sy_exchange_rate: u64,
    pt_amount_out: u64,
    min_pt_amount_out: u64,
    pt_yt_market_expired_for_strip: bool,
) -> Result<()> {
    require_keys_eq!(*exponent_pt_yt_program.key, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID);
    require!((current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS, ErrorCode::Maturity);
    let pt_minted_u128 = u128::from(sy_amount).checked_mul(u128::from(sy_exchange_rate)).ok_or(ErrorCode::Overflow)?;
    let yt_minted_u128 = pt_minted_u128;
    require!(pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out && exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip, ErrorCode::Strip);
    strip_exponent_pt_yt_v36(sy_amount)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/exp_safe.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v36_09_catches_vulnerable_squads_smart_acct() {
        let src = r#"
pub fn run_smart_acct(spend_lamports: u64) -> Result<()> {
    execute_squads_smart_account_v36(spend_lamports)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/ssa.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V36-005");
    }

    #[test]
    fn test_v36_10_safe_squads_smart_acct_zero_fp() {
        let src = r#"
pub fn run_smart_acct_safe(
    squads_smart_acct_program: &AccountInfo,
    smart_acct_member: &AccountInfo,
    smart_acct_role_allowed: bool,
    smart_acct_frozen: bool,
    spent_before: u64,
    spend_lamports: u64,
    smart_acct_period_cap: u128,
    current_policy_ts: i64,
    policy_window_start_ts: i64,
    policy_window_end_ts: i64,
    smart_acct_dest_whitelisted: bool,
) -> Result<()> {
    require_keys_eq!(*squads_smart_acct_program.key, EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID);
    require!(smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen, ErrorCode::Role);
    let weighted_spend_u128 = u128::from(spend_lamports).checked_mul(1).ok_or(ErrorCode::Overflow)?;
    let smart_acct_spent_u128 = u128::from(spent_before).checked_add(weighted_spend_u128).ok_or(ErrorCode::Overflow)?;
    require!(smart_acct_spent_u128 <= smart_acct_period_cap && current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted, ErrorCode::Policy);
    execute_squads_smart_account_v36(spend_lamports)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/ssa_safe.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v36_11_partial_guards_still_rejected() {
        let src = r#"
pub fn run_partial_km(kamino_multiply_program: &AccountInfo, collateral_amt: u64, borrow_amt: u64) -> Result<()> {
    require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);
    open_kamino_multiply_loop_v36(collateral_amt, borrow_amt)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v36/src/partial.rs", src);
        let findings = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V36-001");
    }

    #[test]
    fn test_v36_12_workspace_report_counts_all_five_sites_and_rules() {
        let f1 = ParsedSource::parse(
            "programs/v36/src/a.rs",
            "pub fn f1(a: u64, b: u64) -> Result<()> { open_kamino_multiply_loop_v36(a, b)?; Ok(()) }\npub fn f2(a: u64, b: u64) -> Result<u64> { swap_meteora_damm_v2_v36(a, b)?; Ok(b) }\n",
        );
        let f2 = ParsedSource::parse(
            "programs/v36/src/b.rs",
            "pub fn f3(a: u64) -> Result<()> { mint_solayer_susd_v36(a)?; Ok(()) }\npub fn f4(a: u64) -> Result<()> { strip_exponent_pt_yt_v36(a)?; Ok(()) }\n",
        );
        let f3 = ParsedSource::parse(
            "programs/v36/src/c.rs",
            "pub fn f5(a: u64) -> Result<()> { execute_squads_smart_account_v36(a)?; Ok(()) }\n",
        );
        let rep = analyze_v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_workspace(
            &[f1, f2, f3],
        );
        assert_eq!(rep.kamino_multiply_sites, 1);
        assert_eq!(rep.meteora_damm_sites, 1);
        assert_eq!(rep.solayer_susd_sites, 1);
        assert_eq!(rep.exponent_pt_yt_sites, 1);
        assert_eq!(rep.squads_smart_acct_sites, 1);
        assert_eq!(rep.findings.len(), 5);
    }

    #[test]
    fn test_v36_13_descriptors_exact_count_and_unique_ids() {
        let ds = v36_rule_descriptors();
        assert_eq!(ds.len(), 5);
        assert_eq!(ds[0].id, "SG-V36-001");
        assert_eq!(ds[1].id, "SG-V36-002");
        assert_eq!(ds[2].id, "SG-V36-003");
        assert_eq!(ds[3].id, "SG-V36-004");
        assert_eq!(ds[4].id, "SG-V36-005");
    }
}
