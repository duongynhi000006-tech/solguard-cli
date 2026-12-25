// SPDX-License-Identifier: Apache-2.0
//! Analyzer 10: Stake/Reward Accrual Precision Drain, CPI Return-Data ProgramId Verification,
//! Re-Entrant Callback State-After-CPI & Cross-Chain Bridge VAA Replay Verifier (`SG-RCB-001..004`).
//!
//! Detects:
//! - `SG-RCB-001`: Unscaled / division-before-multiplication stake reward accrual precision drain.
//! - `SG-RCB-002`: `get_return_data()` consumed without verifying returned `program_id`.
//! - `SG-RCB-003`: External `invoke`/`invoke_signed` callback executed before accounting state updates
//!                 without a reentrancy lock (CEI violation).
//! - `SG-RCB-004`: Cross-chain bridge / VAA / LayerZero redemption missing trusted-emitter check or
//!                 replay-protection receipt (`claimed_vaa` / `processed_nonce` / `is_consumed`).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, contains_ident, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_RCB_REWARD_PRECISION_DRAIN: RuleDescriptor = RuleDescriptor {
    id: "SG-RCB-001",
    name: "StakeRewardAccrualPrecisionDrain",
    category: AnalyzerCategory::RewardCallbackBridge,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Staking or yield reward accrual divides by `total_staked`/`total_weight` without high-precision (`u128` / `REWARD_PRECISION` / `1e12`) pre-scaling or performs division before multiplication, allowing rounding-to-zero reward drain.",
    remediation: "Scale numerator in `u128` with `REWARD_PRECISION` (`>= 1_000_000_000_000u128`) before dividing by `total_staked` using `checked_mul`/`checked_div` or `mul_div_floor`, and never divide before multiplying by user stake.",
};

pub const RULE_RCB_CPI_RETURN_DATA_UNVERIFIED: RuleDescriptor = RuleDescriptor {
    id: "SG-RCB-002",
    name: "CpiReturnDataUnverifiedProgramId",
    category: AnalyzerCategory::RewardCallbackBridge,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Handler consumes `get_return_data()` without verifying the returned `program_id` against an expected trusted program key, permitting nested CPI or callback spoofing of return payloads.",
    remediation: "Destructure `let (ret_program_id, data) = get_return_data().ok_or(...)?;` and immediately enforce `require_keys_eq!(ret_program_id, expected_program_id)` before deserializing `data`.",
};

pub const RULE_RCB_REENTRANT_CALLBACK_CEI: RuleDescriptor = RuleDescriptor {
    id: "SG-RCB-003",
    name: "ReEntrantCallbackStateAfterCpi",
    category: AnalyzerCategory::RewardCallbackBridge,
    default_severity: Severity::Critical,
    cwe: "CWE-841",
    short_description: "Handler executes an external `invoke`/`invoke_signed` callback before mutating critical accounting/claim/debt state without a `reentrancy_guard`/`is_locked` mutex, violating Checks-Effects-Interactions.",
    remediation: "Update all claim flags, debt balances, and share accounting strictly before external CPI calls (CEI) and enforce an account-level `reentrancy_guard` / `is_locked` lock.",
};

pub const RULE_RCB_BRIDGE_VAA_REPLAY: RuleDescriptor = RuleDescriptor {
    id: "SG-RCB-004",
    name: "CrossChainBridgeReplayUncheckedVaa",
    category: AnalyzerCategory::RewardCallbackBridge,
    default_severity: Severity::Critical,
    cwe: "CWE-294",
    short_description: "Cross-chain bridge / VAA / LayerZero message redemption releases or mints assets without verifying both a trusted emitter and an on-chain replay-protection receipt (`claimed_vaa` / `processed_nonce` / `is_consumed`), enabling infinite replay mints.",
    remediation: "Validate `emitter_address == trusted_emitter` (and `emitter_chain`) and gate execution with a unique PDA receipt (`#[account(init, ...)]` or `claimed_vaa` / `processed_nonce` marked consumed before minting).",
};

pub const REWARD_CALLBACK_BRIDGE_RULES: &[RuleDescriptor] = &[
    RULE_RCB_REWARD_PRECISION_DRAIN,
    RULE_RCB_CPI_RETURN_DATA_UNVERIFIED,
    RULE_RCB_REENTRANT_CALLBACK_CEI,
    RULE_RCB_BRIDGE_VAA_REPLAY,
];

fn is_reward_accrual_fn(fn_lower: &str, body: &str) -> bool {
    let fn_hint = fn_lower.contains("reward")
        || fn_lower.contains("stake")
        || fn_lower.contains("accrue")
        || fn_lower.contains("harvest")
        || fn_lower.contains("emission")
        || fn_lower.contains("distribute_yield");
    if !fn_hint {
        return false;
    }
    let reward_vars = [
        "acc_reward_per_share",
        "reward_per_share",
        "reward_per_token",
        "reward_index",
        "pending_reward",
        "user_reward",
        "staker_reward",
        "reward_amount",
        "emission_amount",
    ];
    let denom_vars = [
        "total_staked",
        "total_stake",
        "total_weight",
        "total_delegated",
        "pool_stake",
    ];
    reward_vars.iter().any(|v| body.contains(v)) && denom_vars.iter().any(|d| body.contains(d))
}

fn has_reward_precision_scaling(body: &str) -> bool {
    let scaling_markers = [
        "REWARD_PRECISION",
        "ACC_PRECISION",
        "PRECISION_SCALE",
        "SCALE_1E12",
        "SCALE_1E18",
        "1_000_000_000_000",
        "1_000_000_000u128",
        "1_000_000_000_000u128",
        "10u128.pow(12)",
        "10u128.pow(18)",
        "mul_div",
        "mul_div_floor",
        "scaled_reward",
    ];
    // Reject explicit div-before-mul like `(reward_amount / total_staked) * user_stake`
    // even if a scaling constant appears elsewhere.
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("/total_staked)*")
        || compact.contains("/total_stake)*")
        || compact.contains("/total_weight)*")
        || compact.contains("/total_delegated)*")
    {
        return false;
    }
    scaling_markers.iter().any(|m| body.contains(m))
}

fn has_raw_reward_division(body: &str) -> bool {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let denoms = [
        "total_staked",
        "total_stake",
        "total_weight",
        "total_delegated",
        "pool_stake",
    ];
    for (idx, part) in compact.split('/').enumerate() {
        if idx == 0 {
            continue;
        }
        // Take first identifier/field chain right after `/` (e.g. `total_staked`, `pool.total_staked`, `ctx.accounts.pool.total_staked`)
        let rhs: String = part
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
            .collect();
        if denoms.iter().any(|d| rhs == *d || rhs.ends_with(&format!(".{}", d))) {
            return true;
        }
    }
    for d in denoms {
        if compact.contains(&format!("checked_div({}", d))
            || compact.contains(&format!("checked_div(pool.{}", d))
            || compact.contains(&format!(".{})", d)) && compact.contains("checked_div(")
        {
            return true;
        }
    }
    false
}

fn has_return_data_pid_check(body: &str) -> bool {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    // If destructured with wildcard `let (_, data) = get_return_data()` -> never verified
    if compact.contains("(_,") && compact.contains("get_return_data(") {
        return false;
    }
    let pid_guards = [
        "require_keys_eq!(",
        "ret_program_id==",
        "ret_program_id!=",
        "return_program_id==",
        "return_program_id!=",
        "ret_pid==",
        "ret_pid!=",
        "return_pid==",
        "return_pid!=",
        "program_id==expected",
        "program_id!=expected",
        "expected_program_id==",
        "expected_program_id!=",
        "==crate::ID",
        "!=crate::ID",
        "==expected_callee",
        "!=expected_callee",
        "assert_eq!(ret_program_id",
        "assert_eq!(return_program_id",
        "assert_eq!(ret_pid",
    ];
    pid_guards.iter().any(|g| compact.contains(g))
}

fn has_reentrancy_mutex(body: &str) -> bool {
    let guards = [
        "reentrancy_guard",
        "reentrancy_lock",
        "is_locked",
        "non_reentrant",
        "ReentrancyGuard",
        "locked_flag",
        "acquire_lock",
    ];
    guards.iter().any(|g| body.contains(g))
}

fn find_state_mutation_after_invoke(body: &str) -> Option<&'static str> {
    let invoke_pos = body
        .find("invoke_signed(")
        .or_else(|| body.find("invoke("))?;
    let after = &body[invoke_pos..];
    let compact_after: String = after.chars().filter(|c| !c.is_whitespace()).collect();
    let state_mutations: &[&str] = &[
        ".claimed=true",
        ".is_claimed=true",
        ".withdrawn=true",
        ".borrowed_amount+=",
        ".borrowed_amount=",
        ".debt_amount+=",
        ".debt_amount-=",
        ".position_debt+=",
        ".position_debt-=",
        ".pending_reward=0",
        ".user_stake-=",
        ".staked_amount-=",
        ".withdrawn_amount+=",
        ".claimable_balance=0",
        ".outstanding_loan+=",
    ];
    for pat in state_mutations {
        if compact_after.contains(pat) {
            return Some(*pat);
        }
    }
    None
}

fn is_bridge_redeem_fn(fn_lower: &str, body: &str) -> bool {
    let fn_hint = fn_lower.contains("vaa")
        || fn_lower.contains("bridge")
        || fn_lower.contains("lz_receive")
        || fn_lower.contains("wormhole")
        || fn_lower.contains("complete_transfer")
        || fn_lower.contains("redeem_message")
        || fn_lower.contains("cross_chain");
    if !fn_hint {
        return false;
    }
    let bridge_markers = [
        "vaa",
        "emitter",
        "sequence",
        "message_nonce",
        "lz_payload",
        "bridge_msg",
        "wormhole",
        "source_chain",
    ];
    let action_markers = [
        "mint_to",
        "mint(",
        "transfer",
        "release",
        "credit",
        "unlock",
        "payout",
        "balance +=",
        "balance+=",
    ];
    let body_lower = body.to_ascii_lowercase();
    bridge_markers.iter().any(|m| body_lower.contains(m))
        && action_markers.iter().any(|a| body_lower.contains(a))
}

fn has_bridge_emitter_guard(body: &str, full_source: &str) -> bool {
    let combined = format!("{}\n{}", body, full_source);
    let emitter_guards = [
        "trusted_emitter",
        "known_emitter",
        "allowed_emitter",
        "emitter_address ==",
        "emitter_address !=",
        "emitter_address==",
        "emitter_address!=",
        "expected_emitter",
        "verify_emitter",
        "registered_emitter",
    ];
    emitter_guards.iter().any(|g| combined.contains(g))
}

fn has_bridge_replay_guard(body: &str, full_source: &str) -> bool {
    let combined = format!("{}\n{}", body, full_source);
    let replay_guards = [
        "claimed_vaa",
        "vaa_receipt",
        "replay_bitmap",
        "replay_guard",
        "processed_nonce",
        "is_consumed",
        "mark_consumed",
        "consumed_vaa",
        "already_redeemed",
        "has_redeemed",
        "#[account(init,",
    ];
    replay_guards.iter().any(|g| combined.contains(g))
}

fn snippet_for_fn(parsed: &ParsedSource, func: &ParsedFunction, needle: &str) -> (usize, String) {
    for (idx, raw) in parsed.raw_lines.iter().enumerate() {
        let line_no = idx + 1;
        if line_no >= func.line && raw.contains(needle) {
            return (line_no, raw.clone());
        }
    }
    let fallback = parsed
        .raw_lines
        .get(func.line.saturating_sub(1))
        .cloned()
        .unwrap_or_else(|| func.signature.clone());
    (func.line, fallback)
}

pub fn analyze_reward_callback_and_bridge(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    let full_stripped = &parsed.code_clean;

    for func in &parsed.functions {
        let fn_lower = func.name.to_ascii_lowercase();
        let body = &func.body_clean;

        // SG-RCB-001: Unscaled / div-before-mul stake reward accrual precision drain
        if is_reward_accrual_fn(&fn_lower, body)
            && has_raw_reward_division(body)
            && !has_reward_precision_scaling(body)
        {
            let (line, snip) = snippet_for_fn(parsed, func, "/");
            findings.push(build_finding(
                &RULE_RCB_REWARD_PRECISION_DRAIN,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` divides reward accrual by total stake without high-precision scaling (`REWARD_PRECISION` / `1e12` / `mul_div`), exposing stakers to rounding-to-zero precision drain.",
                    func.name
                ),
                snip,
            ));
        }

        // SG-RCB-002: CPI get_return_data() without verifying returned program_id
        if contains_ident(body, "get_return_data") && !has_return_data_pid_check(body) {
            let (line, snip) = snippet_for_fn(parsed, func, "get_return_data");
            findings.push(build_finding(
                &RULE_RCB_CPI_RETURN_DATA_UNVERIFIED,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` consumes `get_return_data()` without validating the returned `program_id` against an expected trusted program key.",
                    func.name
                ),
                snip,
            ));
        }

        // SG-RCB-003: Re-entrant callback state mutation after invoke/invoke_signed without mutex
        if (contains_ident(body, "invoke") || contains_ident(body, "invoke_signed"))
            && !has_reentrancy_mutex(body)
        {
            if let Some(mut_pat) = find_state_mutation_after_invoke(body) {
                let needle = if body.contains("invoke_signed(") {
                    "invoke_signed"
                } else {
                    "invoke"
                };
                let (line, snip) = snippet_for_fn(parsed, func, needle);
                findings.push(build_finding(
                    &RULE_RCB_REENTRANT_CALLBACK_CEI,
                    &parsed.file_uri,
                    line,
                    1,
                    &func.name,
                    format!(
                        "Function `{}` mutates critical state (`{}`) after external CPI `{}` without a reentrancy lock (`reentrancy_guard`/`is_locked`).",
                        func.name, mut_pat, needle
                    ),
                    snip,
                ));
            }
        }

        // SG-RCB-004: Cross-chain bridge VAA / message redemption missing emitter or replay guard
        if is_bridge_redeem_fn(&fn_lower, body) {
            let has_emitter = has_bridge_emitter_guard(body, &full_stripped);
            let has_replay = has_bridge_replay_guard(body, &full_stripped);
            if !has_emitter || !has_replay {
                let (line, snip) = snippet_for_fn(parsed, func, &func.name);
                let missing = match (has_emitter, has_replay) {
                    (false, false) => "both trusted-emitter validation and replay-protection receipt",
                    (false, true) => "trusted-emitter validation",
                    (true, false) => "on-chain replay-protection receipt (`claimed_vaa`/`processed_nonce`)",
                    (true, true) => "",
                };
                findings.push(build_finding(
                    &RULE_RCB_BRIDGE_VAA_REPLAY,
                    &parsed.file_uri,
                    line,
                    1,
                    &func.name,
                    format!(
                        "Bridge handler `{}` releases or mints assets from cross-chain payload without {}.",
                        func.name, missing
                    ),
                    snip,
                ));
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(src: &str) -> Vec<Finding> {
        let parsed = ParsedSource::parse("test_rcb.rs", src);
        analyze_reward_callback_and_bridge(&parsed)
    }

    #[test]
    fn test_rcb_01_detects_unscaled_reward_per_share_division() {
        let src = r#"
pub fn accrue_staking_rewards(pool: &mut StakePool, reward_amount: u64) -> Result<(), u32> {
    let delta = reward_amount / pool.total_staked;
    pool.acc_reward_per_share += delta;
    Ok(())
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-001"), "{:?}", f);
    }

    #[test]
    fn test_rcb_02_detects_division_before_multiplication_in_harvest() {
        let src = r#"
pub fn harvest_user_reward(reward_amount: u128, total_staked: u128, user_stake: u128) -> u128 {
    let user_reward = (reward_amount / total_staked) * user_stake;
    user_reward
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-001"), "{:?}", f);
    }

    #[test]
    fn test_rcb_03_clean_u128_reward_precision_scaling_zero_fp() {
        let src = r#"
pub fn accrue_staking_rewards(pool: &mut StakePool, reward_amount: u128) -> Result<(), u32> {
    const REWARD_PRECISION: u128 = 1_000_000_000_000u128;
    let delta = reward_amount.checked_mul(REWARD_PRECISION).ok_or(1)? / pool.total_staked;
    pool.acc_reward_per_share += delta;
    Ok(())
}
"#;
        assert!(scan(src).is_empty());
    }

    #[test]
    fn test_rcb_04_clean_mul_div_floor_reward_accrual_zero_fp() {
        let src = r#"
pub fn distribute_yield_rewards(reward_amount: u128, total_staked: u128, user_stake: u128) -> u128 {
    let pending_reward = mul_div_floor(reward_amount, user_stake, total_staked);
    pending_reward
}
"#;
        assert!(scan(src).is_empty());
    }

    #[test]
    fn test_rcb_05_detects_checked_div_unscaled_reward_weight() {
        let src = r#"
pub fn update_reward_index(pool: &mut Pool, emission_amount: u64, total_weight: u64) -> Option<u64> {
    let inc = emission_amount.checked_div(total_weight)?;
    pool.reward_index += inc;
    Some(pool.reward_index)
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-001"), "{:?}", f);
    }

    #[test]
    fn test_rcb_06_detects_get_return_data_discarding_program_id() {
        let src = r#"
pub fn quote_via_cpi(ctx: Context<QuoteCtx>) -> Result<u64> {
    let (_, raw_bytes) = solana_program::program::get_return_data().ok_or(ErrorCode::NoData)?;
    let price = u64::from_le_bytes(raw_bytes[0..8].try_into().unwrap());
    Ok(price)
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-002"), "{:?}", f);
    }

    #[test]
    fn test_rcb_07_detects_get_return_data_named_pid_never_checked() {
        let src = r#"
pub fn settle_quote(ctx: Context<SettleCtx>) -> Result<u64> {
    let (ret_pid, data) = get_return_data().ok_or(ErrorCode::Missing)?;
    msg!("caller: {}", ret_pid);
    Ok(u64::from_le_bytes(data[..8].try_into().unwrap()))
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-002"), "{:?}", f);
    }

    #[test]
    fn test_rcb_08_clean_get_return_data_with_require_keys_eq_zero_fp() {
        let src = r#"
pub fn quote_via_cpi(ctx: Context<QuoteCtx>) -> Result<u64> {
    let (ret_pid, raw_bytes) = get_return_data().ok_or(ErrorCode::NoData)?;
    require_keys_eq!(ret_pid, ctx.accounts.oracle_program.key(), ErrorCode::SpoofedReturnData);
    Ok(u64::from_le_bytes(raw_bytes[0..8].try_into().unwrap()))
}
"#;
        assert!(scan(src).is_empty());
    }

    #[test]
    fn test_rcb_09_clean_get_return_data_with_direct_pid_equality_zero_fp() {
        let src = r#"
pub fn settle_quote(expected_callee: Pubkey) -> Result<u64, u32> {
    let (ret_program_id, data) = get_return_data().ok_or(1)?;
    if ret_program_id != expected_callee {
        return Err(2);
    }
    Ok(u64::from_le_bytes(data[..8].try_into().unwrap()))
}
"#;
        assert!(scan(src).is_empty());
    }

    #[test]
    fn test_rcb_10_detects_claimed_flag_set_after_invoke_signed() {
        let src = r#"
pub fn claim_airdrop_callback(vault: &mut Vault, ix: &Instruction, infos: &[AccountInfo]) -> Result<(), u32> {
    invoke_signed(ix, infos, &[&[b"vault"]])?;
    vault.claimed = true;
    Ok(())
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-003"), "{:?}", f);
    }

    #[test]
    fn test_rcb_11_detects_debt_updated_after_callback_invoke() {
        let src = r#"
pub fn flash_callback_borrow(pos: &mut Position, amount: u64, ix: &Instruction, infos: &[AccountInfo]) -> Result<(), u32> {
    invoke(ix, infos)?;
    pos.borrowed_amount += amount;
    Ok(())
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-003"), "{:?}", f);
    }

    #[test]
    fn test_rcb_12_clean_cei_state_updated_before_invoke_zero_fp() {
        let src = r#"
pub fn claim_airdrop_callback(vault: &mut Vault, ix: &Instruction, infos: &[AccountInfo]) -> Result<(), u32> {
    vault.claimed = true;
    invoke_signed(ix, infos, &[&[b"vault"]])?;
    Ok(())
}
"#;
        assert!(scan(src).is_empty());
    }

    #[test]
    fn test_rcb_13_clean_reentrancy_guard_protects_callback_zero_fp() {
        let src = r#"
pub fn flash_callback_borrow(pos: &mut Position, amount: u64, ix: &Instruction, infos: &[AccountInfo]) -> Result<(), u32> {
    if pos.reentrancy_guard { return Err(99); }
    pos.reentrancy_guard = true;
    invoke(ix, infos)?;
    pos.borrowed_amount += amount;
    pos.reentrancy_guard = false;
    Ok(())
}
"#;
        assert!(scan(src).is_empty());
    }

    #[test]
    fn test_rcb_14_detects_bridge_redeem_vaa_missing_emitter_and_replay() {
        let src = r#"
pub fn redeem_vaa_transfer(ctx: Context<RedeemVaa>, vaa_amount: u64, sequence: u64) -> Result<()> {
    let _seq = sequence;
    token::mint_to(ctx.accounts.mint_ctx(), vaa_amount)?;
    Ok(())
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-004"), "{:?}", f);
    }

    #[test]
    fn test_rcb_15_detects_bridge_lz_receive_missing_replay_receipt() {
        let src = r#"
pub fn lz_receive_bridge(ctx: Context<LzCtx>, emitter_address: [u8; 32], lz_payload: u64) -> Result<()> {
    require!(emitter_address == ctx.accounts.cfg.trusted_emitter, ErrorCode::BadEmitter);
    token::mint_to(ctx.accounts.mint_ctx(), lz_payload)?;
    Ok(())
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-004"), "{:?}", f);
    }

    #[test]
    fn test_rcb_16_detects_bridge_complete_transfer_missing_trusted_emitter() {
        let src = r#"
pub fn complete_transfer_vaa(ctx: Context<BridgeCtx>, vaa_amount: u64) -> Result<()> {
    require!(!ctx.accounts.claimed_vaa.is_consumed, ErrorCode::ReplayedVaa);
    ctx.accounts.claimed_vaa.is_consumed = true;
    token::mint_to(ctx.accounts.mint_ctx(), vaa_amount)?;
    Ok(())
}
"#;
        let f = scan(src);
        assert!(f.iter().any(|x| x.rule_id == "SG-RCB-004"), "{:?}", f);
    }

    #[test]
    fn test_rcb_17_clean_bridge_redeem_vaa_with_emitter_and_claimed_vaa_zero_fp() {
        let src = r#"
pub fn redeem_vaa_transfer(ctx: Context<RedeemVaa>, emitter_address: [u8; 32], vaa_amount: u64) -> Result<()> {
    require!(emitter_address == ctx.accounts.cfg.trusted_emitter, ErrorCode::UntrustedEmitter);
    require!(!ctx.accounts.claimed_vaa.is_consumed, ErrorCode::ReplayDetected);
    ctx.accounts.claimed_vaa.is_consumed = true;
    token::mint_to(ctx.accounts.mint_ctx(), vaa_amount)?;
    Ok(())
}
"#;
        assert!(scan(src).is_empty());
    }

    #[test]
    fn test_rcb_18_clean_bridge_init_pda_receipt_and_known_emitter_zero_fp() {
        let src = r#"
#[derive(Accounts)]
pub struct CompleteBridge<'info> {
    #[account(init, payer = payer, space = 16, seeds = [b"vaa", vaa_hash.as_ref()], bump)]
    pub vaa_receipt: Account<'info, VaaReceipt>,
}
pub fn complete_transfer_wormhole(ctx: Context<CompleteBridge>, emitter_address: [u8; 32], amount: u64) -> Result<()> {
    require!(emitter_address == ctx.accounts.cfg.known_emitter, ErrorCode::BadEmitter);
    token::mint_to(ctx.accounts.mint_ctx(), amount)?;
    Ok(())
}
"#;
        assert!(scan(src).is_empty());
    }

    #[test]
    fn test_rcb_19_comments_and_strings_never_trigger_suite10_rules() {
        let src = r#"
pub fn helper_note() -> &'static str {
    // reward_amount / total_staked, get_return_data(), invoke(ix, infos); vault.claimed = true; redeem_vaa
    "get_return_data() redeem_vaa reward_amount / total_staked"
}
"#;
        assert!(scan(src).is_empty());
    }

    #[test]
    fn test_rcb_20_all_four_suite10_rules_trigger_simultaneously_in_one_file() {
        let src = r#"
pub fn accrue_staking_rewards(p: &mut Pool, reward_amount: u64) -> u64 {
    p.acc_reward_per_share += reward_amount / p.total_staked;
    p.acc_reward_per_share
}
pub fn quote_cpi() -> Option<u64> {
    let (_, d) = get_return_data()?;
    Some(d[0] as u64)
}
pub fn callback_claim(v: &mut Vault, ix: &Instruction, infos: &[AccountInfo]) -> Result<(), u32> {
    invoke_signed(ix, infos, &[&[b"v"]])?;
    v.claimed = true;
    Ok(())
}
pub fn redeem_vaa(ctx: Context<B>, vaa_amount: u64) -> Result<()> {
    token::mint_to(ctx.accounts.m(), vaa_amount)?;
    Ok(())
}
"#;
        let f = scan(src);
        let ids: Vec<&str> = f.iter().map(|x| x.rule_id).collect();
        assert!(ids.contains(&"SG-RCB-001"), "{:?}", ids);
        assert!(ids.contains(&"SG-RCB-002"), "{:?}", ids);
        assert!(ids.contains(&"SG-RCB-003"), "{:?}", ids);
        assert!(ids.contains(&"SG-RCB-004"), "{:?}", ids);
    }
}
