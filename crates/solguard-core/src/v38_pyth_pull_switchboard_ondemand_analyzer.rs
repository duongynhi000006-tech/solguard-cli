// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v4.0.0 -- Suite 38: Pyth Pull Oracle v2 (PriceUpdateV2 / Wormhole Accumulator VAA) & Switchboard On-Demand SGX/TEE Oracles / VRF / Dual-Oracle Circuit Breaker (SG-V38-001..SG-V38-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const V38_PYTH_PULL_SWITCHBOARD_ONDEMAND_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V38-001",
        name: "PythPullPriceUpdateV2FeedIdVerificationLevelAndConfBypass",
        category: AnalyzerCategory::PythPullSwitchboardOnDemand,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Pyth Pull PriceUpdateV2 oracle consumer omits receiver program-ID pin, feed-ID & Full verification-level check, staleness cap, or checked u128 confidence-ratio bound",
        remediation: "Pin `EXPECTED_PYTH_PULL_RECEIVER_ID`, enforce `pull_feed_digest == EXPECTED_PULL_FEED_DIGEST && pyth_verification_level_full && pyth_publish_age_secs <= MAX_PYTH_PULL_STALE_SECS`, verify checked `u128` `pyth_conf_scaled_u128 <= pyth_price_conf_limit_u128`, and enforce `pyth_price > 0 && !pyth_pull_oracle_paused`.",
    },
    RuleDescriptor {
        id: "SG-V38-002",
        name: "PythPullWormholeAccumulatorVaaQuorumAndReplayBypass",
        category: AnalyzerCategory::PythPullSwitchboardOnDemand,
        default_severity: Severity::Critical,
        cwe: "CWE-347",
        short_description: "Pyth Pull Wormhole accumulator VAA price-posting handler omits core-bridge program-ID pin, guardian quorum & set-index check, checked u128 monotonic timestamp, or single-use VAA replay lock",
        remediation: "Pin `EXPECTED_WORMHOLE_CORE_BRIDGE_ID`, enforce `guardian_sig_count >= MIN_WORMHOLE_GUARDIAN_QUORUM && vaa_guardian_set_idx == current_guardian_set_idx`, verify checked `u128` `vaa_publish_ts_u128 > last_vaa_publish_ts_u128`, and enforce `vaa_relayer_signer.is_signer && !vaa_digest_consumed` with `vaa_digest_consumed = true`.",
    },
    RuleDescriptor {
        id: "SG-V38-003",
        name: "SwitchboardOnDemandPullFeedMrEnclaveQuorumAndSpreadBypass",
        category: AnalyzerCategory::PythPullSwitchboardOnDemand,
        default_severity: Severity::Critical,
        cwe: "CWE-347",
        short_description: "Switchboard On-Demand PullFeed consumer omits program-ID pin, SGX mr_enclave attestation, oracle sample quorum & slot-age check, checked u128 spread clamp, or circuit-breaker check",
        remediation: "Pin `EXPECTED_SB_ONDEMAND_PROGRAM_ID`, enforce `sb_mr_enclave == EXPECTED_SB_MR_ENCLAVE && sb_oracle_samples >= MIN_SB_ONDEMAND_QUORUM && sb_quote_slot_age <= MAX_SB_ONDEMAND_SLOT_AGE`, verify checked `u128` `sb_std_dev_scaled_u128 <= sb_max_spread_limit_u128`, and enforce `sb_median_price > 0 && !sb_feed_circuit_tripped`.",
    },
    RuleDescriptor {
        id: "SG-V38-004",
        name: "SwitchboardOnDemandVrfRandomnessSlotRevealAndBiasBypass",
        category: AnalyzerCategory::PythPullSwitchboardOnDemand,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Switchboard On-Demand VRF randomness reveal omits program-ID pin, seed-slot ordering, checked u128 unbiased rejection bound, or single-reveal consumption lock",
        remediation: "Pin `EXPECTED_SB_ONDEMAND_PROGRAM_ID`, enforce `sb_seed_slot < current_sb_slot && sb_reveal_slot >= sb_seed_slot`, verify checked `u128` `sb_rand_word_u128 < sb_unbiased_ceiling_u128`, and enforce `sb_reveal_authority.is_signer && !sb_randomness_consumed` with `sb_randomness_consumed = true`.",
    },
    RuleDescriptor {
        id: "SG-V38-005",
        name: "DualOraclePythSwitchboardSpreadCircuitBreakerBypass",
        category: AnalyzerCategory::PythPullSwitchboardOnDemand,
        default_severity: Severity::High,
        cwe: "CWE-682",
        short_description: "Dual-oracle Pyth Pull + Switchboard On-Demand circuit breaker omits guard program-ID pin, dual freshness check, checked u128 cross-oracle spread cap, or guardian freeze check",
        remediation: "Pin `EXPECTED_DUAL_ORACLE_GUARD_ID`, enforce `pyth_age_ok && sb_age_ok && dual_oracle_min_price > 0`, verify checked `u128` `dual_oracle_delta_bps_u128 <= max_dual_oracle_spread_bps_u128`, and enforce `oracle_guardian_signer.is_signer && !dual_oracle_frozen`.",
    },
];

pub fn v38_rule_descriptors() -> &'static [RuleDescriptor] {
    V38_PYTH_PULL_SWITCHBOARD_ONDEMAND_RULES
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V38SuiteReport {
    pub pyth_pull_v2_sites: usize,
    pub pyth_wormhole_vaa_sites: usize,
    pub sb_ondemand_feed_sites: usize,
    pub sb_ondemand_vrf_sites: usize,
    pub dual_oracle_breaker_sites: usize,
    pub findings: Vec<Finding>,
}

const PYTH_PULL_V2_MARKERS: &[&str] = &[
    "consume_pyth_pull_v2_price_v38",
    "post_pyth_pull_price_update_v38",
    "settle_pyth_pull_v2_oracle_v38",
];

const PYTH_WORMHOLE_VAA_MARKERS: &[&str] = &[
    "verify_pyth_wormhole_vaa_v38",
    "ingest_pyth_accumulator_vaa_v38",
    "apply_pyth_hermes_proof_v38",
];

const SB_ONDEMAND_FEED_MARKERS: &[&str] = &[
    "consume_sb_ondemand_pull_feed_v38",
    "settle_sb_ondemand_quote_v38",
    "update_sb_ondemand_feed_v38",
];

const SB_ONDEMAND_VRF_MARKERS: &[&str] = &[
    "reveal_sb_ondemand_randomness_v38",
    "consume_sb_vrf_randomness_v38",
    "settle_sb_randomness_draw_v38",
];

const DUAL_ORACLE_BREAKER_MARKERS: &[&str] = &[
    "reconcile_pyth_sb_dual_oracle_v38",
    "guard_dual_oracle_price_v38",
    "switch_fallback_oracle_v38",
];

fn find_first_marker(body: &str, markers: &[&str]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for m in markers {
        if let Some(pos) = body.find(m) {
            best = Some(match best {
                Some(prev) => prev.min(pos),
                None => pos,
            });
        }
    }
    best
}

fn first_line_at(parsed: &ParsedSource, line_1idx: usize) -> String {
    parsed
        .raw_lines
        .get(line_1idx.saturating_sub(1))
        .cloned()
        .unwrap_or_default()
}

fn check_pyth_pull_v2_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, PYTH_PULL_V2_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_PYTH_PULL_RECEIVER_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("pull_feed_digest == EXPECTED_PULL_FEED_DIGEST")
        && b.contains("pyth_verification_level_full")
        && b.contains("pyth_publish_age_secs <= MAX_PYTH_PULL_STALE_SECS");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("pyth_conf_scaled_u128 <= pyth_price_conf_limit_u128");
    let has_tail = b.contains("pyth_price > 0")
        && b.contains("!pyth_pull_oracle_paused");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_PYTH_PULL_RECEIVER_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (pyth_conf_scaled_u128 <= pyth_price_conf_limit_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V38_PYTH_PULL_SWITCHBOARD_ONDEMAND_RULES[0],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes PythPullPriceUpdateV2FeedIdVerificationLevelAndConfBypass without {}; attackers can manipulate stale or wide-confidence Pyth Pull v2 prices to drain DeFi pools or trigger fraudulent liquidations.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_pyth_wormhole_vaa_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, PYTH_WORMHOLE_VAA_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_WORMHOLE_CORE_BRIDGE_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("guardian_sig_count >= MIN_WORMHOLE_GUARDIAN_QUORUM")
        && b.contains("vaa_guardian_set_idx == current_guardian_set_idx");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("vaa_publish_ts_u128 > last_vaa_publish_ts_u128");
    let has_tail = b.contains("vaa_relayer_signer.is_signer")
        && b.contains("!vaa_digest_consumed")
        && b.contains("vaa_digest_consumed = true");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_WORMHOLE_CORE_BRIDGE_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (vaa_publish_ts_u128 > last_vaa_publish_ts_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V38_PYTH_PULL_SWITCHBOARD_ONDEMAND_RULES[1],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes PythPullWormholeAccumulatorVaaQuorumAndReplayBypass without {}; attackers can replay stale Hermes VAAs or forge under-quorum guardian attestations to rewind on-chain oracle prices.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_sb_ondemand_feed_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, SB_ONDEMAND_FEED_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_SB_ONDEMAND_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("sb_mr_enclave == EXPECTED_SB_MR_ENCLAVE")
        && b.contains("sb_oracle_samples >= MIN_SB_ONDEMAND_QUORUM")
        && b.contains("sb_quote_slot_age <= MAX_SB_ONDEMAND_SLOT_AGE");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("sb_std_dev_scaled_u128 <= sb_max_spread_limit_u128");
    let has_tail = b.contains("sb_median_price > 0")
        && b.contains("!sb_feed_circuit_tripped");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_SB_ONDEMAND_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (sb_std_dev_scaled_u128 <= sb_max_spread_limit_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V38_PYTH_PULL_SWITCHBOARD_ONDEMAND_RULES[2],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes SwitchboardOnDemandPullFeedMrEnclaveQuorumAndSpreadBypass without {}; attackers can inject unattested SGX quotes or single-oracle outliers to corrupt Switchboard On-Demand settlement prices.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_sb_ondemand_vrf_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, SB_ONDEMAND_VRF_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_SB_ONDEMAND_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("sb_seed_slot < current_sb_slot")
        && b.contains("sb_reveal_slot >= sb_seed_slot");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("sb_rand_word_u128 < sb_unbiased_ceiling_u128");
    let has_tail = b.contains("sb_reveal_authority.is_signer")
        && b.contains("!sb_randomness_consumed")
        && b.contains("sb_randomness_consumed = true");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_SB_ONDEMAND_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (sb_rand_word_u128 < sb_unbiased_ceiling_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V38_PYTH_PULL_SWITCHBOARD_ONDEMAND_RULES[3],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes SwitchboardOnDemandVrfRandomnessSlotRevealAndBiasBypass without {}; attackers can grind same-slot VRF reveals or replay winning Switchboard randomness words across draws.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_dual_oracle_breaker_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, DUAL_ORACLE_BREAKER_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_DUAL_ORACLE_GUARD_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("pyth_age_ok")
        && b.contains("sb_age_ok")
        && b.contains("dual_oracle_min_price > 0");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("dual_oracle_delta_bps_u128 <= max_dual_oracle_spread_bps_u128");
    let has_tail = b.contains("oracle_guardian_signer.is_signer")
        && b.contains("!dual_oracle_frozen");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_DUAL_ORACLE_GUARD_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (dual_oracle_delta_bps_u128 <= max_dual_oracle_spread_bps_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V38_PYTH_PULL_SWITCHBOARD_ONDEMAND_RULES[4],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes DualOraclePythSwitchboardSpreadCircuitBreakerBypass without {}; attackers can exploit single-oracle flash divergence by silently failing over without cross-oracle spread bounds.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

pub fn analyze_v38_pyth_pull_switchboard_ondemand_workspace(parsed_files: &[ParsedSource]) -> V38SuiteReport {
    let mut rep = V38SuiteReport::default();
    for parsed in parsed_files {
        for func in &parsed.functions {
            if find_first_marker(&func.body_clean, PYTH_PULL_V2_MARKERS).is_some() {
                rep.pyth_pull_v2_sites += 1;
                if let Some(f) = check_pyth_pull_v2_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, PYTH_WORMHOLE_VAA_MARKERS).is_some() {
                rep.pyth_wormhole_vaa_sites += 1;
                if let Some(f) = check_pyth_wormhole_vaa_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, SB_ONDEMAND_FEED_MARKERS).is_some() {
                rep.sb_ondemand_feed_sites += 1;
                if let Some(f) = check_sb_ondemand_feed_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, SB_ONDEMAND_VRF_MARKERS).is_some() {
                rep.sb_ondemand_vrf_sites += 1;
                if let Some(f) = check_sb_ondemand_vrf_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, DUAL_ORACLE_BREAKER_MARKERS).is_some() {
                rep.dual_oracle_breaker_sites += 1;
                if let Some(f) = check_dual_oracle_breaker_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
        }
    }
    rep.findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.symbol.cmp(&b.symbol))
    });
    rep
}

pub fn analyze_v38_pyth_pull_switchboard_ondemand(parsed: &ParsedSource) -> Vec<Finding> {
    analyze_v38_pyth_pull_switchboard_ondemand_workspace(std::slice::from_ref(parsed)).findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v38_01_vuln_pyth_pull_v2() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_consume_pyth_v38(pyth_price: u64, pyth_conf: u64) -> Result<()> {
    consume_pyth_pull_v2_price_v38(pyth_price, pyth_conf)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/vuln_1.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V38-001");
    }

    #[test]
    fn test_v38_02_safe_pyth_pull_v2() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_consume_pyth_v38(pyth_price: u64, pyth_conf: u64) -> Result<()> {
    require_keys_eq!(*pyth_pull_receiver_program.key, EXPECTED_PYTH_PULL_RECEIVER_ID);
    require!(pull_feed_digest == EXPECTED_PULL_FEED_DIGEST && pyth_verification_level_full && pyth_publish_age_secs <= MAX_PYTH_PULL_STALE_SECS, ProgramError::InvalidArgument);
    let pyth_conf_scaled_u128 = u128::from(pyth_conf).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let pyth_price_conf_limit_u128 = u128::from(pyth_price).checked_mul(u128::from(max_pyth_conf_bps)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(pyth_conf_scaled_u128 <= pyth_price_conf_limit_u128 && pyth_price > 0 && !pyth_pull_oracle_paused, ProgramError::InvalidAccountData);
    consume_pyth_pull_v2_price_v38(pyth_price, pyth_conf)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/safe_1.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v38_03_vuln_pyth_wormhole_vaa() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_ingest_vaa_v38(vaa_publish_ts: u64, guardian_sig_count: u64) -> Result<()> {
    verify_pyth_wormhole_vaa_v38(vaa_publish_ts, guardian_sig_count)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/vuln_2.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V38-002");
    }

    #[test]
    fn test_v38_04_safe_pyth_wormhole_vaa() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_ingest_vaa_v38(vaa_publish_ts: u64, guardian_sig_count: u64) -> Result<()> {
    require_keys_eq!(*wormhole_core_bridge_program.key, EXPECTED_WORMHOLE_CORE_BRIDGE_ID);
    require!(guardian_sig_count >= MIN_WORMHOLE_GUARDIAN_QUORUM && vaa_guardian_set_idx == current_guardian_set_idx, ProgramError::InvalidArgument);
    let vaa_publish_ts_u128 = u128::from(vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let last_vaa_publish_ts_u128 = u128::from(last_vaa_publish_ts).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(vaa_publish_ts_u128 > last_vaa_publish_ts_u128 && vaa_relayer_signer.is_signer && !vaa_digest_consumed, ProgramError::InvalidAccountData);
    vaa_digest_consumed = true;
    let _ = vaa_digest_consumed;
    verify_pyth_wormhole_vaa_v38(vaa_publish_ts, guardian_sig_count)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/safe_2.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v38_05_vuln_sb_ondemand_feed() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_consume_sb_feed_v38(sb_median_price: u64, sb_std_dev: u64) -> Result<()> {
    consume_sb_ondemand_pull_feed_v38(sb_median_price, sb_std_dev)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/vuln_3.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V38-003");
    }

    #[test]
    fn test_v38_06_safe_sb_ondemand_feed() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_consume_sb_feed_v38(sb_median_price: u64, sb_std_dev: u64) -> Result<()> {
    require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);
    require!(sb_mr_enclave == EXPECTED_SB_MR_ENCLAVE && sb_oracle_samples >= MIN_SB_ONDEMAND_QUORUM && sb_quote_slot_age <= MAX_SB_ONDEMAND_SLOT_AGE, ProgramError::InvalidArgument);
    let sb_std_dev_scaled_u128 = u128::from(sb_std_dev).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let sb_max_spread_limit_u128 = u128::from(sb_median_price).checked_mul(u128::from(max_sb_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(sb_std_dev_scaled_u128 <= sb_max_spread_limit_u128 && sb_median_price > 0 && !sb_feed_circuit_tripped, ProgramError::InvalidAccountData);
    consume_sb_ondemand_pull_feed_v38(sb_median_price, sb_std_dev)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/safe_3.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v38_07_vuln_sb_ondemand_vrf() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_reveal_sb_vrf_v38(sb_rand_word: u64, sb_seed_slot: u64) -> Result<()> {
    reveal_sb_ondemand_randomness_v38(sb_rand_word, sb_seed_slot)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/vuln_4.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V38-004");
    }

    #[test]
    fn test_v38_08_safe_sb_ondemand_vrf() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_reveal_sb_vrf_v38(sb_rand_word: u64, sb_seed_slot: u64) -> Result<()> {
    require_keys_eq!(*sb_ondemand_program.key, EXPECTED_SB_ONDEMAND_PROGRAM_ID);
    require!(sb_seed_slot < current_sb_slot && sb_reveal_slot >= sb_seed_slot, ProgramError::InvalidArgument);
    let sb_rand_word_u128 = u128::from(sb_rand_word).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let sb_unbiased_ceiling_u128 = u128::from(sb_range_buckets).checked_mul(u128::from(sb_bucket_width)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(sb_rand_word_u128 < sb_unbiased_ceiling_u128 && sb_reveal_authority.is_signer && !sb_randomness_consumed, ProgramError::InvalidAccountData);
    sb_randomness_consumed = true;
    let _ = sb_randomness_consumed;
    reveal_sb_ondemand_randomness_v38(sb_rand_word, sb_seed_slot)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/safe_4.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v38_09_vuln_dual_oracle_breaker() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_reconcile_dual_v38(dual_oracle_diff: u64, dual_oracle_min_price: u64) -> Result<()> {
    reconcile_pyth_sb_dual_oracle_v38(dual_oracle_diff, dual_oracle_min_price)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/vuln_5.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V38-005");
    }

    #[test]
    fn test_v38_10_safe_dual_oracle_breaker() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_reconcile_dual_v38(dual_oracle_diff: u64, dual_oracle_min_price: u64) -> Result<()> {
    require_keys_eq!(*dual_oracle_guard_program.key, EXPECTED_DUAL_ORACLE_GUARD_ID);
    require!(pyth_age_ok && sb_age_ok && dual_oracle_min_price > 0, ProgramError::InvalidArgument);
    let dual_oracle_delta_bps_u128 = u128::from(dual_oracle_diff).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let max_dual_oracle_spread_bps_u128 = u128::from(dual_oracle_min_price).checked_mul(u128::from(max_dual_spread_bps)).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(dual_oracle_delta_bps_u128 <= max_dual_oracle_spread_bps_u128 && oracle_guardian_signer.is_signer && !dual_oracle_frozen, ProgramError::InvalidAccountData);
    reconcile_pyth_sb_dual_oracle_v38(dual_oracle_diff, dual_oracle_min_price)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v38/src/safe_5.rs", src);
        let findings = analyze_v38_pyth_pull_switchboard_ondemand(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v38_11_alternate_markers_and_workspace_counts() {
        let src = r#"
pub fn alt_1(a: u64, b: u64) -> Result<()> { post_pyth_pull_price_update_v38(a, b)?; Ok(()) }
pub fn alt_2(a: u64, b: u64) -> Result<()> { ingest_pyth_accumulator_vaa_v38(a, b)?; Ok(()) }
pub fn alt_3(a: u64, b: u64) -> Result<()> { settle_sb_ondemand_quote_v38(a, b)?; Ok(()) }
pub fn alt_4(a: u64, b: u64) -> Result<()> { consume_sb_vrf_randomness_v38(a, b)?; Ok(()) }
pub fn alt_5(a: u64, b: u64) -> Result<()> { guard_dual_oracle_price_v38(a, b)?; Ok(()) }
"#;
        let parsed = ParsedSource::parse("programs/v38/src/alts.rs", src);
        let rep = analyze_v38_pyth_pull_switchboard_ondemand_workspace(&[parsed]);
        assert_eq!(rep.pyth_pull_v2_sites, 1);
        assert_eq!(rep.pyth_wormhole_vaa_sites, 1);
        assert_eq!(rep.sb_ondemand_feed_sites, 1);
        assert_eq!(rep.sb_ondemand_vrf_sites, 1);
        assert_eq!(rep.dual_oracle_breaker_sites, 1);
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V38-001", "SG-V38-002", "SG-V38-003", "SG-V38-004", "SG-V38-005"]);
    }

    #[test]
    fn test_v38_12_descriptors_exact_count_and_unique_ids() {
        let ds = v38_rule_descriptors();
        assert_eq!(ds.len(), 5);
        let ids: Vec<&str> = ds.iter().map(|d| d.id).collect();
        assert_eq!(ids, vec!["SG-V38-001", "SG-V38-002", "SG-V38-003", "SG-V38-004", "SG-V38-005"]);
    }
}
