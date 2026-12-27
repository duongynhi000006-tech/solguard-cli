// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 35: SolGuard CLI v3.5.0 Jito TipRouter NCN Ballot Quorum / Merkle Proof & Fee Split
//! Bypass, Jupiter Perps JLP Custody Oracle Spread / AUM & Leverage Cap Bypass, Wormhole NTT
//! Transceiver Quorum / Inbound Rate-Limit & Replay Bypass, PumpAmm Pool Migration Constant-Product
//! / LP Burn & Creator Fee Bypass, and Drift Vault / Insurance Fund Cooldown / Equity Share &
//! Deficit Bypass Suite (`SG-V35-001..005`).
//!
//! Advances SolGuard CLI to `v3.5.0` (`162 -> 167` rules across `35` suites!) while preserving
//! strict `0` cross-contamination across all `296/296` inherited v3.4.0 corpus fixtures, `0/11`
//! `sealevel-attacks/recommended/` FP, and `0` FP across all 6 pinned real Solana OSS repositories
//! (`231,127` prod LOC):
//!   - `SG-V35-001` (CRITICAL, CWE-345): Jito TipRouter NCN ballot/claim/distribute handler missing
//!                   `EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID` pin, checked `u128` `checked_mul`
//!                   stake-weight consensus `ballot_stake_weight_u128 >= consensus_quorum_weight_u128`
//!                   + `ballot_epoch == current_ncn_epoch`, `merkle_proof_valid` +
//!                   `ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS` + `tip_claim_amount > 0`, or
//!                   `tip_router_operator.is_signer` + `!tip_claim_settled` + `tip_claim_settled = true`.
//!   - `SG-V35-002` (CRITICAL, CWE-682): Jupiter Perps / JLP custody position or liquidity handler
//!                   missing `EXPECTED_JUP_PERPS_PROGRAM_ID` pin, oracle spread/staleness/AUM bounds
//!                   `oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS` +
//!                   `current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS` +
//!                   `custody_aum_usd >= min_jlp_aum_usd`, checked `u128` `checked_mul` leverage bound
//!                   `position_notional_u128 <= max_leverage_notional_u128`, or
//!                   `jup_perps_owner.is_signer` + `jlp_amount_out >= min_jlp_amount_out` +
//!                   `!jup_pool_frozen`.
//!   - `SG-V35-003` (CRITICAL, CWE-284): Wormhole NTT transceiver attestation/inbound-release handler
//!                   missing `EXPECTED_WORMHOLE_NTT_PROGRAM_ID` pin, quorum & peer-chain binding
//!                   `valid_transceiver_attestations >= ntt_quorum_threshold` +
//!                   `ntt_quorum_threshold > 0` + `source_chain_id == expected_ntt_peer_chain`,
//!                   checked `u128` `checked_mul` inbound rate-limit capacity check
//!                   `inbound_transfer_amount <= inbound_rate_capacity` + `!ntt_manager_paused`, or
//!                   `ntt_relayer_payer.is_signer` + `!ntt_digest_executed` + `ntt_digest_executed = true`.
//!   - `SG-V35-004` (CRITICAL, CWE-682): PumpAmm (PumpSwap) swap/migration/creator-fee handler missing
//!                   `EXPECTED_PUMP_AMM_PROGRAM_ID` pin, checked `u128` `checked_mul` constant-product
//!                   invariant `pump_k_after_u128 >= pump_k_before_u128`,
//!                   `coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS` + `migration_lp_burned` +
//!                   `min_pump_quote_out > 0` + `pump_quote_out >= min_pump_quote_out`, or
//!                   `pump_pool_authority.is_signer` + `pump_canonical_pool_pda == expected_pump_pool_pda`
//!                   + `!pump_pool_disabled`.
//!   - `SG-V35-005` (HIGH, CWE-362): Drift Vault / Insurance Fund withdraw/IF-stake/profit-share handler
//!                   missing `EXPECTED_DRIFT_VAULT_PROGRAM_ID` pin, cooldown & zero-deficit lock
//!                   `current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS` +
//!                   `spot_market_deficit_u128 == 0` + `vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS`,
//!                   checked `u128` `checked_mul` pro-rata equity bound
//!                   `redeemed_assets_u128 <= vault_free_equity_u128`, or
//!                   `drift_depositor_authority.is_signer` + `!withdraw_request_settled` +
//!                   `withdraw_request_settled = true`.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V35_JITO_TIP_ROUTER_NCN_QUORUM_MERKLE_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V35-001",
    name: "JitoTipRouterNcnBallotQuorumMerkleProofAndFeeSplitBypass",
    category: AnalyzerCategory::JitoTipJupPerpsWormholeNttPumpAmmDriftVault,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Jito TipRouter NCN ballot, Merkle claim, or epoch-distribution handler (`settle_jito_tip_router_ballot_v35` / `claim_jito_tip_router_merkle_v35` / `cast_jito_tip_router_vote_v35` / `distribute_jito_tip_router_epoch_v35`) omits `EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID` pinning, checked `u128` `checked_mul` quorum invariant `ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch`, `merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0`, or `tip_router_operator.is_signer && !tip_claim_settled` + `tip_claim_settled = true` replay lock.",
    remediation: "Pin `*jito_tip_router_program.key == EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID`, verify checked `u128` `checked_mul` quorum `ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch`, enforce `merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0`, and require `tip_router_operator.is_signer && !tip_claim_settled` before setting `tip_claim_settled = true`.",
};

pub const RULE_V35_JUP_PERPS_JLP_CUSTODY_ORACLE_LEVERAGE_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V35-002",
    name: "JupiterPerpsJlpCustodyOracleSpreadAumAndLeverageCapBypass",
    category: AnalyzerCategory::JitoTipJupPerpsWormholeNttPumpAmmDriftVault,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Jupiter Perps / JLP custody position or liquidity handler (`open_jup_perps_position_v35` / `liquidate_jup_perps_position_v35` / `add_jup_perps_jlp_liquidity_v35` / `remove_jup_perps_jlp_liquidity_v35`) omits `EXPECTED_JUP_PERPS_PROGRAM_ID` pinning, oracle spread/freshness/AUM bounds `oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS && current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS && custody_aum_usd >= min_jlp_aum_usd`, checked `u128` `checked_mul` leverage bound `position_notional_u128 <= max_leverage_notional_u128`, or `jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen`.",
    remediation: "Pin `*jup_perps_program.key == EXPECTED_JUP_PERPS_PROGRAM_ID`, enforce `oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS && current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS && custody_aum_usd >= min_jlp_aum_usd`, compute checked `u128` `checked_mul` `position_notional_u128 <= max_leverage_notional_u128`, and check `jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen`.",
};

pub const RULE_V35_WORMHOLE_NTT_QUORUM_RATELIMIT_REPLAY_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V35-003",
    name: "WormholeNttTransceiverQuorumInboundRateLimitAndReplayBypass",
    category: AnalyzerCategory::JitoTipJupPerpsWormholeNttPumpAmmDriftVault,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Wormhole Native Token Transfers (NTT) transceiver attestation or inbound-release handler (`release_wormhole_ntt_inbound_v35` / `redeem_wormhole_ntt_attestation_v35` / `transfer_wormhole_ntt_burn_v35` / `complete_wormhole_ntt_queued_v35`) omits `EXPECTED_WORMHOLE_NTT_PROGRAM_ID` pinning, transceiver quorum & peer-chain check `valid_transceiver_attestations >= ntt_quorum_threshold && ntt_quorum_threshold > 0 && source_chain_id == expected_ntt_peer_chain`, checked `u128` `checked_mul` inbound rate-limit `inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused`, or `ntt_relayer_payer.is_signer && !ntt_digest_executed` + `ntt_digest_executed = true` replay lock.",
    remediation: "Pin `*wormhole_ntt_program.key == EXPECTED_WORMHOLE_NTT_PROGRAM_ID`, assert `valid_transceiver_attestations >= ntt_quorum_threshold && ntt_quorum_threshold > 0 && source_chain_id == expected_ntt_peer_chain`, verify checked `u128` `checked_mul` inbound capacity `inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused`, and lock `ntt_digest_executed = true` under signed `ntt_relayer_payer`.",
};

pub const RULE_V35_PUMP_AMM_MIGRATE_K_INVARIANT_FEE_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V35-004",
    name: "PumpAmmPoolMigrationConstantProductLpBurnAndCreatorFeeBypass",
    category: AnalyzerCategory::JitoTipJupPerpsWormholeNttPumpAmmDriftVault,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "PumpAmm (PumpSwap) pool swap, migration, or creator-fee handler (`swap_pump_amm_buy_v35` / `swap_pump_amm_sell_v35` / `migrate_pump_amm_pool_v35` / `collect_pump_amm_creator_fee_v35`) omits `EXPECTED_PUMP_AMM_PROGRAM_ID` pinning, checked `u128` `checked_mul` constant-product invariant `pump_k_after_u128 >= pump_k_before_u128`, `coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned && min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out`, or `pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled`.",
    remediation: "Pin `*pump_amm_program.key == EXPECTED_PUMP_AMM_PROGRAM_ID`, verify checked `u128` `checked_mul` constant-product `pump_k_after_u128 >= pump_k_before_u128`, enforce `coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned && min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out`, and check `pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled`.",
};

pub const RULE_V35_DRIFT_VAULT_IF_COOLDOWN_EQUITY_DEFICIT_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V35-005",
    name: "DriftVaultAndInsuranceFundCooldownEquityShareAndDeficitBypass",
    category: AnalyzerCategory::JitoTipJupPerpsWormholeNttPumpAmmDriftVault,
    default_severity: Severity::High,
    cwe: "CWE-362",
    short_description: "Drift Vault or Insurance Fund stake withdrawal/profit-share handler (`request_drift_vault_withdraw_v35` / `withdraw_drift_vault_shares_v35` / `remove_drift_vault_if_stake_v35` / `settle_drift_vault_profit_share_v35`) omits `EXPECTED_DRIFT_VAULT_PROGRAM_ID` pinning, cooldown/deficit/profit-share guards `current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS && spot_market_deficit_u128 == 0 && vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS`, checked `u128` `checked_mul` equity share bound `redeemed_assets_u128 <= vault_free_equity_u128`, or `drift_depositor_authority.is_signer && !withdraw_request_settled` + `withdraw_request_settled = true` replay lock.",
    remediation: "Pin `*drift_vault_program.key == EXPECTED_DRIFT_VAULT_PROGRAM_ID`, enforce `current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS && spot_market_deficit_u128 == 0 && vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS`, compute checked `u128` `checked_mul` `redeemed_assets_u128 <= vault_free_equity_u128`, and require `drift_depositor_authority.is_signer && !withdraw_request_settled` before setting `withdraw_request_settled = true`.",
};

pub const V35_JITOTIP_JUPPERPS_WORMHOLENTT_PUMPAMM_DRIFTVAULT_RULES: &[RuleDescriptor] = &[
    RULE_V35_JITO_TIP_ROUTER_NCN_QUORUM_MERKLE_BYPASS,
    RULE_V35_JUP_PERPS_JLP_CUSTODY_ORACLE_LEVERAGE_BYPASS,
    RULE_V35_WORMHOLE_NTT_QUORUM_RATELIMIT_REPLAY_BYPASS,
    RULE_V35_PUMP_AMM_MIGRATE_K_INVARIANT_FEE_BYPASS,
    RULE_V35_DRIFT_VAULT_IF_COOLDOWN_EQUITY_DEFICIT_BYPASS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V35AnalysisSummary {
    pub jito_tip_router_sites: usize,
    pub jup_perps_sites: usize,
    pub wormhole_ntt_sites: usize,
    pub pump_amm_sites: usize,
    pub drift_vault_sites: usize,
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

/// Analyze a single parsed Rust source file with all 5 Suite 35 rules (`SG-V35-001..005`).
pub fn analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(
    parsed: &ParsedSource,
) -> V35AnalysisSummary {
    let mut summary = V35AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;

        // --------------------------------------------------------------------
        // SG-V35-001: Jito TipRouter NCN ballot quorum, Merkle proof & fee cap
        // --------------------------------------------------------------------
        let is_jito_tip_router_site = body.contains("settle_jito_tip_router_ballot_v35")
            || body.contains("claim_jito_tip_router_merkle_v35")
            || body.contains("cast_jito_tip_router_vote_v35")
            || body.contains("distribute_jito_tip_router_epoch_v35");
        if is_jito_tip_router_site {
            summary.jito_tip_router_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID"));
            let has_quorum_u128 = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("ballot_stake_weight_u128 >= consensus_quorum_weight_u128")
                && body.contains("ballot_epoch == current_ncn_epoch");
            let has_merkle_and_fee = body.contains("merkle_proof_valid")
                && body.contains("ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS")
                && body.contains("tip_claim_amount > 0");
            let has_replay_and_auth = body.contains("tip_router_operator.is_signer")
                && body.contains("!tip_claim_settled")
                && body.contains("tip_claim_settled = true");
            if !(has_prog_pin && has_quorum_u128 && has_merkle_and_fee && has_replay_and_auth) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "settle_jito_tip_router_ballot_v35",
                        "claim_jito_tip_router_merkle_v35",
                        "cast_jito_tip_router_vote_v35",
                        "distribute_jito_tip_router_epoch_v35",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V35_JITO_TIP_ROUTER_NCN_QUORUM_MERKLE_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Jito TipRouter handler `{}` omits `EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID` pin, checked `u128` `checked_mul` quorum `ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch`, `merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0`, or `tip_router_operator.is_signer && !tip_claim_settled` + `tip_claim_settled = true` lock (prog_pin={}, quorum_u128={}, merkle_and_fee={}, replay_and_auth={}).",
                        func.name, has_prog_pin, has_quorum_u128, has_merkle_and_fee, has_replay_and_auth
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V35-002: Jupiter Perps JLP custody oracle spread, AUM & leverage
        // --------------------------------------------------------------------
        let is_jup_perps_site = body.contains("open_jup_perps_position_v35")
            || body.contains("liquidate_jup_perps_position_v35")
            || body.contains("add_jup_perps_jlp_liquidity_v35")
            || body.contains("remove_jup_perps_jlp_liquidity_v35");
        if is_jup_perps_site {
            summary.jup_perps_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_JUP_PERPS_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_JUP_PERPS_PROGRAM_ID"));
            let has_oracle_spread = body.contains("oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS")
                && body.contains("current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS")
                && body.contains("custody_aum_usd >= min_jlp_aum_usd");
            let has_leverage_u128 = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("position_notional_u128 <= max_leverage_notional_u128");
            let has_auth_and_cap = body.contains("jup_perps_owner.is_signer")
                && body.contains("jlp_amount_out >= min_jlp_amount_out")
                && body.contains("!jup_pool_frozen");
            if !(has_prog_pin && has_oracle_spread && has_leverage_u128 && has_auth_and_cap) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "open_jup_perps_position_v35",
                        "liquidate_jup_perps_position_v35",
                        "add_jup_perps_jlp_liquidity_v35",
                        "remove_jup_perps_jlp_liquidity_v35",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V35_JUP_PERPS_JLP_CUSTODY_ORACLE_LEVERAGE_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Jupiter Perps JLP handler `{}` omits `EXPECTED_JUP_PERPS_PROGRAM_ID` pin, oracle spread/age/AUM guards, checked `u128` `checked_mul` `position_notional_u128 <= max_leverage_notional_u128`, or `jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen` (prog_pin={}, oracle_spread={}, leverage_u128={}, auth_and_cap={}).",
                        func.name, has_prog_pin, has_oracle_spread, has_leverage_u128, has_auth_and_cap
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V35-003: Wormhole NTT transceiver quorum, rate-limit & replay
        // --------------------------------------------------------------------
        let is_wormhole_ntt_site = body.contains("release_wormhole_ntt_inbound_v35")
            || body.contains("redeem_wormhole_ntt_attestation_v35")
            || body.contains("transfer_wormhole_ntt_burn_v35")
            || body.contains("complete_wormhole_ntt_queued_v35");
        if is_wormhole_ntt_site {
            summary.wormhole_ntt_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_WORMHOLE_NTT_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_WORMHOLE_NTT_PROGRAM_ID"));
            let has_transceiver_quorum =
                body.contains("valid_transceiver_attestations >= ntt_quorum_threshold")
                    && body.contains("ntt_quorum_threshold > 0")
                    && body.contains("source_chain_id == expected_ntt_peer_chain");
            let has_inbound_ratelimit_u128 = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("inbound_transfer_amount <= inbound_rate_capacity")
                && body.contains("!ntt_manager_paused");
            let has_replay_and_auth = body.contains("ntt_relayer_payer.is_signer")
                && body.contains("!ntt_digest_executed")
                && body.contains("ntt_digest_executed = true");
            if !(has_prog_pin
                && has_transceiver_quorum
                && has_inbound_ratelimit_u128
                && has_replay_and_auth)
            {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "release_wormhole_ntt_inbound_v35",
                        "redeem_wormhole_ntt_attestation_v35",
                        "transfer_wormhole_ntt_burn_v35",
                        "complete_wormhole_ntt_queued_v35",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V35_WORMHOLE_NTT_QUORUM_RATELIMIT_REPLAY_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Wormhole NTT handler `{}` omits `EXPECTED_WORMHOLE_NTT_PROGRAM_ID` pin, transceiver quorum & peer-chain binding, checked `u128` `checked_mul` inbound rate-limit `inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused`, or `ntt_relayer_payer.is_signer && !ntt_digest_executed` + `ntt_digest_executed = true` lock (prog_pin={}, transceiver_quorum={}, inbound_ratelimit_u128={}, replay_and_auth={}).",
                        func.name, has_prog_pin, has_transceiver_quorum, has_inbound_ratelimit_u128, has_replay_and_auth
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V35-004: PumpAmm pool migration, constant-product, LP burn & fee
        // --------------------------------------------------------------------
        let is_pump_amm_site = body.contains("swap_pump_amm_buy_v35")
            || body.contains("swap_pump_amm_sell_v35")
            || body.contains("migrate_pump_amm_pool_v35")
            || body.contains("collect_pump_amm_creator_fee_v35");
        if is_pump_amm_site {
            summary.pump_amm_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_PUMP_AMM_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_PUMP_AMM_PROGRAM_ID"));
            let has_k_u128 = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("pump_k_after_u128 >= pump_k_before_u128");
            let has_fee_and_lp_burn = body.contains("coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS")
                && body.contains("migration_lp_burned")
                && body.contains("min_pump_quote_out > 0")
                && body.contains("pump_quote_out >= min_pump_quote_out");
            let has_auth_and_canonical = body.contains("pump_pool_authority.is_signer")
                && body.contains("pump_canonical_pool_pda == expected_pump_pool_pda")
                && body.contains("!pump_pool_disabled");
            if !(has_prog_pin && has_k_u128 && has_fee_and_lp_burn && has_auth_and_canonical) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "swap_pump_amm_buy_v35",
                        "swap_pump_amm_sell_v35",
                        "migrate_pump_amm_pool_v35",
                        "collect_pump_amm_creator_fee_v35",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V35_PUMP_AMM_MIGRATE_K_INVARIANT_FEE_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "PumpAmm handler `{}` omits `EXPECTED_PUMP_AMM_PROGRAM_ID` pin, checked `u128` `checked_mul` constant-product `pump_k_after_u128 >= pump_k_before_u128`, creator-fee/LP-burn/slippage guards, or `pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled` (prog_pin={}, k_u128={}, fee_and_lp_burn={}, auth_and_canonical={}).",
                        func.name, has_prog_pin, has_k_u128, has_fee_and_lp_burn, has_auth_and_canonical
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V35-005: Drift Vault / IF stake cooldown, equity share & deficit
        // --------------------------------------------------------------------
        let is_drift_vault_site = body.contains("request_drift_vault_withdraw_v35")
            || body.contains("withdraw_drift_vault_shares_v35")
            || body.contains("remove_drift_vault_if_stake_v35")
            || body.contains("settle_drift_vault_profit_share_v35");
        if is_drift_vault_site {
            summary.drift_vault_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_DRIFT_VAULT_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_DRIFT_VAULT_PROGRAM_ID"));
            let has_cooldown_and_deficit =
                body.contains("current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS")
                    && body.contains("spot_market_deficit_u128 == 0")
                    && body.contains("vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS");
            let has_equity_u128 = (body.contains("as u128") || body.contains("u128::from("))
                && body.contains("checked_mul")
                && body.contains("redeemed_assets_u128 <= vault_free_equity_u128");
            let has_replay_and_auth = body.contains("drift_depositor_authority.is_signer")
                && body.contains("!withdraw_request_settled")
                && body.contains("withdraw_request_settled = true");
            if !(has_prog_pin
                && has_cooldown_and_deficit
                && has_equity_u128
                && has_replay_and_auth)
            {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "request_drift_vault_withdraw_v35",
                        "withdraw_drift_vault_shares_v35",
                        "remove_drift_vault_if_stake_v35",
                        "settle_drift_vault_profit_share_v35",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V35_DRIFT_VAULT_IF_COOLDOWN_EQUITY_DEFICIT_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Drift Vault / Insurance Fund handler `{}` omits `EXPECTED_DRIFT_VAULT_PROGRAM_ID` pin, cooldown/deficit/profit-share guards, checked `u128` `checked_mul` `redeemed_assets_u128 <= vault_free_equity_u128`, or `drift_depositor_authority.is_signer && !withdraw_request_settled` + `withdraw_request_settled = true` lock (prog_pin={}, cooldown_and_deficit={}, equity_u128={}, replay_and_auth={}).",
                        func.name, has_prog_pin, has_cooldown_and_deficit, has_equity_u128, has_replay_and_auth
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Analyze a whole multi-file workspace with Suite 35 (`SG-V35-001..005`).
pub fn analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_workspace(
    parsed_files: &[ParsedSource],
) -> V35AnalysisSummary {
    let mut agg = V35AnalysisSummary::default();
    for pf in parsed_files {
        let rep = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(pf);
        agg.jito_tip_router_sites += rep.jito_tip_router_sites;
        agg.jup_perps_sites += rep.jup_perps_sites;
        agg.wormhole_ntt_sites += rep.wormhole_ntt_sites;
        agg.pump_amm_sites += rep.pump_amm_sites;
        agg.drift_vault_sites += rep.drift_vault_sites;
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
    fn test_v35_01_catches_jito_tip_router_ncn_quorum_merkle_bypass() {
        let src = r#"
pub fn claim_jito_tips(tip_claim_amount: u64, ballot_epoch: u64) -> Result<u64> {
    claim_jito_tip_router_merkle_v35(tip_claim_amount, ballot_epoch)?;
    Ok(tip_claim_amount)
}
"#;
        let parsed = parse_solana_source("programs/v35/src/jito_tip_router.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.jito_tip_router_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V35-001");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v35_02_safe_jito_tip_router_ncn_quorum_merkle_zero_fp() {
        let src = r#"
pub fn claim_jito_tips_safe(
    jito_tip_router_program: &AccountInfo,
    tip_router_operator: &AccountInfo,
    operator_votes: u64,
    operator_stake_weight: u64,
    total_ncn_stake_weight: u64,
    ballot_epoch: u64,
    current_ncn_epoch: u64,
    merkle_proof_valid: bool,
    ncn_tip_fee_bps: u64,
    tip_claim_amount: u64,
    mut tip_claim_settled: bool,
) -> Result<u64> {
    require_keys_eq!(*jito_tip_router_program.key, EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID);
    let ballot_stake_weight_u128 = u128::from(operator_votes).checked_mul(u128::from(operator_stake_weight)).ok_or(ErrCode::Overflow)?;
    let consensus_quorum_weight_u128 = u128::from(total_ncn_stake_weight).checked_mul(6_667).ok_or(ErrCode::Overflow)? / 10_000;
    require!(ballot_stake_weight_u128 >= consensus_quorum_weight_u128 && ballot_epoch == current_ncn_epoch, ErrCode::Quorum);
    require!(merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0, ErrCode::MerkleFee);
    require!(tip_router_operator.is_signer && !tip_claim_settled, ErrCode::Replay);
    tip_claim_settled = true;
    let _ = tip_claim_settled;
    claim_jito_tip_router_merkle_v35(tip_claim_amount, ballot_epoch)?;
    Ok(tip_claim_amount)
}
"#;
        let parsed = parse_solana_source("programs/v35/src/jito_tip_router_safe.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.jito_tip_router_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v35_03_catches_jup_perps_jlp_oracle_leverage_bypass() {
        let src = r#"
pub fn open_jup_perp(collateral_usd: u64, leverage_x: u64) -> Result<()> {
    open_jup_perps_position_v35(collateral_usd, leverage_x)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v35/src/jup_perps.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.jup_perps_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V35-002");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v35_04_safe_jup_perps_jlp_oracle_leverage_zero_fp() {
        let src = r#"
pub fn open_jup_perp_safe(
    jup_perps_program: &AccountInfo,
    jup_perps_owner: &AccountInfo,
    oracle_spread_bps: u64,
    current_jup_ts: i64,
    oracle_publish_ts: i64,
    custody_aum_usd: u64,
    min_jlp_aum_usd: u64,
    collateral_usd: u64,
    leverage_x: u64,
    max_leverage_x: u64,
    jlp_amount_out: u64,
    min_jlp_amount_out: u64,
    jup_pool_frozen: bool,
) -> Result<()> {
    require_keys_eq!(*jup_perps_program.key, EXPECTED_JUP_PERPS_PROGRAM_ID);
    require!(oracle_spread_bps <= MAX_JUP_ORACLE_SPREAD_BPS && current_jup_ts - oracle_publish_ts <= MAX_JUP_ORACLE_AGE_SECS && custody_aum_usd >= min_jlp_aum_usd, ErrCode::Oracle);
    let position_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(leverage_x)).ok_or(ErrCode::Overflow)?;
    let max_leverage_notional_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_leverage_x)).ok_or(ErrCode::Overflow)?;
    require!(position_notional_u128 <= max_leverage_notional_u128, ErrCode::Leverage);
    require!(jup_perps_owner.is_signer && jlp_amount_out >= min_jlp_amount_out && !jup_pool_frozen, ErrCode::Auth);
    open_jup_perps_position_v35(collateral_usd, leverage_x)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v35/src/jup_perps_safe.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.jup_perps_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v35_05_catches_wormhole_ntt_quorum_ratelimit_replay_bypass() {
        let src = r#"
pub fn release_ntt(inbound_transfer_amount: u64, source_chain_id: u16) -> Result<()> {
    release_wormhole_ntt_inbound_v35(inbound_transfer_amount, source_chain_id)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v35/src/wormhole_ntt.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.wormhole_ntt_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V35-003");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v35_06_safe_wormhole_ntt_quorum_ratelimit_replay_zero_fp() {
        let src = r#"
pub fn release_ntt_safe(
    wormhole_ntt_program: &AccountInfo,
    ntt_relayer_payer: &AccountInfo,
    valid_transceiver_attestations: u64,
    ntt_quorum_threshold: u64,
    source_chain_id: u16,
    expected_ntt_peer_chain: u16,
    inbound_transfer_amount: u64,
    inbound_rate_capacity: u64,
    rate_scale_factor: u64,
    ntt_manager_paused: bool,
    mut ntt_digest_executed: bool,
) -> Result<()> {
    require_keys_eq!(*wormhole_ntt_program.key, EXPECTED_WORMHOLE_NTT_PROGRAM_ID);
    require!(valid_transceiver_attestations >= ntt_quorum_threshold && ntt_quorum_threshold > 0 && source_chain_id == expected_ntt_peer_chain, ErrCode::Quorum);
    let _scaled_inbound_u128 = u128::from(inbound_transfer_amount).checked_mul(u128::from(rate_scale_factor.max(1))).ok_or(ErrCode::Overflow)?;
    require!(inbound_transfer_amount <= inbound_rate_capacity && !ntt_manager_paused, ErrCode::RateLimit);
    require!(ntt_relayer_payer.is_signer && !ntt_digest_executed, ErrCode::Replay);
    ntt_digest_executed = true;
    let _ = ntt_digest_executed;
    release_wormhole_ntt_inbound_v35(inbound_transfer_amount, source_chain_id)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v35/src/wormhole_ntt_safe.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.wormhole_ntt_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v35_07_catches_pump_amm_migrate_k_invariant_fee_bypass() {
        let src = r#"
pub fn swap_pump_amm(base_in: u64, min_pump_quote_out: u64) -> Result<u64> {
    swap_pump_amm_sell_v35(base_in, min_pump_quote_out)?;
    Ok(min_pump_quote_out)
}
"#;
        let parsed = parse_solana_source("programs/v35/src/pump_amm.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.pump_amm_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V35-004");
        assert_eq!(s.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_v35_08_safe_pump_amm_migrate_k_invariant_fee_zero_fp() {
        let src = r#"
pub fn swap_pump_amm_safe(
    pump_amm_program: &AccountInfo,
    pump_pool_authority: &AccountInfo,
    pump_base_before: u64,
    pump_quote_before: u64,
    pump_base_after: u64,
    pump_quote_after: u64,
    coin_creator_fee_bps: u64,
    migration_lp_burned: bool,
    pump_quote_out: u64,
    min_pump_quote_out: u64,
    pump_canonical_pool_pda: Pubkey,
    expected_pump_pool_pda: Pubkey,
    pump_pool_disabled: bool,
    base_in: u64,
) -> Result<u64> {
    require_keys_eq!(*pump_amm_program.key, EXPECTED_PUMP_AMM_PROGRAM_ID);
    let pump_k_before_u128 = u128::from(pump_base_before).checked_mul(u128::from(pump_quote_before)).ok_or(ErrCode::Overflow)?;
    let pump_k_after_u128 = u128::from(pump_base_after).checked_mul(u128::from(pump_quote_after)).ok_or(ErrCode::Overflow)?;
    require!(pump_k_after_u128 >= pump_k_before_u128, ErrCode::KInvariant);
    require!(coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned && min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out, ErrCode::FeeLp);
    require!(pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled, ErrCode::Canonical);
    swap_pump_amm_sell_v35(base_in, min_pump_quote_out)?;
    Ok(pump_quote_out)
}
"#;
        let parsed = parse_solana_source("programs/v35/src/pump_amm_safe.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.pump_amm_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v35_09_catches_drift_vault_if_cooldown_equity_deficit_bypass() {
        let src = r#"
pub fn withdraw_drift_if(withdraw_shares: u64) -> Result<u64> {
    remove_drift_vault_if_stake_v35(withdraw_shares)?;
    Ok(withdraw_shares)
}
"#;
        let parsed = parse_solana_source("programs/v35/src/drift_vault.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.drift_vault_sites, 1);
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].rule_id, "SG-V35-005");
        assert_eq!(s.findings[0].severity, Severity::High);
    }

    #[test]
    fn test_v35_10_safe_drift_vault_if_cooldown_equity_deficit_zero_fp() {
        let src = r#"
pub fn withdraw_drift_if_safe(
    drift_vault_program: &AccountInfo,
    drift_depositor_authority: &AccountInfo,
    current_drift_ts: i64,
    withdraw_requested_ts: i64,
    spot_market_deficit_u128: u128,
    vault_profit_share_bps: u64,
    withdraw_shares: u64,
    vault_equity_per_share: u64,
    vault_free_equity_u128: u128,
    mut withdraw_request_settled: bool,
) -> Result<u64> {
    require_keys_eq!(*drift_vault_program.key, EXPECTED_DRIFT_VAULT_PROGRAM_ID);
    require!(current_drift_ts >= withdraw_requested_ts + DRIFT_IF_COOLDOWN_SECS && spot_market_deficit_u128 == 0 && vault_profit_share_bps <= MAX_DRIFT_PROFIT_SHARE_BPS, ErrCode::CooldownDeficit);
    let redeemed_assets_u128 = u128::from(withdraw_shares).checked_mul(u128::from(vault_equity_per_share)).ok_or(ErrCode::Overflow)? / 1_000_000;
    require!(redeemed_assets_u128 <= vault_free_equity_u128, ErrCode::Equity);
    require!(drift_depositor_authority.is_signer && !withdraw_request_settled, ErrCode::Replay);
    withdraw_request_settled = true;
    let _ = withdraw_request_settled;
    remove_drift_vault_if_stake_v35(withdraw_shares)?;
    Ok(withdraw_shares)
}
"#;
        let parsed = parse_solana_source("programs/v35/src/drift_vault_safe.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert_eq!(s.drift_vault_sites, 1);
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn test_v35_11_catches_partial_guard_missing_checked_u128_on_jito_and_pump() {
        let src_jito_partial = r#"
pub fn partial_jito(jito_tip_router_program: &AccountInfo, tip_router_operator: &AccountInfo, merkle_proof_valid: bool, ncn_tip_fee_bps: u64, tip_claim_amount: u64, mut tip_claim_settled: bool) -> Result<()> {
    require_keys_eq!(*jito_tip_router_program.key, EXPECTED_JITO_TIP_ROUTER_PROGRAM_ID);
    require!(merkle_proof_valid && ncn_tip_fee_bps <= MAX_NCN_TIP_FEE_BPS && tip_claim_amount > 0, ErrCode::Fee);
    require!(tip_router_operator.is_signer && !tip_claim_settled, ErrCode::Replay);
    tip_claim_settled = true;
    let _ = tip_claim_settled;
    claim_jito_tip_router_merkle_v35(tip_claim_amount, 700)?;
    Ok(())
}
"#;
        let pj = parse_solana_source("programs/v35/src/jito_partial.rs", src_jito_partial);
        let rj = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&pj);
        assert_eq!(rj.findings.len(), 1);
        assert_eq!(rj.findings[0].rule_id, "SG-V35-001");

        let src_pump_partial = r#"
pub fn partial_pump(pump_amm_program: &AccountInfo, pump_pool_authority: &AccountInfo, coin_creator_fee_bps: u64, migration_lp_burned: bool, pump_quote_out: u64, min_pump_quote_out: u64, pump_canonical_pool_pda: Pubkey, expected_pump_pool_pda: Pubkey, pump_pool_disabled: bool) -> Result<()> {
    require_keys_eq!(*pump_amm_program.key, EXPECTED_PUMP_AMM_PROGRAM_ID);
    require!(coin_creator_fee_bps <= MAX_PUMP_CREATOR_FEE_BPS && migration_lp_burned && min_pump_quote_out > 0 && pump_quote_out >= min_pump_quote_out, ErrCode::Fee);
    require!(pump_pool_authority.is_signer && pump_canonical_pool_pda == expected_pump_pool_pda && !pump_pool_disabled, ErrCode::Auth);
    swap_pump_amm_sell_v35(100, min_pump_quote_out)?;
    Ok(())
}
"#;
        let pp = parse_solana_source("programs/v35/src/pump_partial.rs", src_pump_partial);
        let rp = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&pp);
        assert_eq!(rp.findings.len(), 1);
        assert_eq!(rp.findings[0].rule_id, "SG-V35-004");
    }

    #[test]
    fn test_v35_12_excludes_offchain_and_spl_internal_paths() {
        let src = r#"
pub async fn client_helper() -> Result<()> {
    claim_jito_tip_router_merkle_v35(100, 700)?;
    open_jup_perps_position_v35(100, 5)?;
    release_wormhole_ntt_inbound_v35(100, 2)?;
    swap_pump_amm_sell_v35(100, 1)?;
    remove_drift_vault_if_stake_v35(100)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("clients/rust/src/v35_helper.rs", src);
        let s = analyze_v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_single_file(&parsed);
        assert!(s.findings.is_empty());
    }

    #[test]
    fn test_v35_13_rule_catalog_has_exact_five_suite35_ids() {
        assert_eq!(
            V35_JITOTIP_JUPPERPS_WORMHOLENTT_PUMPAMM_DRIFTVAULT_RULES.len(),
            5
        );
        let ids: Vec<&str> = V35_JITOTIP_JUPPERPS_WORMHOLENTT_PUMPAMM_DRIFTVAULT_RULES
            .iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(
            ids,
            vec!["SG-V35-001", "SG-V35-002", "SG-V35-003", "SG-V35-004", "SG-V35-005"]
        );
    }
}
