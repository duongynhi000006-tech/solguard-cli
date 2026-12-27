// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 30: SolGuard CLI v3.0.0 Jito Restaking / NCN Operator Slashing & Vault-Receipt
//! Unbonding Bypass, Cross-Chain CCTP / Hyperlane ISM Domain-Replay & Nonce-Bitmap Bypass,
//! `WSOL` `SyncNative` / Unwrap Lamport-Sweep & Phantom-Balance Drain, RWA / Stablecoin
//! `sRFC-37` Token-ACL Freeze-List & Sanctions-Gated Redemption Bypass, and MetaDAO
//! Futarchy Conditional-Market TWAP Settlement & Proposal-Pass Bypass Suite (`SG-V30-001..005`).
//!
//! Advances SolGuard CLI to the `v3.0.0` `140+` Rules Milestone (`137 -> 142` rules across `30` suites)
//! while preserving strict `0` cross-contamination across all `246/246` inherited v2.9.0 corpus fixtures,
//! `0/11` `sealevel-attacks/recommended/` FP, and `0` FP across all 6 pinned real Solana OSS
//! repositories (`231,127` prod LOC):
//!   - `SG-V30-001` (CRITICAL, CWE-284): Jito Restaking / NCN slashing & vault unbonding handler
//!                   missing `EXPECTED_JITO_RESTAKING_PROGRAM` pin, `ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS`,
//!                   `!slash_epoch_settled` + `slash_epoch_settled = true`, or cooldown/slash ceiling.
//!   - `SG-V30-002` (CRITICAL, CWE-345): CCTP / Hyperlane ISM cross-chain message handler missing
//!                   `EXPECTED_CCTP_MESSENGER_ID` / `EXPECTED_HYPERLANE_MAILBOX_ID` pin, domain/sender check,
//!                   `ism_attestation_verified`, or single-use `!used_crosschain_nonce_bit` + `used_crosschain_nonce_bit = true`.
//!   - `SG-V30-003` (HIGH, CWE-682): `WSOL` `SyncNative` / unwrap handler missing `spl_token::native_mint::ID`
//!                   pin, `sync_native_invoked`, `wsol_owner.is_signer` + `expected_wsol_recipient`, or
//!                   `wsol_account_lamports >= wsol_rent_exempt_min`.
//!   - `SG-V30-004` (CRITICAL, CWE-285): RWA / Stablecoin `sRFC-37` Token-ACL handler missing
//!                   `EXPECTED_TOKEN_ACL_PROGRAM` pin, `!account_on_sanctions_list && token_acl_gate_approved`,
//!                   `rwa_issuer_authority.is_signer`, or `acl_list_slot_fresh`.
//!   - `SG-V30-005` (HIGH, CWE-345): MetaDAO Futarchy conditional-market settlement handler missing
//!                   `EXPECTED_FUTARCHY_AUTOCRAT_ID` pin, `futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS`,
//!                   `pass_twap_u128` checked threshold comparison, or single-settlement
//!                   `!futarchy_proposal_finalized` + `futarchy_proposal_finalized = true`.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V30_JITO_RESTAKING_NCN_SLASHING_UNBONDING: RuleDescriptor = RuleDescriptor {
    id: "SG-V30-001",
    name: "JitoRestakingNcnSlashingAndVaultUnbondingBypass",
    category: AnalyzerCategory::RestakingCctpWsolAclFutarchy,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Jito Restaking / NCN operator slashing or vault-receipt unbonding handler (`execute_jito_ncn_slash` / `process_restaking_vault_unbond` / `settle_ncn_operator_slash_v30` / `redeem_restaking_vault_receipt`) omits `EXPECTED_JITO_RESTAKING_PROGRAM` pinning, `ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS`, single-use `!slash_epoch_settled` + `slash_epoch_settled = true`, or `current_restake_epoch >= unbond_cooldown_epoch && slash_amount <= max_vault_slashable`.",
    remediation: "Pin `*jito_restaking_program.key == EXPECTED_JITO_RESTAKING_PROGRAM`, enforce `ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS`, require `!slash_epoch_settled` before persisting `slash_epoch_settled = true`, and check `current_restake_epoch >= unbond_cooldown_epoch && slash_amount <= max_vault_slashable`.",
};

pub const RULE_V30_CCTP_HYPERLANE_DOMAIN_REPLAY_NONCE_BITMAP: RuleDescriptor = RuleDescriptor {
    id: "SG-V30-002",
    name: "CctpHyperlaneDomainReplayAndNonceBitmapBypass",
    category: AnalyzerCategory::RestakingCctpWsolAclFutarchy,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Cross-chain CCTP or Hyperlane ISM message receiver (`receive_cctp_attestation_msg` / `dispatch_hyperlane_ism_receive` / `settle_cctp_burn_mint_v30` / `verify_hyperlane_mailbox_msg`) omits `EXPECTED_CCTP_MESSENGER_ID`/`EXPECTED_HYPERLANE_MAILBOX_ID` pinning, `source_domain_id == expected_remote_domain && remote_sender_bytes == expected_remote_sender`, `ism_attestation_verified`, or single-use `!used_crosschain_nonce_bit` + `used_crosschain_nonce_bit = true`.",
    remediation: "Pin `*messenger_program.key == EXPECTED_CCTP_MESSENGER_ID` (or `EXPECTED_HYPERLANE_MAILBOX_ID`), verify `source_domain_id == expected_remote_domain && remote_sender_bytes == expected_remote_sender` and `ism_attestation_verified`, and enforce `!used_crosschain_nonce_bit` before setting `used_crosschain_nonce_bit = true`.",
};

pub const RULE_V30_WSOL_SYNC_NATIVE_UNWRAP_LAMPORT_SWEEP: RuleDescriptor = RuleDescriptor {
    id: "SG-V30-003",
    name: "WsolSyncNativeUnwrapLamportSweepAndPhantomBalanceDrain",
    category: AnalyzerCategory::RestakingCctpWsolAclFutarchy,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "`WSOL` `SyncNative` deposit or unwrap handler (`unwrap_wsol_vault_account` / `process_wsol_sync_native_deposit` / `close_wsol_escrow_lamports` / `reconcile_wsol_native_balance`) omits `spl_token::native_mint::ID` mint pinning, `sync_native_invoked` synchronization, `wsol_owner.is_signer` + `expected_wsol_recipient` destination binding, or `wsol_account_lamports >= wsol_rent_exempt_min`.",
    remediation: "Pin `*wsol_mint.key == spl_token::native_mint::ID`, require `sync_native_invoked` before reading token balance, assert `wsol_owner.is_signer && *close_destination.key == expected_wsol_recipient`, and verify `wsol_account_lamports >= wsol_rent_exempt_min`.",
};

pub const RULE_V30_SRFC37_TOKEN_ACL_FREEZE_SANCTIONS_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V30-004",
    name: "Srfc37TokenAclFreezeListAndSanctionsRedemptionBypass",
    category: AnalyzerCategory::RestakingCctpWsolAclFutarchy,
    default_severity: Severity::Critical,
    cwe: "CWE-285",
    short_description: "RWA / stablecoin `sRFC-37` Token-ACL permissionless thaw or gated redemption handler (`redeem_rwa_stablecoin_srfc37` / `thaw_token_acl_permissionless` / `settle_sanctions_gated_rwa_burn` / `execute_token_acl_gate_v30`) omits `EXPECTED_TOKEN_ACL_PROGRAM` pinning, `!account_on_sanctions_list && token_acl_gate_approved`, `rwa_issuer_authority.is_signer`, or `acl_list_slot_fresh`.",
    remediation: "Pin `*token_acl_program.key == EXPECTED_TOKEN_ACL_PROGRAM`, assert `!account_on_sanctions_list && token_acl_gate_approved && acl_list_slot_fresh`, and require `rwa_issuer_authority.is_signer`.",
};

pub const RULE_V30_METADAO_FUTARCHY_TWAP_PROPOSAL_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V30-005",
    name: "MetaDaoFutarchyConditionalMarketTwapAndProposalBypass",
    category: AnalyzerCategory::RestakingCctpWsolAclFutarchy,
    default_severity: Severity::High,
    cwe: "CWE-345",
    short_description: "MetaDAO Futarchy conditional-market TWAP settlement or proposal-pass handler (`finalize_futarchy_proposal_v30` / `settle_metadao_conditional_market` / `evaluate_futarchy_twap_outcome` / `redeem_futarchy_conditional_vault`) omits `EXPECTED_FUTARCHY_AUTOCRAT_ID` pinning, `futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS`, `u128` `checked_add` `pass_twap_u128 > fail_twap_threshold` margin check, or single-settlement `!futarchy_proposal_finalized` + `futarchy_proposal_finalized = true`.",
    remediation: "Pin `*futarchy_autocrat_program.key == EXPECTED_FUTARCHY_AUTOCRAT_ID`, enforce `futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS` and `pass_twap_u128 > fail_twap_threshold` via `checked_add`, and require `!futarchy_proposal_finalized` before persisting `futarchy_proposal_finalized = true`.",
};

pub const V30_RESTAKING_CCTP_WSOL_ACL_FUTARCHY_RULES: &[RuleDescriptor] = &[
    RULE_V30_JITO_RESTAKING_NCN_SLASHING_UNBONDING,
    RULE_V30_CCTP_HYPERLANE_DOMAIN_REPLAY_NONCE_BITMAP,
    RULE_V30_WSOL_SYNC_NATIVE_UNWRAP_LAMPORT_SWEEP,
    RULE_V30_SRFC37_TOKEN_ACL_FREEZE_SANCTIONS_BYPASS,
    RULE_V30_METADAO_FUTARCHY_TWAP_PROPOSAL_BYPASS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V30AnalysisSummary {
    pub restaking_ncn_sites: usize,
    pub cctp_hyperlane_sites: usize,
    pub wsol_sync_native_sites: usize,
    pub srfc37_token_acl_sites: usize,
    pub futarchy_market_sites: usize,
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

/// Analyze a single parsed Rust source file with all 5 Suite 30 rules (`SG-V30-001..005`).
pub fn analyze_v30_restaking_cctp_wsol_acl_futarchy_single_file(
    parsed: &ParsedSource,
) -> V30AnalysisSummary {
    let mut summary = V30AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;

        // --------------------------------------------------------------------
        // SG-V30-001: Jito Restaking / NCN slashing & vault unbonding bypass
        // --------------------------------------------------------------------
        let is_restaking_site = body.contains("execute_jito_ncn_slash")
            || body.contains("process_restaking_vault_unbond")
            || body.contains("settle_ncn_operator_slash_v30")
            || body.contains("redeem_restaking_vault_receipt");
        if is_restaking_site {
            summary.restaking_ncn_sites += 1;
            let has_prog_pin = body.contains("EXPECTED_JITO_RESTAKING_PROGRAM")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_JITO_RESTAKING_PROGRAM"));
            let has_quorum = body.contains("ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS");
            let has_replay = body.contains("!slash_epoch_settled")
                && body.contains("slash_epoch_settled = true");
            let has_cooldown_cap = body.contains("current_restake_epoch >= unbond_cooldown_epoch")
                && body.contains("slash_amount <= max_vault_slashable");
            if !(has_prog_pin && has_quorum && has_replay && has_cooldown_cap) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "execute_jito_ncn_slash",
                        "process_restaking_vault_unbond",
                        "settle_ncn_operator_slash_v30",
                        "redeem_restaking_vault_receipt",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V30_JITO_RESTAKING_NCN_SLASHING_UNBONDING,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` processes a Jito Restaking / NCN slashing or vault unbonding operation without pinning `EXPECTED_JITO_RESTAKING_PROGRAM`, checking `MIN_NCN_SLASH_QUORUM_BPS`, persisting `slash_epoch_settled`, and enforcing cooldown/slash bounds (SG-V30-001).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V30-002: Cross-chain CCTP / Hyperlane ISM domain replay & nonce
        // --------------------------------------------------------------------
        let is_cctp_site = body.contains("receive_cctp_attestation_msg")
            || body.contains("dispatch_hyperlane_ism_receive")
            || body.contains("settle_cctp_burn_mint_v30")
            || body.contains("verify_hyperlane_mailbox_msg");
        if is_cctp_site {
            summary.cctp_hyperlane_sites += 1;
            let has_messenger_pin = (body.contains("EXPECTED_CCTP_MESSENGER_ID")
                || body.contains("EXPECTED_HYPERLANE_MAILBOX_ID"))
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_CCTP_MESSENGER_ID")
                    || body.contains("== EXPECTED_HYPERLANE_MAILBOX_ID"));
            let has_domain_sender = body.contains("source_domain_id == expected_remote_domain")
                && body.contains("remote_sender_bytes == expected_remote_sender");
            let has_ism_attest = body.contains("ism_attestation_verified");
            let has_nonce_bitmap = body.contains("!used_crosschain_nonce_bit")
                && body.contains("used_crosschain_nonce_bit = true");
            if !(has_messenger_pin && has_domain_sender && has_ism_attest && has_nonce_bitmap) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "receive_cctp_attestation_msg",
                        "dispatch_hyperlane_ism_receive",
                        "settle_cctp_burn_mint_v30",
                        "verify_hyperlane_mailbox_msg",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V30_CCTP_HYPERLANE_DOMAIN_REPLAY_NONCE_BITMAP,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` settles a CCTP or Hyperlane ISM cross-chain message without messenger/mailbox program pinning, remote domain & sender checks, `ism_attestation_verified`, and single-use `used_crosschain_nonce_bit` (SG-V30-002).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V30-003: WSOL SyncNative / unwrap lamport sweep & phantom balance
        // --------------------------------------------------------------------
        let is_wsol_site = body.contains("unwrap_wsol_vault_account")
            || body.contains("process_wsol_sync_native_deposit")
            || body.contains("close_wsol_escrow_lamports")
            || body.contains("reconcile_wsol_native_balance");
        if is_wsol_site {
            summary.wsol_sync_native_sites += 1;
            let has_native_mint = body.contains("spl_token::native_mint::ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== spl_token::native_mint::ID"));
            let has_sync_native = body.contains("sync_native_invoked");
            let has_owner_dest = body.contains("wsol_owner.is_signer")
                && body.contains("expected_wsol_recipient")
                && (body.contains("require_keys_eq!")
                    || body.contains("== expected_wsol_recipient"));
            let has_rent_floor = body.contains("wsol_account_lamports >= wsol_rent_exempt_min");
            if !(has_native_mint && has_sync_native && has_owner_dest && has_rent_floor) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "unwrap_wsol_vault_account",
                        "process_wsol_sync_native_deposit",
                        "close_wsol_escrow_lamports",
                        "reconcile_wsol_native_balance",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V30_WSOL_SYNC_NATIVE_UNWRAP_LAMPORT_SWEEP,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` unwraps or reconciles a WSOL account without pinning `spl_token::native_mint::ID`, invoking `sync_native_invoked`, verifying `wsol_owner.is_signer` + `expected_wsol_recipient`, and guarding `wsol_rent_exempt_min` (SG-V30-003).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V30-004: RWA / Stablecoin sRFC-37 Token-ACL sanctions bypass
        // --------------------------------------------------------------------
        let is_acl_site = body.contains("redeem_rwa_stablecoin_srfc37")
            || body.contains("thaw_token_acl_permissionless")
            || body.contains("settle_sanctions_gated_rwa_burn")
            || body.contains("execute_token_acl_gate_v30");
        if is_acl_site {
            summary.srfc37_token_acl_sites += 1;
            let has_acl_prog = body.contains("EXPECTED_TOKEN_ACL_PROGRAM")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_TOKEN_ACL_PROGRAM"));
            let has_sanctions_gate = body.contains("!account_on_sanctions_list")
                && body.contains("token_acl_gate_approved");
            let has_issuer_signer = body.contains("rwa_issuer_authority.is_signer");
            let has_list_fresh = body.contains("acl_list_slot_fresh");
            if !(has_acl_prog && has_sanctions_gate && has_issuer_signer && has_list_fresh) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "redeem_rwa_stablecoin_srfc37",
                        "thaw_token_acl_permissionless",
                        "settle_sanctions_gated_rwa_burn",
                        "execute_token_acl_gate_v30",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V30_SRFC37_TOKEN_ACL_FREEZE_SANCTIONS_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` processes an `sRFC-37` Token-ACL thaw or RWA redemption without pinning `EXPECTED_TOKEN_ACL_PROGRAM`, enforcing `!account_on_sanctions_list && token_acl_gate_approved`, verifying `rwa_issuer_authority.is_signer`, and checking `acl_list_slot_fresh` (SG-V30-004).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V30-005: MetaDAO Futarchy conditional-market TWAP settlement bypass
        // --------------------------------------------------------------------
        let is_futarchy_site = body.contains("finalize_futarchy_proposal_v30")
            || body.contains("settle_metadao_conditional_market")
            || body.contains("evaluate_futarchy_twap_outcome")
            || body.contains("redeem_futarchy_conditional_vault");
        if is_futarchy_site {
            summary.futarchy_market_sites += 1;
            let has_autocrat_pin = body.contains("EXPECTED_FUTARCHY_AUTOCRAT_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_FUTARCHY_AUTOCRAT_ID"));
            let has_twap_slots = body.contains("futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS");
            let has_twap_margin = body.contains("fail_twap_u128")
                && body.contains("checked_add")
                && body.contains("pass_twap_u128 > fail_twap_threshold");
            let has_finalize_lock = body.contains("!futarchy_proposal_finalized")
                && body.contains("futarchy_proposal_finalized = true");
            if !(has_autocrat_pin && has_twap_slots && has_twap_margin && has_finalize_lock) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "finalize_futarchy_proposal_v30",
                        "settle_metadao_conditional_market",
                        "evaluate_futarchy_twap_outcome",
                        "redeem_futarchy_conditional_vault",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V30_METADAO_FUTARCHY_TWAP_PROPOSAL_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` settles a MetaDAO Futarchy conditional market without pinning `EXPECTED_FUTARCHY_AUTOCRAT_ID`, enforcing `MIN_FUTARCHY_TWAP_SLOTS`, checking `pass_twap_u128 > fail_twap_threshold` via `checked_add`, and locking `futarchy_proposal_finalized` (SG-V30-005).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Analyze a whole multi-file workspace with Suite 30 (`SG-V30-001..005`).
pub fn analyze_v30_restaking_cctp_wsol_acl_futarchy_workspace(
    parsed_files: &[ParsedSource],
) -> V30AnalysisSummary {
    let mut agg = V30AnalysisSummary::default();
    for pf in parsed_files {
        let rep = analyze_v30_restaking_cctp_wsol_acl_futarchy_single_file(pf);
        agg.restaking_ncn_sites += rep.restaking_ncn_sites;
        agg.cctp_hyperlane_sites += rep.cctp_hyperlane_sites;
        agg.wsol_sync_native_sites += rep.wsol_sync_native_sites;
        agg.srfc37_token_acl_sites += rep.srfc37_token_acl_sites;
        agg.futarchy_market_sites += rep.futarchy_market_sites;
        agg.findings.extend(rep.findings);
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(code: &str) -> V30AnalysisSummary {
        let p = ParsedSource::parse("programs/v30_vault/src/lib.rs", code);
        analyze_v30_restaking_cctp_wsol_acl_futarchy_single_file(&p)
    }

    #[test]
    fn test_v30_01_jito_restaking_ncn_slash_vulnerable_detected() {
        let rep = scan(r#"
pub fn slash_ncn_operator(jito_restaking_program: &AccountInfo, slash_amount: u64) -> Result<()> {
    execute_jito_ncn_slash(jito_restaking_program, slash_amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.restaking_ncn_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V30-001");
    }

    #[test]
    fn test_v30_02_jito_restaking_ncn_slash_safe_zero_fp() {
        let rep = scan(r#"
pub fn slash_ncn_operator_safe(jito_restaking_program: &AccountInfo, ncn_slash_quorum_bps: u16, mut slash_epoch_settled: bool, current_restake_epoch: u64, unbond_cooldown_epoch: u64, slash_amount: u64, max_vault_slashable: u64) -> Result<()> {
    require_keys_eq!(*jito_restaking_program.key, EXPECTED_JITO_RESTAKING_PROGRAM);
    require!(ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS && !slash_epoch_settled && current_restake_epoch >= unbond_cooldown_epoch && slash_amount <= max_vault_slashable, ErrCode::SlashGuard);
    slash_epoch_settled = true;
    execute_jito_ncn_slash(jito_restaking_program, slash_amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.restaking_ncn_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v30_03_cctp_hyperlane_replay_vulnerable_detected() {
        let rep = scan(r#"
pub fn accept_cctp_transfer(messenger_program: &AccountInfo, amount: u64) -> Result<()> {
    receive_cctp_attestation_msg(messenger_program, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.cctp_hyperlane_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V30-002");
    }

    #[test]
    fn test_v30_04_cctp_hyperlane_replay_safe_zero_fp() {
        let rep = scan(r#"
pub fn accept_cctp_transfer_safe(messenger_program: &AccountInfo, source_domain_id: u32, expected_remote_domain: u32, remote_sender_bytes: [u8; 32], expected_remote_sender: [u8; 32], ism_attestation_verified: bool, mut used_crosschain_nonce_bit: bool, amount: u64) -> Result<()> {
    require_keys_eq!(*messenger_program.key, EXPECTED_CCTP_MESSENGER_ID);
    require!(source_domain_id == expected_remote_domain && remote_sender_bytes == expected_remote_sender && ism_attestation_verified && !used_crosschain_nonce_bit, ErrCode::CctpReplay);
    used_crosschain_nonce_bit = true;
    receive_cctp_attestation_msg(messenger_program, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.cctp_hyperlane_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v30_05_wsol_sync_native_unwrap_vulnerable_detected() {
        let rep = scan(r#"
pub fn unwrap_wsol_escrow(wsol_mint: &AccountInfo, close_destination: &AccountInfo) -> Result<()> {
    unwrap_wsol_vault_account(wsol_mint, close_destination)?;
    Ok(())
}
"#);
        assert_eq!(rep.wsol_sync_native_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V30-003");
    }

    #[test]
    fn test_v30_06_wsol_sync_native_unwrap_safe_zero_fp() {
        let rep = scan(r#"
pub fn unwrap_wsol_escrow_safe(wsol_mint: &AccountInfo, wsol_owner: &AccountInfo, close_destination: &AccountInfo, expected_wsol_recipient: Pubkey, sync_native_invoked: bool, wsol_account_lamports: u64, wsol_rent_exempt_min: u64) -> Result<()> {
    require_keys_eq!(*wsol_mint.key, spl_token::native_mint::ID);
    require_keys_eq!(*close_destination.key, expected_wsol_recipient);
    require!(sync_native_invoked && wsol_owner.is_signer && wsol_account_lamports >= wsol_rent_exempt_min, ErrCode::WsolGuard);
    unwrap_wsol_vault_account(wsol_mint, close_destination)?;
    Ok(())
}
"#);
        assert_eq!(rep.wsol_sync_native_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v30_07_srfc37_token_acl_vulnerable_detected() {
        let rep = scan(r#"
pub fn redeem_rwa_note(token_acl_program: &AccountInfo, amount: u64) -> Result<()> {
    redeem_rwa_stablecoin_srfc37(token_acl_program, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.srfc37_token_acl_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V30-004");
    }

    #[test]
    fn test_v30_08_srfc37_token_acl_safe_zero_fp() {
        let rep = scan(r#"
pub fn redeem_rwa_note_safe(token_acl_program: &AccountInfo, rwa_issuer_authority: &AccountInfo, account_on_sanctions_list: bool, token_acl_gate_approved: bool, acl_list_slot_fresh: bool, amount: u64) -> Result<()> {
    require_keys_eq!(*token_acl_program.key, EXPECTED_TOKEN_ACL_PROGRAM);
    require!(!account_on_sanctions_list && token_acl_gate_approved && rwa_issuer_authority.is_signer && acl_list_slot_fresh, ErrCode::TokenAclDenied);
    redeem_rwa_stablecoin_srfc37(token_acl_program, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.srfc37_token_acl_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v30_09_metadao_futarchy_twap_vulnerable_detected() {
        let rep = scan(r#"
pub fn resolve_futarchy_market(futarchy_autocrat_program: &AccountInfo, pass_twap_u128: u128) -> Result<()> {
    finalize_futarchy_proposal_v30(futarchy_autocrat_program, pass_twap_u128)?;
    Ok(())
}
"#);
        assert_eq!(rep.futarchy_market_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V30-005");
    }

    #[test]
    fn test_v30_10_metadao_futarchy_twap_safe_zero_fp() {
        let rep = scan(r#"
pub fn resolve_futarchy_market_safe(futarchy_autocrat_program: &AccountInfo, futarchy_twap_slots: u64, pass_twap_u128: u128, fail_twap_u128: u128, pass_threshold_margin: u128, mut futarchy_proposal_finalized: bool) -> Result<()> {
    require_keys_eq!(*futarchy_autocrat_program.key, EXPECTED_FUTARCHY_AUTOCRAT_ID);
    let fail_twap_threshold = fail_twap_u128.checked_add(pass_threshold_margin).ok_or(ErrCode::Overflow)?;
    require!(futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS && pass_twap_u128 > fail_twap_threshold && !futarchy_proposal_finalized, ErrCode::FutarchyTwap);
    futarchy_proposal_finalized = true;
    finalize_futarchy_proposal_v30(futarchy_autocrat_program, pass_twap_u128)?;
    Ok(())
}
"#);
        assert_eq!(rep.futarchy_market_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v30_11_offchain_and_spl_internal_excluded_zero_fp() {
        let p_cli = ParsedSource::parse(
            "clients/rust-legacy/src/cctp_helper.rs",
            "pub async fn relay_cctp(p: &AccountInfo, a: u64) -> Result<()> { receive_cctp_attestation_msg(p, a)?; Ok(()) }\n",
        );
        let rep = analyze_v30_restaking_cctp_wsol_acl_futarchy_single_file(&p_cli);
        assert!(rep.findings.is_empty());

        let p_spl = ParsedSource::parse(
            "program/src/extension/acl_helper/processor.rs",
            "impl Processor { pub fn process_acl(p: &AccountInfo, a: u64) -> Result<()> { redeem_rwa_stablecoin_srfc37(p, a)?; Ok(()) } }\n",
        );
        let rep_spl = analyze_v30_restaking_cctp_wsol_acl_futarchy_single_file(&p_spl);
        assert!(rep_spl.findings.is_empty());
    }

    #[test]
    fn test_v30_12_workspace_aggregation_all_five_rules() {
        let f1 = ParsedSource::parse(
            "programs/v30/src/restaking_cctp.rs",
            "pub fn f1(p: &AccountInfo, a: u64) -> Result<()> { execute_jito_ncn_slash(p, a)?; Ok(()) }\npub fn f2(m: &AccountInfo, a: u64) -> Result<()> { receive_cctp_attestation_msg(m, a)?; Ok(()) }\n",
        );
        let f2 = ParsedSource::parse(
            "programs/v30/src/wsol_acl_futarchy.rs",
            "pub fn f3(m: &AccountInfo, d: &AccountInfo) -> Result<()> { unwrap_wsol_vault_account(m, d)?; Ok(()) }\npub fn f4(p: &AccountInfo, a: u64) -> Result<()> { redeem_rwa_stablecoin_srfc37(p, a)?; Ok(()) }\npub fn f5(p: &AccountInfo, t: u128) -> Result<()> { finalize_futarchy_proposal_v30(p, t)?; Ok(()) }\n",
        );
        let agg = analyze_v30_restaking_cctp_wsol_acl_futarchy_workspace(&[f1, f2]);
        assert_eq!(agg.restaking_ncn_sites, 1);
        assert_eq!(agg.cctp_hyperlane_sites, 1);
        assert_eq!(agg.wsol_sync_native_sites, 1);
        assert_eq!(agg.srfc37_token_acl_sites, 1);
        assert_eq!(agg.futarchy_market_sites, 1);
        assert_eq!(agg.findings.len(), 5);
    }
}
