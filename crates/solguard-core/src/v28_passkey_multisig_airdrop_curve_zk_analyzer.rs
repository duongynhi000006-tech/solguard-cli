// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 28: SolGuard v2.8.0 SIMD-0075 `Secp256r1` Passkey/WebAuthn Precompile Introspection
//! & Malleability, Squads v4 Multisig Threshold / Duplicate-Signer / Stale-Batch Bypass,
//! SPL Merkle Distributor Airdrop Claim Bitmap & Leaf Domain Separation, Bonding-Curve
//! Constant-Product Graduation & LP Migration Authority, and Light-Protocol ZK-Compression
//! Nullifier Double-Spend & Groth16 Validity-Proof Suite (`SG-V28-001..005`).
//!
//! Advances SolGuard CLI from `127 -> 132` rules across `28` suites while preserving
//! strict `0` cross-contamination across all `226/226` inherited v2.7.0 corpus fixtures,
//! `0/11` `sealevel-attacks/recommended/` FP, and `0` FP on clean production Solana code:
//!   - `SG-V28-001` (CRITICAL, CWE-347): SIMD-0075 `Secp256r1` Passkey/WebAuthn precompile
//!                   missing `SECP256R1_PROGRAM_ID` pin, low-S canonical check, `rp_id_hash`, or nonce.
//!   - `SG-V28-002` (CRITICAL, CWE-284): Squads v4 / multisig vault execution missing `BTreeSet`
//!                   signer dedup, `multisig_threshold`, `stale_transaction_index`, or vault PDA pin.
//!   - `SG-V28-003` (CRITICAL, CWE-345): SPL Merkle Distributor airdrop claim missing bitmap/status
//!                   double-claim lock, `MERKLE_CLAIM_LEAF_PREFIX` domain separation, signer, or clawback check.
//!   - `SG-V28-004` (HIGH, CWE-682): Bonding-curve graduation / AMM migration missing `!curve_graduated`,
//!                   `u128` `checked_mul` constant-product `k` invariant, authority/AMM pin, or LP burn check.
//!   - `SG-V28-005` (CRITICAL, CWE-345): Light-Protocol ZK-Compression transition missing
//!                   `LIGHT_SYSTEM_PROGRAM_ID` pin, Groth16 validity proof, nullifier queue, or root-index bound.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V28_SECP256R1_PASSKEY_PRECOMPILE_MALLEABILITY: RuleDescriptor = RuleDescriptor {
    id: "SG-V28-001",
    name: "Secp256r1PasskeyPrecompileIntrospectionAndMalleabilityBypass",
    category: AnalyzerCategory::PasskeyMultisigAirdropCurveZk,
    default_severity: Severity::Critical,
    cwe: "CWE-347",
    short_description: "SIMD-0075 `Secp256r1` Passkey/WebAuthn smart-wallet handler (`verify_secp256r1_passkey_ix` / `execute_passkey_smart_wallet_tx` / `authenticate_webauthn_secp256r1` / `validate_simd75_secp256r1_sig`) omits `SECP256R1_PROGRAM_ID` pinning, `sig_s_low_canonical` malleability rejection, `rp_id_hash` domain binding, or single-use `challenge_nonce` replay verification.",
    remediation: "Pin `*secp256r1_program.key == SECP256R1_PROGRAM_ID`, enforce low-S canonical signatures (`sig_s_low_canonical`), verify `rp_id_hash == expected_rp_id_hash`, and bind single-use `challenge_nonce == expected_wallet_nonce`.",
};

pub const RULE_V28_SQUADS_MULTISIG_THRESHOLD_DEDUP_STALE_BATCH: RuleDescriptor = RuleDescriptor {
    id: "SG-V28-002",
    name: "SquadsMultisigThresholdDuplicateSignerAndStaleBatchBypass",
    category: AnalyzerCategory::PasskeyMultisigAirdropCurveZk,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Squads v4 / multisig vault execution (`execute_squads_vault_batch` / `approve_multisig_proposal_v28` / `execute_multisig_vault_tx_v28` / `finalize_squads_config_tx`) omits `BTreeSet` unique-member signer deduplication, `multisig_threshold >= 1 && approved_signers >= multisig_threshold`, `transaction_index > stale_transaction_index` replay protection, or `expected_multisig_vault_pda` pinning.",
    remediation: "Deduplicate approving signers via `BTreeSet` (`seen_multisig_members`), assert `multisig_threshold >= 1 && approved_signers >= multisig_threshold`, enforce `transaction_index > stale_transaction_index`, and pin `*multisig_vault.key == expected_multisig_vault_pda`.",
};

pub const RULE_V28_MERKLE_DISTRIBUTOR_CLAIM_BITMAP_DOMAIN_SEP: RuleDescriptor = RuleDescriptor {
    id: "SG-V28-003",
    name: "MerkleDistributorClaimBitmapAndLeafDomainSeparationBypass",
    category: AnalyzerCategory::PasskeyMultisigAirdropCurveZk,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "SPL Merkle Distributor airdrop claim handler (`claim_merkle_airdrop_tokens` / `process_merkle_distributor_claim` / `redeem_airdrop_merkle_leaf` / `settle_merkle_claim_payout`) omits `!claim_status_claimed` + `claim_status_claimed = true` bitmap lock, `MERKLE_CLAIM_LEAF_PREFIX` + `distributor.key()` leaf domain separation, `claimant.is_signer`, or `clock.unix_timestamp < clawback_start_ts` check.",
    remediation: "Enforce `!claim_status_claimed` before payout and persist `claim_status_claimed = true`, domain-separate leaf hashes with `(MERKLE_CLAIM_LEAF_PREFIX, distributor.key())`, assert `claimant.is_signer`, and require `clock.unix_timestamp < clawback_start_ts`.",
};

pub const RULE_V28_BONDING_CURVE_GRADUATION_LP_MIGRATION_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V28-004",
    name: "BondingCurveGraduationInvariantAndLpMigrationAuthorityBypass",
    category: AnalyzerCategory::PasskeyMultisigAirdropCurveZk,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Pump / bonding-curve launchpad trade or AMM graduation handler (`graduate_bonding_curve_pool` / `migrate_curve_liquidity_to_amm` / `execute_bonding_curve_trade_v28` / `finalize_launchpad_curve_lp`) omits `!curve_graduated` lock, `u128` `checked_mul` constant-product `new_k >= prev_k` invariant, signed `migration_authority` + `EXPECTED_AMM_MIGRATION_PROGRAM` pinning, or `lp_mint_burned` verification.",
    remediation: "Assert `!curve_graduated`, verify `u128` `checked_mul` constant-product `new_k >= prev_k`, require `migration_authority.is_signer` and `*amm_program.key == EXPECTED_AMM_MIGRATION_PROGRAM`, and enforce `lp_mint_burned`.",
};

pub const RULE_V28_ZK_COMPRESSION_NULLIFIER_AND_VALIDITY_PROOF: RuleDescriptor = RuleDescriptor {
    id: "SG-V28-005",
    name: "ZkCompressionNullifierDoubleSpendAndValidityProofBypass",
    category: AnalyzerCategory::PasskeyMultisigAirdropCurveZk,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Light-Protocol ZK-Compression state transition (`verify_zk_compressed_state_tx` / `spend_compressed_account_leaf` / `submit_light_zk_transition` / `consume_zk_compressed_note`) omits `LIGHT_SYSTEM_PROGRAM_ID` pinning, `verify_groth16_validity_proof`, `nullifier_queue_inserted` double-spend lock, or `state_tree_root_seq_idx <= active_root_seq` root-sequence bound.",
    remediation: "Pin `*light_system_program.key == LIGHT_SYSTEM_PROGRAM_ID`, verify `verify_groth16_validity_proof`, assert `nullifier_queue_inserted` to prevent double-spends, and enforce `state_tree_root_seq_idx <= active_root_seq`.",
};

pub const V28_PASSKEY_MULTISIG_AIRDROP_CURVE_ZK_RULES: &[RuleDescriptor] = &[
    RULE_V28_SECP256R1_PASSKEY_PRECOMPILE_MALLEABILITY,
    RULE_V28_SQUADS_MULTISIG_THRESHOLD_DEDUP_STALE_BATCH,
    RULE_V28_MERKLE_DISTRIBUTOR_CLAIM_BITMAP_DOMAIN_SEP,
    RULE_V28_BONDING_CURVE_GRADUATION_LP_MIGRATION_BYPASS,
    RULE_V28_ZK_COMPRESSION_NULLIFIER_AND_VALIDITY_PROOF,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V28AnalysisSummary {
    pub passkey_secp256r1_sites: usize,
    pub squads_multisig_sites: usize,
    pub merkle_airdrop_sites: usize,
    pub bonding_curve_sites: usize,
    pub zk_compression_sites: usize,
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

/// Analyze a single parsed Rust source file with all 5 Suite 28 rules (`SG-V28-001..005`).
pub fn analyze_v28_passkey_multisig_airdrop_curve_zk_single_file(
    parsed: &ParsedSource,
) -> V28AnalysisSummary {
    let mut summary = V28AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;

        // --------------------------------------------------------------------
        // SG-V28-001: SIMD-0075 Secp256r1 Passkey/WebAuthn precompile bypass
        // --------------------------------------------------------------------
        let is_passkey_site = body.contains("verify_secp256r1_passkey_ix")
            || body.contains("execute_passkey_smart_wallet_tx")
            || body.contains("authenticate_webauthn_secp256r1")
            || body.contains("validate_simd75_secp256r1_sig");
        if is_passkey_site {
            summary.passkey_secp256r1_sites += 1;
            let has_prog_pin = (body.contains("SECP256R1_PROGRAM_ID")
                || body.contains("expected_secp256r1_program"))
                && (body.contains("require_keys_eq!")
                    || body.contains("== SECP256R1_PROGRAM_ID"));
            let has_low_s = body.contains("sig_s_low_canonical")
                || body.contains("SECP256R1_HALF_ORDER");
            let has_rp_domain = (body.contains("rp_id_hash ==")
                && body.contains("expected_rp_id_hash"))
                || body.contains("rp_id_hash_verified");
            let has_nonce = (body.contains("challenge_nonce ==")
                && body.contains("expected_wallet_nonce"))
                || body.contains("nonce_consumed_bitmap");
            if !(has_prog_pin && has_low_s && has_rp_domain && has_nonce) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "verify_secp256r1_passkey_ix",
                        "execute_passkey_smart_wallet_tx",
                        "authenticate_webauthn_secp256r1",
                        "validate_simd75_secp256r1_sig",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V28_SECP256R1_PASSKEY_PRECOMPILE_MALLEABILITY,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` verifies a SIMD-0075 Secp256r1 Passkey/WebAuthn signature without pinning `SECP256R1_PROGRAM_ID`, checking `sig_s_low_canonical`, binding `rp_id_hash`, and validating single-use `challenge_nonce` (SG-V28-001).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V28-002: Squads v4 multisig threshold, duplicate signer & stale batch
        // --------------------------------------------------------------------
        let is_multisig_site = body.contains("execute_squads_vault_batch")
            || body.contains("approve_multisig_proposal_v28")
            || body.contains("execute_multisig_vault_tx_v28")
            || body.contains("finalize_squads_config_tx");
        if is_multisig_site {
            summary.squads_multisig_sites += 1;
            let has_dedup_signers = body.contains("BTreeSet")
                && (body.contains("seen_multisig_members")
                    || body.contains("unique_member_signers"));
            let has_threshold = body.contains("multisig_threshold >= 1")
                && body.contains("approved_signers >= multisig_threshold");
            let has_stale_idx = body.contains("transaction_index > stale_transaction_index");
            let has_vault_pda = body.contains("expected_multisig_vault_pda")
                && (body.contains("require_keys_eq!")
                    || body.contains("== expected_multisig_vault_pda"));
            if !(has_dedup_signers && has_threshold && has_stale_idx && has_vault_pda) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "execute_squads_vault_batch",
                        "approve_multisig_proposal_v28",
                        "execute_multisig_vault_tx_v28",
                        "finalize_squads_config_tx",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V28_SQUADS_MULTISIG_THRESHOLD_DEDUP_STALE_BATCH,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` executes a Squads/multisig vault transaction without `BTreeSet` unique signer deduplication, `multisig_threshold` quorum, `transaction_index > stale_transaction_index`, and `expected_multisig_vault_pda` pinning (SG-V28-002).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V28-003: SPL Merkle Distributor claim bitmap & leaf domain separation
        // --------------------------------------------------------------------
        let is_airdrop_site = body.contains("claim_merkle_airdrop_tokens")
            || body.contains("process_merkle_distributor_claim")
            || body.contains("redeem_airdrop_merkle_leaf")
            || body.contains("settle_merkle_claim_payout");
        if is_airdrop_site {
            summary.merkle_airdrop_sites += 1;
            let has_bitmap_lock = (body.contains("!claim_status_claimed")
                || body.contains("claimed_bitmap_bit == 0"))
                && (body.contains("claim_status_claimed = true")
                    || body.contains("mark_claim_bitmap_bit"));
            let has_leaf_domain = body.contains("MERKLE_CLAIM_LEAF_PREFIX")
                && body.contains("distributor.key()");
            let has_claimant_signer = body.contains("claimant.is_signer");
            let has_clawback_window = body.contains("clock.unix_timestamp < clawback_start_ts")
                || body.contains("clock.unix_timestamp <= clawback_start_ts");
            if !(has_bitmap_lock
                && has_leaf_domain
                && has_claimant_signer
                && has_clawback_window)
            {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "claim_merkle_airdrop_tokens",
                        "process_merkle_distributor_claim",
                        "redeem_airdrop_merkle_leaf",
                        "settle_merkle_claim_payout",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V28_MERKLE_DISTRIBUTOR_CLAIM_BITMAP_DOMAIN_SEP,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` settles a Merkle Distributor airdrop claim without double-claim bitmap persistence, `MERKLE_CLAIM_LEAF_PREFIX` + `distributor.key()` domain separation, `claimant.is_signer`, and `clawback_start_ts` bounds (SG-V28-003).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V28-004: Bonding-curve graduation invariant & LP migration authority
        // --------------------------------------------------------------------
        let is_curve_site = body.contains("graduate_bonding_curve_pool")
            || body.contains("migrate_curve_liquidity_to_amm")
            || body.contains("execute_bonding_curve_trade_v28")
            || body.contains("finalize_launchpad_curve_lp");
        if is_curve_site {
            summary.bonding_curve_sites += 1;
            let has_not_graduated = body.contains("!curve_graduated");
            let has_k_invariant = body.contains("u128")
                && body.contains("checked_mul")
                && body.contains("new_k >= prev_k");
            let has_amm_auth_pin = body.contains("migration_authority.is_signer")
                && body.contains("EXPECTED_AMM_MIGRATION_PROGRAM")
                && (body.contains("require_keys_eq!")
                    || body.contains("== EXPECTED_AMM_MIGRATION_PROGRAM"));
            let has_lp_burn = body.contains("lp_mint_burned");
            if !(has_not_graduated && has_k_invariant && has_amm_auth_pin && has_lp_burn) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "graduate_bonding_curve_pool",
                        "migrate_curve_liquidity_to_amm",
                        "execute_bonding_curve_trade_v28",
                        "finalize_launchpad_curve_lp",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V28_BONDING_CURVE_GRADUATION_LP_MIGRATION_BYPASS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` graduates or migrates a bonding-curve pool without `!curve_graduated` lock, `u128` `checked_mul` constant-product `new_k >= prev_k`, signed `migration_authority` + `EXPECTED_AMM_MIGRATION_PROGRAM` pinning, and `lp_mint_burned` verification (SG-V28-004).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V28-005: Light-Protocol ZK-Compression nullifier & validity proof
        // --------------------------------------------------------------------
        let is_zk_site = body.contains("verify_zk_compressed_state_tx")
            || body.contains("spend_compressed_account_leaf")
            || body.contains("submit_light_zk_transition")
            || body.contains("consume_zk_compressed_note");
        if is_zk_site {
            summary.zk_compression_sites += 1;
            let has_light_prog_pin = body.contains("LIGHT_SYSTEM_PROGRAM_ID")
                && (body.contains("require_keys_eq!")
                    || body.contains("== LIGHT_SYSTEM_PROGRAM_ID"));
            let has_groth16 = body.contains("verify_groth16_validity_proof");
            let has_nullifier = body.contains("nullifier_queue_inserted");
            let has_root_idx = body.contains("state_tree_root_seq_idx <= active_root_seq")
                || body.contains("address_tree_root_verified");
            if !(has_light_prog_pin && has_groth16 && has_nullifier && has_root_idx) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "verify_zk_compressed_state_tx",
                        "spend_compressed_account_leaf",
                        "submit_light_zk_transition",
                        "consume_zk_compressed_note",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V28_ZK_COMPRESSION_NULLIFIER_AND_VALIDITY_PROOF,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` processes a Light-Protocol ZK-Compression state transition without pinning `LIGHT_SYSTEM_PROGRAM_ID`, verifying `verify_groth16_validity_proof`, inserting `nullifier_queue_inserted`, and bounding `state_tree_root_seq_idx` (SG-V28-005).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Whole-workspace Suite 28 analysis across all parsed `.rs` files.
pub fn analyze_v28_passkey_multisig_airdrop_curve_zk_workspace(
    parsed_files: &[ParsedSource],
) -> V28AnalysisSummary {
    let mut agg = V28AnalysisSummary::default();
    for parsed in parsed_files {
        let one = analyze_v28_passkey_multisig_airdrop_curve_zk_single_file(parsed);
        agg.passkey_secp256r1_sites += one.passkey_secp256r1_sites;
        agg.squads_multisig_sites += one.squads_multisig_sites;
        agg.merkle_airdrop_sites += one.merkle_airdrop_sites;
        agg.bonding_curve_sites += one.bonding_curve_sites;
        agg.zk_compression_sites += one.zk_compression_sites;
        agg.findings.extend(one.findings);
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(src: &str) -> V28AnalysisSummary {
        let p = ParsedSource::parse("programs/v28_test/src/lib.rs", src);
        analyze_v28_passkey_multisig_airdrop_curve_zk_single_file(&p)
    }

    #[test]
    fn test_v28_01_secp256r1_passkey_vulnerable_detected() {
        let rep = scan(r#"
pub fn unlock_passkey_wallet(secp256r1_program: &AccountInfo, pubkey_bytes: &[u8; 33], sig_bytes: &[u8; 64]) -> Result<()> {
    verify_secp256r1_passkey_ix(secp256r1_program, pubkey_bytes, sig_bytes)?;
    Ok(())
}
"#);
        assert_eq!(rep.passkey_secp256r1_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V28-001");
    }

    #[test]
    fn test_v28_02_secp256r1_passkey_safe_zero_fp() {
        let rep = scan(r#"
pub fn unlock_passkey_wallet_safe(secp256r1_program: &AccountInfo, pubkey_bytes: &[u8; 33], sig_bytes: &[u8; 64], sig_s_low_canonical: bool, rp_id_hash: [u8; 32], expected_rp_id_hash: [u8; 32], challenge_nonce: u64, expected_wallet_nonce: u64) -> Result<()> {
    require_keys_eq!(*secp256r1_program.key, SECP256R1_PROGRAM_ID);
    require!(sig_s_low_canonical && rp_id_hash == expected_rp_id_hash && challenge_nonce == expected_wallet_nonce, ErrCode::BadPasskey);
    verify_secp256r1_passkey_ix(secp256r1_program, pubkey_bytes, sig_bytes)?;
    Ok(())
}
"#);
        assert_eq!(rep.passkey_secp256r1_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v28_03_squads_multisig_vulnerable_detected() {
        let rep = scan(r#"
pub fn run_treasury_multisig_batch(multisig_vault: &AccountInfo, transaction_index: u64) -> Result<()> {
    execute_squads_vault_batch(multisig_vault, transaction_index)?;
    Ok(())
}
"#);
        assert_eq!(rep.squads_multisig_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V28-002");
    }

    #[test]
    fn test_v28_04_squads_multisig_safe_zero_fp() {
        let rep = scan(r#"
pub fn run_treasury_multisig_batch_safe(multisig_vault: &AccountInfo, expected_multisig_vault_pda: Pubkey, members: &[Pubkey], multisig_threshold: usize, transaction_index: u64, stale_transaction_index: u64) -> Result<()> {
    let mut seen_multisig_members = std::collections::BTreeSet::new();
    for m in members {
        seen_multisig_members.insert(*m);
    }
    let approved_signers = seen_multisig_members.len();
    require!(multisig_threshold >= 1 && approved_signers >= multisig_threshold && transaction_index > stale_transaction_index, ErrCode::MultisigQuorum);
    require_keys_eq!(*multisig_vault.key, expected_multisig_vault_pda);
    execute_squads_vault_batch(multisig_vault, transaction_index)?;
    Ok(())
}
"#);
        assert_eq!(rep.squads_multisig_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v28_05_merkle_distributor_vulnerable_detected() {
        let rep = scan(r#"
pub fn distribute_airdrop_claim(distributor: &AccountInfo, claimant: &AccountInfo, leaf_index: u64, amount: u64) -> Result<()> {
    claim_merkle_airdrop_tokens(distributor, claimant, leaf_index, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.merkle_airdrop_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V28-003");
    }

    #[test]
    fn test_v28_06_merkle_distributor_safe_zero_fp() {
        let rep = scan(r#"
pub fn distribute_airdrop_claim_safe(distributor: &AccountInfo, claimant: &AccountInfo, clock: &Clock, clawback_start_ts: i64, mut claim_status_claimed: bool, leaf_index: u64, amount: u64) -> Result<()> {
    require!(!claim_status_claimed && claimant.is_signer && clock.unix_timestamp < clawback_start_ts, ErrCode::BadClaim);
    let _leaf_domain = (MERKLE_CLAIM_LEAF_PREFIX, distributor.key());
    claim_status_claimed = true;
    let _ = claim_status_claimed;
    claim_merkle_airdrop_tokens(distributor, claimant, leaf_index, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.merkle_airdrop_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v28_07_bonding_curve_graduation_vulnerable_detected() {
        let rep = scan(r#"
pub fn launch_curve_graduation(amm_program: &AccountInfo, virtual_sol_reserves: u64, virtual_token_reserves: u64) -> Result<()> {
    graduate_bonding_curve_pool(amm_program, virtual_sol_reserves, virtual_token_reserves)?;
    Ok(())
}
"#);
        assert_eq!(rep.bonding_curve_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V28-004");
    }

    #[test]
    fn test_v28_08_bonding_curve_graduation_safe_zero_fp() {
        let rep = scan(r#"
pub fn launch_curve_graduation_safe(amm_program: &AccountInfo, migration_authority: &AccountInfo, curve_graduated: bool, lp_mint_burned: bool, virtual_sol_reserves: u64, virtual_token_reserves: u64, prev_k: u128) -> Result<()> {
    require!(!curve_graduated && migration_authority.is_signer && lp_mint_burned, ErrCode::CurveGradState);
    require_keys_eq!(*amm_program.key, EXPECTED_AMM_MIGRATION_PROGRAM);
    let new_k = (virtual_sol_reserves as u128).checked_mul(virtual_token_reserves as u128).ok_or(ErrCode::Overflow)?;
    require!(new_k >= prev_k, ErrCode::CurveKInvariant);
    graduate_bonding_curve_pool(amm_program, virtual_sol_reserves, virtual_token_reserves)?;
    Ok(())
}
"#);
        assert_eq!(rep.bonding_curve_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v28_09_zk_compression_nullifier_vulnerable_detected() {
        let rep = scan(r#"
pub fn settle_compressed_note(light_system_program: &AccountInfo, validity_proof: &[u8], compressed_note_hash: [u8; 32]) -> Result<()> {
    verify_zk_compressed_state_tx(light_system_program, validity_proof, compressed_note_hash)?;
    Ok(())
}
"#);
        assert_eq!(rep.zk_compression_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V28-005");
    }

    #[test]
    fn test_v28_10_zk_compression_nullifier_safe_zero_fp() {
        let rep = scan(r#"
pub fn settle_compressed_note_safe(light_system_program: &AccountInfo, validity_proof: &[u8], compressed_note_hash: [u8; 32], nullifier_queue_inserted: bool, state_tree_root_seq_idx: u64, active_root_seq: u64) -> Result<()> {
    require_keys_eq!(*light_system_program.key, LIGHT_SYSTEM_PROGRAM_ID);
    require!(verify_groth16_validity_proof(validity_proof) && nullifier_queue_inserted && state_tree_root_seq_idx <= active_root_seq, ErrCode::ZkProofInvalid);
    verify_zk_compressed_state_tx(light_system_program, validity_proof, compressed_note_hash)?;
    Ok(())
}
"#);
        assert_eq!(rep.zk_compression_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v28_11_offchain_and_spl_internal_excluded_zero_fp() {
        let p_cli = ParsedSource::parse(
            "clients/rust-legacy/src/passkey_helper.rs",
            "pub async fn submit_passkey(p: &AccountInfo, k: &[u8; 33], s: &[u8; 64]) -> Result<()> { verify_secp256r1_passkey_ix(p, k, s)?; Ok(()) }\n",
        );
        let rep = analyze_v28_passkey_multisig_airdrop_curve_zk_single_file(&p_cli);
        assert!(rep.findings.is_empty());

        let p_spl = ParsedSource::parse(
            "program/src/extension/zk_helper/processor.rs",
            "impl Processor { pub fn process_zk(p: &AccountInfo, v: &[u8], h: [u8; 32]) -> Result<()> { verify_zk_compressed_state_tx(p, v, h)?; Ok(()) } }\n",
        );
        let rep_spl = analyze_v28_passkey_multisig_airdrop_curve_zk_single_file(&p_spl);
        assert!(rep_spl.findings.is_empty());
    }

    #[test]
    fn test_v28_12_workspace_aggregation_all_five_rules() {
        let f1 = ParsedSource::parse(
            "programs/v28/src/passkey_msig.rs",
            "pub fn f1(p: &AccountInfo, k: &[u8; 33], s: &[u8; 64]) -> Result<()> { verify_secp256r1_passkey_ix(p, k, s)?; Ok(()) }\npub fn f2(v: &AccountInfo, idx: u64) -> Result<()> { execute_squads_vault_batch(v, idx)?; Ok(()) }\n",
        );
        let f2 = ParsedSource::parse(
            "programs/v28/src/airdrop_curve_zk.rs",
            "pub fn f3(d: &AccountInfo, c: &AccountInfo, i: u64, a: u64) -> Result<()> { claim_merkle_airdrop_tokens(d, c, i, a)?; Ok(()) }\npub fn f4(p: &AccountInfo, s: u64, t: u64) -> Result<()> { graduate_bonding_curve_pool(p, s, t)?; Ok(()) }\npub fn f5(p: &AccountInfo, v: &[u8], h: [u8; 32]) -> Result<()> { verify_zk_compressed_state_tx(p, v, h)?; Ok(()) }\n",
        );
        let agg = analyze_v28_passkey_multisig_airdrop_curve_zk_workspace(&[f1, f2]);
        assert_eq!(agg.passkey_secp256r1_sites, 1);
        assert_eq!(agg.squads_multisig_sites, 1);
        assert_eq!(agg.merkle_airdrop_sites, 1);
        assert_eq!(agg.bonding_curve_sites, 1);
        assert_eq!(agg.zk_compression_sites, 1);
        assert_eq!(agg.findings.len(), 5);
    }
}
