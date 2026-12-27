// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v4.0.0 -- Suite 40: Metaplex Bubblegum v2 Compressed NFTs, Light Protocol ZK State Compression v2 Groth16 Validity/Nullifier, Compressed Token Pool Conservation & cNFT Escrow Nonce Race (SG-V40-001..SG-V40-005).
//!
//! Zero external crates, zero `unsafe`, zero floating-point math, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const V40_CNFT_BUBBLEGUM_V2_ZK_COMPRESSION_RULES: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SG-V40-001",
        name: "BubblegumV2LeafSchemaRootHistoryAndCanopyDepthBypass",
        category: AnalyzerCategory::CnftBubblegumV2ZkCompression,
        default_severity: Severity::Critical,
        cwe: "CWE-345",
        short_description: "Bubblegum v2 transfer/burn handler omits program-ID pin, v2 leaf-schema & tree-root check, checked u128 canopy proof depth, or leaf owner/delegate signer",
        remediation: "Pin `EXPECTED_BUBBLEGUM_V2_PROGRAM_ID`, enforce `bgum_v2_schema_ver == 2 && bgum_tree_root_valid`, verify checked `u128` `bgum_proof_depth_u128 >= bgum_required_depth_u128`, and enforce `bgum_leaf_owner_or_delegate.is_signer && !bgum_tree_paused`.",
    },
    RuleDescriptor {
        id: "SG-V40-002",
        name: "BubblegumV2CollectionAuthoritySoulboundAndPermanentDelegateBypass",
        category: AnalyzerCategory::CnftBubblegumV2ZkCompression,
        default_severity: Severity::Critical,
        cwe: "CWE-284",
        short_description: "Bubblegum v2 freeze/collection handler omits program-ID pin, verified-collection & soulbound guard, permanent-delegate pin, checked u128 asset nonce, or authority signer",
        remediation: "Pin `EXPECTED_BUBBLEGUM_V2_PROGRAM_ID`, enforce `bgum_collection_verified && !bgum_asset_soulbound && bgum_perm_delegate_key == EXPECTED_BGUM_PERM_DELEGATE`, verify checked `u128` `bgum_asset_nonce_u128 == expected_bgum_nonce_u128`, and enforce `bgum_collection_authority.is_signer`.",
    },
    RuleDescriptor {
        id: "SG-V40-003",
        name: "LightZkCompressionV2Groth16ValidityProofAndNullifierBypass",
        category: AnalyzerCategory::CnftBubblegumV2ZkCompression,
        default_severity: Severity::Critical,
        cwe: "CWE-347",
        short_description: "Light Protocol ZK Compression v2 transition omits Light System program-ID pin, Groth16 ValidityProof & address-tree pin, checked u128 root-history bound, or single-spend nullifier lock",
        remediation: "Pin `EXPECTED_LIGHT_SYSTEM_V2_ID`, enforce `light_groth16_proof_valid && light_addr_tree_key == EXPECTED_LIGHT_ADDR_TREE_KEY`, verify checked `u128` `light_root_history_idx_u128 <= light_max_root_window_u128`, and enforce `light_zk_signer.is_signer && !light_nullifier_spent` with `light_nullifier_spent = true`.",
    },
    RuleDescriptor {
        id: "SG-V40-004",
        name: "LightCompressedTokenPoolCompressDecompressConservationBypass",
        category: AnalyzerCategory::CnftBubblegumV2ZkCompression,
        default_severity: Severity::Critical,
        cwe: "CWE-682",
        short_description: "Light Compressed-Token compress/decompress handler omits program-ID pin, canonical token-pool PDA & mint pin, checked u128 1:1 compress/decompress conservation, or pause lock",
        remediation: "Pin `EXPECTED_LIGHT_COMPRESSED_TOKEN_ID`, enforce `light_pool_pda == expected_light_pool_pda && light_pool_mint == expected_light_mint`, verify checked `u128` `light_compressed_out_u128 == light_uncompressed_in_u128`, and enforce `light_token_owner.is_signer && !light_pool_paused`.",
    },
    RuleDescriptor {
        id: "SG-V40-005",
        name: "CnftEscrowVaultConcurrentMerkleTreeNonceRaceBypass",
        category: AnalyzerCategory::CnftBubblegumV2ZkCompression,
        default_severity: Severity::High,
        cwe: "CWE-362",
        short_description: "cNFT escrow/collateral vault omits SPL compression program-ID pin, leaf-hash & post-CPI root check, checked u128 tree-nonce match, or single-settlement lock",
        remediation: "Pin `EXPECTED_SPL_ACCOUNT_COMPRESSION_ID`, enforce `cnft_asset_digest == expected_cnft_asset_digest && cnft_post_cpi_root_matches`, verify checked `u128` `cnft_tree_nonce_u128 == expected_cnft_nonce_u128`, and enforce `cnft_escrow_authority.is_signer && !cnft_escrow_settled` with `cnft_escrow_settled = true`.",
    },
];

pub fn v40_rule_descriptors() -> &'static [RuleDescriptor] {
    V40_CNFT_BUBBLEGUM_V2_ZK_COMPRESSION_RULES
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V40SuiteReport {
    pub bgum_v2_leaf_sites: usize,
    pub bgum_v2_collection_sites: usize,
    pub light_zk_v2_proof_sites: usize,
    pub light_compressed_pool_sites: usize,
    pub cnft_escrow_nonce_sites: usize,
    pub findings: Vec<Finding>,
}

const BGUM_V2_LEAF_MARKERS: &[&str] = &[
    "transfer_bubblegum_v2_cnft_v40",
    "burn_bubblegum_v2_cnft_v40",
    "delegate_bubblegum_v2_cnft_v40",
];

const BGUM_V2_COLLECTION_MARKERS: &[&str] = &[
    "freeze_bubblegum_v2_asset_v40",
    "set_bubblegum_v2_collection_v40",
    "thaw_bubblegum_v2_asset_v40",
];

const LIGHT_ZK_V2_PROOF_MARKERS: &[&str] = &[
    "verify_light_zk_v2_transition_v40",
    "insert_light_zk_nullifier_v40",
    "derive_light_zk_address_v40",
];

const LIGHT_COMPRESSED_POOL_MARKERS: &[&str] = &[
    "compress_light_spl_token_v40",
    "decompress_light_spl_token_v40",
    "transfer_light_compressed_v40",
];

const CNFT_ESCROW_NONCE_MARKERS: &[&str] = &[
    "lock_cnft_escrow_collateral_v40",
    "release_cnft_escrow_v40",
    "liquidate_cnft_escrow_v40",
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

fn check_bgum_v2_leaf_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, BGUM_V2_LEAF_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_BUBBLEGUM_V2_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("bgum_v2_schema_ver == 2")
        && b.contains("bgum_tree_root_valid");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("bgum_proof_depth_u128 >= bgum_required_depth_u128");
    let has_tail = b.contains("bgum_leaf_owner_or_delegate.is_signer")
        && b.contains("!bgum_tree_paused");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_BUBBLEGUM_V2_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (bgum_proof_depth_u128 >= bgum_required_depth_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V40_CNFT_BUBBLEGUM_V2_ZK_COMPRESSION_RULES[0],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes BubblegumV2LeafSchemaRootHistoryAndCanopyDepthBypass without {}; attackers can forge truncated-canopy Merkle proofs or confuse v1/v2 Bubblegum leaf schemas to steal compressed NFTs.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_bgum_v2_collection_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, BGUM_V2_COLLECTION_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_BUBBLEGUM_V2_PROGRAM_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("bgum_collection_verified")
        && b.contains("!bgum_asset_soulbound")
        && b.contains("bgum_perm_delegate_key == EXPECTED_BGUM_PERM_DELEGATE");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("bgum_asset_nonce_u128 == expected_bgum_nonce_u128");
    let has_tail = b.contains("bgum_collection_authority.is_signer");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_BUBBLEGUM_V2_PROGRAM_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (bgum_asset_nonce_u128 == expected_bgum_nonce_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V40_CNFT_BUBBLEGUM_V2_ZK_COMPRESSION_RULES[1],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes BubblegumV2CollectionAuthoritySoulboundAndPermanentDelegateBypass without {}; attackers can bypass Bubblegum v2 soulbound freeze locks or hijack collection permanent delegates.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_light_zk_v2_proof_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, LIGHT_ZK_V2_PROOF_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_LIGHT_SYSTEM_V2_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("light_groth16_proof_valid")
        && b.contains("light_addr_tree_key == EXPECTED_LIGHT_ADDR_TREE_KEY");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("light_root_history_idx_u128 <= light_max_root_window_u128");
    let has_tail = b.contains("light_zk_signer.is_signer")
        && b.contains("!light_nullifier_spent")
        && b.contains("light_nullifier_spent = true");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_LIGHT_SYSTEM_V2_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (light_root_history_idx_u128 <= light_max_root_window_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V40_CNFT_BUBBLEGUM_V2_ZK_COMPRESSION_RULES[2],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes LightZkCompressionV2Groth16ValidityProofAndNullifierBypass without {}; attackers can double-spend compressed state accounts via replayed nullifiers or unverified Groth16 proofs.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_light_compressed_pool_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, LIGHT_COMPRESSED_POOL_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_LIGHT_COMPRESSED_TOKEN_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("light_pool_pda == expected_light_pool_pda")
        && b.contains("light_pool_mint == expected_light_mint");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("light_compressed_out_u128 == light_uncompressed_in_u128");
    let has_tail = b.contains("light_token_owner.is_signer")
        && b.contains("!light_pool_paused");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_LIGHT_COMPRESSED_TOKEN_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (light_compressed_out_u128 == light_uncompressed_in_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V40_CNFT_BUBBLEGUM_V2_ZK_COMPRESSION_RULES[3],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes LightCompressedTokenPoolCompressDecompressConservationBypass without {}; attackers can mint unbacked compressed tokens or drain SPL token-pool reserves across compress/decompress boundaries.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

fn check_cnft_escrow_nonce_func(parsed: &ParsedSource, func: &ParsedFunction) -> Option<Finding> {
    let rel_pos = find_first_marker(&func.body_clean, CNFT_ESCROW_NONCE_MARKERS)?;
    let b = &func.body_clean;

    let has_prog_pin = b.contains("EXPECTED_SPL_ACCOUNT_COMPRESSION_ID")
        && (b.contains("require_keys_eq!") || b.contains("=="));
    let has_bounds = b.contains("cnft_asset_digest == expected_cnft_asset_digest")
        && b.contains("cnft_post_cpi_root_matches");
    let has_u128 = b.contains("u128")
        && b.contains("checked_mul")
        && b.contains("cnft_tree_nonce_u128 == expected_cnft_nonce_u128");
    let has_tail = b.contains("cnft_escrow_authority.is_signer")
        && b.contains("!cnft_escrow_settled")
        && b.contains("cnft_escrow_settled = true");

    if has_prog_pin && has_bounds && has_u128 && has_tail {
        return None;
    }

    let mut missing = Vec::new();
    if !has_prog_pin {
        missing.push("EXPECTED_SPL_ACCOUNT_COMPRESSION_ID pin");
    }
    if !has_bounds {
        missing.push("protocol domain/bound guards");
    }
    if !has_u128 {
        missing.push("checked u128 invariant (cnft_tree_nonce_u128 == expected_cnft_nonce_u128)");
    }
    if !has_tail {
        missing.push("signer / pause / single-use replay guard");
    }

    let abs_off = func.body_byte_offset.saturating_add(rel_pos);
    let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
    let snippet = first_line_at(parsed, line);
    Some(build_finding(
        &V40_CNFT_BUBBLEGUM_V2_ZK_COMPRESSION_RULES[4],
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` executes CnftEscrowVaultConcurrentMerkleTreeNonceRaceBypass without {}; attackers can race concurrent Merkle tree replacements to double-claim or substitute escrowed cNFT collateral.",
            func.name,
            missing.join(", ")
        ),
        snippet,
    ))
}

pub fn analyze_v40_cnft_bubblegum_v2_zk_compression_workspace(parsed_files: &[ParsedSource]) -> V40SuiteReport {
    let mut rep = V40SuiteReport::default();
    for parsed in parsed_files {
        for func in &parsed.functions {
            if find_first_marker(&func.body_clean, BGUM_V2_LEAF_MARKERS).is_some() {
                rep.bgum_v2_leaf_sites += 1;
                if let Some(f) = check_bgum_v2_leaf_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, BGUM_V2_COLLECTION_MARKERS).is_some() {
                rep.bgum_v2_collection_sites += 1;
                if let Some(f) = check_bgum_v2_collection_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, LIGHT_ZK_V2_PROOF_MARKERS).is_some() {
                rep.light_zk_v2_proof_sites += 1;
                if let Some(f) = check_light_zk_v2_proof_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, LIGHT_COMPRESSED_POOL_MARKERS).is_some() {
                rep.light_compressed_pool_sites += 1;
                if let Some(f) = check_light_compressed_pool_func(parsed, func) {
                    rep.findings.push(f);
                }
            }
            if find_first_marker(&func.body_clean, CNFT_ESCROW_NONCE_MARKERS).is_some() {
                rep.cnft_escrow_nonce_sites += 1;
                if let Some(f) = check_cnft_escrow_nonce_func(parsed, func) {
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

pub fn analyze_v40_cnft_bubblegum_v2_zk_compression(parsed: &ParsedSource) -> Vec<Finding> {
    analyze_v40_cnft_bubblegum_v2_zk_compression_workspace(std::slice::from_ref(parsed)).findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v40_01_vuln_bgum_v2_leaf() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_transfer_bgum_v40(proof_nodes_len: u64, tree_max_depth: u64) -> Result<()> {
    transfer_bubblegum_v2_cnft_v40(proof_nodes_len, tree_max_depth)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/vuln_1.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V40-001");
    }

    #[test]
    fn test_v40_02_safe_bgum_v2_leaf() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_transfer_bgum_v40(proof_nodes_len: u64, tree_max_depth: u64) -> Result<()> {
    require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);
    require!(bgum_v2_schema_ver == 2 && bgum_tree_root_valid, ProgramError::InvalidArgument);
    let bgum_proof_depth_u128 = u128::from(proof_nodes_len).checked_add(u128::from(canopy_depth)).ok_or(ProgramError::ArithmeticOverflow)?;
    let bgum_required_depth_u128 = u128::from(tree_max_depth).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(bgum_proof_depth_u128 >= bgum_required_depth_u128 && bgum_leaf_owner_or_delegate.is_signer && !bgum_tree_paused, ProgramError::InvalidAccountData);
    transfer_bubblegum_v2_cnft_v40(proof_nodes_len, tree_max_depth)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/safe_1.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v40_03_vuln_bgum_v2_collection() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_freeze_bgum_v40(asset_nonce: u64, expected_nonce: u64) -> Result<()> {
    freeze_bubblegum_v2_asset_v40(asset_nonce, expected_nonce)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/vuln_2.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V40-002");
    }

    #[test]
    fn test_v40_04_safe_bgum_v2_collection() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_freeze_bgum_v40(asset_nonce: u64, expected_nonce: u64) -> Result<()> {
    require_keys_eq!(*bubblegum_v2_program.key, EXPECTED_BUBBLEGUM_V2_PROGRAM_ID);
    require!(bgum_collection_verified && !bgum_asset_soulbound && bgum_perm_delegate_key == EXPECTED_BGUM_PERM_DELEGATE, ProgramError::InvalidArgument);
    let bgum_asset_nonce_u128 = u128::from(asset_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_bgum_nonce_u128 = u128::from(expected_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(bgum_asset_nonce_u128 == expected_bgum_nonce_u128 && bgum_collection_authority.is_signer, ProgramError::InvalidAccountData);
    freeze_bubblegum_v2_asset_v40(asset_nonce, expected_nonce)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/safe_2.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v40_05_vuln_light_zk_v2_proof() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_verify_light_v40(root_history_idx: u64, max_root_window: u64) -> Result<()> {
    verify_light_zk_v2_transition_v40(root_history_idx, max_root_window)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/vuln_3.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V40-003");
    }

    #[test]
    fn test_v40_06_safe_light_zk_v2_proof() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_verify_light_v40(root_history_idx: u64, max_root_window: u64) -> Result<()> {
    require_keys_eq!(*light_system_v2_program.key, EXPECTED_LIGHT_SYSTEM_V2_ID);
    require!(light_groth16_proof_valid && light_addr_tree_key == EXPECTED_LIGHT_ADDR_TREE_KEY, ProgramError::InvalidArgument);
    let light_root_history_idx_u128 = u128::from(root_history_idx).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let light_max_root_window_u128 = u128::from(max_root_window).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(light_root_history_idx_u128 <= light_max_root_window_u128 && light_zk_signer.is_signer && !light_nullifier_spent, ProgramError::InvalidAccountData);
    light_nullifier_spent = true;
    let _ = light_nullifier_spent;
    verify_light_zk_v2_transition_v40(root_history_idx, max_root_window)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/safe_3.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v40_07_vuln_light_compressed_pool() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_compress_light_v40(compressed_amount: u64, uncompressed_amount: u64) -> Result<()> {
    compress_light_spl_token_v40(compressed_amount, uncompressed_amount)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/vuln_4.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V40-004");
    }

    #[test]
    fn test_v40_08_safe_light_compressed_pool() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_compress_light_v40(compressed_amount: u64, uncompressed_amount: u64) -> Result<()> {
    require_keys_eq!(*light_compressed_token_program.key, EXPECTED_LIGHT_COMPRESSED_TOKEN_ID);
    require!(light_pool_pda == expected_light_pool_pda && light_pool_mint == expected_light_mint, ProgramError::InvalidArgument);
    let light_compressed_out_u128 = u128::from(compressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let light_uncompressed_in_u128 = u128::from(uncompressed_amount).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(light_compressed_out_u128 == light_uncompressed_in_u128 && light_token_owner.is_signer && !light_pool_paused, ProgramError::InvalidAccountData);
    compress_light_spl_token_v40(compressed_amount, uncompressed_amount)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/safe_4.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v40_09_vuln_cnft_escrow_nonce() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn vuln_settle_cnft_escrow_v40(tree_nonce: u64, expected_tree_nonce: u64) -> Result<()> {
    lock_cnft_escrow_collateral_v40(tree_nonce, expected_tree_nonce)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/vuln_5.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V40-005");
    }

    #[test]
    fn test_v40_10_safe_cnft_escrow_nonce() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn safe_settle_cnft_escrow_v40(tree_nonce: u64, expected_tree_nonce: u64) -> Result<()> {
    require_keys_eq!(*spl_account_compression_program.key, EXPECTED_SPL_ACCOUNT_COMPRESSION_ID);
    require!(cnft_asset_digest == expected_cnft_asset_digest && cnft_post_cpi_root_matches, ProgramError::InvalidArgument);
    let cnft_tree_nonce_u128 = u128::from(tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let expected_cnft_nonce_u128 = u128::from(expected_tree_nonce).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(cnft_tree_nonce_u128 == expected_cnft_nonce_u128 && cnft_escrow_authority.is_signer && !cnft_escrow_settled, ProgramError::InvalidAccountData);
    cnft_escrow_settled = true;
    let _ = cnft_escrow_settled;
    lock_cnft_escrow_collateral_v40(tree_nonce, expected_tree_nonce)?;
    Ok(())
}
"#;
        let parsed = ParsedSource::parse("programs/v40/src/safe_5.rs", src);
        let findings = analyze_v40_cnft_bubblegum_v2_zk_compression(&parsed);
        assert!(findings.is_empty(), "unexpected FP: {:?}", findings);
    }

    #[test]
    fn test_v40_11_alternate_markers_and_workspace_counts() {
        let src = r#"
pub fn alt_1(a: u64, b: u64) -> Result<()> { burn_bubblegum_v2_cnft_v40(a, b)?; Ok(()) }
pub fn alt_2(a: u64, b: u64) -> Result<()> { set_bubblegum_v2_collection_v40(a, b)?; Ok(()) }
pub fn alt_3(a: u64, b: u64) -> Result<()> { insert_light_zk_nullifier_v40(a, b)?; Ok(()) }
pub fn alt_4(a: u64, b: u64) -> Result<()> { decompress_light_spl_token_v40(a, b)?; Ok(()) }
pub fn alt_5(a: u64, b: u64) -> Result<()> { release_cnft_escrow_v40(a, b)?; Ok(()) }
"#;
        let parsed = ParsedSource::parse("programs/v40/src/alts.rs", src);
        let rep = analyze_v40_cnft_bubblegum_v2_zk_compression_workspace(&[parsed]);
        assert_eq!(rep.bgum_v2_leaf_sites, 1);
        assert_eq!(rep.bgum_v2_collection_sites, 1);
        assert_eq!(rep.light_zk_v2_proof_sites, 1);
        assert_eq!(rep.light_compressed_pool_sites, 1);
        assert_eq!(rep.cnft_escrow_nonce_sites, 1);
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V40-001", "SG-V40-002", "SG-V40-003", "SG-V40-004", "SG-V40-005"]);
    }

    #[test]
    fn test_v40_12_descriptors_exact_count_and_unique_ids() {
        let ds = v40_rule_descriptors();
        assert_eq!(ds.len(), 5);
        let ids: Vec<&str> = ds.iter().map(|d| d.id).collect();
        assert_eq!(ids, vec!["SG-V40-001", "SG-V40-002", "SG-V40-003", "SG-V40-004", "SG-V40-005"]);
    }
}
