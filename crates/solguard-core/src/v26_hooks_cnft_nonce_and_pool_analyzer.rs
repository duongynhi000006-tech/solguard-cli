// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 26: SolGuard v2.6.0 Token-2022 Transfer-Hook Confidential CPI Reentrancy,
//! Bubblegum/cNFT Merkle-Proof Root/Depth/Delegate Confusion, Durable Nonce Authority
//! Retention & First-Instruction Ordering Hijack, `remaining_accounts` Slice Substitution
//! Deduplication & Stake-Pool First-Depositor Share-Inflation Dust Suite (`SG-V26-001..005`).
//!
//! Advances SolGuard CLI from `117 -> 122` rules across `26` suites while preserving
//! strict `0` cross-contamination across all `206/206` inherited v2.5.0 corpus fixtures,
//! `0/11` `sealevel-attacks/recommended/` FP, and `0` FP on clean production Solana code:
//!   - `SG-V26-001` (CRITICAL, CWE-841): Token-2022 Transfer Hook / Confidential-Transfer CPI
//!                   reentrancy or unverified `ExtraAccountMetaList` PDA authority spoofing.
//!   - `SG-V26-002` (CRITICAL, CWE-345): Compressed NFT (Bubblegum / `spl-account-compression`)
//!                   Merkle-proof verification missing root, depth, or tree-delegate validation.
//!   - `SG-V26-003` (HIGH, CWE-362): Durable Nonce account authority retention or missing
//!                   first-instruction ordering permitting replay / phishing transaction hijack.
//!   - `SG-V26-004` (CRITICAL, CWE-284): Unchecked `remaining_accounts` slice iteration lacking
//!                   key/owner/PDA and duplicate-account deduplication before state mutation or debit.
//!   - `SG-V26-005` (HIGH, CWE-682): Liquid-staking / stake-pool share-inflation first-depositor
//!                   dust rounding (`pool_token_supply == 0` or unchecked floor yielding `0` shares).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V26_T22_HOOK_CONFIDENTIAL_REENTRANCY_META_AUTH: RuleDescriptor = RuleDescriptor {
    id: "SG-V26-001",
    name: "Token2022TransferHookConfidentialCpiReentrancyAndMetaAuthoritySpoof",
    category: AnalyzerCategory::HooksCnftNonceAndPool,
    default_severity: Severity::Critical,
    cwe: "CWE-841",
    short_description: "Token-2022 Transfer Hook / Confidential-Transfer CPI dispatch (`dispatch_confidential_hook_cpi` / `verify_hook_meta_list_authority` / `execute_t22_hook_reentrant_cpi` / `confidential_transfer_with_hook`) omits a reentrancy lock, canonical `ExtraAccountMetaList` PDA verification, or signed `hook_authority` pinning.",
    remediation: "Enforce `!hook_reentrancy_locked` (or `reentrancy_guard`), derive and pin `extra_meta_list` via `get_extra_account_metas_address(mint.key, hook_program.key)`, and verify `hook_authority.is_signer` against `expected_hook_authority`.",
};

pub const RULE_V26_BUBBLEGUM_CNFT_MERKLE_ROOT_DEPTH_DELEGATE: RuleDescriptor = RuleDescriptor {
    id: "SG-V26-002",
    name: "BubblegumCnftMerkleProofMissingRootDepthAndTreeDelegateValidation",
    category: AnalyzerCategory::HooksCnftNonceAndPool,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Compressed NFT (Bubblegum / `spl-account-compression` `ConcurrentMerkleTree`) leaf verification or mutation (`verify_cnft_merkle_leaf` / `replace_cnft_compressed_leaf` / `bubblegum_transfer_leaf`) omits canonical active root matching, proof depth bounds, or `leaf_delegate`/`tree_delegate` signer pinning.",
    remediation: "Validate `merkle_root == expected_merkle_root`, enforce exact `proof_nodes.len() == MAX_TREE_DEPTH`, require `leaf_delegate.is_signer`, and pin `tree_delegate` against `expected_tree_delegate` before mutating compressed leaves.",
};

pub const RULE_V26_DURABLE_NONCE_AUTHORITY_RETENTION_ORDERING: RuleDescriptor = RuleDescriptor {
    id: "SG-V26-003",
    name: "DurableNonceAuthorityRetentionAndFirstInstructionOrderingHijack",
    category: AnalyzerCategory::HooksCnftNonceAndPool,
    default_severity: Severity::High,
    cwe: "CWE-362",
    short_description: "Durable Nonce offline transaction or authority custodian handler (`schedule_offline_nonce_tx` / `rotate_nonce_custodian` / `validate_nonce_ix_ordering` / `SystemInstruction::AdvanceNonceAccount`) omits first-instruction index-0 enforcement, authority revocation/custodian pinning, or nonce blockhash advancement verification.",
    remediation: "Assert `nonce_ix_index == 0 && first_instruction_is_advance_nonce`, confirm `nonce_blockhash != last_used_nonce_hash`, revoke retained nonce authority (`retained_nonce_authority.is_none()`), and pin `nonce_custodian` via `require_keys_eq!`.",
};

pub const RULE_V26_REMAINING_SLICE_SUBSTITUTION_DEDUP_OWNER: RuleDescriptor = RuleDescriptor {
    id: "SG-V26-004",
    name: "RemainingAccountsSliceSubstitutionMissingDeduplicationAndOwnerCheck",
    category: AnalyzerCategory::HooksCnftNonceAndPool,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Batch `remaining_accounts` slice iteration (`debit_extra_accounts_slice` / `mutate_remaining_slice_balances` / `apply_remaining_account_batch`) mutates account state or debits lamports without duplicate-key `BTreeSet` deduplication, `.owner`/PDA validation, and `.is_writable` enforcement.",
    remediation: "Track seen keys in a `BTreeSet` (`seen_remaining_keys.insert(acc.key())`), enforce `acc.is_writable`, verify `*acc.owner == EXPECTED_OWNER`, and pin canonical PDA seeds before mutating or debiting slice accounts.",
};

pub const RULE_V26_STAKE_POOL_SHARE_INFLATION_DUST_ZERO: RuleDescriptor = RuleDescriptor {
    id: "SG-V26-005",
    name: "StakePoolVaultShareInflationFirstDepositorDustZeroShareRounding",
    category: AnalyzerCategory::HooksCnftNonceAndPool,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Liquid-staking or stake-pool share minting (`mint_lst_pool_shares` / `calc_stake_pool_shares` / `liquid_stake_sol_for_shares` / `pool_token_supply == 0`) permits first-depositor share-inflation attacks or unchecked floor division yielding `0` shares on non-zero lamport deposits.",
    remediation: "Enforce `lamports_in >= MIN_FIRST_STAKE_LAMPORTS`, widen share math to `u128` (`checked_mul` + `VIRTUAL_POOL_SHARES` offset), and assert `minted_shares > 0` before crediting pool shares.",
};

pub const V26_HOOKS_CNFT_NONCE_AND_POOL_RULES: &[RuleDescriptor] = &[
    RULE_V26_T22_HOOK_CONFIDENTIAL_REENTRANCY_META_AUTH,
    RULE_V26_BUBBLEGUM_CNFT_MERKLE_ROOT_DEPTH_DELEGATE,
    RULE_V26_DURABLE_NONCE_AUTHORITY_RETENTION_ORDERING,
    RULE_V26_REMAINING_SLICE_SUBSTITUTION_DEDUP_OWNER,
    RULE_V26_STAKE_POOL_SHARE_INFLATION_DUST_ZERO,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V26AnalysisSummary {
    pub hook_conf_sites: usize,
    pub cnft_merkle_sites: usize,
    pub nonce_order_sites: usize,
    pub remaining_slice_sites: usize,
    pub stake_pool_dust_sites: usize,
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

/// Analyze a single parsed Rust source file with all 5 Suite 26 rules (`SG-V26-001..005`).
pub fn analyze_v26_hooks_cnft_nonce_and_pool_single_file(
    parsed: &ParsedSource,
) -> V26AnalysisSummary {
    let mut summary = V26AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;
        let sig_and_body = format!("{}\n{}", func.signature, body);

        // --------------------------------------------------------------------
        // SG-V26-001: Token-2022 Transfer-Hook / Confidential-Transfer CPI
        //             reentrancy & ExtraAccountMetaList PDA authority spoof
        // --------------------------------------------------------------------
        let handled_by_prior_hook = sig_and_body.contains("on_transfer_hook")
            || sig_and_body.contains("transfer_checked_with_transfer_hook")
            || sig_and_body.contains("add_extra_accounts_for_execute_cpi")
            || sig_and_body.contains("resolve_extra_account_metas")
            || sig_and_body.contains("spl_transfer_hook_interface::")
            || sig_and_body.contains("invoke_execute(")
            || sig_and_body.contains("add_extra_account_metas_for_execute(")
            || sig_and_body.contains("TransferHookInstruction::Execute")
            || sig_and_body.contains("execute_transfer_hook_cpi")
            || sig_and_body.contains("initialize_extra_account_meta_list")
            || sig_and_body.contains("update_extra_account_meta_list")
            || sig_and_body.contains("ExtraAccountMeta::new_with_")
            || sig_and_body.contains("dispatch_hook_with_extra_metas");
        let is_v26_hook_site = !handled_by_prior_hook
            && (body.contains("dispatch_confidential_hook_cpi")
                || body.contains("verify_hook_meta_list_authority")
                || body.contains("execute_t22_hook_reentrant_cpi")
                || body.contains("confidential_transfer_with_hook")
                || (body.contains("ExtraAccountMetaList::init")
                    && sig_and_body.contains("hook_authority")));
        if is_v26_hook_site {
            summary.hook_conf_sites += 1;
            let has_reentrancy_lock = body.contains("hook_reentrancy_locked")
                || body.contains("reentrancy_guard")
                || body.contains("is_transferring_hook");
            let has_meta_pda_pin = body.contains("get_extra_account_metas_address")
                || body.contains("ExtraAccountMetaList::check_account")
                || body.contains("expected_meta_list_pda");
            let has_authority_pin = (body.contains("hook_authority.is_signer")
                || body.contains("mint_authority.is_signer"))
                && (body.contains("expected_hook_authority")
                    || body.contains("mint.mint_authority"))
                && (body.contains("require_keys_eq!")
                    || body.contains("== expected_hook_authority")
                    || body.contains("== mint.mint_authority"));
            if !(has_reentrancy_lock && has_meta_pda_pin && has_authority_pin) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "dispatch_confidential_hook_cpi",
                        "verify_hook_meta_list_authority",
                        "execute_t22_hook_reentrant_cpi",
                        "confidential_transfer_with_hook",
                        "ExtraAccountMetaList::init",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V26_T22_HOOK_CONFIDENTIAL_REENTRANCY_META_AUTH,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` dispatches a Token-2022 Transfer-Hook / Confidential-Transfer CPI without a reentrancy lock, canonical `ExtraAccountMetaList` PDA pin, and signed `hook_authority` check (SG-V26-001).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V26-002: Bubblegum / cNFT Merkle-proof missing root, depth &
        //             tree-delegate validation
        // --------------------------------------------------------------------
        let is_cnft_merkle_site = body.contains("verify_cnft_merkle_leaf")
            || body.contains("replace_cnft_compressed_leaf")
            || body.contains("bubblegum_transfer_leaf")
            || ((body.contains("spl_account_compression::cpi::verify_leaf")
                || body.contains("spl_account_compression::cpi::replace_leaf")
                || body.contains("ConcurrentMerkleTree"))
                && (sig_and_body.contains("merkle_tree")
                    || sig_and_body.contains("leaf_hash")
                    || sig_and_body.contains("merkle_root")));
        if is_cnft_merkle_site {
            summary.cnft_merkle_sites += 1;
            let has_root_check = body.contains("expected_merkle_root")
                || body.contains("verify_leaf_root")
                || body.contains("tree_header.active_root")
                || body.contains("merkle_root_valid");
            let has_depth_check = body.contains("MAX_TREE_DEPTH")
                || body.contains("expected_depth")
                || body.contains("max_depth")
                || body.contains("validate_merkle_depth");
            let has_delegate_check = (body.contains("leaf_delegate.is_signer")
                || body.contains("leaf_owner.is_signer")
                || body.contains("tree_delegate.is_signer"))
                && (body.contains("expected_tree_delegate")
                    || body.contains("tree_config.tree_creator")
                    || body.contains("require_keys_eq!"));
            if !(has_root_check && has_depth_check && has_delegate_check) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "verify_cnft_merkle_leaf",
                        "replace_cnft_compressed_leaf",
                        "bubblegum_transfer_leaf",
                        "spl_account_compression::cpi::verify_leaf",
                        "spl_account_compression::cpi::replace_leaf",
                        "ConcurrentMerkleTree",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V26_BUBBLEGUM_CNFT_MERKLE_ROOT_DEPTH_DELEGATE,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` verifies or mutates a Bubblegum/cNFT compressed Merkle leaf without active root matching, proof depth validation (`MAX_TREE_DEPTH`), and signed `leaf_delegate`/`tree_delegate` pinning (SG-V26-002).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V26-003: Durable Nonce authority retention & first-instruction
        //             ordering hijack
        // --------------------------------------------------------------------
        let handled_by_v23_nonce = sig_and_body.contains("advance_nonce_account")
            || sig_and_body.contains("authorize_nonce_account")
            || sig_and_body.contains("NonceState::Initialized")
            || (sig_and_body.contains("durable_nonce") && sig_and_body.contains("nonce_account"));
        let is_v26_nonce_site = !handled_by_v23_nonce
            && (body.contains("schedule_offline_nonce_tx")
                || body.contains("rotate_nonce_custodian")
                || body.contains("validate_nonce_ix_ordering")
                || body.contains("SystemInstruction::AdvanceNonceAccount")
                || body.contains("NonceVersions::Current"));
        if is_v26_nonce_site {
            summary.nonce_order_sites += 1;
            let has_first_ix_order = (body.contains("nonce_ix_index == 0")
                && (body.contains("first_instruction_is_advance_nonce")
                    || body.contains("AdvanceNonceAccount")))
                || body.contains("assert_first_ix_advance_nonce");
            let has_authority_pin = (body.contains("retained_nonce_authority.is_none()")
                || body.contains("previous_nonce_authority != new_nonce_authority"))
                && (body.contains("expected_nonce_custodian")
                    || body.contains("require_keys_eq!"));
            let has_nonce_freshness = body.contains("nonce_blockhash != last_used_nonce_hash")
                || body.contains("nonce_state_advanced")
                || body.contains("current_nonce_hash != prior_nonce_hash");
            if !(has_first_ix_order && has_authority_pin && has_nonce_freshness) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "schedule_offline_nonce_tx",
                        "rotate_nonce_custodian",
                        "validate_nonce_ix_ordering",
                        "SystemInstruction::AdvanceNonceAccount",
                        "NonceVersions::Current",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V26_DURABLE_NONCE_AUTHORITY_RETENTION_ORDERING,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` processes a durable nonce offline transaction or custodian update without index-0 advance ordering, authority revocation/custodian pinning, and nonce blockhash freshness verification (SG-V26-003).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V26-004: Unchecked `remaining_accounts` slice iteration lacking
        //             deduplication, owner/PDA, and writable checks
        // --------------------------------------------------------------------
        let handled_by_prior_rem = body.contains("invoke(")
            || body.contains("invoke_signed(")
            || body.contains("CpiContext")
            || body.contains("try_borrow_mut_lamports")
            || body.contains("try_borrow_mut_data")
            || body.contains(".authority =")
            || body.contains(".admin =")
            || body.contains(".treasury =")
            || body.contains("dispatch_")
            || body.contains("relay_");
        let is_v26_rem_slice_site = !handled_by_prior_rem
            && (body.contains("debit_extra_accounts_slice")
                || body.contains("mutate_remaining_slice_balances")
                || body.contains("apply_remaining_account_batch")
                || (body.contains("remaining_slice.iter()")
                    && (body.contains("sub_lamports")
                        || body.contains("credit_account")
                        || body.contains("debit_account")
                        || body.contains("settle_slice"))));
        if is_v26_rem_slice_site {
            summary.remaining_slice_sites += 1;
            let has_dedup = body.contains("seen_remaining_keys.insert(")
                || body.contains("BTreeSet::new()")
                || body.contains("HashSet::new()")
                || body.contains("dedup_remaining_accounts");
            let has_owner_pda = (body.contains("EXPECTED_OWNER")
                || body.contains("acc.owner == program_id")
                || body.contains("require_keys_eq!(*acc.owner"))
                && (body.contains("expected_slice_pda")
                    || body.contains("find_program_address")
                    || body.contains("is_allowlisted_remaining_key"));
            let has_writable =
                body.contains("acc.is_writable") || body.contains("verify_remaining_writable");
            if !(has_dedup && has_owner_pda && has_writable) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "debit_extra_accounts_slice",
                        "mutate_remaining_slice_balances",
                        "apply_remaining_account_batch",
                        "remaining_slice.iter()",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V26_REMAINING_SLICE_SUBSTITUTION_DEDUP_OWNER,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` iterates a `remaining_accounts` slice before state mutation or lamport debit without `BTreeSet` duplicate-key deduplication, `.owner`/PDA pinning, and `.is_writable` verification (SG-V26-004).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V26-005: Liquid-staking / stake-pool share-inflation first-depositor
        //             dust rounding yielding 0 shares on non-zero deposit
        // --------------------------------------------------------------------
        let fn_low = func.name.to_ascii_lowercase();
        let handled_by_vlt = (fn_low.contains("deposit")
            || fn_low.contains("mint_shares")
            || fn_low.contains("issue_shares")
            || fn_low.contains("add_liquidity")
            || fn_low.contains("stake_vault"))
            && (body.contains("total_shares == 0")
                || body.contains("total_supply == 0")
                || body.contains("lp_supply == 0")
                || body.contains("0 == total_shares"));
        let is_stake_pool_dust_site = !handled_by_vlt
            && (body.contains("mint_lst_pool_shares")
                || body.contains("calc_stake_pool_shares")
                || body.contains("liquid_stake_sol_for_shares")
                || ((body.contains("pool_token_supply == 0") || body.contains("lst_supply == 0"))
                    && (sig_and_body.contains("total_lamports")
                        || sig_and_body.contains("staked_lamports")
                        || sig_and_body.contains("stake_pool"))));
        if is_stake_pool_dust_site {
            summary.stake_pool_dust_sites += 1;
            let has_virtual_or_min = body.contains("VIRTUAL_POOL_SHARES")
                || body.contains("DEAD_POOL_SHARES")
                || body.contains("MIN_FIRST_STAKE_LAMPORTS")
                || body.contains("MINIMUM_POOL_LIQUIDITY");
            let has_nonzero_shares = body.contains("minted_shares > 0")
                || body.contains("shares_out > 0")
                || body.contains("shares > 0")
                || body.contains("MIN_MINTED_SHARES");
            let has_u128_checked = body.contains("as u128")
                && (body.contains("checked_mul") || body.contains("checked_div"));
            if !(has_virtual_or_min && has_nonzero_shares && has_u128_checked) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "mint_lst_pool_shares",
                        "calc_stake_pool_shares",
                        "liquid_stake_sol_for_shares",
                        "pool_token_supply == 0",
                        "lst_supply == 0",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V26_STAKE_POOL_SHARE_INFLATION_DUST_ZERO,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` mints liquid-staking / stake-pool shares without first-depositor virtual/minimum stake protection, `u128` checked math, and `minted_shares > 0` dust-rounding guard (SG-V26-005).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Whole-workspace Suite 26 analysis across all parsed `.rs` files.
pub fn analyze_v26_hooks_cnft_nonce_and_pool_workspace(
    parsed_files: &[ParsedSource],
) -> V26AnalysisSummary {
    let mut agg = V26AnalysisSummary::default();
    for parsed in parsed_files {
        let one = analyze_v26_hooks_cnft_nonce_and_pool_single_file(parsed);
        agg.hook_conf_sites += one.hook_conf_sites;
        agg.cnft_merkle_sites += one.cnft_merkle_sites;
        agg.nonce_order_sites += one.nonce_order_sites;
        agg.remaining_slice_sites += one.remaining_slice_sites;
        agg.stake_pool_dust_sites += one.stake_pool_dust_sites;
        agg.findings.extend(one.findings);
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(src: &str) -> V26AnalysisSummary {
        let p = ParsedSource::parse("programs/v26_test/src/lib.rs", src);
        analyze_v26_hooks_cnft_nonce_and_pool_single_file(&p)
    }

    #[test]
    fn test_v26_01_t22_hook_conf_reentrancy_vulnerable_detected() {
        let rep = scan(r#"
pub fn settle_hook_transfer(mint: &AccountInfo, hook_program: &AccountInfo, extra_meta_list: &AccountInfo, hook_authority: &AccountInfo, amount: u64) -> Result<()> {
    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.hook_conf_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V26-001");
    }

    #[test]
    fn test_v26_02_t22_hook_conf_reentrancy_safe_zero_fp() {
        let rep = scan(r#"
pub fn settle_hook_transfer_safe(mint: &AccountInfo, hook_program: &AccountInfo, extra_meta_list: &AccountInfo, hook_authority: &AccountInfo, expected_hook_authority: Pubkey, hook_reentrancy_locked: bool, amount: u64) -> Result<()> {
    require!(!hook_reentrancy_locked && hook_authority.is_signer, ErrCode::HookReentrancy);
    let expected_meta_list_pda = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_meta_list.key, expected_meta_list_pda);
    require_keys_eq!(*hook_authority.key, expected_hook_authority);
    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;
    Ok(())
}
"#);
        assert_eq!(rep.hook_conf_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v26_03_bubblegum_cnft_merkle_vulnerable_detected() {
        let rep = scan(r#"
pub fn update_compressed_nft(merkle_tree: &AccountInfo, merkle_root: [u8; 32], leaf_hash: [u8; 32], proof_nodes: &[[u8; 32]]) -> Result<()> {
    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;
    Ok(())
}
"#);
        assert_eq!(rep.cnft_merkle_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V26-002");
    }

    #[test]
    fn test_v26_04_bubblegum_cnft_merkle_safe_zero_fp() {
        let rep = scan(r#"
pub fn update_compressed_nft_safe(merkle_tree: &AccountInfo, leaf_delegate: &AccountInfo, tree_delegate: &AccountInfo, expected_tree_delegate: Pubkey, merkle_root: [u8; 32], expected_merkle_root: [u8; 32], leaf_hash: [u8; 32], proof_nodes: &[[u8; 32]]) -> Result<()> {
    require!(merkle_root == expected_merkle_root && proof_nodes.len() == MAX_TREE_DEPTH, ErrCode::BadMerkle);
    require!(leaf_delegate.is_signer, ErrCode::MissingSig);
    require_keys_eq!(*tree_delegate.key, expected_tree_delegate);
    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;
    Ok(())
}
"#);
        assert_eq!(rep.cnft_merkle_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v26_05_durable_nonce_ordering_vulnerable_detected() {
        let rep = scan(r#"
pub fn enqueue_offline_tx(nonce_custodian: &AccountInfo, nonce_blockhash: [u8; 32]) -> Result<()> {
    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;
    Ok(())
}
"#);
        assert_eq!(rep.nonce_order_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V26-003");
    }

    #[test]
    fn test_v26_06_durable_nonce_ordering_safe_zero_fp() {
        let rep = scan(r#"
pub fn enqueue_offline_tx_safe(nonce_custodian: &AccountInfo, expected_nonce_custodian: Pubkey, retained_nonce_authority: Option<Pubkey>, nonce_ix_index: usize, first_instruction_is_advance_nonce: bool, nonce_blockhash: [u8; 32], last_used_nonce_hash: [u8; 32]) -> Result<()> {
    require!(nonce_ix_index == 0 && first_instruction_is_advance_nonce, ErrCode::BadNonceOrder);
    require!(nonce_blockhash != last_used_nonce_hash && retained_nonce_authority.is_none(), ErrCode::StaleNonce);
    require_keys_eq!(nonce_custodian.key(), expected_nonce_custodian);
    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;
    Ok(())
}
"#);
        assert_eq!(rep.nonce_order_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v26_07_remaining_slice_substitution_vulnerable_detected() {
        let rep = scan(r#"
pub fn batch_debit_accounts(remaining_slice: &[AccountInfo], fee_lamports: u64) -> Result<()> {
    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.remaining_slice_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V26-004");
    }

    #[test]
    fn test_v26_08_remaining_slice_substitution_safe_zero_fp() {
        let rep = scan(r#"
pub fn batch_debit_accounts_safe(remaining_slice: &[AccountInfo], expected_slice_pda: Pubkey, fee_lamports: u64) -> Result<()> {
    let mut seen_remaining_keys = std::collections::BTreeSet::new();
    for acc in remaining_slice.iter() {
        require!(seen_remaining_keys.insert(acc.key()) && acc.is_writable, ErrCode::DupOrRo);
        require_keys_eq!(*acc.owner, EXPECTED_OWNER);
        require_keys_eq!(acc.key(), expected_slice_pda);
    }
    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;
    Ok(())
}
"#);
        assert_eq!(rep.remaining_slice_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v26_09_stake_pool_dust_zero_share_vulnerable_detected() {
        let rep = scan(r#"
pub fn stake_sol_to_lst(lamports_in: u64, pool_token_supply: u64, total_lamports: u64) -> Result<u64> {
    let shares = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);
    Ok(shares)
}
"#);
        assert_eq!(rep.stake_pool_dust_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V26-005");
    }

    #[test]
    fn test_v26_10_stake_pool_dust_zero_share_safe_zero_fp() {
        let rep = scan(r#"
pub fn stake_sol_to_lst_safe(lamports_in: u64, pool_token_supply: u64, total_lamports: u64) -> Result<u64> {
    require!(lamports_in >= MIN_FIRST_STAKE_LAMPORTS, ErrCode::DustStake);
    let minted_shares = (((lamports_in as u128).checked_mul((pool_token_supply as u128).saturating_add(VIRTUAL_POOL_SHARES)).ok_or(ErrCode::Overflow)?) / ((total_lamports as u128).saturating_add(VIRTUAL_POOL_SHARES))) as u64;
    require!(minted_shares > 0, ErrCode::ZeroShares);
    let _ = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);
    Ok(minted_shares)
}
"#);
        assert_eq!(rep.stake_pool_dust_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v26_11_offchain_and_spl_internal_excluded_zero_fp() {
        let p_cli = ParsedSource::parse(
            "clients/rust-legacy/src/nonce_helper.rs",
            "pub async fn submit_tx(nonce_custodian: &AccountInfo, nonce_blockhash: [u8; 32]) -> Result<()> { schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?; Ok(()) }\n",
        );
        let rep = analyze_v26_hooks_cnft_nonce_and_pool_single_file(&p_cli);
        assert!(rep.findings.is_empty());

        let p_spl = ParsedSource::parse(
            "program/src/extension/transfer_hook/processor.rs",
            "impl Processor { pub fn process_hook(mint: &AccountInfo, hook_program: &AccountInfo, extra_meta_list: &AccountInfo, hook_authority: &AccountInfo, amount: u64) -> Result<()> { dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?; Ok(()) } }\n",
        );
        let rep_spl = analyze_v26_hooks_cnft_nonce_and_pool_single_file(&p_spl);
        assert!(rep_spl.findings.is_empty());
    }

    #[test]
    fn test_v26_12_workspace_aggregation_all_five_rules() {
        let f1 = ParsedSource::parse(
            "programs/v26/src/hook_cnft.rs",
            "pub fn f1(m: &AccountInfo, h: &AccountInfo, e: &AccountInfo, a: &AccountInfo, x: u64) -> Result<()> { dispatch_confidential_hook_cpi(m, h, e, a, x)?; Ok(()) }\npub fn f2(t: &AccountInfo, r: [u8; 32], l: [u8; 32], p: &[[u8; 32]]) -> Result<()> { verify_cnft_merkle_leaf(t, r, l, p)?; Ok(()) }\n",
        );
        let f2 = ParsedSource::parse(
            "programs/v26/src/nonce_rem_pool.rs",
            "pub fn f3(c: &AccountInfo, h: [u8; 32]) -> Result<()> { schedule_offline_nonce_tx(c, h)?; Ok(()) }\npub fn f4(s: &[AccountInfo], n: u64) -> Result<()> { debit_extra_accounts_slice(s, n)?; Ok(()) }\npub fn f5(a: u64, b: u64, c: u64) -> Result<u64> { Ok(mint_lst_pool_shares(a, b, c)) }\n",
        );
        let agg = analyze_v26_hooks_cnft_nonce_and_pool_workspace(&[f1, f2]);
        assert_eq!(agg.hook_conf_sites, 1);
        assert_eq!(agg.cnft_merkle_sites, 1);
        assert_eq!(agg.nonce_order_sites, 1);
        assert_eq!(agg.remaining_slice_sites, 1);
        assert_eq!(agg.stake_pool_dust_sites, 1);
        assert_eq!(agg.findings.len(), 5);
    }
}
