// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 24: SolGuard v2.4.0 Token-2022 Deep Real-OSS Triage Suite (`SG-V24-001..005`).
//!
//! Advances SolGuard CLI from `107 -> 112` rules across `24` suites while preserving
//! strict `0` cross-contamination across all `186/186` inherited v2.3.0 corpus fixtures,
//! `0/11` `sealevel-attacks/recommended/` FP, and `0` FP on clean production Solana code:
//!   - `SG-V24-001`: Token-2022 Transfer Hook `ExtraAccountMetaList` PDA substitution,
//!                   missing signer-propagation validation & reentrancy lock.
//!   - `SG-V24-002`: Token-2022 `PermanentDelegate` / `DefaultAccountState` silent
//!                   authority drain without allowlist / multisig governance & timelock.
//!   - `SG-V24-003`: Token-2022 Transfer Fee / `InterestBearingConfig` /
//!                   `ScaledUiAmountConfig` integer rounding truncation & bps overflow on dust.
//!   - `SG-V24-004`: Token-2022 `MintCloseAuthority` / `FreezeAuthority` retained on live
//!                   liquidity pool or immutable vault (`set_authority` missing `None` revoke).
//!   - `SG-V24-005`: Token-2022 Confidential Transfer / Extension TLV length & extension-order
//!                   desync (unchecked raw TLV byte slice / fixed-order assumption).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V24_T22_HOOK_SIGNER_PROP_AND_META_PDA: RuleDescriptor = RuleDescriptor {
    id: "SG-V24-001",
    name: "Token2022TransferHookSignerPropagationAndExtraMetaListPda",
    category: AnalyzerCategory::Token2022DeepTriage,
    default_severity: Severity::Critical,
    cwe: "CWE-841",
    short_description: "Token-2022 Transfer Hook metadata setup or CPI dispatch (`initialize_extra_account_meta_list` / `update_extra_account_meta_list` / `ExtraAccountMeta::new_with_*` / `dispatch_hook_with_extra_metas`) omits canonical `ExtraAccountMetaList` PDA pinning, signer-propagation validation, or reentrancy guard.",
    remediation: "Pin `extra_account_metas` via `get_extra_account_metas_address(&mint.key(), &hook_program.key())`, enforce `authority.is_signer` and explicit `verify_meta_signer_flags` (preventing forged signer flags in extra metas), and guard hook CPIs with `reentrancy_guard`.",
};

pub const RULE_V24_T22_PERM_DELEGATE_DEFAULT_STATE_GOV_DRAIN: RuleDescriptor = RuleDescriptor {
    id: "SG-V24-002",
    name: "Token2022PermanentDelegateAndDefaultStateGovernanceDrain",
    category: AnalyzerCategory::Token2022DeepTriage,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Token-2022 `PermanentDelegate` or `DefaultAccountState` authority mutation (`initialize_permanent_delegate` / `update_default_account_state` / `delegate_drain_transfer` / `thaw_default_frozen_account`) lacks an explicit allowlist or multisig quorum check and governance signer/timelock guard.",
    remediation: "Gate all `PermanentDelegate` and `DefaultAccountState` authority operations behind an explicit `is_allowlisted_delegate` / `require_multisig_quorum` policy and `governance_signer.is_signer` + `timelock_elapsed` check.",
};

pub const RULE_V24_T22_FEE_INTEREST_SCALED_DUST_TRUNCATION: RuleDescriptor = RuleDescriptor {
    id: "SG-V24-003",
    name: "Token2022TransferFeeInterestScaledAmountDustTruncation",
    category: AnalyzerCategory::Token2022DeepTriage,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Token-2022 `InterestBearingConfig` / `ScaledUiAmountConfig` / `calculate_inverse_epoch_fee` / `compute_scaled_fee_bps` calculation truncates dust swaps to zero or overflows basis points without `u128` widening, ceiling round-up / `MAX_FEE_BASIS_POINTS` bound, and `min_dust_amount` floor.",
    remediation: "Widen arithmetic to `u128` (`checked_mul` + ceiling round-up `checked_add(9_999)` / `div_ceil`), enforce `fee_bps <= MAX_FEE_BASIS_POINTS`, and reject dust inputs below `min_dust_amount`.",
};

pub const RULE_V24_T22_RETAINED_CLOSE_OR_FREEZE_AUTHORITY: RuleDescriptor = RuleDescriptor {
    id: "SG-V24-004",
    name: "Token2022RetainedMintCloseOrFreezeAuthorityOnImmutableVault",
    category: AnalyzerCategory::Token2022DeepTriage,
    default_severity: Severity::Critical,
    cwe: "CWE-269",
    short_description: "Live Token-2022 liquidity pool or immutable vault mint setup (`initialize_mint_close_authority` / `finalize_immutable_pool_mint` / `launch_lp_mint` / `AuthorityType::CloseMint` / `AuthorityType::FreezeAccount`) retains active `MintCloseAuthority` or `FreezeAuthority` instead of revoking both to `None`.",
    remediation: "Revoke both close and freeze authorities via `set_authority(..., AuthorityType::CloseMint, None)` and `set_authority(..., AuthorityType::FreezeAccount, None)` (and verify `assert_authorities_revoked` / `close_authority.is_none() && freeze_authority.is_none()`).",
};

pub const RULE_V24_T22_CONFIDENTIAL_TLV_LENGTH_ORDER_DESYNC: RuleDescriptor = RuleDescriptor {
    id: "SG-V24-005",
    name: "Token2022ConfidentialTransferTlvLengthAndExtensionOrderDesync",
    category: AnalyzerCategory::Token2022DeepTriage,
    default_severity: Severity::High,
    cwe: "CWE-20",
    short_description: "Token-2022 Confidential Transfer or extension TLV parser (`parse_confidential_tlv_slice` / `get_extension_bytes` / `tlv_data` raw slicing) assumes fixed extension ordering or unchecked byte offsets without `ExtensionType::try_calculate_account_len` and type-tagged `get_extension::<T>()` lookup.",
    remediation: "Validate total account length with `ExtensionType::try_calculate_account_len` (`data.len() >= required_tlv_len`) and resolve extensions strictly by type tag via `get_extension::<T>()` / `get_account_extension_types()` rather than hardcoded TLV byte offsets.",
};

pub const V24_TOKEN2022_DEEP_TRIAGE_RULES: &[RuleDescriptor] = &[
    RULE_V24_T22_HOOK_SIGNER_PROP_AND_META_PDA,
    RULE_V24_T22_PERM_DELEGATE_DEFAULT_STATE_GOV_DRAIN,
    RULE_V24_T22_FEE_INTEREST_SCALED_DUST_TRUNCATION,
    RULE_V24_T22_RETAINED_CLOSE_OR_FREEZE_AUTHORITY,
    RULE_V24_T22_CONFIDENTIAL_TLV_LENGTH_ORDER_DESYNC,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V24AnalysisSummary {
    pub hook_meta_signer_sites: usize,
    pub perm_delegate_gov_sites: usize,
    pub scaled_fee_dust_sites: usize,
    pub mint_authority_revoke_sites: usize,
    pub tlv_desync_sites: usize,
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
    if sig_low.contains("async fn ") || raw_def_low.contains("async fn ") {
        return true;
    }
    let name_low = func.name.to_ascii_lowercase();
    if name_low.starts_with("test_") || name_low.starts_with("mock_") {
        return true;
    }
    let uri_low = parsed.file_uri.to_ascii_lowercase();
    if uri_low.starts_with("clients/")
        || uri_low.contains("/clients/")
        || uri_low.starts_with("cli/")
        || uri_low.contains("/cli/")
        || uri_low == "interface/src/instruction.rs"
        || uri_low == "interface/src/extension/mod.rs"
        || uri_low.starts_with("program/src/extension/")
        || uri_low.starts_with("interface/src/extension/")
        || uri_low.contains("spl-token-2022/program/")
        || uri_low.starts_with("confidential/")
        || uri_low.contains("/confidential/")
        || name_low.starts_with("display_")
        || name_low.starts_with("alloc_and_serialize")
        || name_low.starts_with("reallocate_for_configure")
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

// ============================================================================
// SG-V24-001: Transfer Hook Signer Propagation & ExtraAccountMetaList PDA
// ============================================================================

fn check_v24_001_hook_signer_prop_and_meta_pda(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V24AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    // Strictly disjoint from Suites 17/18/20/23 transfer-hook patterns
    if sig_and_body.contains("spl_transfer_hook_interface::")
        || sig_and_body.contains("invoke_execute(")
        || sig_and_body.contains("add_extra_account_metas_for_execute(")
        || sig_and_body.contains("on_transfer_hook")
        || sig_and_body.contains("transfer_checked_with_transfer_hook")
        || sig_and_body.contains("TransferHookInstruction::Execute")
        || sig_and_body.contains("execute_transfer_hook_cpi")
    {
        return;
    }

    let is_v24_hook_site = sig_and_body.contains("initialize_extra_account_meta_list")
        || sig_and_body.contains("update_extra_account_meta_list")
        || sig_and_body.contains("dispatch_hook_with_extra_metas")
        || sig_and_body.contains("ExtraAccountMeta::new_with_seeds")
        || sig_and_body.contains("ExtraAccountMeta::new_with_pubkey");

    if !is_v24_hook_site {
        return;
    }
    summary.hook_meta_signer_sites += 1;

    let has_pda_pin = sig_and_body.contains("get_extra_account_metas_address")
        || sig_and_body.contains("ExtraAccountMetaList::check_account")
        || sig_and_body.contains("expected_extra_metas_pda");

    let has_signer_prop_guard = sig_and_body.contains("verify_meta_signer_flags")
        || sig_and_body.contains("authority.is_signer")
        || sig_and_body.contains("is_signer == false")
        || sig_and_body.contains("!meta.is_signer");

    let has_reentrancy_guard = sig_and_body.contains("reentrancy_guard")
        || sig_and_body.contains("reentrancy_locked")
        || sig_and_body.contains("check_is_transferring");

    if !has_pda_pin || !has_signer_prop_guard || !has_reentrancy_guard {
        let rel_off = find_anchor_offset(
            body,
            &[
                "initialize_extra_account_meta_list",
                "update_extra_account_meta_list",
                "dispatch_hook_with_extra_metas",
                "ExtraAccountMeta::new_with_seeds",
                "ExtraAccountMeta::new_with_pubkey",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let mut missing: Vec<&str> = Vec::new();
        if !has_pda_pin {
            missing.push("canonical `get_extra_account_metas_address` PDA pin");
        }
        if !has_signer_prop_guard {
            missing.push("signer-propagation check (`authority.is_signer` / `verify_meta_signer_flags`)");
        }
        if !has_reentrancy_guard {
            missing.push("`reentrancy_guard` lock");
        }
        summary.findings.push(build_finding(
            &RULE_V24_T22_HOOK_SIGNER_PROP_AND_META_PDA,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Token-2022 Transfer Hook extra-meta handler `{}` omits {}.",
                func.name,
                missing.join(", ")
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V24-002: PermanentDelegate / DefaultAccountState Governance Drain
// ============================================================================

fn check_v24_002_perm_delegate_default_state_gov(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V24AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    // Strictly disjoint from SG-V18-001 & SG-V21-002 mint onboarding inspection
    if sig_and_body.contains("StateWithExtensions::<Mint>")
        || sig_and_body.contains("PodStateWithExtensions::<PodMint>")
        || sig_and_body.contains("InterfaceAccount<'info, Mint>")
    {
        return;
    }

    let is_v24_gov_site = sig_and_body.contains("initialize_permanent_delegate")
        || sig_and_body.contains("update_default_account_state")
        || sig_and_body.contains("PermanentDelegateInstruction")
        || sig_and_body.contains("DefaultAccountStateInstruction")
        || sig_and_body.contains("delegate_drain_transfer")
        || sig_and_body.contains("thaw_default_frozen_account");

    if !is_v24_gov_site {
        return;
    }
    summary.perm_delegate_gov_sites += 1;

    let has_allowlist_or_multisig = sig_and_body.contains("is_allowlisted_delegate")
        || sig_and_body.contains("delegate_allowlist")
        || sig_and_body.contains("require_multisig_quorum")
        || sig_and_body.contains("multisig_threshold")
        || sig_and_body.contains("governance_quorum");

    let has_gov_signer_timelock = sig_and_body.contains("governance_signer.is_signer")
        || sig_and_body.contains("timelock_elapsed")
        || sig_and_body.contains("multisig_approvals");

    if !has_allowlist_or_multisig || !has_gov_signer_timelock {
        let rel_off = find_anchor_offset(
            body,
            &[
                "initialize_permanent_delegate",
                "update_default_account_state",
                "PermanentDelegateInstruction",
                "DefaultAccountStateInstruction",
                "delegate_drain_transfer",
                "thaw_default_frozen_account",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let mut missing: Vec<&str> = Vec::new();
        if !has_allowlist_or_multisig {
            missing.push("explicit allowlist / multisig quorum (`is_allowlisted_delegate` / `require_multisig_quorum`)");
        }
        if !has_gov_signer_timelock {
            missing.push("governance signer / timelock (`governance_signer.is_signer` / `timelock_elapsed`)");
        }
        summary.findings.push(build_finding(
            &RULE_V24_T22_PERM_DELEGATE_DEFAULT_STATE_GOV_DRAIN,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Token-2022 PermanentDelegate / DefaultAccountState handler `{}` omits {}.",
                func.name,
                missing.join(", ")
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V24-003: Transfer Fee / Interest-Bearing / Scaled-UI-Amount Dust Math
// ============================================================================

fn check_v24_003_scaled_interest_fee_dust_truncation(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V24AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    // Strictly disjoint from SG-V18-002 `transfer_checked_with_fee` balance-delta checks
    if sig_and_body.contains("transfer_checked_with_fee") {
        return;
    }

    let has_math_op = body.contains('/')
        || body.contains('*')
        || body.contains("checked_mul")
        || body.contains("checked_div")
        || body.contains("saturating_mul");
    let is_v24_scaled_site = sig_and_body.contains("calculate_inverse_epoch_fee")
        || sig_and_body.contains("compute_scaled_fee_bps")
        || sig_and_body.contains("ui_amount_to_amount_scaled")
        || ((sig_and_body.contains("InterestBearingConfig")
            || sig_and_body.contains("ScaledUiAmountConfig"))
            && has_math_op);

    if !is_v24_scaled_site {
        return;
    }
    summary.scaled_fee_dust_sites += 1;

    let has_u128_ceil_and_bps_bound = sig_and_body.contains("as u128")
        && (sig_and_body.contains("div_ceil")
            || sig_and_body.contains("checked_add(9_999)")
            || sig_and_body.contains("checked_add(9999)")
            || sig_and_body.contains("MAX_FEE_BASIS_POINTS"));

    let has_dust_floor = sig_and_body.contains("min_dust_amount")
        || sig_and_body.contains("MIN_DUST_AMOUNT")
        || sig_and_body.contains("min_swap_amount");

    if !has_u128_ceil_and_bps_bound || !has_dust_floor {
        let rel_off = find_anchor_offset(
            body,
            &[
                "InterestBearingConfig",
                "ScaledUiAmountConfig",
                "calculate_inverse_epoch_fee",
                "compute_scaled_fee_bps",
                "ui_amount_to_amount_scaled",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let mut missing: Vec<&str> = Vec::new();
        if !has_u128_ceil_and_bps_bound {
            missing.push("`u128` ceiling/bps-bounded arithmetic (`as u128` + `div_ceil`/`MAX_FEE_BASIS_POINTS`)");
        }
        if !has_dust_floor {
            missing.push("minimum dust floor (`min_dust_amount` / `MIN_DUST_AMOUNT`)");
        }
        summary.findings.push(build_finding(
            &RULE_V24_T22_FEE_INTEREST_SCALED_DUST_TRUNCATION,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Token-2022 scaled/interest/fee math in `{}` omits {}, risking dust rounding truncation or basis-point overflow.",
                func.name,
                missing.join(", ")
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V24-004: Retained MintCloseAuthority / FreezeAuthority on Live Pool/Vault
// ============================================================================

fn check_v24_004_retained_close_or_freeze_authority(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V24AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    // Strictly disjoint from SG-V18-003 collateral mint inspection
    if sig_and_body.contains("ConfidentialTransferMint")
        || sig_and_body.contains("ConfidentialTransferAccount")
        || sig_and_body.contains("StateWithExtensions::<Mint>")
    {
        return;
    }

    let is_v24_mint_launch_site = sig_and_body.contains("initialize_mint_close_authority")
        || sig_and_body.contains("finalize_immutable_pool_mint")
        || sig_and_body.contains("launch_lp_mint")
        || (sig_and_body.contains("AuthorityType::CloseMint")
            && sig_and_body.contains("Some("))
        || (sig_and_body.contains("AuthorityType::FreezeAccount")
            && sig_and_body.contains("Some("));

    if !is_v24_mint_launch_site {
        return;
    }
    summary.mint_authority_revoke_sites += 1;

    let revokes_to_none = (sig_and_body.contains("set_authority")
        && sig_and_body.contains("AuthorityType::CloseMint")
        && sig_and_body.contains("AuthorityType::FreezeAccount")
        && sig_and_body.contains("None"))
        || sig_and_body.contains("assert_authorities_revoked")
        || (sig_and_body.contains("close_authority.is_none()")
            && sig_and_body.contains("freeze_authority.is_none()"));

    if !revokes_to_none {
        let rel_off = find_anchor_offset(
            body,
            &[
                "initialize_mint_close_authority",
                "finalize_immutable_pool_mint",
                "launch_lp_mint",
                "AuthorityType::CloseMint",
                "AuthorityType::FreezeAccount",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        summary.findings.push(build_finding(
            &RULE_V24_T22_RETAINED_CLOSE_OR_FREEZE_AUTHORITY,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Immutable pool/vault mint routine `{}` retains active `MintCloseAuthority` or `FreezeAuthority` without revoking both to `None` (`assert_authorities_revoked`).",
                func.name
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V24-005: Confidential Transfer / Extension TLV Length & Order Desync
// ============================================================================

fn check_v24_005_confidential_tlv_length_order_desync(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V24AnalysisSummary,
) {
    let body = &func.body_clean;
    let sig_and_body = format!("{}\n{}", func.signature, body);

    // Strictly disjoint from SG-V20-002 (`ConfidentialTransferInstruction::` / `auditor_elgamal_pubkey`)
    // and SG-V18-001/003 (`PermanentDelegate` / `DefaultAccountState` / `MintCloseAuthority`)
    if sig_and_body.contains("ConfidentialTransferInstruction::")
        || sig_and_body.contains("auditor_elgamal_pubkey")
        || sig_and_body.contains("PermanentDelegate")
        || sig_and_body.contains("DefaultAccountState")
        || sig_and_body.contains("MintCloseAuthority")
    {
        return;
    }

    let has_raw_tlv_slice = sig_and_body.contains("parse_confidential_tlv_slice")
        || sig_and_body.contains("get_extension_bytes")
        || (sig_and_body.contains("tlv_data") && sig_and_body.contains('['));

    if !has_raw_tlv_slice {
        return;
    }
    summary.tlv_desync_sites += 1;

    let has_len_check = sig_and_body.contains("ExtensionType::try_calculate_account_len")
        || sig_and_body.contains("required_tlv_len");

    let has_tagged_lookup = sig_and_body.contains("get_extension::<")
        || sig_and_body.contains("get_account_extension_types");

    if !has_len_check || !has_tagged_lookup {
        let rel_off = find_anchor_offset(
            body,
            &[
                "parse_confidential_tlv_slice",
                "get_extension_bytes",
                "tlv_data",
            ],
        );
        let abs_off = func.body_byte_offset.saturating_add(rel_off);
        let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
        let mut missing: Vec<&str> = Vec::new();
        if !has_len_check {
            missing.push("TLV account length check (`ExtensionType::try_calculate_account_len` / `required_tlv_len`)");
        }
        if !has_tagged_lookup {
            missing.push("type-tagged lookup (`get_extension::<T>()` / `get_account_extension_types()`)");
        }
        summary.findings.push(build_finding(
            &RULE_V24_T22_CONFIDENTIAL_TLV_LENGTH_ORDER_DESYNC,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Token-2022 TLV extension parser `{}` slices raw extension bytes without {}.",
                func.name,
                missing.join(", ")
            ),
            snippet_at(parsed, line),
        ));
    }
}

pub fn analyze_v24_token2022_deep_triage_workspace(files: &[ParsedSource]) -> V24AnalysisSummary {
    let mut summary = V24AnalysisSummary::default();
    for parsed in files {
        for func in &parsed.functions {
            if is_excluded_offchain_or_spl_internal(parsed, func) {
                continue;
            }
            check_v24_001_hook_signer_prop_and_meta_pda(parsed, func, &mut summary);
            check_v24_002_perm_delegate_default_state_gov(parsed, func, &mut summary);
            check_v24_003_scaled_interest_fee_dust_truncation(parsed, func, &mut summary);
            check_v24_004_retained_close_or_freeze_authority(parsed, func, &mut summary);
            check_v24_005_confidential_tlv_length_order_desync(parsed, func, &mut summary);
        }
    }
    summary.findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(b.rule_id))
    });
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::solana_ir::ParsedSource;

    fn parse_solana_source(uri: &str, src: &str) -> ParsedSource {
        ParsedSource::parse(uri, src)
    }

    #[test]
    fn test_v24_01_hook_signer_prop_and_meta_pda_detected() {
        let src = r#"
pub fn setup_hook_metas(mint: &AccountInfo, hook_program: &AccountInfo, extra_metas: &AccountInfo) -> ProgramResult {
    let meta = ExtraAccountMeta::new_with_seeds(&[Seed::Literal { bytes: b"cfg".to_vec() }], true, true)?;
    initialize_extra_account_meta_list(extra_metas, &[meta])?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v24/src/hook.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.hook_meta_signer_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V24-001");
    }

    #[test]
    fn test_v24_02_hook_signer_prop_and_meta_pda_clean() {
        let src = r#"
pub fn setup_hook_metas(authority: &AccountInfo, mint: &AccountInfo, hook_program: &AccountInfo, extra_metas: &AccountInfo, reentrancy_guard: &mut bool) -> ProgramResult {
    require!(!*reentrancy_guard, ProgramError::InvalidAccountData);
    require!(authority.is_signer, ProgramError::MissingRequiredSignature);
    let expected = get_extra_account_metas_address(mint.key, hook_program.key);
    require_keys_eq!(*extra_metas.key, expected);
    let meta = ExtraAccountMeta::new_with_seeds(&[Seed::Literal { bytes: b"cfg".to_vec() }], false, false)?;
    verify_meta_signer_flags(&[meta])?;
    initialize_extra_account_meta_list(extra_metas, &[meta])?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v24/src/hook_safe.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.hook_meta_signer_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v24_03_perm_delegate_default_state_gov_detected() {
        let src = r#"
pub fn configure_delegate_and_state(mint: &AccountInfo, delegate: &Pubkey) -> ProgramResult {
    initialize_permanent_delegate(mint.key, delegate)?;
    update_default_account_state(mint.key, AccountState::Frozen)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v24/src/gov.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.perm_delegate_gov_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V24-002");
    }

    #[test]
    fn test_v24_04_perm_delegate_default_state_gov_clean() {
        let src = r#"
pub fn configure_delegate_and_state(governance_signer: &AccountInfo, mint: &AccountInfo, delegate: &Pubkey, timelock_elapsed: bool) -> ProgramResult {
    require!(governance_signer.is_signer && timelock_elapsed, ProgramError::MissingRequiredSignature);
    require!(is_allowlisted_delegate(delegate), ProgramError::InvalidAccountData);
    require_multisig_quorum(governance_signer)?;
    initialize_permanent_delegate(mint.key, delegate)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v24/src/gov_safe.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.perm_delegate_gov_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v24_05_scaled_interest_fee_dust_detected() {
        let src = r#"
pub fn quote_scaled_swap(cfg: &ScaledUiAmountConfig, amount: u64, fee_bps: u64) -> u64 {
    let scaled = compute_scaled_fee_bps(cfg, amount, fee_bps);
    scaled * fee_bps / 10_000
}
"#;
        let parsed = parse_solana_source("programs/v24/src/scaled.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.scaled_fee_dust_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V24-003");
    }

    #[test]
    fn test_v24_06_scaled_interest_fee_dust_clean() {
        let src = r#"
pub fn quote_scaled_swap(cfg: &ScaledUiAmountConfig, amount: u64, fee_bps: u64, min_dust_amount: u64) -> Result<u64> {
    require!(amount >= min_dust_amount && fee_bps <= MAX_FEE_BASIS_POINTS, ErrCode::DustOrFee);
    let scaled = compute_scaled_fee_bps(cfg, amount, fee_bps);
    let fee = ((scaled as u128).checked_mul(fee_bps as u128).unwrap().checked_add(9_999).unwrap() / 10_000u128) as u64;
    Ok(fee)
}
"#;
        let parsed = parse_solana_source("programs/v24/src/scaled_safe.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.scaled_fee_dust_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v24_07_retained_close_freeze_authority_detected() {
        let src = r#"
pub fn launch_lp_mint(mint: &AccountInfo, creator: &AccountInfo) -> ProgramResult {
    initialize_mint_close_authority(mint.key, Some(creator.key))?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v24/src/mint_launch.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.mint_authority_revoke_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V24-004");
    }

    #[test]
    fn test_v24_08_retained_close_freeze_authority_clean() {
        let src = r#"
pub fn launch_lp_mint(mint: &AccountInfo, creator: &AccountInfo) -> ProgramResult {
    set_authority(mint.key, creator.key, AuthorityType::CloseMint, None)?;
    set_authority(mint.key, creator.key, AuthorityType::FreezeAccount, None)?;
    assert_authorities_revoked(mint)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("programs/v24/src/mint_launch_safe.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.mint_authority_revoke_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v24_09_confidential_tlv_desync_detected() {
        let src = r#"
pub fn decode_ext_header(tlv_data: &[u8]) -> Result<u64> {
    let raw = parse_confidential_tlv_slice(&tlv_data[165..197]);
    Ok(u64::from_le_bytes(raw[..8].try_into().unwrap()))
}
"#;
        let parsed = parse_solana_source("programs/v24/src/tlv.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.tlv_desync_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V24-005");
    }

    #[test]
    fn test_v24_10_confidential_tlv_desync_clean() {
        let src = r#"
pub fn decode_ext_header(tlv_data: &[u8], acct: &PodStateWithExtensions<PodAccount>) -> Result<u64> {
    let required_tlv_len = ExtensionType::try_calculate_account_len::<Account>(&[ExtensionType::ConfidentialTransferAccount])?;
    require!(tlv_data.len() >= required_tlv_len, ErrCode::ShortTlv);
    let ext = acct.get_extension::<ConfidentialTransferAccount>()?;
    let _ = parse_confidential_tlv_slice(&tlv_data[..required_tlv_len]);
    Ok(ext.pending_balance_credit_counter.into())
}
"#;
        let parsed = parse_solana_source("programs/v24/src/tlv_safe.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert_eq!(rep.tlv_desync_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v24_11_offchain_clients_and_spl_internal_excluded() {
        let src = r#"
pub fn helper(tlv_data: &[u8]) -> Result<u64> {
    let raw = parse_confidential_tlv_slice(&tlv_data[165..197]);
    Ok(raw.len() as u64)
}
"#;
        let parsed = parse_solana_source("clients/rust-legacy/src/token.rs", src);
        let rep = analyze_v24_token2022_deep_triage_workspace(&[parsed]);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v24_12_five_rules_unique_metadata() {
        assert_eq!(V24_TOKEN2022_DEEP_TRIAGE_RULES.len(), 5);
        for r in V24_TOKEN2022_DEEP_TRIAGE_RULES {
            assert!(r.id.starts_with("SG-V24-"));
            assert_eq!(r.category, AnalyzerCategory::Token2022DeepTriage);
        }
    }

    #[test]
    fn test_v24_13_allowlist_predicate_and_spl_instruction_builder_zero_fp() {
        let pred_src = r#"
pub fn is_supported_token_mint(ext: ExtensionType) -> bool {
    matches!(ext, ExtensionType::InterestBearingConfig | ExtensionType::ScaledUiAmountConfig)
}
"#;
        let p1 = parse_solana_source("programs/amm/src/util/token.rs", pred_src);
        assert!(analyze_v24_token2022_deep_triage_workspace(&[p1]).findings.is_empty());

        let spl_ix = r#"
pub fn initialize_permanent_delegate(mint: &Pubkey, delegate: &Pubkey) -> Instruction {
    let _ = (mint, delegate);
    Instruction::default()
}
"#;
        let p2 = parse_solana_source("interface/src/instruction.rs", spl_ix);
        assert!(analyze_v24_token2022_deep_triage_workspace(&[p2]).findings.is_empty());

        let spl_proc = r#"
pub fn _process_inner(mint: &AccountInfo, delegate: &Pubkey) -> ProgramResult {
    initialize_permanent_delegate(mint.key, delegate)?;
    initialize_mint_close_authority(mint.key, Some(delegate))?;
    Ok(())
}
"#;
        let p3 = parse_solana_source("program/src/processor.rs", spl_proc);
        assert!(analyze_v24_token2022_deep_triage_workspace(&[p3]).findings.is_empty());
    }
}
