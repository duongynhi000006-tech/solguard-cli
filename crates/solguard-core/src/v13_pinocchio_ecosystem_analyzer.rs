// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 13: Pinocchio, Token-2022 Withheld-Fee/Confidential, ALT Deactivation,
//! Pyth Pull-Oracle, SPL StakePool & BPF Loader Upgradeable Exploit Guards (`SG-V13-001..008`).
//!
//! - `SG-V13-001`: Pinocchio raw `AccountInfo` duplicate mutable borrow aliasing
//! - `SG-V13-002`: Pinocchio unchecked raw lamport drain (missing signer + owner checks)
//! - `SG-V13-003`: Token-2022 `TransferFeeConfig` withheld-fee harvest/config bypass
//! - `SG-V13-004`: Token-2022 `ConfidentialTransfer` mint-authority / auditor escalation
//! - `SG-V13-005`: Address Lookup Table (ALT) stale deactivation or owner spoofing
//! - `SG-V13-006`: Pyth Pull-Oracle (`PriceFeedMessage` / `VerificationLevel`) staleness/confidence omission
//! - `SG-V13-007`: SPL StakePool `ValidatorList` index confusion & unverified vote account
//! - `SG-V13-008`: `bpf_loader_upgradeable` missing `ProgramData` / `upgrade_authority_address` check
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, AnalyzerCategory, Finding, ParsedFunction, ParsedSource, RuleDescriptor,
    Severity,
};

pub const RULE_V13_PINOCCHIO_BORROW_MUT_ALIASING: RuleDescriptor = RuleDescriptor {
    id: "SG-V13-001",
    name: "PinocchioBorrowMutAliasing",
    category: AnalyzerCategory::PinocchioAndEcosystem2026,
    default_severity: Severity::Critical,
    cwe: "CWE-362",
    short_description: "Pinocchio raw `AccountInfo` handler borrows mutable data or lamports across multiple accounts without enforcing key inequality (`a.key() != b.key()`), permitting aliasing corruption or unchecked UB.",
    remediation: "Enforce `if src.key() == dst.key() { return Err(ProgramError::InvalidArgument); }` before calling `try_borrow_mut_data` / `borrow_mut_data_unchecked` or `borrow_mut_lamports_unchecked` on paired Pinocchio accounts.",
};

pub const RULE_V13_PINOCCHIO_UNCHECKED_LAMPORT_DRAIN: RuleDescriptor = RuleDescriptor {
    id: "SG-V13-002",
    name: "PinocchioUncheckedLamportDrain",
    category: AnalyzerCategory::PinocchioAndEcosystem2026,
    default_severity: Severity::Critical,
    cwe: "CWE-862",
    short_description: "Pinocchio handler directly subtracts or transfers lamports from a raw `AccountInfo` without verifying both authority `is_signer()` and `is_owned_by(program_id)`.",
    remediation: "Verify both `authority.is_signer()` and `source.is_owned_by(program_id)` (plus checked subtraction) before mutating lamports via `try_borrow_mut_lamports` or `borrow_mut_lamports_unchecked`.",
};

pub const RULE_V13_T22_WITHHELD_FEE_BYPASS: RuleDescriptor = RuleDescriptor {
    id: "SG-V13-003",
    name: "Token2022WithheldFeeHarvestBypass",
    category: AnalyzerCategory::PinocchioAndEcosystem2026,
    default_severity: Severity::High,
    cwe: "CWE-285",
    short_description: "Token-2022 `TransferFeeConfig` withheld-fee harvest, withdrawal, or fee-rate update lacks both verified `withdraw_withheld_authority`/`transfer_fee_config_authority` signer and `maximum_fee`/withheld bounds.",
    remediation: "Enforce signer equality against `TransferFeeConfig.withdraw_withheld_authority` (or `transfer_fee_config_authority`) and validate `maximum_fee` / `withheld_amount` bounds before harvesting or mutating fees.",
};

pub const RULE_V13_T22_CONFIDENTIAL_TRANSFER_ESCALATION: RuleDescriptor = RuleDescriptor {
    id: "SG-V13-004",
    name: "Token2022ConfidentialTransferAuthorityEscalation",
    category: AnalyzerCategory::PinocchioAndEcosystem2026,
    default_severity: Severity::Critical,
    cwe: "CWE-269",
    short_description: "Token-2022 `ConfidentialTransfer` mint/account onboarding or configuration omits `auditor_elgamal_pubkey` / `auto_approve_new_accounts` and mint-authority validation, enabling silent custody/authority escalation.",
    remediation: "Either reject `ExtensionType::ConfidentialTransferMint` for custody vaults, or enforce signer authorization plus explicit `auto_approve_new_accounts` and `auditor_elgamal_pubkey` policy validation.",
};

pub const RULE_V13_ALT_STALE_OR_SPOOFED_ACCOUNT: RuleDescriptor = RuleDescriptor {
    id: "SG-V13-005",
    name: "AltStaleAccountOrDeactivationSpoofing",
    category: AnalyzerCategory::PinocchioAndEcosystem2026,
    default_severity: Severity::High,
    cwe: "CWE-345",
    short_description: "Address Lookup Table (ALT) account is deserialized or resolved without verifying `address_lookup_table` program ownership and `deactivation_slot == u64::MAX` active status.",
    remediation: "Verify `alt_account.owner == &address_lookup_table::program::ID` (or pinned expected ALT key) and confirm `table.meta.deactivation_slot == u64::MAX` / `is_active` before trusting resolved addresses.",
};

pub const RULE_V13_PYTH_PULL_ORACLE_OMISSION: RuleDescriptor = RuleDescriptor {
    id: "SG-V13-006",
    name: "PythPullOracleConfidenceOrStalenessOmission",
    category: AnalyzerCategory::PinocchioAndEcosystem2026,
    default_severity: Severity::Critical,
    cwe: "CWE-613",
    short_description: "Pyth Pull-Oracle receiver (`pyth_solana_receiver_sdk` / `PriceFeedMessage` / `VerificationLevel`) consumes a price update without enforcing all three: `VerificationLevel::Full`, staleness window (`max_age`), and confidence ratio (`conf`).",
    remediation: "Require `VerificationLevel::Full`, call `get_price_no_older_than(&clock, max_age, &feed_id)` with bounded `max_age`, and enforce a strict confidence ratio cap (`price.conf * 10_000 <= price_u64 * max_conf_bps`).",
};

pub const RULE_V13_STAKE_POOL_VALIDATOR_LIST_CONFUSION: RuleDescriptor = RuleDescriptor {
    id: "SG-V13-007",
    name: "SplStakePoolValidatorListIndexConfusion",
    category: AnalyzerCategory::PinocchioAndEcosystem2026,
    default_severity: Severity::High,
    cwe: "CWE-843",
    short_description: "SPL StakePool `ValidatorList` handler indexes or mutates validator stake info without verifying `validator_list.key() == stake_pool.validator_list` and matching `vote_account_address` + `StakeStatus::Active`.",
    remediation: "Verify `require_keys_eq!(validator_list.key(), stake_pool.validator_list)` and match `validator_info.vote_account_address == expected_vote.key()` with `StakeStatus::Active` before delegating or withdrawing.",
};

pub const RULE_V13_BPF_LOADER_UPGRADEABLE_AUTHORITY: RuleDescriptor = RuleDescriptor {
    id: "SG-V13-008",
    name: "BpfLoaderUpgradeableMissingAuthorityCheck",
    category: AnalyzerCategory::PinocchioAndEcosystem2026,
    default_severity: Severity::Critical,
    cwe: "CWE-285",
    short_description: "Handler using `bpf_loader_upgradeable` (`ProgramData` / `upgrade_authority_address` / `set_upgrade_authority`) omits `bpf_loader_upgradeable::ID` ownership/PDA derivation or signer equality against `upgrade_authority_address`.",
    remediation: "Verify `programdata.owner == &bpf_loader_upgradeable::ID` (and canonical `[program_id]` ProgramData PDA), then require `upgrade_authority_address == Some(signer.key())` with `signer.is_signer`.",
};

pub const V13_PINOCCHIO_ECOSYSTEM_RULES: &[RuleDescriptor] = &[
    RULE_V13_PINOCCHIO_BORROW_MUT_ALIASING,
    RULE_V13_PINOCCHIO_UNCHECKED_LAMPORT_DRAIN,
    RULE_V13_T22_WITHHELD_FEE_BYPASS,
    RULE_V13_T22_CONFIDENTIAL_TRANSFER_ESCALATION,
    RULE_V13_ALT_STALE_OR_SPOOFED_ACCOUNT,
    RULE_V13_PYTH_PULL_ORACLE_OMISSION,
    RULE_V13_STAKE_POOL_VALIDATOR_LIST_CONFUSION,
    RULE_V13_BPF_LOADER_UPGRADEABLE_AUTHORITY,
];

fn snippet_for_fn(parsed: &ParsedSource, func: &ParsedFunction, needles: &[&str]) -> (usize, String) {
    for needle in needles {
        for (idx, raw) in parsed.raw_lines.iter().enumerate() {
            let line_no = idx + 1;
            if line_no >= func.line && line_no <= func.end_line && raw.contains(needle) {
                return (line_no, raw.clone());
            }
        }
    }
    let fallback = parsed
        .raw_lines
        .get(func.line.saturating_sub(1))
        .cloned()
        .unwrap_or_else(|| func.signature.clone());
    (func.line, fallback)
}

fn is_pinocchio_module(full_code: &str) -> bool {
    full_code.contains("pinocchio::") || full_code.contains("use pinocchio")
}

fn count_pinocchio_mut_borrows(body: &str) -> usize {
    let patterns = [
        "borrow_mut_data_unchecked",
        "try_borrow_mut_data",
        "borrow_mut_lamports_unchecked",
        "try_borrow_mut_lamports",
    ];
    let mut count = 0usize;
    for pat in patterns {
        count += body.matches(pat).count();
    }
    count
}

fn has_key_inequality_guard(body: &str) -> bool {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let has_cmp = (compact.contains(".key()!=") || compact.contains(".key()==*"))
        || (compact.contains(".key()=="))
        || compact.contains("assert_ne!(")
        || compact.contains("require_keys_neq!")
        || compact.contains("ptr::eq(");
    has_cmp
        || body.contains("DuplicateAccount")
        || body.contains("AccountAliasing")
        || body.contains("check_distinct_accounts")
}

fn has_pinocchio_lamport_mutation(body: &str) -> bool {
    let has_borrow = body.contains("borrow_mut_lamports_unchecked")
        || body.contains("try_borrow_mut_lamports")
        || body.contains("sub_lamports");
    if !has_borrow {
        return false;
    }
    body.contains("-=")
        || body.contains("checked_sub")
        || body.contains("saturating_sub")
        || body.contains("sub_lamports")
}

fn has_pinocchio_signer_and_owner_guards(body: &str) -> bool {
    let has_signer = body.contains("is_signer");
    let has_owner = body.contains("is_owned_by")
        || body.contains(".owner() ==")
        || body.contains(".owner() !=")
        || body.contains("owner == ")
        || body.contains("owner != ");
    has_signer && has_owner
}

fn is_t22_withheld_fee_op(func: &ParsedFunction, body: &str) -> bool {
    let calls_fee_op = body.contains("withdraw_withheld_tokens_from_mint")
        || body.contains("withdraw_withheld_tokens_from_accounts")
        || body.contains("harvest_withheld_tokens_to_mint")
        || body.contains("set_transfer_fee");
    if !calls_fee_op {
        return false;
    }
    // Skip pure client/SDK Instruction builder constructors (not on-chain CPI handlers)
    let is_ix_builder = func.signature.contains("Result<Instruction")
        || body.contains("Ok(Instruction")
        || body.contains("Instruction::new_with_bytes");
    !is_ix_builder
}

fn has_t22_withheld_fee_guards(body: &str, full_code: &str) -> bool {
    let combined = format!("{}\n{}", body, full_code);
    let has_auth = (combined.contains("withdraw_withheld_authority")
        || combined.contains("transfer_fee_config_authority")
        || combined.contains("fee_authority"))
        && (combined.contains("is_signer")
            || combined.contains("Signer<")
            || combined.contains("require_keys_eq!")
            || combined.contains("has_one"));
    let has_bound = body.contains("maximum_fee")
        || body.contains("withheld_amount")
        || body.contains("max_transfer_fee_bps")
        || body.contains("fee_basis_points <=");
    has_auth && has_bound
}

fn is_t22_confidential_transfer_op(func: &ParsedFunction, body: &str) -> bool {
    let fn_low = func.name.to_ascii_lowercase();
    // Explicit mint/account onboarding or configuration helpers
    if body.contains("initialize_mint_confidential")
        || body.contains("configure_confidential_account")
        || body.contains("confidential_transfer::instruction::initialize_mint")
        || body.contains("confidential_transfer::instruction::update_mint")
    {
        return true;
    }
    // Scope ConfidentialTransferMint checks strictly to mint setup/onboarding/update/config,
    // excluding ordinary internal ConfidentialTransferAccount transfer/deposit/withdraw/balance ops.
    if body.contains("ConfidentialTransferMint") {
        let is_onboarding_or_config = fn_low.contains("init")
            || fn_low.contains("setup")
            || fn_low.contains("enable")
            || fn_low.contains("config")
            || fn_low.contains("onboard")
            || fn_low.contains("update_mint")
            || fn_low.contains("register")
            || fn_low.contains("reject_confidential")
            || body.contains("ConfidentialTransferMint::default()")
            || body.contains("init_extension::<ConfidentialTransferMint>");
        let is_internal_transfer_op = fn_low.contains("transfer")
            || fn_low.contains("deposit")
            || fn_low.contains("withdraw")
            || fn_low.contains("apply_pending")
            || fn_low.contains("empty_account")
            || fn_low.contains("process_");
        return is_onboarding_or_config && !is_internal_transfer_op;
    }
    false
}

fn has_t22_confidential_transfer_guards(body: &str, full_code: &str) -> bool {
    let combined = format!("{}\n{}", body, full_code);
    // Explicitly rejecting ConfidentialTransferMint for custody vaults is safe
    if (body.contains("ConfidentialTransferMint") || body.contains("reject_confidential_transfer"))
        && (body.contains("UnsupportedExtension")
            || body.contains("ConfidentialTransferNotAllowed")
            || body.contains("reject_confidential"))
    {
        return true;
    }
    let has_auth = (combined.contains("is_signer")
        || combined.contains("Signer<")
        || combined.contains("mint_authority")
        || combined.contains("require_keys_eq!"))
        && combined.contains("authority");
    let has_policy = body.contains("auto_approve_new_accounts")
        && (body.contains("auditor_elgamal_pubkey") || body.contains("auditor_pubkey"));
    has_auth && has_policy
}

fn is_alt_table_consumption(body: &str) -> bool {
    body.contains("AddressLookupTable::deserialize")
        || body.contains("AddressLookupTableAccount")
        || body.contains("lookup_table_account")
        || body.contains("alt_account")
}

fn has_alt_owner_and_deactivation_guards(body: &str, full_code: &str) -> bool {
    let combined = format!("{}\n{}", body, full_code);
    let has_owner = combined.contains("address_lookup_table::program::ID")
        || combined.contains("address_lookup_table_program")
        || combined.contains("ADDRESS_LOOKUP_TABLE_PROGRAM_ID")
        || combined.contains("expected_lookup_table")
        || body.contains(".owner ==")
        || body.contains(".owner !=");
    let has_active = body.contains("deactivation_slot")
        || body.contains("is_active(")
        || body.contains("LookupTableStatus::Active");
    has_owner && has_active
}

fn is_pyth_pull_oracle_fn(body: &str, full_code: &str) -> bool {
    let pull_marker_in_mod = full_code.contains("pyth_solana_receiver_sdk")
        || full_code.contains("PriceFeedMessage")
        || full_code.contains("VerificationLevel")
        || full_code.contains("PostUpdate");
    if !pull_marker_in_mod {
        return false;
    }
    body.contains("PriceFeedMessage")
        || body.contains("verification_level")
        || body.contains("VerificationLevel")
        || body.contains("get_price_from_message")
        || body.contains("price_update")
        || body.contains("price_message")
}

fn has_pyth_pull_full_freshness_and_conf(body: &str) -> bool {
    let has_full_verif = body.contains("VerificationLevel::Full")
        && !body.contains("VerificationLevel::Partial");
    let has_freshness = body.contains("get_price_no_older_than")
        || (body.contains("publish_time") && body.contains("max_age"));
    let has_conf = body.contains(".conf")
        && (body.contains("max_conf_bps")
            || body.contains("max_confidence")
            || body.contains("10_000")
            || body.contains("conf_ratio"));
    has_full_verif && has_freshness && has_conf
}

fn is_stake_pool_validator_list_op(body: &str, full_code: &str) -> bool {
    // Require genuine SPL StakePool context (never match unrelated Anchor structs named `validator_list`
    // such as Marinade's native validator list state).
    let spl_pool_ctx = full_code.contains("spl_stake_pool")
        || full_code.contains("ValidatorStakeInfo")
        || (full_code.contains("ValidatorList") && full_code.contains("StakeStatus"))
        || (full_code.contains("ValidatorList") && body.contains("active_stake_lamports"));
    if !spl_pool_ctx {
        return false;
    }
    (body.contains("validator_list") || body.contains("ValidatorList") || body.contains("ValidatorStakeInfo"))
        && (body.contains("validators[")
            || body.contains("validators.get(")
            || body.contains("ValidatorStakeInfo")
            || body.contains("active_stake_lamports"))
}

fn has_stake_pool_validator_list_guards(body: &str, full_code: &str) -> bool {
    let combined = format!("{}\n{}", body, full_code);
    let has_list_key = combined.contains("stake_pool.validator_list")
        || combined.contains("expected_validator_list");
    let has_vote_and_status = body.contains("vote_account_address")
        && (body.contains("StakeStatus::Active") || body.contains("status == StakeStatus::Active"));
    has_list_key && has_vote_and_status
}

fn is_bpf_loader_upgradeable_op(body: &str, full_code: &str) -> bool {
    let has_loader_marker = body.contains("UpgradeableLoaderState::ProgramData")
        || body.contains("upgrade_authority_address")
        || body.contains("set_upgrade_authority")
        || (body.contains("programdata") && full_code.contains("bpf_loader_upgradeable"));
    has_loader_marker
}

fn has_bpf_loader_upgradeable_guards(body: &str, full_code: &str) -> bool {
    let combined = format!("{}\n{}", body, full_code);
    let has_progdata_owner_or_pda = combined.contains("bpf_loader_upgradeable::ID")
        || combined.contains("bpf_loader_upgradeable::id()")
        || combined.contains("BPF_LOADER_UPGRADEABLE_ID")
        || combined.contains("find_program_address");
    let has_upgrade_auth_signer = body.contains("upgrade_authority_address")
        && (body.contains("Some(") || body.contains("require_keys_eq!"))
        && (combined.contains("is_signer") || combined.contains("Signer<"));
    has_progdata_owner_or_pda && has_upgrade_auth_signer
}

pub fn analyze_v13_pinocchio_and_ecosystem(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    let full = &parsed.code_clean;
    let pinocchio_mod = is_pinocchio_module(full);

    for func in &parsed.functions {
        let body = &func.body_clean;

        // SG-V13-001: Pinocchio duplicate mutable borrow aliasing
        if pinocchio_mod
            && count_pinocchio_mut_borrows(body) >= 2
            && !has_key_inequality_guard(body)
        {
            let (line, snip) = snippet_for_fn(
                parsed,
                func,
                &[
                    "borrow_mut_data_unchecked",
                    "try_borrow_mut_data",
                    "borrow_mut_lamports_unchecked",
                    "try_borrow_mut_lamports",
                ],
            );
            findings.push(build_finding(
                &RULE_V13_PINOCCHIO_BORROW_MUT_ALIASING,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` performs multiple Pinocchio mutable account borrows without verifying key inequality (`a.key() != b.key()`).",
                    func.name
                ),
                snip,
            ));
        }

        // SG-V13-002: Pinocchio unchecked lamport drain
        if pinocchio_mod
            && has_pinocchio_lamport_mutation(body)
            && !has_pinocchio_signer_and_owner_guards(body)
        {
            let (line, snip) = snippet_for_fn(
                parsed,
                func,
                &[
                    "borrow_mut_lamports_unchecked",
                    "try_borrow_mut_lamports",
                    "sub_lamports",
                ],
            );
            findings.push(build_finding(
                &RULE_V13_PINOCCHIO_UNCHECKED_LAMPORT_DRAIN,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` mutates Pinocchio raw AccountInfo lamports without verifying both `is_signer()` and `is_owned_by(program_id)`.",
                    func.name
                ),
                snip,
            ));
        }

        // SG-V13-003: Token-2022 withheld-fee harvest / config bypass
        if is_t22_withheld_fee_op(func, body) && !has_t22_withheld_fee_guards(body, full) {
            let (line, snip) = snippet_for_fn(
                parsed,
                func,
                &[
                    "withdraw_withheld_tokens_from_mint",
                    "withdraw_withheld_tokens_from_accounts",
                    "harvest_withheld_tokens_to_mint",
                    "set_transfer_fee",
                ],
            );
            findings.push(build_finding(
                &RULE_V13_T22_WITHHELD_FEE_BYPASS,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` invokes Token-2022 withheld-fee harvest/config without verifying fee authority signer and `maximum_fee`/`withheld_amount` bounds.",
                    func.name
                ),
                snip,
            ));
        }

        // SG-V13-004: Token-2022 ConfidentialTransfer authority escalation
        if is_t22_confidential_transfer_op(func, body)
            && !has_t22_confidential_transfer_guards(body, full)
        {
            let (line, snip) = snippet_for_fn(
                parsed,
                func,
                &[
                    "ConfidentialTransferMint",
                    "ConfidentialTransferAccount",
                    "confidential_transfer::instruction",
                    "configure_confidential_account",
                    "initialize_mint_confidential",
                ],
            );
            findings.push(build_finding(
                &RULE_V13_T22_CONFIDENTIAL_TRANSFER_ESCALATION,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` enables or configures Token-2022 ConfidentialTransfer without validating mint authority, `auto_approve_new_accounts`, and `auditor_elgamal_pubkey`.",
                    func.name
                ),
                snip,
            ));
        }

        // SG-V13-005: ALT stale account / deactivation spoofing
        if is_alt_table_consumption(body) && !has_alt_owner_and_deactivation_guards(body, full) {
            let (line, snip) = snippet_for_fn(
                parsed,
                func,
                &[
                    "AddressLookupTable::deserialize",
                    "AddressLookupTableAccount",
                    "lookup_table_account",
                    "alt_account",
                ],
            );
            findings.push(build_finding(
                &RULE_V13_ALT_STALE_OR_SPOOFED_ACCOUNT,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` consumes an Address Lookup Table without verifying program ownership and active `deactivation_slot == u64::MAX` status.",
                    func.name
                ),
                snip,
            ));
        }

        // SG-V13-006: Pyth Pull-Oracle confidence/staleness/verification-level omission
        if is_pyth_pull_oracle_fn(body, full) && !has_pyth_pull_full_freshness_and_conf(body) {
            let (line, snip) = snippet_for_fn(
                parsed,
                func,
                &[
                    "VerificationLevel",
                    "PriceFeedMessage",
                    "get_price_from_message",
                    "price_update",
                    "price_message",
                ],
            );
            findings.push(build_finding(
                &RULE_V13_PYTH_PULL_ORACLE_OMISSION,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` consumes a Pyth Pull-Oracle update without enforcing `VerificationLevel::Full`, staleness (`max_age`), and confidence ratio (`conf`).",
                    func.name
                ),
                snip,
            ));
        }

        // SG-V13-007: SPL StakePool ValidatorList index confusion
        if is_stake_pool_validator_list_op(body, full)
            && !has_stake_pool_validator_list_guards(body, full)
        {
            let (line, snip) = snippet_for_fn(
                parsed,
                func,
                &["validator_list", "ValidatorList", "ValidatorStakeInfo"],
            );
            findings.push(build_finding(
                &RULE_V13_STAKE_POOL_VALIDATOR_LIST_CONFUSION,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` accesses SPL StakePool `ValidatorList` without verifying `stake_pool.validator_list` key equality, `vote_account_address`, and `StakeStatus::Active`.",
                    func.name
                ),
                snip,
            ));
        }

        // SG-V13-008: BPF Loader Upgradeable missing authority/ProgramData check
        if is_bpf_loader_upgradeable_op(body, full)
            && !has_bpf_loader_upgradeable_guards(body, full)
        {
            let (line, snip) = snippet_for_fn(
                parsed,
                func,
                &[
                    "UpgradeableLoaderState::ProgramData",
                    "upgrade_authority_address",
                    "set_upgrade_authority",
                    "programdata",
                ],
            );
            findings.push(build_finding(
                &RULE_V13_BPF_LOADER_UPGRADEABLE_AUTHORITY,
                &parsed.file_uri,
                line,
                1,
                &func.name,
                format!(
                    "Function `{}` checks or mutates `bpf_loader_upgradeable` state without verifying `bpf_loader_upgradeable::ID` ownership/PDA and signer equality against `upgrade_authority_address`.",
                    func.name
                ),
                snip,
            ));
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(src: &str) -> Vec<String> {
        let parsed = ParsedSource::parse("test_v13.rs", src);
        analyze_v13_pinocchio_and_ecosystem(&parsed)
            .into_iter()
            .map(|f| f.rule_id.to_string())
            .collect()
    }

    #[test]
    fn test_v13_01_pinocchio_borrow_mut_aliasing_vuln_and_clean() {
        let vuln = "\
use pinocchio::account_info::AccountInfo;
pub fn transfer_internal(accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    let mut s_data = src.try_borrow_mut_data().map_err(|_| 1u32)?;
    let mut d_data = dst.try_borrow_mut_data().map_err(|_| 1u32)?;
    s_data[0] = d_data[0];
    Ok(())
}
";
        assert_eq!(scan(vuln), vec!["SG-V13-001"]);

        let clean = "\
use pinocchio::account_info::AccountInfo;
pub fn transfer_internal_safe(accounts: &[AccountInfo]) -> Result<(), u32> {
    let src = &accounts[0];
    let dst = &accounts[1];
    if src.key() == dst.key() { return Err(1); }
    let mut s_data = src.try_borrow_mut_data().map_err(|_| 1u32)?;
    let mut d_data = dst.try_borrow_mut_data().map_err(|_| 1u32)?;
    s_data[0] = d_data[0];
    Ok(())
}
";
        assert!(scan(clean).is_empty());
    }

    #[test]
    fn test_v13_02_pinocchio_unchecked_lamport_drain_vuln_and_clean() {
        let vuln = "\
use pinocchio::account_info::AccountInfo;
pub fn sweep_vault(accounts: &[AccountInfo], amount: u64) -> Result<(), u32> {
    let vault = &accounts[0];
    let mut lamports = vault.try_borrow_mut_lamports().map_err(|_| 1u32)?;
    *lamports -= amount;
    Ok(())
}
";
        assert_eq!(scan(vuln), vec!["SG-V13-002"]);

        let clean = "\
use pinocchio::account_info::AccountInfo;
pub fn sweep_vault_safe(program_id: &[u8; 32], accounts: &[AccountInfo], amount: u64) -> Result<(), u32> {
    let auth = &accounts[0];
    let vault = &accounts[1];
    if !auth.is_signer() || !vault.is_owned_by(program_id) { return Err(1); }
    let mut lamports = vault.try_borrow_mut_lamports().map_err(|_| 2u32)?;
    *lamports = lamports.checked_sub(amount).ok_or(3u32)?;
    Ok(())
}
";
        assert!(scan(clean).is_empty());
    }

    #[test]
    fn test_v13_03_t22_withheld_fee_harvest_vuln_and_clean() {
        let vuln = "\
use spl_token_2022::extension::transfer_fee::instruction::withdraw_withheld_tokens_from_mint;
pub fn harvest_fees(mint: &AccountInfo, dst: &AccountInfo) -> Result<(), u32> {
    let _ix = withdraw_withheld_tokens_from_mint(mint, dst)?;
    Ok(())
}
";
        assert_eq!(scan(vuln), vec!["SG-V13-003"]);

        let clean = "\
use spl_token_2022::extension::transfer_fee::instruction::withdraw_withheld_tokens_from_mint;
pub fn harvest_fees_safe(mint: &AccountInfo, dst: &AccountInfo, withdraw_withheld_authority: &AccountInfo, withheld_amount: u64, maximum_fee: u64) -> Result<(), u32> {
    if !withdraw_withheld_authority.is_signer || withheld_amount > maximum_fee { return Err(1); }
    let _ix = withdraw_withheld_tokens_from_mint(mint, dst)?;
    Ok(())
}
";
        assert!(scan(clean).is_empty());
    }

    #[test]
    fn test_v13_04_t22_confidential_transfer_vuln_and_clean() {
        let vuln = "\
use spl_token_2022::extension::confidential_transfer::ConfidentialTransferMint;
pub fn enable_confidential(mint_data: &[u8]) -> Result<(), u32> {
    let _cfg = ConfidentialTransferMint::default();
    let _ = mint_data;
    Ok(())
}
";
        assert_eq!(scan(vuln), vec!["SG-V13-004"]);

        let clean_reject = "\
use spl_token_2022::extension::confidential_transfer::ConfidentialTransferMint;
pub fn reject_confidential_mint(mint_data: &[u8]) -> Result<(), u32> {
    let _ = (mint_data, std::mem::size_of::<ConfidentialTransferMint>());
    return Err(ConfidentialTransferNotAllowed);
}
";
        assert!(scan(clean_reject).is_empty());

        let clean_policy = "\
use spl_token_2022::extension::confidential_transfer::ConfidentialTransferMint;
pub fn enable_confidential_safe(authority: &AccountInfo, auto_approve_new_accounts: bool, auditor_elgamal_pubkey: [u8; 32]) -> Result<(), u32> {
    if !authority.is_signer || auto_approve_new_accounts || auditor_elgamal_pubkey == [0u8; 32] { return Err(1); }
    let _cfg = ConfidentialTransferMint::default();
    Ok(())
}
";
        assert!(scan(clean_policy).is_empty());
    }

    #[test]
    fn test_v13_05_alt_stale_account_spoofing_vuln_and_clean() {
        let vuln = "\
use solana_address_lookup_table_program::state::AddressLookupTable;
pub fn resolve_route_alt(alt_account: &AccountInfo) -> Result<usize, u32> {
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow()).map_err(|_| 1u32)?;
    Ok(table.addresses.len())
}
";
        assert_eq!(scan(vuln), vec!["SG-V13-005"]);

        let clean = "\
use solana_address_lookup_table_program::state::AddressLookupTable;
pub fn resolve_route_alt_safe(alt_account: &AccountInfo) -> Result<usize, u32> {
    if alt_account.owner != &address_lookup_table::program::ID { return Err(1); }
    let table = AddressLookupTable::deserialize(&alt_account.data.borrow()).map_err(|_| 2u32)?;
    if table.meta.deactivation_slot != u64::MAX { return Err(3); }
    Ok(table.addresses.len())
}
";
        assert!(scan(clean).is_empty());
    }

    #[test]
    fn test_v13_06_pyth_pull_oracle_omission_vuln_and_clean() {
        let vuln = "\
use pyth_solana_receiver_sdk::price_update::{PriceFeedMessage, VerificationLevel};
pub fn settle_pull_price(price_message: &PriceFeedMessage, level: VerificationLevel) -> Result<i64, u32> {
    if level == VerificationLevel::Partial { return Ok(price_message.price); }
    Ok(price_message.price)
}
";
        assert_eq!(scan(vuln), vec!["SG-V13-006"]);

        let clean = "\
use pyth_solana_receiver_sdk::price_update::{PriceFeedMessage, VerificationLevel};
pub fn settle_pull_price_safe(price_update: &PriceUpdateV2, level: VerificationLevel, clock: &Clock, feed_id: &[u8; 32], max_conf_bps: u64) -> Result<u64, u32> {
    if level != VerificationLevel::Full { return Err(1); }
    let p = price_update.get_price_no_older_than(clock, 30, feed_id).map_err(|_| 2u32)?;
    if p.price <= 0 || p.conf * 10_000 > (p.price as u64) * max_conf_bps { return Err(3); }
    Ok(p.price as u64)
}
";
        assert!(scan(clean).is_empty());
    }

    #[test]
    fn test_v13_07_stake_pool_validator_list_confusion_vuln_and_clean() {
        let vuln = "\
use spl_stake_pool::state::ValidatorList;
pub fn delegate_by_index(validator_list: &ValidatorList, idx: usize) -> Result<u64, u32> {
    let entry = &validator_list.validators[idx];
    Ok(entry.active_stake_lamports)
}
";
        assert_eq!(scan(vuln), vec!["SG-V13-007"]);

        let clean = "\
use spl_stake_pool::state::{StakePool, StakeStatus, ValidatorList};
pub fn delegate_by_index_safe(stake_pool: &StakePool, validator_list_acc: &AccountInfo, validator_list: &ValidatorList, expected_vote: &[u8; 32], idx: usize) -> Result<u64, u32> {
    if validator_list_acc.key() != &stake_pool.validator_list { return Err(1); }
    let entry = validator_list.validators.get(idx).ok_or(2u32)?;
    if entry.vote_account_address != *expected_vote || entry.status != StakeStatus::Active { return Err(3); }
    Ok(entry.active_stake_lamports)
}
";
        assert!(scan(clean).is_empty());
    }

    #[test]
    fn test_v13_08_bpf_loader_upgradeable_authority_vuln_and_clean() {
        let vuln = "\
use solana_program::bpf_loader_upgradeable::UpgradeableLoaderState;
pub fn admin_migrate(programdata: &AccountInfo) -> Result<(), u32> {
    let _st = UpgradeableLoaderState::ProgramData { slot: 0, upgrade_authority_address: None };
    let _ = programdata;
    Ok(())
}
";
        assert_eq!(scan(vuln), vec!["SG-V13-008"]);

        let clean = "\
use solana_program::bpf_loader_upgradeable::{self, UpgradeableLoaderState};
pub fn admin_migrate_safe(programdata: &AccountInfo, admin: &AccountInfo, upgrade_authority_address: Option<Pubkey>) -> Result<(), u32> {
    if programdata.owner != &bpf_loader_upgradeable::ID || !admin.is_signer { return Err(1); }
    let _st = UpgradeableLoaderState::ProgramData { slot: 0, upgrade_authority_address };
    if upgrade_authority_address != Some(*admin.key) { return Err(2); }
    Ok(())
}
";
        assert!(scan(clean).is_empty());
    }

    #[test]
    fn test_v13_09_all_eight_rules_have_unique_ids_and_metadata() {
        assert_eq!(V13_PINOCCHIO_ECOSYSTEM_RULES.len(), 8);
        let mut ids = std::collections::BTreeSet::new();
        for r in V13_PINOCCHIO_ECOSYSTEM_RULES {
            assert!(ids.insert(r.id), "duplicate rule id {}", r.id);
            assert!(r.id.starts_with("SG-V13-"));
            assert_eq!(r.category, AnalyzerCategory::PinocchioAndEcosystem2026);
            assert!(!r.short_description.is_empty());
            assert!(!r.remediation.is_empty());
        }
    }

    #[test]
    fn test_v13_10_marinade_native_validator_list_zero_fp() {
        let marinade_like = "\
use anchor_lang::prelude::*;
pub struct State { pub validator_list: List }
pub fn update_marinade_validator(state: &mut State, validator_list: &mut [u64], idx: usize) -> Result<(), u32> {
    validator_list[idx] = state.validator_list.count;
    Ok(())
}
";
        assert!(scan(marinade_like).is_empty());
    }

    #[test]
    fn test_v13_11_token2022_internal_confidential_account_ops_zero_fp() {
        let internal_t22 = "\
use spl_token_2022::extension::confidential_transfer::{ConfidentialTransferAccount, ConfidentialTransferMint};
pub fn process_deposit(account: &mut ConfidentialTransferAccount, _mint: &ConfidentialTransferMint, amt: u64) -> Result<(), u32> {
    account.available_balance = amt;
    Ok(())
}
pub fn apply_pending_balance(account: &mut ConfidentialTransferAccount) -> Result<(), u32> {
    let _ = account;
    Ok(())
}
";
        assert!(scan(internal_t22).is_empty());
    }
}
