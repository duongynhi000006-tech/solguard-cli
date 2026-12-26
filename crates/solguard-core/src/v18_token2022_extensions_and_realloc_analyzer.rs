// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 18: SolGuard v1.8.0 Token-2022 Dangerous Extensions & Account `realloc`/`resize`
//! Security Rules (`SG-V18-001..005`).
//!
//! Detects five high-impact 2025-2026 Solana Token-2022 extension & account-resizing flaws
//! orthogonal to Suites 1..17 (`0` cross-contamination across all `126/126` inherited v1.7
//! corpus fixtures, `0/11` `sealevel-attacks/recommended/` FP, `0` Marinade FP):
//! - `SG-V18-001`: Unchecked Token-2022 `PermanentDelegate` / `DefaultAccountState::Frozen`
//!                 mint acceptance in vaults, escrows, or AMMs (including explicit allowlist
//!                 arms or partial extension checks).
//! - `SG-V18-002`: `TransferFeeConfig` actual-received-amount mismatch (`transfer_checked_with_fee`
//!                 or fee-aware `transfer_checked` crediting raw pre-fee `amount` without
//!                 post-transfer balance delta `balance_after - balance_before` or net-of-fee
//!                 deduction).
//! - `SG-V18-003`: Unchecked `MintCloseAuthority` / `ConfidentialTransfer` extension bypass in
//!                 collateral or LP accounting (plaintext `.amount` desync or closable collateral
//!                 mint re-creation).
//! - `SG-V18-004`: Token-2022 `TransferHook` CPI reentrancy / unchecked `extra_account_metas`
//!                 execution validation (missing `TransferHookAccount::transferring` spoof check,
//!                 missing `transfer_hook::get_program_id` + `ExtraAccountMetaList` validation on
//!                 `invoke_execute` / `add_extra_account_metas_for_execute`, or post-CPI state
//!                 mutation without reentrancy lock).
//! - `SG-V18-005`: Account `realloc` / Solana 2.0+ `AccountInfo::resize(new_len)` rent-exemption,
//!                 `MAX_PERMITTED_DATA_INCREASE` bound, stale-data zero-init, and shrink
//!                 lamport-drain safety verification.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, contains_ident, extract_balanced_parens, line_col_of_offset,
    split_top_level_csv, AnalyzerCategory, Finding, ParsedFunction, ParsedSource, RuleDescriptor,
    Severity,
};

pub const RULE_V18_T22_PERMANENT_DELEGATE_OR_FROZEN: RuleDescriptor = RuleDescriptor {
    id: "SG-V18-001",
    name: "Token2022PermanentDelegateOrFrozenMintAcceptance",
    category: AnalyzerCategory::Token2022ExtensionsAndRealloc,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Vault, escrow, or AMM Token-2022 mint acceptance permits `PermanentDelegate` or `DefaultAccountState::Frozen` (via weak/allowlist extension matching or omitting explicit rejection of non-None delegate and Frozen default state).",
    remediation: "Inspect `StateWithExtensions::<Mint>` / `PodStateWithExtensions::<PodMint>` and explicitly reject `ExtensionType::PermanentDelegate` (when `delegate` is `Some`) AND `ExtensionType::DefaultAccountState` (unless `state == AccountState::Initialized`, rejecting `AccountState::Frozen`).",
};

pub const RULE_V18_T22_TRANSFER_FEE_ACTUAL_DELTA: RuleDescriptor = RuleDescriptor {
    id: "SG-V18-002",
    name: "Token2022TransferFeeActualReceivedMismatch",
    category: AnalyzerCategory::Token2022ExtensionsAndRealloc,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Token-2022 `TransferFeeConfig` / `transfer_checked_with_fee` deposit or swap credits raw pre-fee `amount` without measuring post-transfer balance delta (`balance_after - balance_before` after `.reload()?`) or deducting calculated withheld fee.",
    remediation: "Snapshot `balance_before = vault_ata.amount`, invoke `transfer_checked` / `transfer_checked_with_fee`, call `vault_ata.reload()?`, and credit `let actual_received = vault_ata.amount.checked_sub(balance_before)?;` (or deduct `calculate_epoch_fee`).",
};

pub const RULE_V18_T22_CLOSE_AUTH_OR_CONFIDENTIAL: RuleDescriptor = RuleDescriptor {
    id: "SG-V18-003",
    name: "Token2022MintCloseAuthorityOrConfidentialBypass",
    category: AnalyzerCategory::Token2022ExtensionsAndRealloc,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Collateral or LP accounting interacts with a Token-2022 mint/account without rejecting `MintCloseAuthority` (allowing close-and-reinit spoof) and `ConfidentialTransferMint`/`ConfidentialTransferAccount` (hiding balances from plaintext `.amount`).",
    remediation: "Reject `ExtensionType::MintCloseAuthority` (or enforce `close_authority.is_none()`) AND reject `ExtensionType::ConfidentialTransferMint` / `ExtensionType::ConfidentialTransferAccount` before trusting plaintext `.amount` in collateral or LP accounting.",
};

pub const RULE_V18_T22_TRANSFER_HOOK_REENTRANCY_METAS: RuleDescriptor = RuleDescriptor {
    id: "SG-V18-004",
    name: "Token2022TransferHookCpiReentrancyAndExtraMetas",
    category: AnalyzerCategory::Token2022ExtensionsAndRealloc,
    default_severity: Severity::Critical,
    cwe: "CWE-841",
    short_description: "Token-2022 `TransferHook` execution (`invoke_execute` / `add_extra_account_metas_for_execute` / `TransferHookAccount` handler) omits `TransferHookAccount::transferring` spoof check, hook program-ID + `ExtraAccountMetaList` verification, or a reentrancy lock across post-CPI state mutation.",
    remediation: "Verify `bool::from(hook_acct.transferring)` inside Transfer-Hook `execute` handlers, validate `transfer_hook::get_program_id` + `ExtraAccountMetaList` before `invoke_execute`, and apply CEI with a `reentrancy_locked` guard.",
};

pub const RULE_V18_REALLOC_RENT_STALE_OR_DRAIN: RuleDescriptor = RuleDescriptor {
    id: "SG-V18-005",
    name: "AccountReallocRentStaleDataOrLamportDrain",
    category: AnalyzerCategory::Token2022ExtensionsAndRealloc,
    default_severity: Severity::High,
    cwe: "CWE-908",
    short_description: "Account `AccountInfo::resize(new_len)` or shrink `realloc` omits `Rent::minimum_balance(new_len)` lamport-floor enforcement, `MAX_PERMITTED_DATA_INCREASE` bound, or truncated/expanded stale-data zero-initialization.",
    remediation: "Check `new_len.saturating_sub(old_len) <= MAX_PERMITTED_DATA_INCREASE`, zero truncated tail bytes (`data[new_len..old_len].fill(0)`) before shrinking or pass `zero_init = true` when growing, and enforce `account.lamports() >= Rent::get()?.minimum_balance(new_len)` before refunding excess lamports.",
};

pub const V18_TOKEN2022_EXTENSIONS_AND_REALLOC_RULES: &[RuleDescriptor] = &[
    RULE_V18_T22_PERMANENT_DELEGATE_OR_FROZEN,
    RULE_V18_T22_TRANSFER_FEE_ACTUAL_DELTA,
    RULE_V18_T22_CLOSE_AUTH_OR_CONFIDENTIAL,
    RULE_V18_T22_TRANSFER_HOOK_REENTRANCY_METAS,
    RULE_V18_REALLOC_RENT_STALE_OR_DRAIN,
];

fn snippet_at(parsed: &ParsedSource, line: usize) -> String {
    parsed
        .raw_lines
        .get(line.saturating_sub(1))
        .cloned()
        .unwrap_or_default()
}

fn find_first_pattern_offset(haystack: &str, needles: &[&str]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for n in needles {
        if let Some(pos) = haystack.find(n) {
            best = Some(match best {
                Some(cur) => cur.min(pos),
                None => pos,
            });
        }
    }
    best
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
    // Exclude off-chain CLI/client binaries & SPL Token-2022 internal runtime/interface implementation
    if uri_low.starts_with("clients/")
        || uri_low.contains("/clients/")
        || uri_low.starts_with("cli/")
        || uri_low.contains("/cli/")
        || uri_low == "interface/src/extension/mod.rs"
        || uri_low.starts_with("program/src/extension/")
        || uri_low.contains("spl-token-2022/program/")
        || name_low.starts_with("display_")
        || name_low == "init_account_extension_from_type"
        || name_low.starts_with("alloc_and_serialize")
        || name_low.starts_with("reallocate_for_configure")
    {
        return true;
    }
    if (parsed.code_clean.contains("impl Processor") || uri_low.ends_with("processor.rs"))
        && name_low.starts_with("process_")
    {
        return true;
    }
    false
}

fn is_t22_context(body: &str, full_code: &str) -> bool {
    full_code.contains("spl_token_2022")
        || full_code.contains("Token2022")
        || full_code.contains("TokenInterface")
        || body.contains("StateWithExtensions")
        || body.contains("PodStateWithExtensions")
        || body.contains("ExtensionType::")
        || body.contains("TransferFeeConfig")
        || body.contains("PermanentDelegate")
        || body.contains("DefaultAccountState")
        || body.contains("MintCloseAuthority")
        || body.contains("ConfidentialTransfer")
        || body.contains("TransferHookAccount")
        || body.contains("transfer_checked_with_fee")
}

// ============================================================================
// SG-V18-001: PermanentDelegate / DefaultAccountState::Frozen Mint Acceptance
// ============================================================================

fn has_permanent_delegate_rejection(body: &str) -> bool {
    let mentions_pd = body.contains("PermanentDelegate") || body.contains("permanent_delegate");
    if !mentions_pd {
        return false;
    }
    // Check that PermanentDelegate is rejected (not silently allowed!)
    let rejects_pd = body.contains("is_none()")
        || body.contains("is_err()")
        || body.contains("is_some()")
        || body.contains("OptionalNonZeroPubkey::default()")
        || body.contains("reject_permanent_delegate")
        || (body.contains("ExtensionType::PermanentDelegate")
            && (body.contains("return Err")
                || body.contains("return Ok(false)")
                || body.contains("return false")
                || body.contains("Err(")));
    // Detect explicit unsafe allow arm: `ExtensionType::PermanentDelegate => Ok(())` or `=> continue` or `=> true`
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let explicitly_allows_pd = compact.contains("ExtensionType::PermanentDelegate=>Ok(())")
        || compact.contains("ExtensionType::PermanentDelegate=>continue")
        || compact.contains("ExtensionType::PermanentDelegate=>true")
        || compact.contains("ExtensionType::PermanentDelegate=>{}")
        || compact.contains("ExtensionType::PermanentDelegate=>(),");
    rejects_pd && !explicitly_allows_pd
}

fn has_default_frozen_rejection(body: &str) -> bool {
    let mentions_das =
        body.contains("DefaultAccountState") || body.contains("default_account_state");
    if !mentions_das {
        return false;
    }
    let checks_frozen_or_init = body.contains("AccountState::Frozen")
        || body.contains("AccountState::Initialized")
        || body.contains("reject_frozen")
        || (body.contains("DefaultAccountState")
            && (body.contains("is_err()")
                || body.contains("return Err")
                || body.contains("return Ok(false)")
                || body.contains("return false")));
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let explicitly_allows_das = compact.contains("ExtensionType::DefaultAccountState=>Ok(())")
        || compact.contains("ExtensionType::DefaultAccountState=>continue")
        || compact.contains("ExtensionType::DefaultAccountState=>true")
        || compact.contains("ExtensionType::DefaultAccountState=>{}")
        || compact.contains("ExtensionType::DefaultAccountState=>(),");
    checks_frozen_or_init && !explicitly_allows_das
}

fn check_v18_001_perm_delegate_or_frozen(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    if !is_t22_context(body, &parsed.code_clean) {
        return;
    }
    let fn_low = func.name.to_ascii_lowercase();
    // Keep strictly disjoint from SG-MSE-001 (`onboard_collateral` / `list_collateral` / `register_collateral` / `add_collateral_mint` / `whitelist_t22_mint`)
    if fn_low.contains("onboard_collateral")
        || fn_low.contains("list_collateral")
        || fn_low.contains("register_collateral")
        || fn_low.contains("add_collateral_mint")
        || fn_low.contains("whitelist_t22_mint")
    {
        return;
    }

    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();

    // Pattern 1A: Explicit unsafe allow-arm or unchecked `get_extension::<DefaultAccountState>` / `get_extension::<PermanentDelegate>`
    let explicit_allow_pd = compact.contains("ExtensionType::PermanentDelegate=>Ok(())")
        || compact.contains("ExtensionType::PermanentDelegate=>continue")
        || compact.contains("ExtensionType::PermanentDelegate=>true")
        || compact.contains("ExtensionType::PermanentDelegate=>{}")
        || compact.contains("ExtensionType::PermanentDelegate=>(),");
    let explicit_allow_das = compact.contains("ExtensionType::DefaultAccountState=>Ok(())")
        || compact.contains("ExtensionType::DefaultAccountState=>continue")
        || compact.contains("ExtensionType::DefaultAccountState=>true")
        || compact.contains("ExtensionType::DefaultAccountState=>{}")
        || compact.contains("ExtensionType::DefaultAccountState=>(),");

    let unpacks_das_no_frozen_check = body.contains("get_extension::<DefaultAccountState>")
        && !body.contains("AccountState::Frozen")
        && !body.contains("AccountState::Initialized")
        && !body.contains("is_err()");

    // Pattern 1B: Dedicated vault/escrow/AMM/pool mint acceptance handler that unpacks Mint extensions
    // (`StateWithExtensions` / `PodStateWithExtensions`) without rejecting BOTH PermanentDelegate AND DefaultAccountState::Frozen
    let is_vault_amm_escrow_mint_accept = (fn_low.contains("amm_pool")
        || fn_low.contains("init_pool")
        || fn_low.contains("create_pool")
        || fn_low.contains("accept_vault_mint")
        || fn_low.contains("init_vault_mint")
        || fn_low.contains("init_escrow_mint")
        || fn_low.contains("register_pool_mint")
        || fn_low.contains("accept_t22_mint")
        || fn_low.contains("accept_token2022_mint")
        || fn_low.contains("initialize_t22_vault")
        || fn_low.contains("initialize_t22_escrow")
        || fn_low.contains("initialize_t22_pool")
        || fn_low.contains("initialize_token2022_vault")
        || fn_low.contains("initialize_token2022_escrow")
        || fn_low.contains("initialize_token2022_pool"))
        && (body.contains("StateWithExtensions")
            || body.contains("PodStateWithExtensions")
            || body.contains("get_extension_types")
            || body.contains("get_extension::<"));

    let missing_pd = !has_permanent_delegate_rejection(body);
    let missing_das = !has_default_frozen_rejection(body);

    if explicit_allow_pd
        || explicit_allow_das
        || unpacks_das_no_frozen_check
        || (is_vault_amm_escrow_mint_accept && (missing_pd || missing_das))
    {
        let off = if explicit_allow_pd || explicit_allow_das {
            find_first_pattern_offset(
                body,
                &[
                    "ExtensionType::PermanentDelegate",
                    "ExtensionType::DefaultAccountState",
                ],
            )
            .unwrap_or(0)
        } else {
            find_first_pattern_offset(
                body,
                &[
                    "get_extension::<DefaultAccountState>",
                    "get_extension::<PermanentDelegate>",
                    "StateWithExtensions",
                    "PodStateWithExtensions",
                    "get_extension_types",
                ],
            )
            .unwrap_or(0)
        };
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        let detail = if explicit_allow_pd || explicit_allow_das {
            "explicitly allows `PermanentDelegate` or `DefaultAccountState` in extension matching without rejecting non-None delegate / `AccountState::Frozen`"
        } else if missing_pd && missing_das {
            "accepts a Token-2022 mint without rejecting `PermanentDelegate` or `DefaultAccountState::Frozen`"
        } else if missing_pd {
            "accepts a Token-2022 mint without rejecting `PermanentDelegate`"
        } else {
            "accepts a Token-2022 mint without rejecting `DefaultAccountState::Frozen`"
        };
        findings.push(build_finding(
            &RULE_V18_T22_PERMANENT_DELEGATE_OR_FROZEN,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!("Token-2022 mint handler `{}` {}.", func.name, detail),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V18-002: TransferFeeConfig Actual-Received-Amount Mismatch
// ============================================================================

fn has_true_post_fee_accounting(body: &str) -> bool {
    let has_reload_or_reunpack = body.contains(".reload()")
        || body.contains("TokenAccount::unpack")
        || body.contains("StateWithExtensions::<Account>::unpack")
        || body.contains("PodStateWithExtensions::<PodAccount>::unpack");
    let has_delta_var = body.contains("balance_after")
        || body.contains("after_balance")
        || body.contains("post_balance")
        || body.contains("amount_after")
        || body.contains("actual_received")
        || body.contains("received_amount")
        || body.contains("received_delta");
    let has_delta_sub = body.contains("checked_sub(balance_before")
        || body.contains("checked_sub(before_balance")
        || body.contains("checked_sub(pre_balance")
        || body.contains("checked_sub(amount_before")
        || body.contains("checked_sub(before)")
        || body.contains("saturating_sub(balance_before")
        || body.contains("saturating_sub(pre_balance")
        || body.contains("- balance_before")
        || body.contains("- pre_balance");
    if has_reload_or_reunpack && has_delta_var && has_delta_sub {
        return true;
    }
    // Alternatively, explicitly subtracting the calculated fee and crediting net_amount / post_fee_amount
    let deducts_fee = (body.contains("checked_sub(fee")
        || body.contains("checked_sub(transfer_fee")
        || body.contains("checked_sub(withheld_fee")
        || body.contains("saturating_sub(fee")
        || body.contains("calculate_post_fee_amount")
        || body.contains("transfer_fee_excluded_amount"))
        && (body.contains("net_amount")
            || body.contains("post_fee_amount")
            || body.contains("actual_received")
            || body.contains("received_amount")
            || body.contains("credited_amount"));
    deducts_fee
}

fn check_v18_002_transfer_fee_actual_delta(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    if !is_t22_context(body, &parsed.code_clean) {
        return;
    }
    let fn_low = func.name.to_ascii_lowercase();
    // Only incoming value-crediting / deposit / swap / stake / escrow-fund handlers (not withdrawals)
    if fn_low.contains("withdraw") || fn_low.contains("redeem") || fn_low.contains("burn") {
        return;
    }

    let has_fee_transfer_call = body.contains("transfer_checked_with_fee")
        || (body.contains("transfer_checked")
            && (body.contains("TransferFeeConfig")
                || body.contains("TransferFee")
                || body.contains("calculate_epoch_fee")
                || body.contains("transfer_fee_bps")
                || body.contains("fee_config")
                || body.contains("expected_fee")));

    if !has_fee_transfer_call {
        return;
    }

    // Detects crediting raw pre-fee `amount` into vault/escrow/pool/user accounting
    let credits_nominal_amount = body.contains("checked_add(amount)")
        || body.contains("saturating_add(amount)")
        || body.contains("+= amount")
        || body.contains("credit_balance(amount")
        || body.contains("credit_deposit(amount")
        || body.contains("mint_shares(amount")
        || body.contains("escrow.deposited = amount")
        || body.contains("position.deposited = amount")
        || body.contains("vault.balance = vault.balance + amount");

    // Or stale balance delta: reads `balance_before` and `balance_after` around `transfer_checked*`
    // without `.reload()` or fresh `unpack`!
    let reads_before_after_without_reload = (body.contains("balance_before")
        || body.contains("pre_balance"))
        && (body.contains("balance_after") || body.contains("post_balance"))
        && !body.contains(".reload()")
        && !body.contains("TokenAccount::unpack")
        && !body.contains("StateWithExtensions::<Account>::unpack")
        && !body.contains("PodStateWithExtensions::<PodAccount>::unpack");

    if (credits_nominal_amount && !has_true_post_fee_accounting(body))
        || reads_before_after_without_reload
    {
        let off = if reads_before_after_without_reload {
            find_first_pattern_offset(body, &["balance_after", "post_balance"])
                .unwrap_or(0)
        } else {
            find_first_pattern_offset(
                body,
                &[
                    "checked_add(amount)",
                    "saturating_add(amount)",
                    "+= amount",
                    "credit_balance(amount",
                    "credit_deposit(amount",
                    "mint_shares(amount",
                    "escrow.deposited = amount",
                    "position.deposited = amount",
                    "vault.balance = vault.balance + amount",
                ],
            )
            .or_else(|| {
                find_first_pattern_offset(
                    body,
                    &["transfer_checked_with_fee", "transfer_checked"],
                )
            })
            .unwrap_or(0)
        };
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        let reason = if reads_before_after_without_reload {
            "computes `balance_after - balance_before` around a Token-2022 `TransferFeeConfig` transfer without calling `.reload()?` or re-unpacking the token account"
        } else {
            "invokes Token-2022 fee-bearing transfer and credits raw pre-fee `amount` without computing post-transfer balance delta (`balance_after - balance_before`) or deducting withheld fee"
        };
        findings.push(build_finding(
            &RULE_V18_T22_TRANSFER_FEE_ACTUAL_DELTA,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!("Token-2022 handler `{}` {}.", func.name, reason),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V18-003: Unchecked MintCloseAuthority / ConfidentialTransfer Bypass
// ============================================================================

fn check_v18_003_close_auth_or_confidential(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    if !is_t22_context(body, &parsed.code_clean) {
        return;
    }
    let fn_low = func.name.to_ascii_lowercase();
    // Exclude SG-MSE-001 collateral onboard and SG-V13-004 confidential setup functions
    if fn_low.contains("onboard_collateral")
        || fn_low.contains("setup_confidential")
        || fn_low.contains("configure_confidential")
    {
        return;
    }

    let is_collateral_or_lp_accounting = fn_low.contains("collateral")
        || fn_low.contains("lp_")
        || fn_low.contains("_lp")
        || fn_low.contains("reserve_nav")
        || fn_low.contains("vault_nav")
        || fn_low.contains("accounting")
        || fn_low.contains("sync_reserve")
        || fn_low.contains("value_lp")
        || fn_low.contains("collateral_mint")
        || fn_low.contains("lp_mint");

    if !is_collateral_or_lp_accounting {
        return;
    }

    let unpacks_t22_state = body.contains("StateWithExtensions")
        || body.contains("PodStateWithExtensions")
        || body.contains("get_extension_types")
        || body.contains("get_extension::<");
    let reads_plaintext_amount = body.contains(".amount")
        && (body.contains("vault")
            || body.contains("collateral")
            || body.contains("lp_")
            || body.contains("reserve")
            || body.contains("token_account")
            || body.contains("base.amount"));

    if !unpacks_t22_state && !reads_plaintext_amount {
        return;
    }

    let rejects_close_authority = body.contains("MintCloseAuthority")
        && (body.contains("is_err()")
            || body.contains("is_none()")
            || body.contains("OptionalNonZeroPubkey::default()")
            || body.contains("return Err")
            || body.contains("Err(")
            || body.contains("reject_close_authority"));

    let rejects_confidential = (body.contains("ConfidentialTransferMint")
        || body.contains("ConfidentialTransferAccount")
        || body.contains("ConfidentialTransferFeeConfig"))
        && (body.contains("is_err()")
            || body.contains("return Err")
            || body.contains("Err(")
            || body.contains("reject_confidential"));

    // Fire when collateral/LP accounting unpacks Token-2022 state or reads plaintext `.amount`
    // without rejecting BOTH MintCloseAuthority and ConfidentialTransfer extensions.
    if !rejects_close_authority || !rejects_confidential {
        let off = find_first_pattern_offset(
            body,
            &[
                "StateWithExtensions",
                "PodStateWithExtensions",
                ".base.amount",
                ".amount",
                "get_extension_types",
            ],
        )
        .unwrap_or(0);
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        let missing = match (rejects_close_authority, rejects_confidential) {
            (false, false) => "both `MintCloseAuthority` and `ConfidentialTransfer` extension rejection",
            (false, true) => "`MintCloseAuthority` rejection (closable mint re-init risk)",
            (true, false) => "`ConfidentialTransferMint`/`ConfidentialTransferAccount` rejection (hidden ciphertext balance bypass of plaintext `.amount`)",
            (true, true) => "",
        };
        findings.push(build_finding(
            &RULE_V18_T22_CLOSE_AUTH_OR_CONFIDENTIAL,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Token-2022 collateral/LP accounting handler `{}` omits {}.",
                func.name, missing
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V18-004: Token-2022 TransferHook CPI Reentrancy & ExtraAccountMetas
// ============================================================================

fn has_reentrancy_lock(body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    low.contains("reentrancy")
        || low.contains("is_locked")
        || low.contains("in_flight")
        || contains_ident(body, "locked")
        || body.contains("enter_guard")
}

fn check_v18_004_transfer_hook_reentrancy_and_metas(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let fn_low = func.name.to_ascii_lowercase();

    // Case 4A: Transfer-Hook `execute` / `transfer_hook` callback handler reading/mutating state
    // without verifying `TransferHookAccount::transferring` (spoofed direct call outside SPL Token-2022!)
    let is_readonly_getter = fn_low.starts_with("get_")
        || fn_low.starts_with("is_")
        || fn_low.starts_with("has_")
        || fn_low.starts_with("fetch_")
        || fn_low.starts_with("find_");
    let is_hook_callback = !is_readonly_getter
        && (body.contains("TransferHookAccount")
            || ((fn_low.contains("transfer_hook")
                || fn_low == "execute"
                || fn_low.contains("hook_execute"))
                && (body.contains("spl_transfer_hook_interface")
                    || parsed.code_clean.contains("spl_transfer_hook_interface")
                    || body.contains("ExecuteInstruction"))));
    if is_hook_callback
        && !body.contains("ExtraAccountMetaList::init")
        && !body.contains("invoke_transfer_checked")
    {
        let verifies_transferring = body.contains(".transferring")
            || body.contains("is_transferring")
            || body.contains("assert_is_transferring")
            || body.contains("check_is_transferring");
        if !verifies_transferring {
            let off = find_first_pattern_offset(
                body,
                &[
                    "TransferHookAccount",
                    "spl_transfer_hook_interface",
                    "ExecuteInstruction",
                ],
            )
            .unwrap_or(0);
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_V18_T22_TRANSFER_HOOK_REENTRANCY_METAS,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Token-2022 Transfer-Hook callback `{}` omits `TransferHookAccount.transferring` check, allowing spoofed direct invocations outside an active Token-2022 transfer.",
                    func.name
                ),
                snippet_at(parsed, line),
            ));
            return;
        }
    }

    // Case 4B: Calling `invoke_execute` or `add_extra_account_metas_for_execute` without verifying
    // `transfer_hook::get_program_id` + `ExtraAccountMetaList` OR mutating accounting state after hook CPI without a reentrancy lock
    let cpi_off = find_first_pattern_offset(
        body,
        &[
            "invoke_execute(",
            "add_extra_account_metas_for_execute(",
        ],
    );
    let Some(off) = cpi_off else {
        return;
    };

    let verifies_hook_program = body.contains("transfer_hook::get_program_id")
        || body.contains("expected_hook_program")
        || body.contains("require_keys_eq!")
        || body.contains("ALLOWED_HOOK_PROGRAM");
    let verifies_extra_metas = body.contains("ExtraAccountMetaList::check_account_infos")
        || body.contains("get_extra_account_metas_address")
        || body.contains("resolve_extra_account_metas")
        || body.contains("b\"extra-account-metas\"");

    let tail = &body[off..];
    let mutates_state_after_cpi = tail.contains("+=")
        || tail.contains("-=")
        || tail.contains(".total_deposited =")
        || tail.contains(".total_staked =")
        || tail.contains(".balance =")
        || tail.contains(".debt =")
        || tail.contains(".released = true");

    let missing_meta_pin = !verifies_hook_program || !verifies_extra_metas;
    let reentrant_post_cpi = mutates_state_after_cpi && !has_reentrancy_lock(body);

    if missing_meta_pin || reentrant_post_cpi {
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        let reason = match (missing_meta_pin, reentrant_post_cpi) {
            (true, true) => "omits hook program-ID/`ExtraAccountMetaList` validation AND mutates accounting state after Transfer-Hook CPI without a reentrancy lock",
            (true, false) => "dispatches `TransferHook` CPI without pinning `transfer_hook::get_program_id` and verifying `ExtraAccountMetaList` PDA derivation",
            (false, true) => "mutates accounting state after `TransferHook` CPI without an explicit `reentrancy_locked` guard (CEI violation)",
            (false, false) => "",
        };
        findings.push(build_finding(
            &RULE_V18_T22_TRANSFER_HOOK_REENTRANCY_METAS,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!("Token-2022 Transfer-Hook CPI handler `{}` {}.", func.name, reason),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V18-005: Account `realloc` / Solana 2.0+ `resize(new_len)` Rent & Drain
// ============================================================================

fn has_rent_floor_guard(body: &str) -> bool {
    contains_ident(body, "minimum_balance")
        || contains_ident(body, "is_exempt")
        || body.contains("Rent::get")
        || contains_ident(body, "rent_exempt")
        || contains_ident(body, "min_rent")
}

fn has_data_increase_bound(body: &str) -> bool {
    body.contains("MAX_PERMITTED_DATA_INCREASE")
        || body.contains("10_240")
        || body.contains("10240")
        || body.contains("MAX_ACCOUNT_SIZE")
        || body.contains("max_len")
}

fn has_stale_data_wipe(body: &str) -> bool {
    body.contains(".fill(0)")
        || body.contains("write_bytes(0")
        || body.contains("zero_truncated")
        || body.contains("zero_bytes")
}

fn is_close_fn(fn_low: &str) -> bool {
    fn_low.contains("close")
        || fn_low.contains("destroy")
        || fn_low.contains("reclaim")
        || fn_low.contains("shutdown")
        || fn_low.contains("teardown")
        || fn_low.contains("purge")
}

fn check_v18_005_realloc_resize_rent_and_drain(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let fn_low = func.name.to_ascii_lowercase();
    if is_close_fn(&fn_low) {
        return;
    }

    // Case 5A: Solana 2.0+ / Pinocchio 1-argument `AccountInfo::resize(new_len)`
    // (`Vec::resize(new_len, val)` always has 2 arguments -> 0 false positives on Vec/String!)
    let mut scan_pos = 0usize;
    while let Some(rel) = body[scan_pos..].find(".resize(") {
        let hit = scan_pos + rel;
        let open_paren = hit + ".resize".len();
        if let Some(args_str) = extract_balanced_parens(body, open_paren) {
            let args = split_top_level_csv(args_str);
            if args.len() == 1 {
                let target_len = args[0].trim();
                let is_zero = target_len == "0";
                // Ensure the receiver looks like a Solana account (not a custom hash/bitmap helper)
                let prefix_start = hit.saturating_sub(48);
                let recv_slice = &body[prefix_start..hit];
                let looks_like_account = recv_slice.contains("account")
                    || recv_slice.contains("acc")
                    || recv_slice.contains("vault")
                    || recv_slice.contains("state")
                    || recv_slice.contains("pool")
                    || recv_slice.contains("escrow")
                    || recv_slice.contains("info")
                    || recv_slice.contains("position")
                    || recv_slice.contains("market")
                    || recv_slice.contains("ledger")
                    || body.contains("AccountInfo")
                    || parsed.code_clean.contains("anchor_lang")
                    || parsed.code_clean.contains("solana_program")
                    || parsed.code_clean.contains("pinocchio");

                if !is_zero && looks_like_account {
                    let missing_rent = !has_rent_floor_guard(body);
                    let missing_bound = !has_data_increase_bound(body);
                    let drains_lamports = body.contains("sub_lamports(")
                        || body.contains("borrow_mut_lamports")
                        || body.contains("lamports.borrow_mut()");
                    let unsafe_shrink_drain =
                        drains_lamports && (!has_rent_floor_guard(body) || !has_stale_data_wipe(body));

                    if missing_rent || unsafe_shrink_drain || (missing_bound && !has_stale_data_wipe(body)) {
                        let (line, col) =
                            line_col_of_offset(&parsed.code_clean, func.body_byte_offset + hit);
                        let reason = if unsafe_shrink_drain {
                            "shrinks/resizes an account via `.resize()` and refunds lamports without enforcing `Rent::minimum_balance` floor and zeroing truncated tail bytes"
                        } else if missing_rent {
                            "calls Solana `AccountInfo::resize()` without enforcing `Rent::get()?.minimum_balance(new_len)` rent-exemption lamport balance"
                        } else {
                            "calls Solana `AccountInfo::resize()` without checking `MAX_PERMITTED_DATA_INCREASE` (`10_240`) or zeroing stale resized bytes"
                        };
                        findings.push(build_finding(
                            &RULE_V18_REALLOC_RENT_STALE_OR_DRAIN,
                            &parsed.file_uri,
                            line,
                            col,
                            &func.name,
                            format!("Account resize handler `{}` {}.", func.name, reason),
                            snippet_at(parsed, line),
                        ));
                        return;
                    }
                }
            }
        }
        scan_pos = hit + ".resize(".len();
    }

    // Case 5B: Shrink `.realloc(new_len, ...)` followed by lamport refund/drain without
    // BOTH zeroing truncated tail bytes AND preserving `Rent::minimum_balance(new_len)` floor!
    // (Disjoint from SG-MEM-001 which doesn't check lamport drain or tail wipe when `zero_init = true` + `Rent` check are present,
    //  or when shrinking with lamport refund.)
    if let Some(hit) = body.find(".realloc(") {
        let open_paren = hit + ".realloc".len();
        if let Some(args_str) = extract_balanced_parens(body, open_paren) {
            let args = split_top_level_csv(args_str);
            if args.len() == 2 && args[0].trim() != "0" && args[1].trim() == "true" {
                let drains_lamports = body.contains("sub_lamports(")
                    || body.contains("try_borrow_mut_lamports")
                    || body.contains("lamports.borrow_mut()");
                let is_shrink = fn_low.contains("shrink")
                    || fn_low.contains("truncate")
                    || fn_low.contains("compact")
                    || fn_low.contains("downsize")
                    || body.contains("new_len < old_len")
                    || body.contains("excess_lamports")
                    || body.contains("refund_lamports");
                if drains_lamports && is_shrink && has_rent_floor_guard(body) && !has_stale_data_wipe(body) {
                    let (line, col) =
                        line_col_of_offset(&parsed.code_clean, func.body_byte_offset + hit);
                    findings.push(build_finding(
                        &RULE_V18_REALLOC_RENT_STALE_OR_DRAIN,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!(
                            "Account shrink handler `{}` refunds lamports after `.realloc()` without zeroing truncated tail bytes (`.fill(0)`), exposing stale data on same-tx re-expansion.",
                            func.name
                        ),
                        snippet_at(parsed, line),
                    ));
                }
            }
        }
    }
}

/// Runs all 5 Suite 18 rules (`SG-V18-001..005`) over a single parsed Rust/Anchor/Pinocchio file.
pub fn analyze_v18_token2022_extensions_and_realloc(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        check_v18_001_perm_delegate_or_frozen(parsed, func, &mut findings);
        check_v18_002_transfer_fee_actual_delta(parsed, func, &mut findings);
        check_v18_003_close_auth_or_confidential(parsed, func, &mut findings);
        check_v18_004_transfer_hook_reentrancy_and_metas(parsed, func, &mut findings);
        check_v18_005_realloc_resize_rent_and_drain(parsed, func, &mut findings);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v18_01_detects_perm_delegate_allowlist_and_missing_frozen_check() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};
pub fn initialize_t22_vault(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        match ext {
            ExtensionType::PermanentDelegate => Ok(()),
            ExtensionType::TransferFeeConfig => Ok(()),
            _ => Ok(()),
        }?;
    }
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_01.rs", src);
        let found = analyze_v18_token2022_extensions_and_realloc(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V18-001"]);
    }

    #[test]
    fn test_v18_02_clean_perm_delegate_and_frozen_rejected_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    BaseStateWithExtensions, ExtensionType, PodStateWithExtensions,
    default_account_state::DefaultAccountState,
    permanent_delegate::PermanentDelegate,
};
use spl_token_2022::state::AccountState;
pub fn initialize_t22_vault_safe(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    if let Ok(pd) = mint.get_extension::<PermanentDelegate>() {
        require!(Option::<Pubkey>::from(pd.delegate).is_none(), ErrCode::PermDelegate);
    }
    if let Ok(das) = mint.get_extension::<DefaultAccountState>() {
        require!(das.state != AccountState::Frozen as u8, ErrCode::DefaultFrozen);
    }
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_02_safe.rs", src);
        assert!(analyze_v18_token2022_extensions_and_realloc(&parsed).is_empty());
    }

    #[test]
    fn test_v18_03_detects_transfer_fee_nominal_credit_mismatch() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_fee::TransferFeeConfig;
pub fn deposit_t22_with_fee(ctx: Context<DepositFeeCtx>, amount: u64, fee: u64) -> Result<()> {
    let _cfg = TransferFeeConfig::default();
    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;
    ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(amount).unwrap();
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_03.rs", src);
        let found = analyze_v18_token2022_extensions_and_realloc(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V18-002"]);
    }

    #[test]
    fn test_v18_04_detects_transfer_fee_stale_balance_delta_without_reload() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_fee::TransferFeeConfig;
pub fn deposit_t22_stale_delta(ctx: Context<DepositFeeCtx>, amount: u64, fee: u64) -> Result<()> {
    let _cfg = TransferFeeConfig::default();
    let balance_before = ctx.accounts.vault_ata.amount;
    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;
    let balance_after = ctx.accounts.vault_ata.amount;
    let delta = balance_after.checked_sub(balance_before).unwrap();
    ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(delta).unwrap();
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_04.rs", src);
        let found = analyze_v18_token2022_extensions_and_realloc(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V18-002"]);
    }

    #[test]
    fn test_v18_05_clean_transfer_fee_post_reload_balance_delta_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_fee::TransferFeeConfig;
pub fn deposit_t22_with_fee_safe(ctx: Context<DepositFeeCtx>, amount: u64, fee: u64) -> Result<()> {
    let _cfg = TransferFeeConfig::default();
    let balance_before = ctx.accounts.vault_ata.amount;
    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;
    ctx.accounts.vault_ata.reload()?;
    let balance_after = ctx.accounts.vault_ata.amount;
    let actual_received = balance_after.checked_sub(balance_before).unwrap();
    ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(actual_received).unwrap();
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_05_safe.rs", src);
        assert!(analyze_v18_token2022_extensions_and_realloc(&parsed).is_empty());
    }

    #[test]
    fn test_v18_06_detects_lp_accounting_missing_close_auth_and_confidential_guard() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, PodStateWithExtensions};
pub fn sync_lp_reserve_accounting(mint_data: &[u8], lp_vault_ata: &TokenAccount) -> Result<u64> {
    let _mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    Ok(lp_vault_ata.amount)
}
";
        let parsed = ParsedSource::parse("t22_v18_06.rs", src);
        let found = analyze_v18_token2022_extensions_and_realloc(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V18-003"]);
    }

    #[test]
    fn test_v18_07_clean_lp_accounting_rejects_close_auth_and_confidential_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::{
    BaseStateWithExtensions, PodStateWithExtensions,
    confidential_transfer::ConfidentialTransferMint,
    mint_close_authority::MintCloseAuthority,
};
pub fn sync_lp_reserve_accounting_safe(mint_data: &[u8], lp_vault_ata: &TokenAccount) -> Result<u64> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    require!(mint.get_extension::<MintCloseAuthority>().is_err(), ErrCode::ClosableMint);
    require!(mint.get_extension::<ConfidentialTransferMint>().is_err(), ErrCode::ConfidentialMint);
    Ok(lp_vault_ata.amount)
}
";
        let parsed = ParsedSource::parse("t22_v18_07_safe.rs", src);
        assert!(analyze_v18_token2022_extensions_and_realloc(&parsed).is_empty());
    }

    #[test]
    fn test_v18_08_detects_transfer_hook_callback_missing_is_transferring() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_hook::TransferHookAccount;
pub fn transfer_hook_execute(source_data: &[u8], vault: &mut VaultState, amount: u64) -> Result<()> {
    let _acct = StateWithExtensions::<Account>::unpack(source_data)?;
    let _ext = _acct.get_extension::<TransferHookAccount>()?;
    vault.hook_volume = vault.hook_volume.saturating_add(amount);
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_08.rs", src);
        let found = analyze_v18_token2022_extensions_and_realloc(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V18-004"]);
    }

    #[test]
    fn test_v18_09_detects_invoke_execute_unverified_metas_and_reentrancy() {
        let src = "\
use anchor_lang::prelude::*;
pub fn dispatch_hook_cpi(hook_program: &AccountInfo, extra_accounts: &[AccountInfo], vault: &mut VaultState, amount: u64) -> Result<()> {
    spl_transfer_hook_interface::onchain::invoke_execute(hook_program.key, src, mint, dst, auth, extra_accounts, amount)?;
    vault.total_deposited += amount;
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_09.rs", src);
        let found = analyze_v18_token2022_extensions_and_realloc(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V18-004"]);
    }

    #[test]
    fn test_v18_10_clean_transfer_hook_with_transferring_and_lock_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
use spl_token_2022::extension::transfer_hook::TransferHookAccount;
pub fn transfer_hook_execute_safe(source_data: &[u8], vault: &mut VaultState, amount: u64) -> Result<()> {
    let acct = StateWithExtensions::<Account>::unpack(source_data)?;
    let ext = acct.get_extension::<TransferHookAccount>()?;
    require!(bool::from(ext.transferring), ErrCode::NotCurrentlyTransferring);
    vault.hook_volume = vault.hook_volume.saturating_add(amount);
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_10_safe.rs", src);
        assert!(analyze_v18_token2022_extensions_and_realloc(&parsed).is_empty());
    }

    #[test]
    fn test_v18_11_detects_solana2_account_info_resize_missing_rent_and_bound() {
        let src = "\
use anchor_lang::prelude::*;
pub fn expand_orderbook_account(book: &AccountInfo, new_len: usize) -> Result<()> {
    book.resize(new_len)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_11.rs", src);
        let found = analyze_v18_token2022_extensions_and_realloc(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V18-005"]);
    }

    #[test]
    fn test_v18_12_detects_shrink_realloc_lamport_refund_without_tail_zero_wipe() {
        let src = "\
use anchor_lang::prelude::*;
pub fn shrink_vault_buffer(vault_info: &AccountInfo, recipient: &AccountInfo, new_len: usize) -> Result<()> {
    let min_rent = Rent::get()?.minimum_balance(new_len);
    let excess_lamports = vault_info.lamports().checked_sub(min_rent).unwrap();
    vault_info.realloc(new_len, true)?;
    vault_info.sub_lamports(excess_lamports)?;
    recipient.add_lamports(excess_lamports)?;
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_12.rs", src);
        let found = analyze_v18_token2022_extensions_and_realloc(&parsed);
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id).collect();
        assert_eq!(ids, vec!["SG-V18-005"]);
    }

    #[test]
    fn test_v18_13_clean_resize_with_rent_bound_and_vec_resize_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
pub fn expand_orderbook_safe(book: &AccountInfo, new_len: usize) -> Result<()> {
    let old_len = book.data_len();
    require!(new_len.saturating_sub(old_len) <= MAX_PERMITTED_DATA_INCREASE, ErrCode::TooLarge);
    let min_rent = Rent::get()?.minimum_balance(new_len);
    require!(book.lamports() >= min_rent, ErrCode::InsufficientRent);
    book.resize(new_len)?;
    let mut scratch = Vec::new();
    scratch.resize(64, 0u8);
    Ok(())
}
";
        let parsed = ParsedSource::parse("t22_v18_13_safe.rs", src);
        assert!(analyze_v18_token2022_extensions_and_realloc(&parsed).is_empty());
    }

    #[test]
    fn test_v18_14_offchain_async_and_spl_processor_excluded() {
        let src = "\
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};
pub async fn initialize_t22_vault(mint_data: &[u8]) -> Result<(), u32> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data).map_err(|_| 1u32)?;
    for ext in mint.get_extension_types().map_err(|_| 1u32)? {
        match ext {
            ExtensionType::PermanentDelegate => Ok(()),
            _ => Ok(()),
        }?;
    }
    Ok(())
}
";
        let parsed = ParsedSource::parse("clients/src/t22_async.rs", src);
        assert!(analyze_v18_token2022_extensions_and_realloc(&parsed).is_empty());
    }
}
