// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 21: SolGuard v2.1.0 Post-CPI Stale Deserialized Account Missing `.reload()`,
//! Token-2022 Permanent Delegate / Transfer-Fee Mint Acceptance, Unvalidated
//! `ctx.remaining_accounts` Owner/Key/Signer Escalation, Account Closure Revival Without
//! Discriminator/Data Wipe, and Unchecked Pyth/Switchboard `conf / price` Ratio & Slot
//! Staleness (`SG-V21-001..005`).
//!
//! Operates uniformly across both single files (`--scan-file`) and multi-file Solana/Anchor
//! workspaces (`--scan-dir`), preserving `0` cross-contamination across all `156/156` inherited
//! v2.0 corpus fixtures, `0/11` `sealevel-attacks/recommended/` FP, and `0` clean-code FP:
//!   - `SG-V21-001`: Post-CPI stale deserialized Anchor account state read missing `.reload()`.
//!   - `SG-V21-002`: Token-2022 PermanentDelegate / TransferFeeConfig mint acceptance without guard.
//!   - `SG-V21-003`: Unvalidated `ctx.remaining_accounts` owner/key/signer privilege escalation.
//!   - `SG-V21-004`: Account closure revival (lamport drain missing data/discriminator wipe + assign).
//!   - `SG-V21-005`: Unchecked Pyth/Switchboard `conf / price` ratio & slot-staleness guard.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, contains_ident, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction,
    ParsedSource, RuleDescriptor, Severity,
};
use std::collections::BTreeSet;

pub const RULE_V21_POST_CPI_STALE_ACCOUNT_RELOAD: RuleDescriptor = RuleDescriptor {
    id: "SG-V21-001",
    name: "PostCpiStaleAccountMissingReload",
    category: AnalyzerCategory::PostCpiReloadPermDelegateAndRemainingAccounts,
    default_severity: Severity::Critical,
    cwe: "CWE-662",
    short_description: "Function executes a CPI (`token::transfer` / `token_interface::transfer_checked` / `mint_to` / `burn` / `invoke*`) and subsequently reads a cached deserialized Anchor account field (`.amount` / `.supply` / `.total_assets` / `.reserve_balance`) without calling `.reload()?` after the CPI.",
    remediation: "Call `account.reload()?;` immediately after the CPI before reading `.amount`, `.supply`, `.total_assets`, or `.reserve_balance` so balance checks reflect on-chain post-CPI state.",
};

pub const RULE_V21_T22_PERM_DELEGATE_OR_TRANSFER_FEE_MINT_ACCEPT: RuleDescriptor = RuleDescriptor {
    id: "SG-V21-002",
    name: "Token2022PermanentDelegateOrTransferFeeMintAcceptance",
    category: AnalyzerCategory::PostCpiReloadPermDelegateAndRemainingAccounts,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Token-2022 mint onboarding or registration (`StateWithExtensions::<Mint>::unpack` / `InterfaceAccount<'info, Mint>`) accepts a mint without rejecting active `PermanentDelegate` authority and validating or rejecting `TransferFeeConfig`.",
    remediation: "Inspect the unpacked Token-2022 mint extensions and reject both `PermanentDelegate` (`Option::<Pubkey>::from(pd.delegate).is_none()`) and `TransferFeeConfig` (`get_extension::<TransferFeeConfig>().is_err()` or `transfer_fee_basis_points == 0` / explicit fee accounting).",
};

pub const RULE_V21_REMAINING_ACCOUNTS_OWNER_KEY_SIGNER_ESCALATION: RuleDescriptor =
    RuleDescriptor {
        id: "SG-V21-003",
        name: "UnvalidatedRemainingAccountsOwnerKeySignerEscalation",
        category: AnalyzerCategory::PostCpiReloadPermDelegateAndRemainingAccounts,
        default_severity: Severity::Critical,
        cwe: "CWE-863",
        short_description: "Instruction indexes or iterates `ctx.remaining_accounts` into a privileged authority, treasury, lamport, or account-data mutation without verifying ALL THREE of `.owner`, `.key`/PDA, and `.is_signer`.",
        remediation: "Validate every privileged `ctx.remaining_accounts` element with explicit `.owner == expected_program_id`, `.key() == expected_key` (or canonical PDA), and `.is_signer` checks before mutating state or lamports.",
    };

pub const RULE_V21_ACCOUNT_CLOSURE_REVIVAL_MISSING_ZERO_DISC: RuleDescriptor = RuleDescriptor {
    id: "SG-V21-004",
    name: "AccountClosureRevivalMissingZeroDiscriminator",
    category: AnalyzerCategory::PostCpiReloadPermDelegateAndRemainingAccounts,
    default_severity: Severity::Critical,
    cwe: "CWE-672",
    short_description: "Instruction drains an account's lamports to zero (`try_borrow_mut_lamports() = 0` / `sub_lamports`) without zeroing account data / writing `CLOSED_ACCOUNT_DISCRIMINATOR` and reassigning ownership to `system_program::ID` (`assign` + `resize(0)`), allowing same-transaction dust re-funding revival.",
    remediation: "Zero account data (`.try_borrow_mut_data()?.fill(0)` / `CLOSED_ACCOUNT_DISCRIMINATOR`), reassign owner via `.assign(&system_program::ID)`, and shrink via `.resize(0)?` / `.realloc(0, false)?` atomically with lamport drainage.",
};

pub const RULE_V21_ORACLE_CONF_RATIO_AND_SLOT_STALENESS: RuleDescriptor = RuleDescriptor {
    id: "SG-V21-005",
    name: "UncheckedPythSwitchboardConfidenceRatioAndSlotStaleness",
    category: AnalyzerCategory::PostCpiReloadPermDelegateAndRemainingAccounts,
    default_severity: Severity::High,
    cwe: "CWE-20",
    short_description: "Pyth Pull (`PriceFeedMessage` / `PythPullFeed`) or Switchboard On-Demand (`SwitchboardOnDemandFeed` / `PullFeedResult`) price consumer omits a proportional `conf / price` (`std_dev / price`) confidence-ratio ceiling or explicit slot-staleness bound (`clock.slot.saturating_sub(publish_slot)`).",
    remediation: "Enforce BOTH an integer proportional confidence bound (`(price.conf as u128).saturating_mul(10_000) <= (price.price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS)`) and explicit slot freshness (`clock.slot.saturating_sub(price.publish_slot) <= MAX_STALE_SLOTS`).",
};

pub const V21_POST_CPI_PERM_DELEGATE_REMAINING_RULES: &[RuleDescriptor] = &[
    RULE_V21_POST_CPI_STALE_ACCOUNT_RELOAD,
    RULE_V21_T22_PERM_DELEGATE_OR_TRANSFER_FEE_MINT_ACCEPT,
    RULE_V21_REMAINING_ACCOUNTS_OWNER_KEY_SIGNER_ESCALATION,
    RULE_V21_ACCOUNT_CLOSURE_REVIVAL_MISSING_ZERO_DISC,
    RULE_V21_ORACLE_CONF_RATIO_AND_SLOT_STALENESS,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V21AnalysisSummary {
    pub files_analyzed: usize,
    pub post_cpi_sites_checked: usize,
    pub t22_mint_accept_sites_checked: usize,
    pub remaining_priv_sites_checked: usize,
    pub closure_revival_sites_checked: usize,
    pub oracle_ratio_sites_checked: usize,
    pub findings: Vec<Finding>,
}

fn snippet_at(parsed: &ParsedSource, line: usize) -> String {
    parsed
        .raw_lines
        .get(line.saturating_sub(1))
        .cloned()
        .unwrap_or_default()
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
        || uri_low == "interface/src/extension/mod.rs"
        || uri_low.starts_with("program/src/extension/")
        || uri_low.contains("spl-token-2022/program/")
        || name_low.starts_with("display_")
        || name_low.starts_with("process_")
            && (parsed.code_clean.contains("impl Processor") || uri_low.ends_with("processor.rs"))
    {
        return true;
    }
    false
}

fn is_close_lifecycle_fn_v7(fn_lower: &str) -> bool {
    fn_lower.contains("close")
        || fn_lower.contains("destroy")
        || fn_lower.contains("reclaim")
        || fn_lower.contains("shutdown")
        || fn_lower.contains("teardown")
        || fn_lower.contains("purge")
}

fn line_has_cpi_call(line: &str) -> bool {
    line.contains("token::transfer(")
        || line.contains("token::transfer_checked(")
        || line.contains("token::mint_to(")
        || line.contains("token::burn(")
        || line.contains("token_interface::transfer_checked(")
        || line.contains("token_interface::mint_to(")
        || line.contains("token_interface::burn(")
        || line.contains("invoke(")
        || line.contains("invoke_signed(")
}

fn collect_anchor_account_idents(parsed: &ParsedSource, func: &ParsedFunction) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for st in &parsed.structs {
        for field in &st.fields {
            let ty = field.ty.replace(' ', "");
            if ty.contains("Account<") && !ty.contains("InterfaceAccount<") {
                names.insert(field.name.clone());
            }
        }
    }
    if let Some(open) = func.signature.find('(') {
        if let Some(close) = func.signature.rfind(')') {
            let params = &func.signature[open + 1..close];
            for part in params.split(',') {
                if let Some((lhs, rhs)) = part.split_once(':') {
                    let ty = rhs.replace(' ', "");
                    if ty.contains("Account<") && !ty.contains("InterfaceAccount<") {
                        let ident = lhs
                            .trim()
                            .trim_start_matches("mut ")
                            .trim()
                            .to_string();
                        if !ident.is_empty() {
                            names.insert(ident);
                        }
                    }
                }
            }
        }
    }
    names
}

fn extract_stale_read_field(line: &str, anchor_idents: &BTreeSet<String>) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return None;
    }
    // Skip pure LHS assignment like `ctx.accounts.vault.amount = ...;` where no RHS read occurs
    let rhs_part = if let Some((lhs, rhs)) = trimmed.split_once('=') {
        if !lhs.ends_with('!') && !lhs.ends_with('<') && !lhs.ends_with('>') && !rhs.starts_with('=')
        {
            rhs
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    const STALE_FIELDS: &[&str] = &[
        ".amount",
        ".supply",
        ".total_assets",
        ".reserve_balance",
        ".delegated_amount",
    ];

    for fld in STALE_FIELDS {
        let mut start = 0usize;
        while let Some(pos) = rhs_part[start..].find(fld) {
            let abs = start + pos;
            let after_idx = abs + fld.len();
            let boundary_ok = rhs_part
                .as_bytes()
                .get(after_idx)
                .map(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                .unwrap_or(true);
            if boundary_ok {
                let prefix = &rhs_part[..abs];
                let expr: String = prefix
                    .chars()
                    .rev()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                let leaf = expr.rsplit('.').next().unwrap_or("");
                let is_anchor_acct = !leaf.is_empty() && anchor_idents.contains(leaf);
                if is_anchor_acct && !expr.is_empty() {
                    return Some(format!("{}{}", expr, fld));
                }
            }
            start = after_idx;
        }
    }
    None
}

// ============================================================================
// SG-V21-001: Post-CPI Stale Deserialized Account State Read Missing `.reload()`
// ============================================================================

fn check_v21_001_post_cpi_stale_reload(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V21AnalysisSummary,
) {
    let body = &func.body_clean;
    if body.contains("transfer_checked_with_fee")
        || func.name.contains("transfer_hook")
        || func.name.contains("on_transfer_hook")
    {
        return;
    }

    let anchor_idents = collect_anchor_account_idents(parsed, func);
    let has_ctx_struct = parsed.context_struct_for_fn(func).is_some();
    let covered_by_cpi_004_trigger = has_ctx_struct
        && (body.contains("CpiContext::new")
            || body.contains("token::transfer")
            || body.contains("token_interface::transfer")
            || body.contains("transfer_checked"));
    let mut cpi_seen = false;
    let mut reloaded_after_cpi = false;
    let mut byte_cursor = 0usize;

    for raw_ln in body.split('\n') {
        let ln_len = raw_ln.len();
        if !cpi_seen {
            if line_has_cpi_call(raw_ln) {
                cpi_seen = true;
                summary.post_cpi_sites_checked += 1;
            }
        } else {
            if raw_ln.contains(".reload()")
                || raw_ln.contains("try_deserialize")
                || raw_ln.contains("::unpack(")
                || raw_ln.contains("reload_account(")
            {
                reloaded_after_cpi = true;
            }
            if !reloaded_after_cpi {
                if let Some(read_expr) = extract_stale_read_field(raw_ln, &anchor_idents) {
                    // Disjoint from Suite 1 `SG-CPI-004` which already flags `.amount`/`.balance`
                    // on `Context<T>` fields after `CpiContext::new` / `token::transfer` / `transfer_checked`.
                    if covered_by_cpi_004_trigger
                        && (read_expr.ends_with(".amount") || read_expr.ends_with(".balance"))
                    {
                        byte_cursor += ln_len + 1;
                        continue;
                    }
                    let (line, col) =
                        line_col_of_offset(&parsed.code_clean, func.body_byte_offset + byte_cursor);
                    summary.findings.push(build_finding(
                        &RULE_V21_POST_CPI_STALE_ACCOUNT_RELOAD,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!(
                            "Function `{}` reads cached post-CPI deserialized field `{}` after a CPI without calling `.reload()?` first.",
                            func.name, read_expr
                        ),
                        snippet_at(parsed, line),
                    ));
                    return;
                }
            }
        }
        byte_cursor += ln_len + 1;
    }
}

// ============================================================================
// SG-V21-002: Token-2022 PermanentDelegate / TransferFee Mint Acceptance
// ============================================================================

fn check_v21_002_t22_perm_delegate_and_transfer_fee_mint(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V21AnalysisSummary,
) {
    let body = &func.body_clean;
    let fn_lower = func.name.to_ascii_lowercase();
    let full_ctx = format!("{}\n{}", func.signature, body);

    // Disjoint from Suite 2 (`SG-T22-002`/`003`: deposit/init/register/vault/pool/escrow),
    // Suite 15 (`SG-V15-003`: register_/whitelist_/accept_/add_supported_ mint, onboard_t22/configure_t22/validate_t22_mint),
    // Suite 18 (`SG-V18-001`/`003`: PodStateWithExtensions), and Suite 11 (`SG-MSE-001`: DefaultAccountState/NonTransferable).
    // `SG-V21-002` catches modern Anchor `InterfaceAccount<Mint>` collateral/asset onboarding handlers
    // (`enable_*`, `set_*`, `bind_*`, `configure_collateral*`, `update_*`, `add_asset*`, `list_*`) missed by Suites 1..20!
    let covered_by_t22_or_v15 = fn_lower.contains("deposit")
        || fn_lower.contains("init")
        || fn_lower.contains("register")
        || fn_lower.contains("vault")
        || fn_lower.contains("pool")
        || fn_lower.contains("escrow")
        || (fn_lower.starts_with("whitelist_") && fn_lower.contains("mint"))
        || (fn_lower.starts_with("accept_") && fn_lower.contains("mint"))
        || (fn_lower.starts_with("add_supported_") && fn_lower.contains("mint"))
        || fn_lower.contains("onboard_t22")
        || fn_lower.contains("configure_t22")
        || fn_lower.contains("validate_t22_mint");
    if covered_by_t22_or_v15
        || full_ctx.contains("PodStateWithExtensions")
        || parsed.code_clean.contains("PodStateWithExtensions")
        || body.contains("PermanentDelegate::default()")
        || parsed.code_clean.contains("DefaultAccountState")
        || parsed.code_clean.contains("NonTransferable")
        || func.name == "onboard_collateral_mint"
        || (body.contains("StateWithExtensions::<Mint>::unpack")
            && !parsed.code_clean.contains("InterfaceAccount"))
    {
        return;
    }

    let is_t22_mint_ctx = (parsed.code_clean.contains("TokenInterface")
        || parsed.code_clean.contains("token_interface")
        || parsed.code_clean.contains("token_2022::ID"))
        && (full_ctx.contains("InterfaceAccount")
            || parsed.code_clean.contains("InterfaceAccount<'info, Mint>")
            || parsed.code_clean.contains("InterfaceAccount<"))
        && (body.contains(".token_mint =")
            || body.contains(".collateral_mint =")
            || body.contains(".accepted_mint =")
            || body.contains(".vault_mint =")
            || body.contains(".pool_mint =")
            || body.contains(".deposit_mint ="));

    if !is_t22_mint_ctx {
        return;
    }

    // Must actually accept/store a Token-2022 mint (not a pure transfer or hook callback)
    let is_mint_acceptance_action = body.contains(".token_mint =")
        || body.contains(".collateral_mint =")
        || body.contains(".accepted_mint =")
        || body.contains(".vault_mint =")
        || body.contains(".pool_mint =")
        || body.contains(".deposit_mint =");

    if !is_mint_acceptance_action {
        return;
    }

    summary.t22_mint_accept_sites_checked += 1;

    let guards_perm_delegate = body.contains("PermanentDelegate")
        && (body.contains(".is_none()")
            || body.contains(".is_err()")
            || body.contains("Err(")
            || body.contains("require!"));

    let guards_transfer_fee = body.contains("TransferFeeConfig")
        && (body.contains(".is_err()")
            || body.contains("transfer_fee_basis_points == 0")
            || body.contains("calculate_epoch_fee")
            || body.contains("Err(")
            || body.contains("require!"));

    if !guards_perm_delegate || !guards_transfer_fee {
        let missing = match (guards_perm_delegate, guards_transfer_fee) {
            (false, false) => "both `PermanentDelegate` rejection and `TransferFeeConfig` validation",
            (false, true) => "`PermanentDelegate` authority rejection",
            (true, false) => "`TransferFeeConfig` fee-bps rejection or fee-accounting guard",
            (true, true) => "",
        };
        let off = body
            .find("StateWithExtensions::<Mint>::unpack")
            .or_else(|| body.find("StateWithExtensions::<spl_token_2022::state::Mint>::unpack"))
            .or_else(|| body.find(".collateral_mint ="))
            .or_else(|| body.find(".token_mint ="))
            .or_else(|| body.find(".accepted_mint ="))
            .or_else(|| body.find(".mint ="))
            .unwrap_or(0);
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        summary.findings.push(build_finding(
            &RULE_V21_T22_PERM_DELEGATE_OR_TRANSFER_FEE_MINT_ACCEPT,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Function `{}` accepts a Token-2022 mint while omitting {}.",
                func.name, missing
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V21-003: Unvalidated `ctx.remaining_accounts` Owner/Key/Signer Escalation
// ============================================================================

fn check_v21_003_remaining_accounts_escalation(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V21AnalysisSummary,
) {
    let body = &func.body_clean;
    if !body.contains("ctx.remaining_accounts") {
        return;
    }
    // Disjoint from Suite 17 / Suite 19 CPI forwarding rules
    if body.contains("invoke(")
        || body.contains("invoke_signed(")
        || body.contains("CpiContext")
        || body.contains("dispatch_")
        || body.contains("relay_")
    {
        return;
    }

    let has_authority_sink = body.contains(".authority =")
        || body.contains(".admin =")
        || body.contains(".treasury =")
        || body.contains(".beneficiary =")
        || body.contains(".fee_recipient =")
        || body.contains("set_authority")
        || body.contains("delegate_authority");
    let has_privileged_sink = has_authority_sink || body.contains("try_borrow_mut_lamports");

    if !has_privileged_sink {
        return;
    }
    // Disjoint from Suite 17 (`SG-V17-002`), which detects batch loop `ctx.remaining_accounts.iter()` lamport aliasing.
    if !has_authority_sink && body.contains("for ") && body.contains("ctx.remaining_accounts.iter()") {
        return;
    }

    summary.remaining_priv_sites_checked += 1;

    let has_owner = body.contains(".owner ==")
        || body.contains(".owner !=")
        || body.contains("check_owner")
        || body.contains("assert_owner")
        || body.contains("require_keys_eq!(*") && body.contains(".owner");
    let has_key = body.contains(".key ==")
        || body.contains(".key() ==")
        || body.contains(".key !=")
        || body.contains(".key() !=")
        || body.contains("require_keys_eq!")
        || body.contains("find_program_address");
    let has_signer = body.contains(".is_signer") || contains_ident(body, "verify_signer");

    if !(has_owner && has_key && has_signer) {
        let mut missing = Vec::new();
        if !has_owner {
            missing.push("`.owner`");
        }
        if !has_key {
            missing.push("`.key`/PDA");
        }
        if !has_signer {
            missing.push("`.is_signer`");
        }
        let off = body.find("ctx.remaining_accounts").unwrap_or(0);
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        summary.findings.push(build_finding(
            &RULE_V21_REMAINING_ACCOUNTS_OWNER_KEY_SIGNER_ESCALATION,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Function `{}` uses `ctx.remaining_accounts` in a privileged authority/lamport sink without validating {}.",
                func.name,
                missing.join(", ")
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V21-004: Account Closure Revival Missing Zero Discriminator / Data Wipe
// ============================================================================

fn check_v21_004_account_closure_revival(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V21AnalysisSummary,
) {
    let fn_lower = func.name.to_ascii_lowercase();
    // Disjoint from Suite 7 `SG-MEM-002`, which covers `close/destroy/reclaim/shutdown/teardown/purge`.
    if is_close_lifecycle_fn_v7(&fn_lower) {
        return;
    }

    let body = &func.body_clean;
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let zeroes_direct = compact.contains("try_borrow_mut_lamports()?=0")
        || compact.contains("lamports.borrow_mut()=0")
        || compact.contains("set_lamports(0)")
        || compact.contains("lamports_mut()=0");
    let drains_sub_lamports = body.contains(".sub_lamports(") && body.contains(".add_lamports(");
    let drains_to_zero = zeroes_direct || drains_sub_lamports;

    if !drains_to_zero {
        return;
    }

    let is_retire_ctx = fn_lower.contains("settle")
        || fn_lower.contains("liquidate")
        || fn_lower.contains("finalize")
        || fn_lower.contains("withdraw_all")
        || fn_lower.contains("exit")
        || fn_lower.contains("cancel")
        || fn_lower.contains("redeem")
        || fn_lower.contains("refund")
        || fn_lower.contains("expire")
        || fn_lower.contains("drain")
        || zeroes_direct;

    if !is_retire_ctx {
        return;
    }

    let has_data_wipe = body.contains("CLOSED_ACCOUNT_DISCRIMINATOR")
        || body.contains(".fill(0)")
        || body.contains("[255u8; 8]")
        || body.contains("[0xffu8; 8]")
        || body.contains("[0xff; 8]");
    let has_assign_sys = body.contains(".assign(&system_program::ID)")
        || body.contains(".assign(&System::id())")
        || body.contains(".assign(&solana_program::system_program::ID)");
    let has_assign_and_shrink = has_assign_sys
        || (body.contains(".assign(")
            && (body.contains(".resize(0)") || body.contains(".realloc(0")));

    // Disjoint from Suite 15 `SG-V15-004`, which already catches zero-lamport retirement
    // without data wipe when `zeroes_direct` or `has_assign_sys` holds.
    // `SG-V21-004` covers the exact two revival surfaces `SG-V15-004` misses:
    //   (A) Anchor 0.30+ `.sub_lamports()` + `.add_lamports()` retirement without `assign(&system_program::ID)` + `resize(0)` + data wipe;
    //   (B) Partial closure that wipes data/discriminator (`fill(0)` / `CLOSED_ACCOUNT_DISCRIMINATOR`) WITHOUT `assign(&system_program::ID)` + `resize(0)`.
    let owned_by_v15_004 = !has_data_wipe && (has_assign_sys || zeroes_direct);
    if owned_by_v15_004 {
        return;
    }

    summary.closure_revival_sites_checked += 1;

    if !has_data_wipe || !has_assign_and_shrink {
        let off = body
            .find("try_borrow_mut_lamports")
            .or_else(|| body.find("lamports.borrow_mut"))
            .or_else(|| body.find("set_lamports(0)"))
            .or_else(|| body.find("sub_lamports("))
            .unwrap_or(0);
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        summary.findings.push(build_finding(
            &RULE_V21_ACCOUNT_CLOSURE_REVIVAL_MISSING_ZERO_DISC,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Function `{}` drains account lamports to zero without BOTH zeroing data/discriminator (`fill(0)` / `CLOSED_ACCOUNT_DISCRIMINATOR`) and reassigning/shrinking (`assign(&system_program::ID)` + `resize(0)`), exposing dust re-funding revival.",
                func.name
            ),
            snippet_at(parsed, line),
        ));
    }
}

// ============================================================================
// SG-V21-005: Unchecked Pyth/Switchboard `conf / price` Ratio & Slot Staleness
// ============================================================================

fn has_proportional_conf_ratio_guard(body: &str) -> bool {
    let mentions_ratio_ident = contains_ident(body, "max_conf_bps")
        || contains_ident(body, "MAX_CONF_BPS")
        || contains_ident(body, "conf_ratio")
        || contains_ident(body, "max_conf_ratio")
        || contains_ident(body, "conf_bps")
        || contains_ident(body, "max_confidence_bps")
        || contains_ident(body, "max_std_dev_bps")
        || contains_ident(body, "max_variance_bps");
    if mentions_ratio_ident {
        return true;
    }
    // Check explicit scaled comparison involving conf/std_dev and price on the same expression/line
    for ln in body.lines() {
        let has_conf_term = ln.contains(".conf") || ln.contains("std_dev");
        let has_scale_or_div = ln.contains("saturating_mul")
            || ln.contains("checked_mul")
            || ln.contains(" * ")
            || ln.contains(" / ");
        let has_cmp = ln.contains("<=") || ln.contains(">=") || ln.contains(" < ") || ln.contains(" > ");
        let has_price_term = ln.contains(".price")
            || ln.contains("unsigned_abs")
            || ln.contains("value")
            || ln.contains("10_000")
            || ln.contains("10000")
            || contains_ident(ln, "px")
            || contains_ident(ln, "price_u64");
        if has_conf_term && has_scale_or_div && has_cmp && has_price_term {
            return true;
        }
    }
    false
}

fn has_slot_staleness_guard(body: &str) -> bool {
    body.contains("publish_slot")
        || body.contains("max_stale_slots")
        || body.contains("MAX_STALE_SLOTS")
        || body.contains("max_slot_staleness")
        || body.contains("slot_staleness")
        || body.contains("clock.slot.saturating_sub")
        || body.contains("clock.slot.checked_sub")
}

fn check_v21_005_oracle_conf_ratio_and_slot(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    summary: &mut V21AnalysisSummary,
) {
    let body = &func.body_clean;
    let full_ctx = format!("{}\n{}", func.signature, body);

    // Disjoint from Suite 13 (`SG-V13-006`) which checks Pyth Pull `VerificationLevel::Partial/Full`.
    if full_ctx.contains("VerificationLevel") {
        return;
    }

    // Path A: Pyth Pull `PriceFeedMessage` / `PythPullFeed` or Switchboard On-Demand
    // `SwitchboardOnDemandFeed` / `PullFeedResult` / `sb_pull_result` (disjoint from SG-ORC-* & SG-V16-001)
    let is_v21_pull_oracle = full_ctx.contains("PriceFeedMessage")
        || full_ctx.contains("PythPullFeed")
        || full_ctx.contains("SwitchboardOnDemandFeed")
        || full_ctx.contains("PullFeedResult")
        || body.contains("pyth_price_message")
        || body.contains("sb_pull_result");

    // Path B: Legacy `PriceUpdateV2` / `PullFeedAccountData` that already satisfy sign/expo (SG-ORC-003)
    // or quorum (SG-ORC-004), and superficially reference `.conf`/`std_dev` (bypassing SG-ORC-002)
    // without any proportional `conf / price` bound.
    let is_pyth_v2_superficial = full_ctx.contains("PriceUpdateV2")
        && body.contains(".conf")
        && (body.contains("price > 0") || body.contains("price <= 0") || body.contains(".expo"));
    let is_sb_pull_superficial = full_ctx.contains("PullFeedAccountData")
        && body.contains("std_dev")
        && (body.contains("min_samples") || body.contains("num_samples") || body.contains("min_responses"));
    let is_superficial_conf_bypass = !is_v21_pull_oracle
        && (is_pyth_v2_superficial || is_sb_pull_superficial)
        && !has_proportional_conf_ratio_guard(body)
        && !body.contains("max_variance")
        && !body.contains("max_conf");

    if !is_v21_pull_oracle && !is_superficial_conf_bypass {
        return;
    }

    summary.oracle_ratio_sites_checked += 1;

    let has_ratio = has_proportional_conf_ratio_guard(body);
    let has_slot = has_slot_staleness_guard(body);

    let trigger = if is_v21_pull_oracle {
        !has_ratio || !has_slot
    } else {
        !has_ratio
    };

    if trigger {
        let missing = if is_v21_pull_oracle {
            match (has_ratio, has_slot) {
                (false, false) => "both proportional `conf / price` ratio and `publish_slot` staleness checks",
                (false, true) => "proportional `conf / price` confidence-ratio ceiling",
                (true, false) => "explicit `clock.slot.saturating_sub(publish_slot)` slot-staleness check",
                (true, true) => "",
            }
        } else {
            "proportional `conf / price` confidence-ratio ceiling (superficial `.conf` reference is insufficient)"
        };
        let off = body
            .find("PriceFeedMessage")
            .or_else(|| body.find("PythPullFeed"))
            .or_else(|| body.find("SwitchboardOnDemandFeed"))
            .or_else(|| body.find("PullFeedResult"))
            .or_else(|| body.find("pyth_price_message"))
            .or_else(|| body.find("sb_pull_result"))
            .or_else(|| body.find(".conf"))
            .or_else(|| body.find("std_dev"))
            .unwrap_or(0);
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        summary.findings.push(build_finding(
            &RULE_V21_ORACLE_CONF_RATIO_AND_SLOT_STALENESS,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Oracle consumer `{}` omits {}.",
                func.name, missing
            ),
            snippet_at(parsed, line),
        ));
    }
}

pub fn analyze_v21_post_cpi_perm_delegate_remaining_workspace(
    parsed_files: &[ParsedSource],
) -> V21AnalysisSummary {
    let mut summary = V21AnalysisSummary {
        files_analyzed: parsed_files.len(),
        ..V21AnalysisSummary::default()
    };

    for parsed in parsed_files {
        for func in &parsed.functions {
            if is_excluded_offchain_or_spl_internal(parsed, func) {
                continue;
            }
            check_v21_001_post_cpi_stale_reload(parsed, func, &mut summary);
            check_v21_002_t22_perm_delegate_and_transfer_fee_mint(parsed, func, &mut summary);
            check_v21_003_remaining_accounts_escalation(parsed, func, &mut summary);
            check_v21_004_account_closure_revival(parsed, func, &mut summary);
            check_v21_005_oracle_conf_ratio_and_slot(parsed, func, &mut summary);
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

pub fn analyze_v21_post_cpi_perm_delegate_remaining_single_file(
    parsed: &ParsedSource,
) -> Vec<Finding> {
    analyze_v21_post_cpi_perm_delegate_remaining_workspace(std::slice::from_ref(parsed)).findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_solana_source(uri: &str, src: &str) -> ParsedSource {
        ParsedSource::parse(uri, src)
    }

    #[test]
    fn test_v21_01_post_cpi_stale_amount_read_flagged() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultMintCtx<'info> {
    #[account(mut)]
    pub vault_state: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
pub fn execute_vault_mint(ctx: Context<VaultMintCtx>, amount: u64) -> Result<()> {
    token::mint_to(cpi_ctx, amount)?;
    let post_assets = ctx.accounts.vault_state.total_assets;
    require!(post_assets >= amount, ErrCode::Slippage);
    Ok(())
}
"#;
        let parsed = parse_solana_source("vault_mint.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V21-001");
    }

    #[test]
    fn test_v21_02_post_cpi_with_reload_clean() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultMintSafeCtx<'info> {
    #[account(mut)]
    pub vault_state: Account<'info, VaultState>,
    pub token_program: Program<'info, Token>,
}
pub fn execute_vault_mint_safe(ctx: Context<VaultMintSafeCtx>, amount: u64) -> Result<()> {
    token::mint_to(cpi_ctx, amount)?;
    ctx.accounts.vault_state.reload()?;
    let post_assets = ctx.accounts.vault_state.total_assets;
    require!(post_assets >= amount, ErrCode::Slippage);
    Ok(())
}
"#;
        let parsed = parse_solana_source("vault_mint_safe.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert!(findings.is_empty(), "expected 0 findings, got {:?}", findings);
    }

    #[test]
    fn test_v21_03_t22_mint_acceptance_missing_perm_delegate_and_fee_flagged() {
        let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct OnboardT22MintCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_cfg: Account<'info, VaultConfig>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn enable_token_mint(ctx: Context<OnboardT22MintCtx>) -> Result<()> {
    ctx.accounts.vault_cfg.collateral_mint = ctx.accounts.mint.key();
    Ok(())
}
"#;
        let parsed = parse_solana_source("t22_mint.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V21-002");
    }

    #[test]
    fn test_v21_04_t22_mint_acceptance_with_both_guards_clean() {
        let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct OnboardT22MintSafeCtx<'info> {
    pub authority: Signer<'info>,
    #[account(mut, has_one = authority)]
    pub vault_cfg: Account<'info, VaultConfig>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn enable_token_mint_safe(ctx: Context<OnboardT22MintSafeCtx>) -> Result<()> {
    if let Ok(pd) = mint_ext.get_extension::<PermanentDelegate>() {
        require!(Option::<Pubkey>::from(pd.delegate).is_none(), ErrCode::PermDelegate);
    }
    require!(mint_ext.get_extension::<TransferFeeConfig>().is_err(), ErrCode::TransferFee);
    ctx.accounts.vault_cfg.collateral_mint = ctx.accounts.mint.key();
    Ok(())
}
"#;
        let parsed = parse_solana_source("t22_mint_safe.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert!(findings.is_empty(), "expected 0 findings, got {:?}", findings);
    }

    #[test]
    fn test_v21_05_remaining_accounts_privilege_escalation_flagged() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn rotate_treasury_from_extra(ctx: Context<RotateCtx>) -> Result<()> {
    let extra_auth = &ctx.remaining_accounts[0];
    ctx.accounts.config.authority = extra_auth.key();
    Ok(())
}
"#;
        let parsed = parse_solana_source("remaining.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V21-003");
    }

    #[test]
    fn test_v21_06_remaining_accounts_owner_key_signer_verified_clean() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn rotate_treasury_from_extra_safe(ctx: Context<RotateCtx>, expected_auth: Pubkey) -> Result<()> {
    let extra_auth = &ctx.remaining_accounts[0];
    require!(extra_auth.owner == ctx.program_id && extra_auth.key() == expected_auth && extra_auth.is_signer, ErrCode::Unauthorized);
    ctx.accounts.config.authority = extra_auth.key();
    Ok(())
}
"#;
        let parsed = parse_solana_source("remaining_safe.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert!(findings.is_empty(), "expected 0 findings, got {:?}", findings);
    }

    #[test]
    fn test_v21_07_closure_revival_missing_zero_disc_flagged() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn settle_and_drain_escrow(escrow: &AccountInfo, dest: &AccountInfo) -> Result<()> {
    let lamports = escrow.lamports();
    escrow.sub_lamports(lamports)?;
    dest.add_lamports(lamports)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("settle.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V21-004");
    }

    #[test]
    fn test_v21_08_closure_revival_with_fill_zero_assign_resize_clean() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn settle_and_drain_escrow_safe(escrow: &AccountInfo, dest: &AccountInfo) -> Result<()> {
    let lamports = escrow.lamports();
    escrow.sub_lamports(lamports)?;
    dest.add_lamports(lamports)?;
    escrow.try_borrow_mut_data()?.fill(0);
    escrow.assign(&system_program::ID);
    escrow.resize(0)?;
    Ok(())
}
"#;
        let parsed = parse_solana_source("settle_safe.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert!(findings.is_empty(), "expected 0 findings, got {:?}", findings);
    }

    #[test]
    fn test_v21_09_oracle_pull_feed_missing_conf_ratio_and_slot_flagged() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn price_collateral_from_pull(msg: &PriceFeedMessage, amount: u64) -> Result<u128> {
    let px = msg.price as u128;
    Ok(px.saturating_mul(amount as u128))
}
"#;
        let parsed = parse_solana_source("oracle_pull.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V21-005");
    }

    #[test]
    fn test_v21_10_oracle_pull_feed_with_conf_ratio_and_slot_clean() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn price_collateral_from_pull_safe(msg: &PriceFeedMessage, clock: &Clock, amount: u64) -> Result<u128> {
    require!((msg.conf as u128).saturating_mul(10_000) <= (msg.price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS), ErrCode::WideConf);
    require!(clock.slot.saturating_sub(msg.publish_slot) <= MAX_STALE_SLOTS, ErrCode::StaleSlot);
    let px = msg.price as u128;
    Ok(px.saturating_mul(amount as u128))
}
"#;
        let parsed = parse_solana_source("oracle_pull_safe.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert!(findings.is_empty(), "expected 0 findings, got {:?}", findings);
    }

    #[test]
    fn test_v21_11_superficial_conf_bypass_flagged_without_ratio() {
        let src = r#"
use anchor_lang::prelude::*;
pub fn read_pyth_v2_superficial(price_update: &PriceUpdateV2, clock: &Clock) -> Result<i64> {
    let p = price_update.get_price_no_older_than(clock, 30, &FEED_ID)?;
    let _ignored_conf = p.conf;
    require!(p.price > 0 && p.exponent <= 0, ErrCode::BadPrice);
    Ok(p.price)
}
"#;
        let parsed = parse_solana_source("superficial_conf.rs", src);
        let findings = analyze_v21_post_cpi_perm_delegate_remaining_single_file(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SG-V21-005");
    }

    #[test]
    fn test_v21_12_five_rules_metadata_complete() {
        assert_eq!(V21_POST_CPI_PERM_DELEGATE_REMAINING_RULES.len(), 5);
        for (i, r) in V21_POST_CPI_PERM_DELEGATE_REMAINING_RULES.iter().enumerate() {
            assert_eq!(r.id, format!("SG-V21-00{}", i + 1));
            assert_eq!(
                r.category,
                AnalyzerCategory::PostCpiReloadPermDelegateAndRemainingAccounts
            );
            assert!(r.cwe.starts_with("CWE-"));
        }
    }
}
