// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Solana Rust / Anchor / Pinocchio Lexical & Structural IR Scanner.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.
//! Strips nested block comments, line comments, string interiors, and `#[cfg(test)]`
//! modules while preserving 1-indexed line/column coordinates so downstream security
//! analyzers achieve zero false positives on comments, log literals, and clean guards.

use crate::{sha256_bytes, to_hex_lower};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }

    /// GitHub Code Scanning SARIF `properties.security-severity` score string (0.0..10.0).
    pub fn github_security_severity(self) -> &'static str {
        match self {
            Severity::Critical => "9.8",
            Severity::High => "8.5",
            Severity::Medium => "6.5",
            Severity::Low => "3.5",
        }
    }

    /// LSP 3.17 DiagnosticSeverity integer (`1 = Error`, `2 = Warning`, `3 = Information`).
    pub fn lsp_severity(self) -> u8 {
        match self {
            Severity::Critical | Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnalyzerCategory {
    CpiPrivilege,
    Token2022,
    PdaSafety,
    OracleGuard,
    FlashLoanIntrospection,
    VaultShareRounding,
    AccountLifecycle,
    AnchorAltAndInit,
    PerpClmmGovernance,
    RewardCallbackBridge,
    ModernSolanaExploit2026,
    SealevelAccountSafety,
    PinocchioAndEcosystem2026,
    InterproceduralCpiTaint,
    AnchorIdlAndToken2022Hardening,
    DefiOracleFlashLoanReentrancy,
    RemainingAccountsAndCpiGraph,
    Token2022ExtensionsAndRealloc,
    CrossProgramCpiTaintAndAnchorV031,
    Token2022TransferHookAndPdaCollision,
    PostCpiReloadPermDelegateAndRemainingAccounts,
    FlashLoanIxIntrospectionAndRealloc,
    AltReturnDataNonceAndTransferHook,
    Token2022DeepTriage,
    BpfAltOracleAndMev,
    HooksCnftNonceAndPool,
    T22GuardsLendingGovClmmPnft,
    PasskeyMultisigAirdropCurveZk,
    VrfSessionDlmmStakeCrank,
    RestakingCctpWsolAclFutarchy,
    EphemeralPaymasterClobVestingAuction,
    SanctumMplCorePerpGroupLoaderV4,
    SurgeKvaultDcaDlnEmode,
    RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric,
    JitoTipJupPerpsWormholeNttPumpAmmDriftVault,
    KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart,
    PerenaLoopscaleLaunchLabTensorSwapHelium,
    PythPullSwitchboardOnDemand,
    Token2022ConfidentialCpiGuardMemo,
    CnftBubblegumV2ZkCompression,
    BlinksActionsAnchorV031Cpi,
    SvmAgaveV2AlutPriorityFeeBpf,
    InterprocCpiSignerTaint,
    InterprocPdaLifecycleAliasing,
    InterprocT22HookOracleTaint,
    InterprocFlashloanVaultAmmTaint,
    InterprocGovBridgeZkSvmTaint,
    AnchorCpiAccountInvariantsV60,
    Token2022DeepExtensionsV60,
    ClmmTickAmmInvariantsV60,
    MevJitoOracleFlashloanV60,
    AttestationGovSvmV60,
    PinocchioZeroCopyLayoutV70,
    Token2022ExtensionCompositionV70,
    LendingLstVaultConservationV70,
    PerpClmmTwapRoutingV70,
    SvmRuntimeVaaMultisigV70,
    CpiGuardReloadAndCeiV80,
    Token2022InitAndPauseV80,
    ClockVestingTimelockV80,
    PdaSeedAtaSystemV80,
    OracleStakeJitoAlutAttestV80,
    Token2022HookPermDelegateCtV90,
    AmmClmmTickRoundingPoolV90,
    OracleFlashLoanDrainV90,
    AnchorPinocchioReallocCloseV90,
    CpiReentrancyCeiCrossProgramV90,
    LutV0TxSysvarCpiSignerV100,
    JitoMevBundleTipPriorityFeeV100,
    Token2022CpiGuardTransferHookExtV100,
    AnchorPinocchioZeroCopyCloseReallocV100,
    PerpLendingLstGovAttestV100,
}

impl AnalyzerCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            AnalyzerCategory::CpiPrivilege => "CPI_PRIVILEGE_ESCALATION",
            AnalyzerCategory::Token2022 => "TOKEN_2022_EXTENSION_RISK",
            AnalyzerCategory::PdaSafety => "PDA_CANONICAL_AND_SEED_SAFETY",
            AnalyzerCategory::OracleGuard => "ORACLE_STALENESS_AND_CONFIDENCE",
            AnalyzerCategory::FlashLoanIntrospection => "FLASH_LOAN_AND_INTROSPECTION",
            AnalyzerCategory::VaultShareRounding => "VAULT_SHARE_INFLATION_AND_ROUNDING",
            AnalyzerCategory::AccountLifecycle => "ACCOUNT_REALLOC_AND_LIFECYCLE",
            AnalyzerCategory::AnchorAltAndInit => "ANCHOR_ALT_AND_HOOK_SAFETY",
            AnalyzerCategory::PerpClmmGovernance => "PERP_CLMM_AND_GOVERNANCE_SAFETY",
            AnalyzerCategory::RewardCallbackBridge => "REWARD_CALLBACK_AND_BRIDGE_SAFETY",
            AnalyzerCategory::ModernSolanaExploit2026 => "MODERN_SOLANA_2026_EXPLOIT_GUARDS",
            AnalyzerCategory::SealevelAccountSafety => "SEALEVEL_ACCOUNT_SAFETY",
            AnalyzerCategory::PinocchioAndEcosystem2026 => "PINOCCHIO_AND_ECOSYSTEM_2026",
            AnalyzerCategory::InterproceduralCpiTaint => "INTERPROCEDURAL_CPI_TAINT",
            AnalyzerCategory::AnchorIdlAndToken2022Hardening => "ANCHOR_IDL_AND_TOKEN2022_HARDENING",
            AnalyzerCategory::DefiOracleFlashLoanReentrancy => "DEFI_ORACLE_FLASHLOAN_REENTRANCY",
            AnalyzerCategory::RemainingAccountsAndCpiGraph => "REMAINING_ACCOUNTS_AND_CPI_GRAPH",
            AnalyzerCategory::Token2022ExtensionsAndRealloc => "TOKEN_2022_EXTENSIONS_AND_REALLOC",
            AnalyzerCategory::CrossProgramCpiTaintAndAnchorV031 => "CROSS_PROGRAM_CPI_TAINT_AND_ANCHOR_V031",
            AnalyzerCategory::Token2022TransferHookAndPdaCollision => "TOKEN_2022_TRANSFER_HOOK_AND_PDA_COLLISION",
            AnalyzerCategory::PostCpiReloadPermDelegateAndRemainingAccounts => "POST_CPI_RELOAD_PERM_DELEGATE_AND_REMAINING_ACCOUNTS",
            AnalyzerCategory::FlashLoanIxIntrospectionAndRealloc => "FLASH_LOAN_IX_INTROSPECTION_AND_REALLOC",
            AnalyzerCategory::AltReturnDataNonceAndTransferHook => "ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK",
            AnalyzerCategory::Token2022DeepTriage => "TOKEN_2022_DEEP_TRIAGE",
            AnalyzerCategory::BpfAltOracleAndMev => "BPF_ALT_ORACLE_AND_MEV",
            AnalyzerCategory::HooksCnftNonceAndPool => "HOOKS_CNFT_NONCE_AND_POOL",
            AnalyzerCategory::T22GuardsLendingGovClmmPnft => "T22_GUARDS_LENDING_GOV_CLMM_PNFT",
            AnalyzerCategory::PasskeyMultisigAirdropCurveZk => "PASSKEY_MULTISIG_AIRDROP_CURVE_ZK",
            AnalyzerCategory::VrfSessionDlmmStakeCrank => "VRF_SESSION_DLMM_STAKE_CRANK",
            AnalyzerCategory::RestakingCctpWsolAclFutarchy => "RESTAKING_CCTP_WSOL_ACL_FUTARCHY",
            AnalyzerCategory::EphemeralPaymasterClobVestingAuction => "EPHEMERAL_PAYMASTER_CLOB_VESTING_AUCTION",
            AnalyzerCategory::SanctumMplCorePerpGroupLoaderV4 => "SANCTUM_MPLCORE_PERP_GROUP_LOADERV4",
            AnalyzerCategory::SurgeKvaultDcaDlnEmode => "SURGE_KVAULT_DCA_DLN_EMODE",
            AnalyzerCategory::RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric => "RAYDIUM_CPMM_METEORA_DBC_MARGINFI_PHOENIX_FRAGMETRIC",
            AnalyzerCategory::JitoTipJupPerpsWormholeNttPumpAmmDriftVault => "JITO_TIP_JUP_PERPS_WORMHOLE_NTT_PUMP_AMM_DRIFT_VAULT",
            AnalyzerCategory::KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart => "KAMINO_MULT_METEORA_DAMM_SOLAYER_SUSD_EXPONENT_PT_YT_SQUADS_SMART",
            AnalyzerCategory::PerenaLoopscaleLaunchLabTensorSwapHelium => "PERENA_LOOPSCALE_LAUNCHLAB_TENSORSWAP_HELIUM",
            AnalyzerCategory::PythPullSwitchboardOnDemand => "PYTH_PULL_SWITCHBOARD_ONDEMAND",
            AnalyzerCategory::Token2022ConfidentialCpiGuardMemo => "TOKEN2022_CONFIDENTIAL_CPI_GUARD_MEMO",
            AnalyzerCategory::CnftBubblegumV2ZkCompression => "CNFT_BUBBLEGUM_V2_ZK_COMPRESSION",
            AnalyzerCategory::BlinksActionsAnchorV031Cpi => "BLINKS_ACTIONS_ANCHOR_V031_CPI",
            AnalyzerCategory::SvmAgaveV2AlutPriorityFeeBpf => "SVM_AGAVE_V2_ALUT_PRIORITY_FEE_BPF",
            AnalyzerCategory::InterprocCpiSignerTaint => "INTERPROC_CPI_SIGNER_TAINT",
            AnalyzerCategory::InterprocPdaLifecycleAliasing => "INTERPROC_PDA_LIFECYCLE_ALIASING",
            AnalyzerCategory::InterprocT22HookOracleTaint => "INTERPROC_T22_HOOK_ORACLE_TAINT",
            AnalyzerCategory::InterprocFlashloanVaultAmmTaint => "INTERPROC_FLASHLOAN_VAULT_AMM_TAINT",
            AnalyzerCategory::InterprocGovBridgeZkSvmTaint => "INTERPROC_GOV_BRIDGE_ZK_SVM_TAINT",
            AnalyzerCategory::AnchorCpiAccountInvariantsV60 => "V60_ANCHOR_CPI_ACCOUNT_INVARIANTS",
            AnalyzerCategory::Token2022DeepExtensionsV60 => "V60_TOKEN2022_DEEP_EXTENSIONS",
            AnalyzerCategory::ClmmTickAmmInvariantsV60 => "V60_CLMM_TICK_AMM_INVARIANTS",
            AnalyzerCategory::MevJitoOracleFlashloanV60 => "V60_MEV_JITO_ORACLE_FLASHLOAN",
            AnalyzerCategory::AttestationGovSvmV60 => "V60_ATTESTATION_GOV_SVM_INVARIANTS",
            AnalyzerCategory::PinocchioZeroCopyLayoutV70 => "V70_PINOCCHIO_ZEROCOPY_LAYOUT",
            AnalyzerCategory::Token2022ExtensionCompositionV70 => "V70_TOKEN2022_EXTENSION_COMPOSITION",
            AnalyzerCategory::LendingLstVaultConservationV70 => "V70_LENDING_LST_VAULT_CONSERVATION",
            AnalyzerCategory::PerpClmmTwapRoutingV70 => "V70_PERP_CLMM_TWAP_ROUTING",
            AnalyzerCategory::SvmRuntimeVaaMultisigV70 => "V70_SVM_RUNTIME_VAA_MULTISIG",
            AnalyzerCategory::CpiGuardReloadAndCeiV80 => "V80_CPI_GUARD_RELOAD_AND_CEI",
            AnalyzerCategory::Token2022InitAndPauseV80 => "V80_TOKEN2022_INIT_AND_PAUSE",
            AnalyzerCategory::ClockVestingTimelockV80 => "V80_CLOCK_VESTING_TIMELOCK",
            AnalyzerCategory::PdaSeedAtaSystemV80 => "V80_PDA_SEED_ATA_SYSTEM",
            AnalyzerCategory::OracleStakeJitoAlutAttestV80 => "V80_ORACLE_STAKE_JITO_ALUT_ATTEST",
            AnalyzerCategory::Token2022HookPermDelegateCtV90 => "V90_TOKEN2022_HOOK_PERM_DELEGATE_CT",
            AnalyzerCategory::AmmClmmTickRoundingPoolV90 => "V90_AMM_CLMM_TICK_ROUNDING_POOL",
            AnalyzerCategory::OracleFlashLoanDrainV90 => "V90_ORACLE_FLASHLOAN_DRAIN",
            AnalyzerCategory::AnchorPinocchioReallocCloseV90 => "V90_ANCHOR_PINOCCHIO_REALLOC_CLOSE",
            AnalyzerCategory::CpiReentrancyCeiCrossProgramV90 => "V90_CPI_REENTRANCY_CEI_CROSS_PROGRAM",
            AnalyzerCategory::LutV0TxSysvarCpiSignerV100 => "V100_LUT_V0_TX_SYSVAR_CPI_SIGNER",
            AnalyzerCategory::JitoMevBundleTipPriorityFeeV100 => "V100_JITO_MEV_BUNDLE_TIP_PRIORITY_FEE",
            AnalyzerCategory::Token2022CpiGuardTransferHookExtV100 => "V100_TOKEN2022_CPI_GUARD_TRANSFER_HOOK_EXT",
            AnalyzerCategory::AnchorPinocchioZeroCopyCloseReallocV100 => "V100_ANCHOR_PINOCCHIO_ZEROCOPY_CLOSE_REALLOC",
            AnalyzerCategory::PerpLendingLstGovAttestV100 => "V100_PERP_LENDING_LST_GOV_ATTEST",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleDescriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub category: AnalyzerCategory,
    pub default_severity: Severity,
    pub cwe: &'static str,
    pub short_description: &'static str,
    pub remediation: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: &'static str,
    pub category: AnalyzerCategory,
    pub severity: Severity,
    pub file_uri: String,
    pub line: usize,
    pub column: usize,
    pub symbol: String,
    pub message: String,
    pub snippet: String,
    pub remediation: &'static str,
    pub fingerprint_sha256: String,
}

pub fn build_finding(
    rule: &RuleDescriptor,
    file_uri: &str,
    line: usize,
    column: usize,
    symbol: &str,
    message: String,
    snippet: String,
) -> Finding {
    let clean_snippet: String = snippet
        .trim()
        .chars()
        .map(|c| if c.is_ascii_control() { ' ' } else { c })
        .take(140)
        .collect();
    let fp_input = format!(
        "{}|{}|{}|{}|{}",
        rule.id, file_uri, line, symbol, clean_snippet
    );
    let fp = to_hex_lower(&sha256_bytes(fp_input.as_bytes()));
    Finding {
        rule_id: rule.id,
        category: rule.category,
        severity: rule.default_severity,
        file_uri: file_uri.to_string(),
        line: if line == 0 { 1 } else { line },
        column: if column == 0 { 1 } else { column },
        symbol: symbol.to_string(),
        message,
        snippet: clean_snippet,
        remediation: rule.remediation,
        fingerprint_sha256: fp,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedField {
    pub name: String,
    pub ty: String,
    pub attrs: Vec<String>,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedStruct {
    pub name: String,
    pub line: usize,
    pub attrs: Vec<String>,
    pub fields: Vec<ParsedField>,
    pub is_accounts_derive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFunction {
    pub name: String,
    pub line: usize,
    pub end_line: usize,
    pub signature: String,
    pub body_clean: String,
    pub body_with_strings: String,
    pub body_byte_offset: usize,
}

#[derive(Clone, Debug)]
pub struct ParsedSource {
    pub file_uri: String,
    pub raw_lines: Vec<String>,
    pub code_no_comments: String,
    pub code_clean: String,
    pub is_anchor: bool,
    pub is_pinocchio: bool,
    pub is_token_2022: bool,
    pub structs: Vec<ParsedStruct>,
    pub functions: Vec<ParsedFunction>,
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

/// Strips Rust `//` line comments and nested `/* ... */` block comments while preserving
/// exact byte length and `\n` positions (every stripped non-newline byte becomes `0x20`).
/// When `blank_string_interiors` is true, string literal contents are also replaced with spaces.
pub fn strip_rust_trivia(src: &str, blank_string_interiors: bool) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = vec![b' '; n];
    let mut i = 0usize;

    while i < n {
        // Line comment `//...`
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        // Nested block comment `/* ... */`
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                } else {
                    out[i] = if bytes[i] == b'\n' { b'\n' } else { b' ' };
                    i += 1;
                }
            }
            continue;
        }
        // Raw string `r#"..."#` or `br#"..."#`
        let is_raw_start = (bytes[i] == b'r'
            && (i == 0 || !is_ident_char(bytes[i - 1]))
            && i + 1 < n
            && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#'))
            || (bytes[i] == b'b'
                && (i == 0 || !is_ident_char(bytes[i - 1]))
                && i + 2 < n
                && bytes[i + 1] == b'r'
                && (bytes[i + 2] == b'"' || bytes[i + 2] == b'#'));
        if is_raw_start {
            let mut j = i;
            if bytes[j] == b'b' {
                j += 1;
            }
            j += 1; // skip 'r'
            let mut hashes = 0usize;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                for k in i..=j {
                    out[k] = bytes[k];
                }
                j += 1;
                while j < n {
                    if bytes[j] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes && j + 1 + matched < n && bytes[j + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            out[j] = b'"';
                            for h in 0..hashes {
                                out[j + 1 + h] = b'#';
                            }
                            j += 1 + hashes;
                            break;
                        }
                    }
                    out[j] = if bytes[j] == b'\n' {
                        b'\n'
                    } else if blank_string_interiors {
                        b' '
                    } else {
                        bytes[j]
                    };
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        // Normal or byte string `"..."` / `b"..."`
        if bytes[i] == b'"' {
            out[i] = b'"';
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    if blank_string_interiors {
                        out[i] = b' ';
                        out[i + 1] = if bytes[i + 1] == b'\n' { b'\n' } else { b' ' };
                    } else {
                        out[i] = bytes[i];
                        out[i + 1] = bytes[i + 1];
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    out[i] = b'"';
                    i += 1;
                    break;
                }
                out[i] = if bytes[i] == b'\n' {
                    b'\n'
                } else if blank_string_interiors {
                    b' '
                } else {
                    bytes[i]
                };
                i += 1;
            }
            continue;
        }
        // Char literal `'x'` or `'\''` (avoid blanking Rust lifetimes `'info` / `'a`)
        if bytes[i] == b'\'' {
            if i + 2 < n && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                out[i] = b'\'';
                out[i + 1] = if blank_string_interiors { b' ' } else { bytes[i + 1] };
                out[i + 2] = b'\'';
                i += 3;
                continue;
            }
            if i + 3 < n && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                out[i] = b'\'';
                out[i + 1] = if blank_string_interiors { b' ' } else { bytes[i + 1] };
                out[i + 2] = if blank_string_interiors { b' ' } else { bytes[i + 2] };
                out[i + 3] = b'\'';
                i += 4;
                continue;
            }
        }
        out[i] = bytes[i];
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

/// Blanks out any `#[cfg(test)] mod <ident> { ... }` blocks while preserving `\n`.
pub fn strip_cfg_test_blocks(code: &str) -> String {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut out = bytes.to_vec();
    let mut pos = 0usize;

    while let Some(rel) = code[pos..].find("#[cfg(test)]") {
        let start = pos + rel;
        let mut i = start + "#[cfg(test)]".len();
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if let Some(brace_rel) = code[i..].find('{') {
            let brace_pos = i + brace_rel;
            let header = &code[i..brace_pos];
            if contains_ident(header, "mod") || contains_ident(header, "fn") {
                if let Some(end_brace) = find_matching_delim(bytes, brace_pos, b'{', b'}') {
                    for slot in out.iter_mut().take(end_brace + 1).skip(start) {
                        if *slot != b'\n' {
                            *slot = b' ';
                        }
                    }
                    pos = end_brace + 1;
                    continue;
                }
            }
        }
        pos = start + 12;
    }

    String::from_utf8(out).unwrap_or_else(|_| code.to_string())
}

pub fn find_matching_delim(bytes: &[u8], open_idx: usize, open: u8, close: u8) -> Option<usize> {
    if open_idx >= bytes.len() || bytes[open_idx] != open {
        return None;
    }
    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

pub fn extract_balanced_parens(text: &str, open_paren_idx: usize) -> Option<&str> {
    let end = find_matching_delim(text.as_bytes(), open_paren_idx, b'(', b')')?;
    Some(&text[open_paren_idx + 1..end])
}

pub fn extract_balanced_brackets(text: &str, open_bracket_idx: usize) -> Option<&str> {
    let end = find_matching_delim(text.as_bytes(), open_bracket_idx, b'[', b']')?;
    Some(&text[open_bracket_idx + 1..end])
}

pub fn split_top_level_csv(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut angle = 0i32;
    let mut in_str = false;
    let mut prev_bs = false;

    for ch in s.chars() {
        if in_str {
            cur.push(ch);
            if ch == '\\' && !prev_bs {
                prev_bs = true;
                continue;
            }
            if ch == '"' && !prev_bs {
                in_str = false;
            }
            prev_bs = false;
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' => {
                paren += 1;
                cur.push(ch);
            }
            ')' => {
                paren -= 1;
                cur.push(ch);
            }
            '[' => {
                bracket += 1;
                cur.push(ch);
            }
            ']' => {
                bracket -= 1;
                cur.push(ch);
            }
            '{' => {
                brace += 1;
                cur.push(ch);
            }
            '}' => {
                brace -= 1;
                cur.push(ch);
            }
            '<' => {
                angle += 1;
                cur.push(ch);
            }
            '>' => {
                if angle > 0 {
                    angle -= 1;
                }
                cur.push(ch);
            }
            ',' if paren == 0 && bracket == 0 && brace == 0 && angle == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        parts.push(t.to_string());
    }
    parts
}

pub fn find_ident_offsets(haystack: &str, ident: &str) -> Vec<usize> {
    let mut out = Vec::new();
    if ident.is_empty() {
        return out;
    }
    let hb = haystack.as_bytes();
    let ilen = ident.len();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(ident) {
        let idx = start + rel;
        let left_ok = idx == 0 || !is_ident_char(hb[idx - 1]);
        let right_ok = idx + ilen >= hb.len() || !is_ident_char(hb[idx + ilen]);
        if left_ok && right_ok {
            out.push(idx);
        }
        start = idx + 1;
    }
    out
}

pub fn contains_ident(haystack: &str, ident: &str) -> bool {
    !find_ident_offsets(haystack, ident).is_empty()
}

pub fn line_col_of_offset(text: &str, byte_offset: usize) -> (usize, usize) {
    let clamped = byte_offset.min(text.len());
    let mut line = 1usize;
    let mut last_nl = 0usize;
    for (idx, &b) in text.as_bytes().iter().enumerate().take(clamped) {
        if b == b'\n' {
            line += 1;
            last_nl = idx + 1;
        }
    }
    let col = clamped.saturating_sub(last_nl) + 1;
    (line, col)
}

fn collect_preceding_attrs(code_with_strings: &str, item_start: usize) -> Vec<String> {
    let prefix = &code_with_strings[..item_start];
    let bytes = prefix.as_bytes();
    let mut attrs = Vec::new();
    let mut idx = bytes.len();

    loop {
        while idx > 0 && bytes[idx - 1].is_ascii_whitespace() {
            idx -= 1;
        }
        if idx == 0 {
            break;
        }
        // Skip visibility qualifiers right before `struct` / `fn` / field
        let mut word_end = idx;
        while word_end > 0 && is_ident_char(bytes[word_end - 1]) {
            word_end -= 1;
        }
        let word = &prefix[word_end..idx];
        if word == "pub" || word == "async" || word == "unsafe" || word == "const" {
            idx = word_end;
            continue;
        }
        if bytes[idx - 1] == b')' {
            // Possibly `pub(crate)`
            if let Some(open_p) = rfind_matching_delim(bytes, idx - 1, b'(', b')') {
                let mut before = open_p;
                while before > 0 && bytes[before - 1].is_ascii_whitespace() {
                    before -= 1;
                }
                if before >= 3 && &prefix[before - 3..before] == "pub" {
                    idx = before - 3;
                    continue;
                }
            }
        }
        if bytes[idx - 1] == b']' {
            if let Some(open_b) = rfind_matching_delim(bytes, idx - 1, b'[', b']') {
                if open_b >= 1 && bytes[open_b - 1] == b'#' {
                    attrs.push(prefix[open_b - 1..idx].trim().to_string());
                    idx = open_b - 1;
                    continue;
                }
            }
        }
        break;
    }

    attrs.reverse();
    attrs
}

fn rfind_matching_delim(bytes: &[u8], close_idx: usize, open: u8, close: u8) -> Option<usize> {
    if close_idx >= bytes.len() || bytes[close_idx] != close {
        return None;
    }
    let mut depth = 0usize;
    let mut i = close_idx;
    loop {
        if bytes[i] == close {
            depth += 1;
        } else if bytes[i] == open {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

fn parse_struct_fields(
    body_with_strings: &str,
    body_base_offset: usize,
    full_code: &str,
) -> Vec<ParsedField> {
    let mut fields = Vec::new();
    let bytes = body_with_strings.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut pending_attrs: Vec<String> = Vec::new();

    while i < n {
        while i < n && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= n {
            break;
        }
        if bytes[i] == b'#' && i + 1 < n && bytes[i + 1] == b'[' {
            if let Some(end_b) = find_matching_delim(bytes, i + 1, b'[', b']') {
                pending_attrs.push(body_with_strings[i..=end_b].trim().to_string());
                i = end_b + 1;
                continue;
            }
        }
        // Skip `pub` or `pub(crate)`
        if body_with_strings[i..].starts_with("pub")
            && (i + 3 >= n || !is_ident_char(bytes[i + 3]))
        {
            i += 3;
            while i < n && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < n && bytes[i] == b'(' {
                if let Some(end_p) = find_matching_delim(bytes, i, b'(', b')') {
                    i = end_p + 1;
                }
            }
            continue;
        }
        // Field identifier
        if is_ident_start(bytes[i]) {
            let name_start = i;
            while i < n && is_ident_char(bytes[i]) {
                i += 1;
            }
            let name = body_with_strings[name_start..i].to_string();
            while i < n && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < n && bytes[i] == b':' {
                i += 1;
                let ty_start = i;
                let mut angle = 0i32;
                let mut paren = 0i32;
                let mut bracket = 0i32;
                while i < n {
                    match bytes[i] {
                        b'<' => angle += 1,
                        b'>' if angle > 0 => angle -= 1,
                        b'(' => paren += 1,
                        b')' if paren > 0 => paren -= 1,
                        b'[' => bracket += 1,
                        b']' if bracket > 0 => bracket -= 1,
                        b',' if angle == 0 && paren == 0 && bracket == 0 => break,
                        _ => {}
                    }
                    i += 1;
                }
                let ty = body_with_strings[ty_start..i].trim().to_string();
                let (line, _) = line_col_of_offset(full_code, body_base_offset + name_start);
                fields.push(ParsedField {
                    name,
                    ty,
                    attrs: std::mem::take(&mut pending_attrs),
                    line,
                });
                continue;
            }
        }
        i += 1;
    }

    fields
}

fn parse_structs(code_clean: &str, code_with_strings: &str) -> Vec<ParsedStruct> {
    let mut structs = Vec::new();
    let bytes = code_clean.as_bytes();
    for idx in find_ident_offsets(code_clean, "struct") {
        let mut i = idx + "struct".len();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || !is_ident_start(bytes[i]) {
            continue;
        }
        let name_start = i;
        while i < bytes.len() && is_ident_char(bytes[i]) {
            i += 1;
        }
        let name = code_clean[name_start..i].to_string();
        // Find opening `{` before `;`
        let mut brace_idx = None;
        let mut j = i;
        while j < bytes.len() {
            if bytes[j] == b'{' {
                brace_idx = Some(j);
                break;
            }
            if bytes[j] == b';' {
                break;
            }
            j += 1;
        }
        let open_brace = match brace_idx {
            Some(b) => b,
            None => continue,
        };
        let close_brace = match find_matching_delim(bytes, open_brace, b'{', b'}') {
            Some(c) => c,
            None => continue,
        };
        let attrs = collect_preceding_attrs(code_with_strings, idx);
        let is_accounts_derive = attrs
            .iter()
            .any(|a| a.contains("derive") && contains_ident(a, "Accounts"));
        let fields = parse_struct_fields(
            &code_with_strings[open_brace + 1..close_brace],
            open_brace + 1,
            code_with_strings,
        );
        let (line, _) = line_col_of_offset(code_clean, idx);
        structs.push(ParsedStruct {
            name,
            line,
            attrs,
            fields,
            is_accounts_derive,
        });
    }
    structs
}

fn parse_functions(code_clean: &str, code_with_strings: &str) -> Vec<ParsedFunction> {
    let mut funcs = Vec::new();
    let bytes = code_clean.as_bytes();
    for idx in find_ident_offsets(code_clean, "fn") {
        let mut i = idx + 2;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || !is_ident_start(bytes[i]) {
            continue;
        }
        let name_start = i;
        while i < bytes.len() && is_ident_char(bytes[i]) {
            i += 1;
        }
        let name = code_clean[name_start..i].to_string();
        // Find `(` then matching `)` then `{` (ignoring trait signatures ending in `;`)
        let mut j = i;
        while j < bytes.len() && bytes[j] != b'(' && bytes[j] != b';' && bytes[j] != b'{' {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'(' {
            continue;
        }
        let close_p = match find_matching_delim(bytes, j, b'(', b')') {
            Some(c) => c,
            None => continue,
        };
        let mut k = close_p + 1;
        let mut brk = 0i32;
        let mut prn = 0i32;
        while k < bytes.len() {
            match bytes[k] {
                b'[' => brk += 1,
                b']' if brk > 0 => brk -= 1,
                b'(' => prn += 1,
                b')' if prn > 0 => prn -= 1,
                b'{' if brk == 0 && prn == 0 => break,
                b';' if brk == 0 && prn == 0 => break,
                _ => {}
            }
            k += 1;
        }
        if k >= bytes.len() || bytes[k] != b'{' {
            continue;
        }
        let close_b = match find_matching_delim(bytes, k, b'{', b'}') {
            Some(c) => c,
            None => continue,
        };
        let (line, _) = line_col_of_offset(code_clean, idx);
        let (end_line, _) = line_col_of_offset(code_clean, close_b);
        let signature = code_with_strings[idx..k].trim().to_string();
        let body_clean = code_clean[k + 1..close_b].to_string();
        let body_with_strings = code_with_strings[k + 1..close_b].to_string();
        funcs.push(ParsedFunction {
            name,
            line,
            end_line,
            signature,
            body_clean,
            body_with_strings,
            body_byte_offset: k + 1,
        });
    }
    funcs
}

impl ParsedSource {
    pub fn parse(file_uri: &str, raw: &str) -> Self {
        let raw_lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
        let no_comments = strip_cfg_test_blocks(&strip_rust_trivia(raw, false));
        let clean = strip_cfg_test_blocks(&strip_rust_trivia(raw, true));

        let is_anchor = contains_ident(&clean, "anchor_lang")
            || clean.contains("#[program]")
            || clean.contains("#[account")
            || contains_ident(&clean, "CpiContext")
            || contains_ident(&clean, "Context");
        let is_pinocchio = contains_ident(&clean, "pinocchio")
            || clean.contains("pinocchio_token")
            || clean.contains("pinocchio_system");
        let is_token_2022 = contains_ident(&clean, "spl_token_2022")
            || contains_ident(&clean, "Token2022")
            || contains_ident(&clean, "TokenInterface")
            || contains_ident(&clean, "token_2022")
            || contains_ident(&clean, "token_interface");

        let structs = parse_structs(&clean, &no_comments);
        let functions = parse_functions(&clean, &no_comments);

        Self {
            file_uri: file_uri.to_string(),
            raw_lines,
            code_no_comments: no_comments,
            code_clean: clean,
            is_anchor,
            is_pinocchio,
            is_token_2022,
            structs,
            functions,
        }
    }

    pub fn line_snippet(&self, line_1idx: usize) -> String {
        if line_1idx == 0 || line_1idx > self.raw_lines.len() {
            return String::new();
        }
        self.raw_lines[line_1idx - 1].trim().to_string()
    }

    pub fn find_struct(&self, name: &str) -> Option<&ParsedStruct> {
        self.structs.iter().find(|s| s.name == name)
    }

    /// Extracts the `Accounts` struct referenced by `Context<Foo>` or `Context<'_, '_, '_, 'info, Foo>`.
    pub fn context_struct_for_fn(&self, func: &ParsedFunction) -> Option<&ParsedStruct> {
        let idx = func.signature.find("Context<")?;
        let rest = &func.signature[idx + "Context<".len()..];
        let mut depth = 1i32;
        let mut end = 0usize;
        for (pos, ch) in rest.char_indices() {
            match ch {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        end = pos;
                        break;
                    }
                }
                _ => {}
            }
        }
        let inside = &rest[..end];
        let last_arg = split_top_level_csv(inside).pop()?;
        let struct_name = last_arg
            .split('<')
            .next()
            .unwrap_or(&last_arg)
            .trim()
            .trim_start_matches('&')
            .trim();
        self.find_struct(struct_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ir_01_comment_and_string_stripping_preserves_line_coordinates() {
        let src = "\
// invoke_signed fake comment
/* nested /* get_price_unchecked */ comment */
pub fn clean_demo() {
    let msg = \"invoke_signed PermanentDelegate\";
    let ok = 42u64;
}
";
        let clean = strip_rust_trivia(src, true);
        assert_eq!(clean.lines().count(), src.lines().count());
        assert!(!contains_ident(&clean, "invoke_signed"));
        assert!(!contains_ident(&clean, "get_price_unchecked"));
        assert!(!contains_ident(&clean, "PermanentDelegate"));
        assert!(contains_ident(&clean, "clean_demo"));
        let pos = clean.find("let ok").unwrap();
        assert_eq!(line_col_of_offset(&clean, pos), (5, 5));
    }

    #[test]
    fn test_ir_02_anchor_context_struct_and_field_attributes_extracted() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultWithdraw<'info> {
    #[account(mut, seeds = [b\"vault\", authority.key().as_ref()], bump)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
pub fn withdraw(ctx: Context<VaultWithdraw>, amount: u64) -> Result<()> {
    let _ = (ctx, amount);
    Ok(())
}
";
        let parsed = ParsedSource::parse("anchor_vault.rs", src);
        assert!(parsed.is_anchor);
        assert!(!parsed.is_pinocchio);
        assert_eq!(parsed.structs.len(), 1);
        assert!(parsed.structs[0].is_accounts_derive);
        assert_eq!(parsed.structs[0].fields.len(), 3);
        assert!(parsed.structs[0].fields[0].attrs[0].contains("bump"));
        let f = &parsed.functions[0];
        let ctx_s = parsed.context_struct_for_fn(f).unwrap();
        assert_eq!(ctx_s.name, "VaultWithdraw");
    }

    #[test]
    fn test_ir_03_pinocchio_and_token2022_framework_detection() {
        let src = "\
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::invoke_signed;
use spl_token_2022::extension::StateWithExtensions;
pub fn process(accounts: &[AccountInfo]) {
    let _ = accounts;
}
";
        let parsed = ParsedSource::parse("pinocchio_t22.rs", src);
        assert!(parsed.is_pinocchio);
        assert!(parsed.is_token_2022);
        assert_eq!(parsed.functions.len(), 1);
        assert_eq!(parsed.functions[0].name, "process");
    }

    #[test]
    fn test_ir_04_cfg_test_blocks_stripped_from_production_analysis() {
        let src = "\
pub fn safe_prod() -> u64 { 1 }
#[cfg(test)]
mod tests {
    fn helper() {
        let _ = get_price_unchecked();
    }
}
";
        let parsed = ParsedSource::parse("with_tests.rs", src);
        assert!(!contains_ident(&parsed.code_clean, "get_price_unchecked"));
        assert_eq!(parsed.functions.len(), 1);
        assert_eq!(parsed.functions[0].name, "safe_prod");
    }
}
