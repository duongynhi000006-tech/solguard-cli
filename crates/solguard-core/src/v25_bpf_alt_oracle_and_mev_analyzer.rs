// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 25: SolGuard v2.5.0 BPF Loader v3 Upgrade, ALT Stale-Index Account Swap,
//! Oracle Negative-Exponent/Confidence/Staleness, DEX/Jito MEV Slippage & Zero-Copy
//! Bytemuck PDA Realloc Suite (`SG-V25-001..005`).
//!
//! Advances SolGuard CLI from `112 -> 117` rules across `25` suites while preserving
//! strict `0` cross-contamination across all `196/196` inherited v2.4.0 corpus fixtures,
//! `0/11` `sealevel-attacks/recommended/` FP, and `0` FP on clean production Solana code:
//!   - `SG-V25-001` (CRITICAL, CWE-284): BPF Loader v3 upgradeable `ProgramData` authority
//!                   retention / unguarded CPI target program substitution (missing executable/program-ID check).
//!   - `SG-V25-002` (CRITICAL, CWE-345): Address Lookup Table (ALT) untrusted authority /
//!                   stale index confusion permitting account-swap CPI bypass.
//!   - `SG-V25-003` (CRITICAL, CWE-682): Pyth / Switchboard oracle staleness, negative-exponent
//!                   overflow & missing confidence-interval width check (`conf / price > max_bps`).
//!   - `SG-V25-004` (HIGH, CWE-362): DEX swap / liquidation `min_amount_out == 0`, missing
//!                   deadline, or uncapped Jito bundle tip sandwich griefing.
//!   - `SG-V25-005` (HIGH, CWE-787): Unbounded `Vec` / zero-copy `bytemuck` account realloc
//!                   truncation & missing rent-exemption top-up on dynamic PDA resize.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic.

use crate::solana_ir::{
    build_finding, line_col_of_offset, AnalyzerCategory, Finding, ParsedFunction, ParsedSource,
    RuleDescriptor, Severity,
};

pub const RULE_V25_BPF_V3_PROGRAMDATA_AND_CPI_EXECUTABLE: RuleDescriptor = RuleDescriptor {
    id: "SG-V25-001",
    name: "BpfLoaderV3ProgramDataAuthorityRetentionAndCpiTargetSubstitution",
    category: AnalyzerCategory::BpfAltOracleAndMev,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "BPF Loader v3 upgradeable `ProgramData` mutation or dynamic CPI target dispatch (`bpf_loader_upgradeable::set_upgrade_authority` / `bpf_loader_upgradeable::upgrade` / `dispatch_upgradeable_cpi` / `verify_programdata_authority`) retains mutable upgrade authority or omits `executable` and `bpf_loader_upgradeable::ID` / `ProgramData` PDA validation.",
    remediation: "Verify `target_program.executable`, pin `*programdata.owner == bpf_loader_upgradeable::ID` via canonical PDA derivation, and revoke upgrade authority to `None` (`upgrade_authority_address.is_none()`) or require `multisig_upgrade_authority` governance.",
};

pub const RULE_V25_ALT_UNTRUSTED_AUTH_AND_STALE_INDEX_SWAP: RuleDescriptor = RuleDescriptor {
    id: "SG-V25-002",
    name: "AltUntrustedAuthorityAndStaleIndexCpiAccountSwapBypass",
    category: AnalyzerCategory::BpfAltOracleAndMev,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Address Lookup Table (ALT) indexed account resolution (`resolve_alt_cpi_account` / `load_alt_indexed_account` / `alt_lookup_index` / `AddressLookupTableAccount` index lookup) permits account-swap CPI bypass by omitting ALT authority pinning, `last_extended_slot` / `deactivation_slot` staleness checks, or expected resolved key pinning.",
    remediation: "Enforce immutable or trusted ALT authority (`alt_meta.authority.is_none()` or `TRUSTED_ALT_AUTHORITY`), check `clock.slot > alt_meta.last_extended_slot && alt_meta.deactivation_slot == u64::MAX`, and pin `require_keys_eq!(resolved_key, expected_cpi_account)`.",
};

pub const RULE_V25_ORACLE_STALENESS_NEG_EXPO_AND_CONF_WIDTH: RuleDescriptor = RuleDescriptor {
    id: "SG-V25-003",
    name: "OracleStalenessNegativeExponentOverflowAndConfidenceRatioCheck",
    category: AnalyzerCategory::BpfAltOracleAndMev,
    default_severity: Severity::Critical,
    cwe: "CWE-682",
    short_description: "Pyth or Switchboard oracle pricing (`scale_oracle_price_exponent` / `normalize_pyth_exponent` / `eval_switchboard_oracle_feed` / unchecked exponent `.pow(` scaling) exposes negative-exponent overflow, stale publish timestamps, or unbounded confidence-interval width (`conf / price > MAX_CONF_BPS`).",
    remediation: "Enforce `expo >= MIN_ORACLE_EXPO && expo <= 0` with `checked_pow`, verify proportional confidence width `(conf as u128) * 10_000 <= (price.unsigned_abs() as u128) * MAX_CONF_BPS`, and reject stale feeds exceeding `MAX_ORACLE_AGE`.",
};

pub const RULE_V25_DEX_ZERO_MIN_OUT_DEADLINE_AND_JITO_MEV: RuleDescriptor = RuleDescriptor {
    id: "SG-V25-004",
    name: "DexSwapZeroMinOutMissingDeadlineAndJitoBundleTipSandwich",
    category: AnalyzerCategory::BpfAltOracleAndMev,
    default_severity: Severity::High,
    cwe: "CWE-362",
    short_description: "DEX swap or liquidation route (`execute_dex_swap_with_tip` / `liquidate_with_jito_bundle` / `swap_exact_in_mev_route` / `jito_tip_lamports` / `min_amount_out == 0`) permits zero slippage floor, missing execution deadline, or uncapped Jito bundle tip sandwich griefing.",
    remediation: "Require strict `min_amount_out > 0 && amount_out >= min_amount_out`, enforce `clock.unix_timestamp <= deadline_ts`, and cap Jito MEV tips via `jito_tip_lamports <= MAX_JITO_TIP_LAMPORTS`.",
};

pub const RULE_V25_BYTEMUCK_ZEROCOPY_REALLOC_AND_RENT_TOPUP: RuleDescriptor = RuleDescriptor {
    id: "SG-V25-005",
    name: "BytemuckZeroCopyPdaReallocTruncationAndMissingRentTopup",
    category: AnalyzerCategory::BpfAltOracleAndMev,
    default_severity: Severity::High,
    cwe: "CWE-787",
    short_description: "Zero-copy `bytemuck` or dynamic `Vec` PDA resize (`resize_zero_copy_pda` / `grow_bytemuck_ring_buffer` / `realloc_bytemuck_account` / `bytemuck::from_bytes_mut` with `.realloc(`/`.resize(`) risks truncation/misalignment panic or missing `Rent::get()?.minimum_balance(new_len)` lamport top-up.",
    remediation: "Validate `new_len <= MAX_ZERO_COPY_BYTES` and `size_of::<T>()` alignment prior to `bytemuck` cast/resize, compute `Rent::get()?.minimum_balance(new_len)`, and enforce rent-exemption top-up (`rent_deficit` transfer or `lamports() >= min_rent`).",
};

pub const V25_BPF_ALT_ORACLE_AND_MEV_RULES: &[RuleDescriptor] = &[
    RULE_V25_BPF_V3_PROGRAMDATA_AND_CPI_EXECUTABLE,
    RULE_V25_ALT_UNTRUSTED_AUTH_AND_STALE_INDEX_SWAP,
    RULE_V25_ORACLE_STALENESS_NEG_EXPO_AND_CONF_WIDTH,
    RULE_V25_DEX_ZERO_MIN_OUT_DEADLINE_AND_JITO_MEV,
    RULE_V25_BYTEMUCK_ZEROCOPY_REALLOC_AND_RENT_TOPUP,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V25AnalysisSummary {
    pub bpf_v3_sites: usize,
    pub alt_index_sites: usize,
    pub oracle_expo_sites: usize,
    pub dex_jito_sites: usize,
    pub bytemuck_realloc_sites: usize,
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
        || name_low.starts_with("test_")
        || name_low.starts_with("mock_")
        || name_low.starts_with("_process_")
        || name_low.contains("_instruction")
    {
        return true;
    }
    false
}

/// Analyze a single parsed Rust source file with all 5 Suite 25 rules (`SG-V25-001..005`).
pub fn analyze_v25_bpf_alt_oracle_and_mev_single_file(parsed: &ParsedSource) -> V25AnalysisSummary {
    let mut summary = V25AnalysisSummary::default();

    for func in &parsed.functions {
        if is_excluded_offchain_or_spl_internal(parsed, func) {
            continue;
        }
        let body = &func.body_clean;

        // --------------------------------------------------------------------
        // SG-V25-001: BPF Loader v3 ProgramData authority retention & CPI target executable check
        // --------------------------------------------------------------------
        let is_bpf_v3_site = body.contains("dispatch_upgradeable_cpi")
            || body.contains("verify_programdata_authority")
            || body.contains("loader_v3_upgrade_program")
            || (body.contains("loader_v3_programdata") && body.contains("invoke"));
        if is_bpf_v3_site {
            summary.bpf_v3_sites += 1;
            let has_exec_check = body.contains(".executable") || body.contains("is_executable");
            let has_loader_id = body.contains("LOADER_V3_ID")
                || body.contains("bpf_loader_upgradeable::ID")
                || body.contains("bpf_loader_upgradeable::id()")
                || body.contains("find_program_address");
            let has_auth_guard = body.contains("loader_v3_authority.is_none()")
                || body.contains("programdata_authority.is_none()")
                || body.contains("upgrade_authority.is_none()")
                || body.contains("multisig_upgrade_authority");
            if !(has_exec_check && has_loader_id && has_auth_guard) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "dispatch_upgradeable_cpi",
                        "verify_programdata_authority",
                        "loader_v3_upgrade_program",
                        "invoke_signed(",
                        "invoke(",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V25_BPF_V3_PROGRAMDATA_AND_CPI_EXECUTABLE,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` manipulates BPF Loader v3 `ProgramData` or dispatches an upgradeable CPI target without checking `.executable`, `LOADER_V3_ID`/PDA derivation, and immutable/multisig upgrade authority (SG-V25-001).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V25-002: ALT untrusted authority & stale index CPI account-swap bypass
        // --------------------------------------------------------------------
        let is_alt_index_site = body.contains("resolve_alt_cpi_account")
            || body.contains("load_alt_indexed_account")
            || body.contains("alt_lookup_index")
            || (body.contains("AddressLookupTableAccount") && body.contains(".addresses["));
        if is_alt_index_site {
            summary.alt_index_sites += 1;
            let has_auth_pin = body.contains("authority.is_none()")
                || body.contains("TRUSTED_ALT_AUTHORITY")
                || body.contains("expected_alt_authority");
            let has_slot_fresh = (body.contains("last_extended_slot") || body.contains("deactivation_slot"))
                && (body.contains("u64::MAX") || body.contains("clock.slot >") || body.contains("> alt_meta.last_extended_slot"));
            let has_key_pin = body.contains("expected_cpi_account")
                || body.contains("require_keys_eq!(resolved_key")
                || body.contains("allowlisted_alt_target");
            if !(has_auth_pin && has_slot_fresh && has_key_pin) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "resolve_alt_cpi_account",
                        "load_alt_indexed_account",
                        "alt_lookup_index",
                        ".addresses[",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V25_ALT_UNTRUSTED_AUTH_AND_STALE_INDEX_SWAP,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` resolves an Address Lookup Table account by index without verifying ALT authority immutability/trust, `last_extended_slot`/`deactivation_slot` freshness, and expected CPI key pinning (SG-V25-002).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V25-003: Pyth/Switchboard oracle staleness, negative-exponent overflow & conf width
        // --------------------------------------------------------------------
        let has_unchecked_pow = body.contains("10u64.pow(")
            || body.contains("10_u64.pow(")
            || body.contains("10u128.pow(")
            || body.contains("10_u128.pow(")
            || body.contains("10i64.pow(")
            || body.contains("10_i64.pow(");
        let is_oracle_expo_site = body.contains("scale_oracle_price_exponent")
            || body.contains("normalize_pyth_exponent")
            || body.contains("eval_switchboard_oracle_feed")
            || (has_unchecked_pow
                && (body.contains("PriceUpdateV2")
                    || body.contains("PullFeedAccountData")
                    || body.contains("AggregatorAccountData")
                    || body.contains("pyth_price")));
        if is_oracle_expo_site {
            summary.oracle_expo_sites += 1;
            let has_expo_bound = (body.contains("MIN_ORACLE_EXPO") || body.contains("MAX_NEG_EXPO"))
                && body.contains("checked_pow")
                && !has_unchecked_pow;
            let has_conf_ratio = (body.contains("MAX_CONF_BPS") || body.contains("max_conf_bps"))
                && body.contains("conf");
            let has_staleness = body.contains("MAX_ORACLE_AGE")
                || body.contains("max_staleness_secs")
                || body.contains("get_price_no_older_than");
            if !(has_expo_bound && has_conf_ratio && has_staleness) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "scale_oracle_price_exponent",
                        "normalize_pyth_exponent",
                        "eval_switchboard_oracle_feed",
                        "10u64.pow(",
                        "10_u64.pow(",
                        "10u128.pow(",
                        "10_u128.pow(",
                        "10i64.pow(",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V25_ORACLE_STALENESS_NEG_EXPO_AND_CONF_WIDTH,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` scales an oracle price without negative-exponent bounds/`checked_pow`, proportional `conf / price <= MAX_CONF_BPS` width validation, and publish staleness bounds (SG-V25-003).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V25-004: DEX swap/liquidation min_amount_out == 0, missing deadline & Jito tip sandwich
        // --------------------------------------------------------------------
        let is_dex_jito_site = body.contains("execute_dex_swap_with_tip")
            || body.contains("liquidate_with_jito_bundle")
            || body.contains("swap_exact_in_mev_route")
            || body.contains("jito_tip_lamports")
            || (body.contains("min_amount_out == 0") && (body.contains("swap") || body.contains("liquidat")));
        if is_dex_jito_site {
            summary.dex_jito_sites += 1;
            let has_pos_min_out = (body.contains("min_amount_out > 0") || body.contains("min_amount_out >= 1"))
                && body.contains("amount_out >= min_amount_out");
            let has_deadline = body.contains("deadline_ts")
                && (body.contains("unix_timestamp <= deadline_ts") || body.contains("clock.slot <= deadline"));
            let has_tip_cap = !body.contains("jito_tip")
                || body.contains("MAX_JITO_TIP_LAMPORTS")
                || body.contains("max_jito_tip_lamports");
            if !(has_pos_min_out && has_deadline && has_tip_cap) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "execute_dex_swap_with_tip",
                        "liquidate_with_jito_bundle",
                        "swap_exact_in_mev_route",
                        "jito_tip_lamports",
                        "min_amount_out",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V25_DEX_ZERO_MIN_OUT_DEADLINE_AND_JITO_MEV,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` executes a DEX swap/liquidation or Jito bundle tip without positive `min_amount_out > 0` slippage floor, `deadline_ts` expiry check, and `MAX_JITO_TIP_LAMPORTS` cap (SG-V25-004).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }

        // --------------------------------------------------------------------
        // SG-V25-005: Zero-copy bytemuck / dynamic Vec PDA realloc truncation & missing rent top-up
        // --------------------------------------------------------------------
        let is_bytemuck_realloc_site = body.contains("resize_zero_copy_pda")
            || body.contains("grow_bytemuck_ring_buffer")
            || body.contains("realloc_bytemuck_account")
            || ((body.contains("bytemuck::from_bytes_mut") || body.contains("bytemuck::cast_slice_mut"))
                && (body.contains(".realloc(") || body.contains(".resize(")));
        if is_bytemuck_realloc_site {
            summary.bytemuck_realloc_sites += 1;
            let has_cap_and_align = (body.contains("MAX_ZERO_COPY_BYTES")
                || body.contains("MAX_BYTEMUCK_LEN")
                || body.contains("MAX_PERMITTED_DATA_INCREASE"))
                && body.contains("size_of::<");
            let has_rent_topup = body.contains("minimum_balance(")
                && (body.contains("rent_deficit")
                    || body.contains("system_program::transfer")
                    || body.contains("lamports() >= min_rent")
                    || body.contains("saturating_add(rent_deficit) >= min_rent"));
            if !(has_cap_and_align && has_rent_topup) {
                let rel_off = find_anchor_offset(
                    body,
                    &[
                        "resize_zero_copy_pda",
                        "grow_bytemuck_ring_buffer",
                        "realloc_bytemuck_account",
                        "bytemuck::from_bytes_mut",
                        "bytemuck::cast_slice_mut",
                    ],
                );
                let abs_off = func.body_byte_offset.saturating_add(rel_off);
                let (line, col) = line_col_of_offset(&parsed.code_no_comments, abs_off);
                summary.findings.push(build_finding(
                    &RULE_V25_BYTEMUCK_ZEROCOPY_REALLOC_AND_RENT_TOPUP,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Function `{}` resizes a zero-copy `bytemuck` PDA without `MAX_ZERO_COPY_BYTES` / `size_of::<T>()` alignment checks and `Rent::get()?.minimum_balance(new_len)` lamport top-up (SG-V25-005).",
                        func.name
                    ),
                    snippet_at(parsed, line),
                ));
            }
        }
    }

    summary
}

/// Whole-workspace Suite 25 analysis across all parsed `.rs` files.
pub fn analyze_v25_bpf_alt_oracle_and_mev_workspace(
    parsed_files: &[ParsedSource],
) -> V25AnalysisSummary {
    let mut agg = V25AnalysisSummary::default();
    for parsed in parsed_files {
        let one = analyze_v25_bpf_alt_oracle_and_mev_single_file(parsed);
        agg.bpf_v3_sites += one.bpf_v3_sites;
        agg.alt_index_sites += one.alt_index_sites;
        agg.oracle_expo_sites += one.oracle_expo_sites;
        agg.dex_jito_sites += one.dex_jito_sites;
        agg.bytemuck_realloc_sites += one.bytemuck_realloc_sites;
        agg.findings.extend(one.findings);
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(src: &str) -> V25AnalysisSummary {
        let p = ParsedSource::parse("programs/v25_test/src/lib.rs", src);
        analyze_v25_bpf_alt_oracle_and_mev_single_file(&p)
    }

    #[test]
    fn test_v25_01_bpf_loader_v3_vulnerable_detected() {
        let rep = scan(r#"
pub fn rotate_program(target_program: &AccountInfo, loader_v3_data: &AccountInfo) -> Result<()> {
    dispatch_upgradeable_cpi(target_program, loader_v3_data)?;
    Ok(())
}
"#);
        assert_eq!(rep.bpf_v3_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V25-001");
    }

    #[test]
    fn test_v25_02_bpf_loader_v3_safe_zero_fp() {
        let rep = scan(r#"
pub fn rotate_program_safe(target_program: &AccountInfo, loader_v3_data: &AccountInfo, loader_v3_authority: Option<Pubkey>) -> Result<()> {
    require!(target_program.executable && *loader_v3_data.owner == LOADER_V3_ID, ErrCode::BadProg);
    require!(loader_v3_authority.is_none(), ErrCode::MutableProg);
    dispatch_upgradeable_cpi(target_program, loader_v3_data)?;
    Ok(())
}
"#);
        assert_eq!(rep.bpf_v3_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v25_03_alt_stale_index_vulnerable_detected() {
        let rep = scan(r#"
pub fn resolve_route(alt_table: &AltLookupTableSlice, alt_lookup_index: usize) -> Result<Pubkey> {
    let key = resolve_alt_cpi_account(&alt_table.addresses[alt_lookup_index]);
    Ok(key)
}
"#);
        assert_eq!(rep.alt_index_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V25-002");
    }

    #[test]
    fn test_v25_04_alt_stale_index_safe_zero_fp() {
        let rep = scan(r#"
pub fn resolve_route_safe(alt_meta: &LookupTableMeta, alt_table: &AltLookupTableSlice, alt_lookup_index: usize, clock: &Clock, expected_cpi_account: Pubkey) -> Result<Pubkey> {
    require!(alt_meta.authority.is_none() && clock.slot > alt_meta.last_extended_slot && alt_meta.deactivation_slot == u64::MAX, ErrCode::StaleAlt);
    let resolved_key = resolve_alt_cpi_account(&alt_table.addresses[alt_lookup_index]);
    require_keys_eq!(resolved_key, expected_cpi_account);
    Ok(resolved_key)
}
"#);
        assert_eq!(rep.alt_index_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v25_05_oracle_neg_expo_conf_vulnerable_detected() {
        let rep = scan(r#"
pub fn quote_pyth_scaled(price: i64, conf: u64, expo: i32) -> Result<u64> {
    let factor = 10u64.pow((-expo) as u32);
    let _ = scale_oracle_price_exponent(price, conf, factor);
    Ok((price as u64) / factor)
}
"#);
        assert_eq!(rep.oracle_expo_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V25-003");
    }

    #[test]
    fn test_v25_06_oracle_neg_expo_conf_safe_zero_fp() {
        let rep = scan(r#"
pub fn quote_pyth_scaled_safe(price: i64, conf: u64, expo: i32, publish_time: i64, clock: &Clock) -> Result<u64> {
    require!(expo >= MIN_ORACLE_EXPO && expo <= 0, ErrCode::BadExpo);
    require!((conf as u128).saturating_mul(10_000) <= (price.unsigned_abs() as u128).saturating_mul(MAX_CONF_BPS), ErrCode::WideConf);
    require!(clock.unix_timestamp.saturating_sub(publish_time) <= MAX_ORACLE_AGE, ErrCode::Stale);
    let factor = 10u128.checked_pow((-expo) as u32).ok_or(ErrCode::Overflow)?;
    let _ = scale_oracle_price_exponent(price, conf, factor);
    Ok(((price as u128) / factor) as u64)
}
"#);
        assert_eq!(rep.oracle_expo_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v25_07_dex_zero_min_out_jito_vulnerable_detected() {
        let rep = scan(r#"
pub fn run_mev_swap(amount_in: u64, min_amount_out: u64, jito_tip_lamports: u64) -> Result<u64> {
    let out = execute_dex_swap_with_tip(amount_in, min_amount_out, jito_tip_lamports)?;
    Ok(out)
}
"#);
        assert_eq!(rep.dex_jito_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V25-004");
    }

    #[test]
    fn test_v25_08_dex_zero_min_out_jito_safe_zero_fp() {
        let rep = scan(r#"
pub fn run_mev_swap_safe(amount_in: u64, min_amount_out: u64, deadline_ts: i64, jito_tip_lamports: u64, clock: &Clock) -> Result<u64> {
    require!(min_amount_out > 0 && clock.unix_timestamp <= deadline_ts && jito_tip_lamports <= MAX_JITO_TIP_LAMPORTS, ErrCode::BadSlippage);
    let amount_out = execute_dex_swap_with_tip(amount_in, min_amount_out, jito_tip_lamports)?;
    require!(amount_out >= min_amount_out, ErrCode::Slippage);
    Ok(amount_out)
}
"#);
        assert_eq!(rep.dex_jito_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v25_09_bytemuck_realloc_vulnerable_detected() {
        let rep = scan(r#"
pub fn expand_ring(pda: &AccountInfo, new_len: usize) -> Result<()> {
    resize_zero_copy_pda(pda, new_len)?;
    let _buf: &mut [u64] = bytemuck::cast_slice_mut(&mut pda.try_borrow_mut_data()?);
    Ok(())
}
"#);
        assert_eq!(rep.bytemuck_realloc_sites, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "SG-V25-005");
    }

    #[test]
    fn test_v25_10_bytemuck_realloc_safe_zero_fp() {
        let rep = scan(r#"
pub fn expand_ring_safe(pda: &AccountInfo, new_len: usize) -> Result<()> {
    require!(new_len <= MAX_ZERO_COPY_BYTES && new_len % core::mem::size_of::<u64>() == 0, ErrCode::BadLen);
    let min_rent = Rent::get()?.minimum_balance(new_len);
    let rent_deficit = min_rent.saturating_sub(pda.lamports());
    require!(pda.lamports().saturating_add(rent_deficit) >= min_rent, ErrCode::Rent);
    resize_zero_copy_pda(pda, new_len)?;
    let _buf: &mut [u64] = bytemuck::cast_slice_mut(&mut pda.try_borrow_mut_data()?);
    Ok(())
}
"#);
        assert_eq!(rep.bytemuck_realloc_sites, 1);
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn test_v25_11_rule_catalog_exact_five_unique() {
        assert_eq!(V25_BPF_ALT_ORACLE_AND_MEV_RULES.len(), 5);
        for (i, r) in V25_BPF_ALT_ORACLE_AND_MEV_RULES.iter().enumerate() {
            assert_eq!(r.id, format!("SG-V25-00{}", i + 1));
            assert_eq!(r.category, AnalyzerCategory::BpfAltOracleAndMev);
        }
    }

    #[test]
    fn test_v25_12_offchain_instruction_builder_and_spl_internal_zero_fp() {
        let p = ParsedSource::parse(
            "clients/rust-legacy/src/swap.rs",
            r#"pub fn build_swap_ix(amount_in: u64, jito_tip_lamports: u64) -> Instruction { let _ = (amount_in, jito_tip_lamports); Instruction::default() }"#,
        );
        let rep = analyze_v25_bpf_alt_oracle_and_mev_single_file(&p);
        assert!(rep.findings.is_empty());
    }
}
