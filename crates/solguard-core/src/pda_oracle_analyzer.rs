// SPDX-License-Identifier: Apache-2.0
//! Analyzers 3 & 4:
//! - PDA Canonical-Bump & Seed-Collision Verifier (`SG-PDA-001..003`)
//! - Pyth & Switchboard Oracle Staleness / Confidence-Interval Guard (`SG-ORC-001..004`)
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, extract_balanced_brackets, extract_balanced_parens, find_ident_offsets,
    line_col_of_offset, split_top_level_csv, AnalyzerCategory, Finding, ParsedFunction,
    ParsedSource, RuleDescriptor, Severity,
};

pub const RULE_PDA_NON_CANONICAL_BUMP: RuleDescriptor = RuleDescriptor {
    id: "SG-PDA-001",
    name: "NonCanonicalPdaBump",
    category: AnalyzerCategory::PdaSafety,
    default_severity: Severity::High,
    cwe: "CWE-345",
    short_description: "PDA derived with `create_program_address` or unpinned user-supplied bump instead of canonical `find_program_address` / Anchor `bump`.",
    remediation: "Always derive canonical bump via `Pubkey::find_program_address` (or Anchor `#[account(seeds = [...], bump)]` / stored `bump = state.bump`).",
};

pub const RULE_PDA_SEED_COLLISION: RuleDescriptor = RuleDescriptor {
    id: "SG-PDA-002",
    name: "VariableLengthPdaSeedCollision",
    category: AnalyzerCategory::PdaSafety,
    default_severity: Severity::High,
    cwe: "CWE-328",
    short_description: "Adjacent variable-length dynamic PDA seeds lack a domain separator or fixed-length hash/length framing, enabling seed-boundary collisions.",
    remediation: "Insert a constant byte-string separator (e.g. `b\":\"`) between dynamic seeds or hash each variable seed to a fixed 32-byte digest.",
};

pub const RULE_PDA_UNVERIFIED_OWNER: RuleDescriptor = RuleDescriptor {
    id: "SG-PDA-003",
    name: "UnverifiedPdaOwnershipOrDerivation",
    category: AnalyzerCategory::PdaSafety,
    default_severity: Severity::Critical,
    cwe: "CWE-863",
    short_description: "Raw `AccountInfo`/`UncheckedAccount` PDA lacks Anchor `seeds` constraint or explicit `find_program_address` + program-owner check.",
    remediation: "Use typed `Account<'info, T>` with `#[account(seeds = [...], bump)]`, or verify both derived PDA key equality and `acc.owner == program_id`.",
};

pub const RULE_ORC_PYTH_STALENESS: RuleDescriptor = RuleDescriptor {
    id: "SG-ORC-001",
    name: "PythUncheckedOrStaleOraclePrice",
    category: AnalyzerCategory::OracleGuard,
    default_severity: Severity::Critical,
    cwe: "CWE-613",
    short_description: "Pyth oracle price read via `get_price_unchecked`, missing freshness window, or excessive `max_age > 120` seconds.",
    remediation: "Use `PriceUpdateV2::get_price_no_older_than(&clock, max_age, &feed_id)` with `max_age <= 120` seconds (or enforce explicit slot-age bounds).",
};

pub const RULE_ORC_MISSING_CONFIDENCE: RuleDescriptor = RuleDescriptor {
    id: "SG-ORC-002",
    name: "MissingOracleConfidenceIntervalGuard",
    category: AnalyzerCategory::OracleGuard,
    default_severity: Severity::High,
    cwe: "CWE-20",
    short_description: "Oracle price consumed without validating confidence-interval ratio (`conf / price`) or Switchboard `std_dev`/`variance`.",
    remediation: "Reject quotes whose uncertainty exceeds policy bounds (e.g. `price.conf * 10_000 > price_u64 * max_conf_bps` or Switchboard `std_dev` cap).",
};

pub const RULE_ORC_NONPOSITIVE_OR_EXPONENT: RuleDescriptor = RuleDescriptor {
    id: "SG-ORC-003",
    name: "MissingOracleSignOrExponentNormalization",
    category: AnalyzerCategory::OracleGuard,
    default_severity: Severity::High,
    cwe: "CWE-682",
    short_description: "Pyth signed oracle price used without positive-price guard (`price > 0`) or `exponent` (`expo`) fixed-point normalization.",
    remediation: "Verify `price.price > 0` before unsigned conversion and explicitly normalize using `price.exponent` (`expo`) checked scaling.",
};

pub const RULE_ORC_SWITCHBOARD_QUORUM_STALE: RuleDescriptor = RuleDescriptor {
    id: "SG-ORC-004",
    name: "SwitchboardMissingStalenessOrQuorumGuard",
    category: AnalyzerCategory::OracleGuard,
    default_severity: Severity::High,
    cwe: "CWE-345",
    short_description: "Switchboard feed read without validating both slot/timestamp staleness and minimum oracle response quorum (`min_oracle_results`/`min_samples`).",
    remediation: "Enforce both `current_slot - feed_slot <= max_staleness` and `num_success >= min_oracle_results` (or `min_samples`) before accepting Switchboard values.",
};

pub const PDA_AND_ORACLE_RULES: &[RuleDescriptor] = &[
    RULE_PDA_NON_CANONICAL_BUMP,
    RULE_PDA_SEED_COLLISION,
    RULE_PDA_UNVERIFIED_OWNER,
    RULE_ORC_PYTH_STALENESS,
    RULE_ORC_MISSING_CONFIDENCE,
    RULE_ORC_NONPOSITIVE_OR_EXPONENT,
    RULE_ORC_SWITCHBOARD_QUORUM_STALE,
];

fn seed_item_is_variable_length(raw_item: &str) -> bool {
    let t = raw_item.trim();
    if t.is_empty() {
        return false;
    }
    // Byte string literal or string literal acts as fixed domain separator
    if t.starts_with("b\"") || t.starts_with("\"") || t.starts_with("&[") {
        return false;
    }
    // Fixed-width primitives, hashes, and Pubkeys are collision-safe
    if t.contains(".key()")
        || t.contains(".to_le_bytes()")
        || t.contains(".to_be_bytes()")
        || t.contains("sha256")
        || t.contains("hash(")
        || t.contains("hashv(")
        || t.contains("digest")
        || t.contains("pubkey")
        || t.contains("authority")
        || t.contains("mint")
        || t.contains("owner")
        || t.contains("payer")
        || t.contains("bump")
    {
        return false;
    }
    // Dynamic byte slice / string references
    if t.contains(".as_bytes()") || t.contains("as_str()") {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    let dynamic_hints = [
        "name", "label", "symbol", "slug", "tag", "prefix", "suffix", "memo", "ticker", "seed_a",
        "seed_b", "part_a", "part_b", "str_", "dynamic", "user_input",
    ];
    dynamic_hints.iter().any(|h| lower.contains(h))
}

fn has_adjacent_variable_seeds(seed_list_inside_brackets: &str) -> Option<(String, String)> {
    let items = split_top_level_csv(seed_list_inside_brackets);
    for w in items.windows(2) {
        if seed_item_is_variable_length(&w[0]) && seed_item_is_variable_length(&w[1]) {
            return Some((w[0].clone(), w[1].clone()));
        }
    }
    None
}

fn analyze_pda_in_structs(parsed: &ParsedSource, findings: &mut Vec<Finding>) {
    for st in &parsed.structs {
        if !st.is_accounts_derive {
            continue;
        }
        for field in &st.fields {
            let joined_attrs = field.attrs.join(" ");

            // SG-PDA-001: Anchor `bump = <user_supplied_expr>` without stored/canonical bump
            if let Some(pos) = joined_attrs.find("bump") {
                let rest = joined_attrs[pos + 4..].trim_start();
                if let Some(after_eq) = rest.strip_prefix('=') {
                    let expr = after_eq
                        .split([',', ')'])
                        .next()
                        .unwrap_or("")
                        .trim();
                    let is_canonical_ref = expr.contains('.')
                        || expr.contains("canonical")
                        || expr.contains("ctx.bumps");
                    if !expr.is_empty() && !is_canonical_ref {
                        findings.push(build_finding(
                            &RULE_PDA_NON_CANONICAL_BUMP,
                            &parsed.file_uri,
                            field.line,
                            1,
                            &st.name,
                            format!(
                                "Anchor account `{}.{}` binds `bump = {}` from an unverified input instead of canonical `bump` or stored state bump.",
                                st.name, field.name, expr
                            ),
                            parsed.line_snippet(field.line),
                        ));
                    }
                }
            }

            // SG-PDA-002: Adjacent variable-length seeds inside `#[account(seeds = [...])]`
            if let Some(spos) = joined_attrs.find("seeds") {
                if let Some(b_rel) = joined_attrs[spos..].find('[') {
                    if let Some(inside) = extract_balanced_brackets(&joined_attrs, spos + b_rel) {
                        if let Some((a, b)) = has_adjacent_variable_seeds(inside) {
                            findings.push(build_finding(
                                &RULE_PDA_SEED_COLLISION,
                                &parsed.file_uri,
                                field.line,
                                1,
                                &st.name,
                                format!(
                                    "PDA seeds on `{}.{}` concatenate adjacent variable-length seeds `{}` and `{}` without a delimiter or fixed hash.",
                                    st.name, field.name, a, b
                                ),
                                parsed.line_snippet(field.line),
                            ));
                        }
                    }
                }
            }

            // SG-PDA-003: UncheckedAccount / AccountInfo named like a PDA/vault without `seeds` or explicit verification
            let ty_norm = field.ty.replace(' ', "");
            let is_raw = ty_norm.contains("AccountInfo<")
                || ty_norm.contains("UncheckedAccount<")
                || ty_norm == "AccountInfo";
            let lname = field.name.to_ascii_lowercase();
            let looks_like_pda = lname.contains("pda")
                || lname.contains("vault")
                || lname.contains("escrow")
                || lname.contains("treasury")
                || lname.contains("config");
            let has_seeds_attr = joined_attrs.contains("seeds");
            if is_raw && looks_like_pda && !has_seeds_attr {
                let verified_in_code = parsed.code_clean.contains("find_program_address")
                    && (parsed.code_clean.contains(".owner ==")
                        || parsed.code_clean.contains("is_owned_by(")
                        || parsed.code_clean.contains("require_keys_eq!"));
                if !verified_in_code {
                    findings.push(build_finding(
                        &RULE_PDA_UNVERIFIED_OWNER,
                        &parsed.file_uri,
                        field.line,
                        1,
                        &st.name,
                        format!(
                            "Raw PDA account `{}.{}` ({}) lacks `seeds` constraint and explicit `find_program_address` + owner check.",
                            st.name, field.name, field.ty
                        ),
                        parsed.line_snippet(field.line),
                    ));
                }
            }
        }
    }
}

fn analyze_pda_in_functions(parsed: &ParsedSource, func: &ParsedFunction, findings: &mut Vec<Finding>) {
    let body_clean = &func.body_clean;
    let body_str = &func.body_with_strings;

    // SG-PDA-001: `create_program_address` without canonical `find_program_address`
    for off in find_ident_offsets(body_clean, "create_program_address") {
        let has_canonical = body_clean.contains("find_program_address")
            || body_clean.contains("try_find_program_address");
        if !has_canonical {
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_PDA_NON_CANONICAL_BUMP,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "`{}` calls `create_program_address` without enforcing the canonical bump via `find_program_address`.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
            break;
        }
    }

    // SG-PDA-002: Adjacent variable-length seeds inside `find_program_address(&[...])` or `create_program_address(&[...])`
    for fn_name in ["find_program_address", "create_program_address"] {
        for off in find_ident_offsets(body_str, fn_name) {
            if let Some(b_rel) = body_str[off..].find('[') {
                if let Some(inside) = extract_balanced_brackets(body_str, off + b_rel) {
                    if let Some((a, b)) = has_adjacent_variable_seeds(inside) {
                        let (line, col) =
                            line_col_of_offset(&parsed.code_no_comments, func.body_byte_offset + off);
                        findings.push(build_finding(
                            &RULE_PDA_SEED_COLLISION,
                            &parsed.file_uri,
                            line,
                            col,
                            &func.name,
                            format!(
                                "`{}` passes adjacent variable-length PDA seeds `{}` and `{}` to `{}` without a fixed separator or hash.",
                                func.name, a, b, fn_name
                            ),
                            parsed.line_snippet(line),
                        ));
                        break;
                    }
                }
            }
        }
    }
}

fn parse_pyth_max_age_arg(body: &str, call_off: usize) -> Option<u64> {
    let paren_rel = body[call_off..].find('(')?;
    let inside = extract_balanced_parens(body, call_off + paren_rel)?;
    let args = split_top_level_csv(inside);
    // `get_price_no_older_than(&clock, max_age, &feed_id)` -> 2nd arg is max_age
    if args.len() >= 2 {
        let cleaned: String = args[1]
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if !cleaned.is_empty() {
            return cleaned.parse::<u64>().ok();
        }
    }
    None
}

fn analyze_oracle_in_function(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let whole_fn = format!("{} {}", func.signature, body);

    let uses_pyth = whole_fn.contains("PriceUpdateV2")
        || whole_fn.contains("get_price_unchecked")
        || whole_fn.contains("get_price_no_older_than")
        || whole_fn.contains("pyth_solana_receiver_sdk")
        || whole_fn.contains("pyth_price_feed")
        || whole_fn.contains("pyth_feed");

    let uses_switchboard = whole_fn.contains("AggregatorAccountData")
        || whole_fn.contains("PullFeedAccountData")
        || whole_fn.contains("switchboard_on_demand")
        || whole_fn.contains("switchboard_feed");

    if uses_pyth {
        // SG-ORC-001: get_price_unchecked OR missing staleness check OR excessive max_age > 120s
        if let Some(off) = body.find("get_price_unchecked") {
            let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
            findings.push(build_finding(
                &RULE_ORC_PYTH_STALENESS,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "`{}` calls `get_price_unchecked`, bypassing Pyth staleness validation.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        } else if let Some(off) = body.find("get_price_no_older_than") {
            if let Some(max_age) = parse_pyth_max_age_arg(body, off) {
                if max_age > 120 {
                    let (line, col) =
                        line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
                    findings.push(build_finding(
                        &RULE_ORC_PYTH_STALENESS,
                        &parsed.file_uri,
                        line,
                        col,
                        &func.name,
                        format!(
                            "`{}` passes excessive Pyth staleness window `max_age = {}s` (> 120s ceiling).",
                            func.name, max_age
                        ),
                        parsed.line_snippet(line),
                    ));
                }
            }
        } else {
            let has_manual_freshness = body.contains("publish_time")
                || body.contains("publish_slot")
                || body.contains("max_staleness")
                || body.contains("max_age");
            if !has_manual_freshness {
                let (line, col) = (func.line, 1);
                findings.push(build_finding(
                    &RULE_ORC_PYTH_STALENESS,
                    &parsed.file_uri,
                    line,
                    col,
                    &func.name,
                    format!(
                        "Pyth price consumer `{}` lacks `get_price_no_older_than` or explicit `publish_time`/`publish_slot` freshness check.",
                        func.name
                    ),
                    parsed.line_snippet(line),
                ));
            }
        }

        // SG-ORC-002: Missing Pyth confidence-interval ratio check
        let checks_conf = body.contains(".conf")
            || body.contains("pyth_conf")
            || body.contains("max_conf_bps")
            || body.contains("confidence");
        if !checks_conf {
            let (line, col) = (func.line, 1);
            findings.push(build_finding(
                &RULE_ORC_MISSING_CONFIDENCE,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Pyth oracle consumer `{}` does not validate confidence interval (`price.conf / price.price`).",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }

        // SG-ORC-003: Missing positive price check OR missing exponent normalization
        let checks_positive = body.contains("> 0")
            || body.contains("<= 0")
            || body.contains("is_positive()")
            || body.contains("InvalidOraclePrice");
        let checks_exponent = body.contains(".exponent")
            || body.contains(".expo")
            || body.contains("exponent")
            || body.contains("scale_pyth");
        if !(checks_positive && checks_exponent) {
            let (line, col) = (func.line, 1);
            findings.push(build_finding(
                &RULE_ORC_NONPOSITIVE_OR_EXPONENT,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Pyth consumer `{}` misses positive-price (`price > 0`) or `exponent` normalization check.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }
    }

    if uses_switchboard {
        // SG-ORC-002: Switchboard confidence/variance check
        let checks_sb_var = body.contains("std_dev")
            || body.contains("variance")
            || body.contains("max_variance")
            || body.contains("conf");
        if !checks_sb_var {
            let (line, col) = (func.line, 1);
            findings.push(build_finding(
                &RULE_ORC_MISSING_CONFIDENCE,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Switchboard oracle consumer `{}` omits `std_dev` / `max_variance` dispersion guard.",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }

        // SG-ORC-004: Switchboard staleness AND min_oracle_results/min_samples quorum check
        let checks_sb_stale = body.contains("max_staleness")
            || body.contains("max_age")
            || body.contains("publish_slot")
            || body.contains("latest_confirmed_round")
            || body.contains("current_slot");
        let checks_sb_quorum = body.contains("min_oracle_results")
            || body.contains("min_samples")
            || body.contains("num_success")
            || body.contains("min_responses");
        if !(checks_sb_stale && checks_sb_quorum) {
            let (line, col) = (func.line, 1);
            findings.push(build_finding(
                &RULE_ORC_SWITCHBOARD_QUORUM_STALE,
                &parsed.file_uri,
                line,
                col,
                &func.name,
                format!(
                    "Switchboard consumer `{}` lacks mandatory staleness bound or minimum oracle quorum (`min_oracle_results`/`min_samples`).",
                    func.name
                ),
                parsed.line_snippet(line),
            ));
        }
    }
}

pub fn analyze_pda_and_oracle(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();
    analyze_pda_in_structs(parsed, &mut findings);
    for func in &parsed.functions {
        analyze_pda_in_functions(parsed, func, &mut findings);
        analyze_oracle_in_function(parsed, func, &mut findings);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pda_01_vuln_non_canonical_create_program_address() {
        let src = "\
pub fn derive_bad(program_id: &Pubkey, user: &Pubkey, user_bump: u8) -> Pubkey {
    Pubkey::create_program_address(&[b\"vault\", user.as_ref(), &[user_bump]], program_id).unwrap()
}
";
        let p = ParsedSource::parse("vuln_pda_01.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-PDA-001"));
    }

    #[test]
    fn test_pda_02_clean_canonical_find_program_address_zero_fp() {
        let src = "\
pub fn derive_good(program_id: &Pubkey, user: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b\"vault\", user.as_ref()], program_id)
}
";
        let p = ParsedSource::parse("clean_pda_01.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_pda_03_vuln_adjacent_variable_length_seeds_collision() {
        let src = "\
pub fn collide_pda(program_id: &Pubkey, user_name: &str, pool_tag: &str) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[user_name.as_bytes(), pool_tag.as_bytes()], program_id)
}
";
        let p = ParsedSource::parse("vuln_pda_02.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-PDA-002"));
    }

    #[test]
    fn test_pda_04_clean_domain_separated_and_hashed_seeds_zero_fp() {
        let src = "\
pub fn safe_pda(program_id: &Pubkey, user_name: &str, pool_tag: &str) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[b\"vault\", user_name.as_bytes(), b\":\", pool_tag.as_bytes()],
        program_id,
    )
}
";
        let p = ParsedSource::parse("clean_pda_02.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_pda_05_vuln_unverified_raw_pda_account_info() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct BadVaultPda<'info> {
    /// CHECK: unverified PDA
    pub vault_pda: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
";
        let p = ParsedSource::parse("vuln_pda_03.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-PDA-003"));
    }

    #[test]
    fn test_pda_06_clean_anchor_canonical_bump_and_typed_pda_zero_fp() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct GoodVaultPda<'info> {
    #[account(mut, seeds = [b\"vault\", authority.key().as_ref()], bump)]
    pub vault_pda: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
";
        let p = ParsedSource::parse("clean_pda_03.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_orc_01_vuln_pyth_get_price_unchecked() {
        let src = "\
pub fn read_pyth(price_update: &PriceUpdateV2, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_price_unchecked(feed_id)?;
    if p.price <= 0 || p.conf * 10_000 > (p.price as u64) * 50 { return Err(1); }
    let _scale = p.exponent;
    Ok(p.price as u64)
}
";
        let p = ParsedSource::parse("vuln_orc_01.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-ORC-001"));
    }

    #[test]
    fn test_orc_02_vuln_pyth_excessive_max_age_gt_120s() {
        let src = "\
pub fn read_pyth_lazy(price_update: &PriceUpdateV2, clock: &Clock, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_price_no_older_than(clock, 3600, feed_id)?;
    if p.price <= 0 || p.conf * 10_000 > (p.price as u64) * 50 { return Err(1); }
    let _scale = p.exponent;
    Ok(p.price as u64)
}
";
        let p = ParsedSource::parse("vuln_orc_01b.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-ORC-001"));
    }

    #[test]
    fn test_orc_03_vuln_pyth_missing_confidence_check() {
        let src = "\
pub fn read_pyth_noconf(price_update: &PriceUpdateV2, clock: &Clock, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_price_no_older_than(clock, 30, feed_id)?;
    if p.price <= 0 { return Err(1); }
    let _scale = p.exponent;
    Ok(p.price as u64)
}
";
        let p = ParsedSource::parse("vuln_orc_02.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-ORC-002"));
    }

    #[test]
    fn test_orc_04_vuln_pyth_missing_positive_or_exponent_check() {
        let src = "\
pub fn read_pyth_noexpo(price_update: &PriceUpdateV2, clock: &Clock, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_price_no_older_than(clock, 30, feed_id)?;
    if p.conf > 1000 { return Err(1); }
    Ok(p.price as u64)
}
";
        let p = ParsedSource::parse("vuln_orc_03.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-ORC-003"));
    }

    #[test]
    fn test_orc_05_clean_pyth_full_hardened_guard_zero_fp() {
        let src = "\
pub fn read_pyth_hardened(price_update: &PriceUpdateV2, clock: &Clock, feed_id: &[u8; 32]) -> Result<u64, u32> {
    let p = price_update.get_price_no_older_than(clock, 30, feed_id)?;
    if p.price <= 0 { return Err(1); }
    let px = p.price as u64;
    if p.conf.saturating_mul(10_000) > px.saturating_mul(75) { return Err(2); }
    let _expo = p.exponent;
    Ok(px)
}
";
        let p = ParsedSource::parse("clean_orc_01.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_orc_06_vuln_switchboard_missing_quorum_and_staleness() {
        let src = "\
pub fn read_sb_weak(feed: &PullFeedAccountData) -> Result<i128, u32> {
    let std_dev = feed.std_dev();
    if std_dev > 1_000 { return Err(1); }
    Ok(feed.value())
}
";
        let p = ParsedSource::parse("vuln_orc_04.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-ORC-004"));
    }

    #[test]
    fn test_orc_07_clean_switchboard_full_staleness_quorum_variance_zero_fp() {
        let src = "\
pub fn read_sb_hardened(feed: &PullFeedAccountData, current_slot: u64) -> Result<i128, u32> {
    let max_staleness = 25u64;
    let min_samples = 5u32;
    let max_variance = 500u64;
    if current_slot.saturating_sub(feed.publish_slot) > max_staleness { return Err(1); }
    if feed.num_success < min_samples { return Err(2); }
    if feed.std_dev() > max_variance { return Err(3); }
    Ok(feed.value())
}
";
        let p = ParsedSource::parse("clean_orc_02.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.is_empty(), "unexpected findings: {:?}", f);
    }

    #[test]
    fn test_orc_08_vuln_anchor_user_supplied_bump_attribute() {
        let src = "\
use anchor_lang::prelude::*;
#[derive(Accounts)]
#[instruction(user_bump: u8)]
pub struct UserBumpVault<'info> {
    #[account(mut, seeds = [b\"vault\", authority.key().as_ref()], bump = user_bump)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
";
        let p = ParsedSource::parse("vuln_pda_04.rs", src);
        let f = analyze_pda_and_oracle(&p);
        assert!(f.iter().any(|x| x.rule_id == "SG-PDA-001"));
    }
}
