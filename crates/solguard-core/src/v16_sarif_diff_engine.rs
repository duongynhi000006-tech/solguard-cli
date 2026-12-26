// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Native Zero-Dependency Pure-Rust OASIS SARIF v2.1.0 Semantic Diff PR Regression Gate.
//!
//! Compares `<base.sarif>` against `<head.sarif>` deterministically by matching findings on
//! `(ruleId, partialFingerprints)` (with resilient `(ruleId, artifact_uri, symbol, snippet)`
//! and `(ruleId, artifact_uri, startLine, startColumn)` fallbacks when line numbers shift or
//! fingerprints are omitted). Classifies every finding into `new_findings`, `fixed_findings`,
//! or `unchanged` so CI fails (`exit 1`) ONLY on newly introduced findings at or above the
//! configured `--fail-on` severity threshold -- eliminating legacy-debt alert fatigue.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::sarif_benchmark::json_escape;
use crate::v15_idl_token2022_analyzer::{parse_json, JsonValue};
use crate::{sha256_bytes, to_hex_lower};
use std::collections::BTreeMap;

pub const SARIF_DIFF_SCHEMA_VERSION: &str = "solguard.sarif-diff.v1.8.0";
pub const SARIF_DIFF_TOOL_NAME: &str = "SolGuard-CLI";
pub const SARIF_DIFF_TOOL_VERSION: &str = "1.8.0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffFailOn {
    None,
    Critical,
    High,
    Medium,
    Low,
    Any,
}

impl DiffFailOn {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(DiffFailOn::None),
            "critical" => Ok(DiffFailOn::Critical),
            "high" => Ok(DiffFailOn::High),
            "medium" => Ok(DiffFailOn::Medium),
            "low" => Ok(DiffFailOn::Low),
            "any" => Ok(DiffFailOn::Any),
            other => Err(format!(
                "Unsupported --fail-on value '{}' (allowed: critical, high, medium, low, any, none)",
                other
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DiffFailOn::None => "none",
            DiffFailOn::Critical => "critical",
            DiffFailOn::High => "high",
            DiffFailOn::Medium => "medium",
            DiffFailOn::Low => "low",
            DiffFailOn::Any => "any",
        }
    }

    pub fn severity_breaches(self, severity_upper: &str) -> bool {
        match self {
            DiffFailOn::None => false,
            DiffFailOn::Critical => severity_upper == "CRITICAL",
            DiffFailOn::High => matches!(severity_upper, "CRITICAL" | "HIGH"),
            DiffFailOn::Medium => matches!(severity_upper, "CRITICAL" | "HIGH" | "MEDIUM"),
            DiffFailOn::Low | DiffFailOn::Any => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarifDiffFinding {
    pub rule_id: String,
    pub severity: String,
    pub level: String,
    pub artifact_uri: String,
    pub start_line: i64,
    pub start_column: i64,
    pub fingerprint: String,
    pub symbol: String,
    pub snippet: String,
    pub message: String,
    pub match_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeverityBuckets {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl SeverityBuckets {
    fn add(&mut self, severity_upper: &str) {
        match severity_upper {
            "CRITICAL" => self.critical += 1,
            "HIGH" => self.high += 1,
            "MEDIUM" => self.medium += 1,
            _ => self.low += 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarifDiffReport {
    pub base_sarif_sha256: String,
    pub head_sarif_sha256: String,
    pub base_total: usize,
    pub head_total: usize,
    pub new_findings: Vec<SarifDiffFinding>,
    pub fixed_findings: Vec<SarifDiffFinding>,
    pub unchanged_count: usize,
    pub new_by_severity: SeverityBuckets,
    pub fixed_by_severity: SeverityBuckets,
    pub fail_on: DiffFailOn,
    pub gate_breaching_new_count: usize,
    pub gate_passed: bool,
    pub diff_sha256: String,
}

fn normalize_uri(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s
}

fn normalize_severity(props_sev: Option<&str>, level: &str) -> String {
    if let Some(s) = props_sev {
        let up = s.trim().to_ascii_uppercase();
        if matches!(up.as_str(), "CRITICAL" | "HIGH" | "MEDIUM" | "LOW") {
            return up;
        }
    }
    match level.trim().to_ascii_lowercase().as_str() {
        "error" => "HIGH".to_string(),
        "warning" => "MEDIUM".to_string(),
        _ => "LOW".to_string(),
    }
}

/// Parses an OASIS SARIF v2.1.0 JSON string strictly and extracts all findings deterministically.
pub fn parse_sarif_v2_1_0_findings(sarif_json: &str) -> Result<Vec<SarifDiffFinding>, String> {
    let root = parse_json(sarif_json).map_err(|e| format!("Invalid SARIF JSON: {:?}", e))?;
    let ver = root
        .get("version")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "SARIF root missing string `version`".to_string())?;
    if ver != "2.1.0" {
        return Err(format!("Unsupported SARIF version '{}' (expected 2.1.0)", ver));
    }
    let runs = root
        .get("runs")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "SARIF root missing `runs` array".to_string())?;
    if runs.is_empty() {
        return Err("SARIF `runs` array must not be empty".to_string());
    }

    let mut out = Vec::new();
    for (run_idx, run) in runs.iter().enumerate() {
        // Optional rule-level severity lookup table from tool.driver.rules
        let mut rule_sev_map: BTreeMap<String, String> = BTreeMap::new();
        if let Some(rules_arr) = run
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(|d| d.get("rules"))
            .and_then(JsonValue::as_array)
        {
            for r in rules_arr {
                if let Some(rid) = r.get("id").and_then(JsonValue::as_str) {
                    if let Some(sev) = r
                        .get("properties")
                        .and_then(|p| p.get("severity"))
                        .and_then(JsonValue::as_str)
                    {
                        rule_sev_map.insert(rid.to_string(), sev.to_ascii_uppercase());
                    }
                }
            }
        }

        let results = run
            .get("results")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| format!("SARIF run {} missing `results` array", run_idx))?;

        for (res_idx, res) in results.iter().enumerate() {
            let rule_id = res
                .get("ruleId")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("SARIF run {} result {} missing `ruleId`", run_idx, res_idx))?
                .to_string();
            let level = res
                .get("level")
                .and_then(JsonValue::as_str)
                .unwrap_or("warning")
                .to_string();
            let props = res.get("properties");
            let prop_sev = props
                .and_then(|p| p.get("severity"))
                .and_then(JsonValue::as_str)
                .or_else(|| rule_sev_map.get(&rule_id).map(String::as_str));
            let severity = normalize_severity(prop_sev, &level);
            let symbol = props
                .and_then(|p| p.get("symbol"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let message = res
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();

            let mut artifact_uri = String::new();
            let mut start_line = 1i64;
            let mut start_column = 1i64;
            let mut snippet = String::new();
            if let Some(loc0) = res
                .get("locations")
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(|l| l.get("physicalLocation"))
            {
                if let Some(u) = loc0
                    .get("artifactLocation")
                    .and_then(|a| a.get("uri"))
                    .and_then(JsonValue::as_str)
                {
                    artifact_uri = normalize_uri(u);
                }
                if let Some(reg) = loc0.get("region") {
                    if let Some(sl) = reg.get("startLine").and_then(JsonValue::as_i64) {
                        start_line = sl;
                    }
                    if let Some(sc) = reg.get("startColumn").and_then(JsonValue::as_i64) {
                        start_column = sc;
                    }
                    if let Some(sn) = reg
                        .get("snippet")
                        .and_then(|s| s.get("text"))
                        .and_then(JsonValue::as_str)
                    {
                        snippet = sn.trim().to_string();
                    }
                }
            }

            let mut fingerprint = String::new();
            if let Some(pf) = res.get("partialFingerprints").and_then(JsonValue::as_object) {
                if let Some(primary) = pf.get("primaryLocationLineHash").and_then(JsonValue::as_str) {
                    fingerprint = primary.trim().to_string();
                } else {
                    for v in pf.values() {
                        if let Some(s) = v.as_str() {
                            if !s.trim().is_empty() {
                                fingerprint = s.trim().to_string();
                                break;
                            }
                        }
                    }
                }
            }

            let match_key = if !fingerprint.is_empty() {
                format!("fp|{}|{}|{}", rule_id, artifact_uri, fingerprint)
            } else {
                format!(
                    "loc|{}|{}|{}:{}",
                    rule_id, artifact_uri, start_line, start_column
                )
            };

            out.push(SarifDiffFinding {
                rule_id,
                severity,
                level,
                artifact_uri,
                start_line,
                start_column,
                fingerprint,
                symbol,
                snippet,
                message,
                match_key,
            });
        }
    }

    out.sort_by(|a, b| {
        a.artifact_uri
            .cmp(&b.artifact_uri)
            .then(a.start_line.cmp(&b.start_line))
            .then(a.start_column.cmp(&b.start_column))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.fingerprint.cmp(&b.fingerprint))
            .then(a.symbol.cmp(&b.symbol))
    });
    Ok(out)
}

fn line_shift_resilient_key(f: &SarifDiffFinding) -> Option<String> {
    if f.artifact_uri.is_empty() || (f.symbol.is_empty() && f.snippet.is_empty()) {
        return None;
    }
    Some(format!(
        "sym|{}|{}|{}|{}",
        f.rule_id, f.artifact_uri, f.symbol, f.snippet
    ))
}

/// Computes a deterministic semantic SARIF v2.1.0 diff between `base_sarif` and `head_sarif`.
pub fn compute_sarif_diff(
    base_sarif: &str,
    head_sarif: &str,
    fail_on: DiffFailOn,
) -> Result<SarifDiffReport, String> {
    let base_findings = parse_sarif_v2_1_0_findings(base_sarif)?;
    let head_findings = parse_sarif_v2_1_0_findings(head_sarif)?;

    let base_sarif_sha256 = to_hex_lower(&sha256_bytes(base_sarif.as_bytes()));
    let head_sarif_sha256 = to_hex_lower(&sha256_bytes(head_sarif.as_bytes()));

    let mut base_used = vec![false; base_findings.len()];
    let mut head_used = vec![false; head_findings.len()];
    let mut unchanged_count = 0usize;

    // Pass 1: Exact `(ruleId, artifact_uri, partialFingerprint)` (or exact location if no fingerprint)
    let mut base_by_primary: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, bf) in base_findings.iter().enumerate() {
        base_by_primary.entry(bf.match_key.as_str()).or_default().push(idx);
    }
    for (h_idx, hf) in head_findings.iter().enumerate() {
        if let Some(cands) = base_by_primary.get_mut(hf.match_key.as_str()) {
            if let Some(pos) = cands.iter().position(|&b_idx| !base_used[b_idx]) {
                let b_idx = cands.remove(pos);
                base_used[b_idx] = true;
                head_used[h_idx] = true;
                unchanged_count += 1;
            }
        }
    }

    // Pass 2: Line-shift resilient semantic match on `(ruleId, artifact_uri, symbol, snippet)`
    let mut base_by_sym: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, bf) in base_findings.iter().enumerate() {
        if base_used[idx] {
            continue;
        }
        if let Some(sk) = line_shift_resilient_key(bf) {
            base_by_sym.entry(sk).or_default().push(idx);
        }
    }
    for (h_idx, hf) in head_findings.iter().enumerate() {
        if head_used[h_idx] {
            continue;
        }
        if let Some(sk) = line_shift_resilient_key(hf) {
            if let Some(cands) = base_by_sym.get_mut(&sk) {
                if let Some(pos) = cands.iter().position(|&b_idx| !base_used[b_idx]) {
                    let b_idx = cands.remove(pos);
                    base_used[b_idx] = true;
                    head_used[h_idx] = true;
                    unchanged_count += 1;
                }
            }
        }
    }

    let mut new_findings = Vec::new();
    let mut new_by_severity = SeverityBuckets {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
    };
    let mut gate_breaching_new_count = 0usize;
    for (h_idx, hf) in head_findings.iter().enumerate() {
        if !head_used[h_idx] {
            new_by_severity.add(&hf.severity);
            if fail_on.severity_breaches(&hf.severity) {
                gate_breaching_new_count += 1;
            }
            new_findings.push(hf.clone());
        }
    }

    let mut fixed_findings = Vec::new();
    let mut fixed_by_severity = SeverityBuckets {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
    };
    for (b_idx, bf) in base_findings.iter().enumerate() {
        if !base_used[b_idx] {
            fixed_by_severity.add(&bf.severity);
            fixed_findings.push(bf.clone());
        }
    }

    let gate_passed = gate_breaching_new_count == 0;

    let mut commit_buf = format!(
        "{}|{}|{}|{}|{}|{}|{}\n",
        base_sarif_sha256,
        head_sarif_sha256,
        base_findings.len(),
        head_findings.len(),
        new_findings.len(),
        fixed_findings.len(),
        unchanged_count
    );
    for nf in &new_findings {
        commit_buf.push_str(&format!("NEW|{}|{}\n", nf.severity, nf.match_key));
    }
    for ff in &fixed_findings {
        commit_buf.push_str(&format!("FIXED|{}|{}\n", ff.severity, ff.match_key));
    }
    let diff_sha256 = to_hex_lower(&sha256_bytes(commit_buf.as_bytes()));

    Ok(SarifDiffReport {
        base_sarif_sha256,
        head_sarif_sha256,
        base_total: base_findings.len(),
        head_total: head_findings.len(),
        new_findings,
        fixed_findings,
        unchanged_count,
        new_by_severity,
        fixed_by_severity,
        fail_on,
        gate_breaching_new_count,
        gate_passed,
        diff_sha256,
    })
}

fn push_diff_findings_json(s: &mut String, items: &[SarifDiffFinding]) {
    s.push_str("[\n");
    for (idx, f) in items.iter().enumerate() {
        let comma = if idx + 1 < items.len() { "," } else { "" };
        s.push_str("    {\n");
        s.push_str(&format!("      \"rule_id\": \"{}\",\n", json_escape(&f.rule_id)));
        s.push_str(&format!("      \"severity\": \"{}\",\n", json_escape(&f.severity)));
        s.push_str(&format!("      \"level\": \"{}\",\n", json_escape(&f.level)));
        s.push_str(&format!(
            "      \"artifact_uri\": \"{}\",\n",
            json_escape(&f.artifact_uri)
        ));
        s.push_str(&format!("      \"start_line\": {},\n", f.start_line));
        s.push_str(&format!("      \"start_column\": {},\n", f.start_column));
        s.push_str(&format!("      \"symbol\": \"{}\",\n", json_escape(&f.symbol)));
        s.push_str(&format!(
            "      \"fingerprint\": \"{}\",\n",
            json_escape(&f.fingerprint)
        ));
        s.push_str(&format!("      \"message\": \"{}\"\n", json_escape(&f.message)));
        s.push_str(&format!("    }}{}\n", comma));
    }
    s.push_str("  ]");
}

/// Renders a deterministic Pure-ASCII JSON SARIF diff report.
pub fn render_sarif_diff_json(rep: &SarifDiffReport) -> String {
    let mut s = String::with_capacity(4096);
    s.push_str("{\n");
    s.push_str(&format!(
        "  \"schema_version\": \"{}\",\n",
        SARIF_DIFF_SCHEMA_VERSION
    ));
    s.push_str(&format!("  \"tool\": \"{}\",\n", SARIF_DIFF_TOOL_NAME));
    s.push_str(&format!("  \"version\": \"{}\",\n", SARIF_DIFF_TOOL_VERSION));
    s.push_str(&format!(
        "  \"base_sarif_sha256\": \"{}\",\n",
        rep.base_sarif_sha256
    ));
    s.push_str(&format!(
        "  \"head_sarif_sha256\": \"{}\",\n",
        rep.head_sarif_sha256
    ));
    s.push_str(&format!("  \"base_total\": {},\n", rep.base_total));
    s.push_str(&format!("  \"head_total\": {},\n", rep.head_total));
    s.push_str(&format!("  \"new_count\": {},\n", rep.new_findings.len()));
    s.push_str(&format!("  \"fixed_count\": {},\n", rep.fixed_findings.len()));
    s.push_str(&format!("  \"unchanged_count\": {},\n", rep.unchanged_count));
    s.push_str(&format!(
        "  \"new_by_severity\": {{ \"CRITICAL\": {}, \"HIGH\": {}, \"MEDIUM\": {}, \"LOW\": {} }},\n",
        rep.new_by_severity.critical,
        rep.new_by_severity.high,
        rep.new_by_severity.medium,
        rep.new_by_severity.low
    ));
    s.push_str(&format!(
        "  \"fixed_by_severity\": {{ \"CRITICAL\": {}, \"HIGH\": {}, \"MEDIUM\": {}, \"LOW\": {} }},\n",
        rep.fixed_by_severity.critical,
        rep.fixed_by_severity.high,
        rep.fixed_by_severity.medium,
        rep.fixed_by_severity.low
    ));
    s.push_str(&format!("  \"fail_on\": \"{}\",\n", rep.fail_on.as_str()));
    s.push_str(&format!(
        "  \"gate_breaching_new_count\": {},\n",
        rep.gate_breaching_new_count
    ));
    s.push_str(&format!("  \"gate_passed\": {},\n", rep.gate_passed));
    s.push_str(&format!("  \"diff_sha256\": \"{}\",\n", rep.diff_sha256));
    s.push_str("  \"new_findings\": ");
    push_diff_findings_json(&mut s, &rep.new_findings);
    s.push_str(",\n  \"fixed_findings\": ");
    push_diff_findings_json(&mut s, &rep.fixed_findings);
    s.push_str("\n}\n");
    s
}

/// Renders a deterministic Pure-ASCII Markdown PR comment summary for SARIF diff results.
pub fn render_sarif_diff_markdown(rep: &SarifDiffReport) -> String {
    let mut s = String::with_capacity(2048);
    s.push_str("# SolGuard CLI v1.7.0 -- SARIF 2.1.0 PR Regression Gate\n\n");
    s.push_str(&format!(
        "- Gate Verdict (`--fail-on {}`): **`{}`** (`{}` breaching new finding(s))\n",
        rep.fail_on.as_str(),
        if rep.gate_passed { "PASS" } else { "FAIL_REGRESSION" },
        rep.gate_breaching_new_count
    ));
    s.push_str(&format!(
        "- Delta Summary: Base `{}` -> Head `{}` | **New: `{}`** (`C:{}/H:{}/M:{}/L:{}`) | **Fixed: `{}`** | Unchanged: `{}`\n",
        rep.base_total,
        rep.head_total,
        rep.new_findings.len(),
        rep.new_by_severity.critical,
        rep.new_by_severity.high,
        rep.new_by_severity.medium,
        rep.new_by_severity.low,
        rep.fixed_findings.len(),
        rep.unchanged_count
    ));
    s.push_str(&format!("- Diff SHA-256: `{}`\n\n", rep.diff_sha256));

    if rep.new_findings.is_empty() {
        s.push_str("No newly introduced findings detected relative to base SARIF.\n");
    } else {
        s.push_str("## Newly Introduced Findings\n\n");
        s.push_str("| Rule | Severity | File | Line | Symbol | Message |\n");
        s.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for nf in &rep.new_findings {
            let msg = nf.message.replace('|', "\\|");
            s.push_str(&format!(
                "| `{}` | `{}` | `{}` | `L{}:C{}` | `{}` | {} |\n",
                nf.rule_id,
                nf.severity,
                nf.artifact_uri,
                nf.start_line,
                nf.start_column,
                nf.symbol,
                msg
            ));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sarif_benchmark::{analyze_solana_source, render_sarif_v2_1_0};

    #[test]
    fn test_sarif_diff_01_identical_sarif_passes_even_with_legacy_critical_debt() {
        let legacy_src = r#"
pub fn price_collateral_direct(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let raw = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    Ok(raw.price as u64)
}
"#;
        let findings = analyze_solana_source("programs/vault/src/oracle.rs", legacy_src);
        assert!(!findings.is_empty());
        let sarif = render_sarif_v2_1_0(&findings);

        let diff = compute_sarif_diff(&sarif, &sarif, DiffFailOn::Critical).unwrap();
        assert_eq!(diff.base_total, findings.len());
        assert_eq!(diff.head_total, findings.len());
        assert_eq!(diff.new_findings.len(), 0);
        assert_eq!(diff.fixed_findings.len(), 0);
        assert_eq!(diff.unchanged_count, findings.len());
        assert!(diff.gate_passed);
        assert_eq!(diff.gate_breaching_new_count, 0);
    }

    #[test]
    fn test_sarif_diff_02_new_critical_regression_fails_critical_gate() {
        let base_src = r#"
pub fn price_collateral_direct(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let raw = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    Ok(raw.price as u64)
}
"#;
        let head_src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct VaultCtx<'info> {
    pub owner: Signer<'info>,
    #[account(mut, has_one = owner)]
    pub vault: Account<'info, UserVault>,
    pub token_program: Program<'info, Token>,
}
pub fn price_collateral_direct(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let raw = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    Ok(raw.price as u64)
}
pub fn withdraw_vault_bad_cei(ctx: Context<VaultCtx>, amount: u64) -> Result<()> {
    let seeds = &[b"vault", ctx.accounts.owner.key.as_ref(), &[ctx.accounts.vault.bump]];
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)?;
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    Ok(())
}
"#;
        let base_sarif = render_sarif_v2_1_0(&analyze_solana_source("vault.rs", base_src));
        let head_sarif = render_sarif_v2_1_0(&analyze_solana_source("vault.rs", head_src));

        let diff = compute_sarif_diff(&base_sarif, &head_sarif, DiffFailOn::Critical).unwrap();
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.fixed_findings.len(), 0);
        assert_eq!(diff.new_findings.len(), 1);
        assert_eq!(diff.new_findings[0].rule_id, "SG-V16-003");
        assert_eq!(diff.new_by_severity.critical, 1);
        assert!(!diff.gate_passed);
        assert_eq!(diff.gate_breaching_new_count, 1);

        let j = render_sarif_diff_json(&diff);
        let parsed = parse_json(&j).expect("valid diff JSON");
        assert_eq!(parsed.get("gate_passed").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(parsed.get("new_count").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(parsed.get("unchanged_count").and_then(JsonValue::as_i64), Some(1));
    }

    #[test]
    fn test_sarif_diff_03_fixed_finding_reported_and_gate_passes() {
        let base_src = r#"
pub fn withdraw_vault_bad_cei(ctx: Context<VaultCtx>, amount: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)?;
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    Ok(())
}
"#;
        let head_src = r#"
pub fn withdraw_vault_bad_cei(ctx: Context<VaultCtx>, amount: u64) -> Result<()> {
    ctx.accounts.vault.total_deposits = ctx.accounts.vault.total_deposits.checked_sub(amount).unwrap();
    let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), Transfer {}, &[seeds]);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"#;
        let base_sarif = render_sarif_v2_1_0(&analyze_solana_source("vault.rs", base_src));
        let head_sarif = render_sarif_v2_1_0(&analyze_solana_source("vault.rs", head_src));

        let diff = compute_sarif_diff(&base_sarif, &head_sarif, DiffFailOn::Any).unwrap();
        assert_eq!(diff.new_findings.len(), 0);
        assert_eq!(diff.fixed_findings.len(), 1);
        assert_eq!(diff.fixed_findings[0].rule_id, "SG-V16-003");
        assert_eq!(diff.fixed_by_severity.critical, 1);
        assert!(diff.gate_passed);
    }

    #[test]
    fn test_sarif_diff_04_line_shift_resilience_prevents_false_new_alerts() {
        let base_src = r#"
pub fn price_collateral_direct(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let raw = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    Ok(raw.price as u64)
}
"#;
        let shifted_src = r#"
// Added 3 documentation comment lines at top of file
// Line 2
// Line 3
pub fn price_collateral_direct(oracle: &PythLazerFeed) -> Result<u64, u32> {
    let raw = oracle.get_ema_price_unchecked().map_err(|_| 1u32)?;
    Ok(raw.price as u64)
}
"#;
        let base_sarif = render_sarif_v2_1_0(&analyze_solana_source("oracle.rs", base_src));
        let head_sarif = render_sarif_v2_1_0(&analyze_solana_source("oracle.rs", shifted_src));

        let diff = compute_sarif_diff(&base_sarif, &head_sarif, DiffFailOn::Any).unwrap();
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.new_findings.len(), 0);
        assert_eq!(diff.fixed_findings.len(), 0);
        assert!(diff.gate_passed);
    }

    #[test]
    fn test_sarif_diff_05_severity_threshold_filtering_high_vs_critical() {
        let base_sarif = render_sarif_v2_1_0(&[]);
        let high_src = r#"
pub fn amm_swap_exact_in(ctx: Context<SwapCtx>, amount_in: u64) -> Result<()> {
    let amount_out = amount_in.checked_mul(ctx.accounts.pool.reserve_out).unwrap().checked_div(ctx.accounts.pool.reserve_in + amount_in).unwrap();
    token::transfer(ctx.accounts.out_cpi(), amount_out)?;
    Ok(())
}
"#;
        let head_sarif = render_sarif_v2_1_0(&analyze_solana_source("swap.rs", high_src));

        let d_crit = compute_sarif_diff(&base_sarif, &head_sarif, DiffFailOn::Critical).unwrap();
        assert_eq!(d_crit.new_findings.len(), 1);
        assert_eq!(d_crit.new_by_severity.high, 1);
        assert!(d_crit.gate_passed, "HIGH finding must not trip --fail-on critical");

        let d_high = compute_sarif_diff(&base_sarif, &head_sarif, DiffFailOn::High).unwrap();
        assert!(!d_high.gate_passed, "HIGH finding must trip --fail-on high");
        assert_eq!(d_high.gate_breaching_new_count, 1);

        let d_none = compute_sarif_diff(&base_sarif, &head_sarif, DiffFailOn::None).unwrap();
        assert!(d_none.gate_passed);
    }

    #[test]
    fn test_sarif_diff_06_malformed_or_unsupported_sarif_rejected_fail_closed() {
        assert!(compute_sarif_diff("{bad json", "{}", DiffFailOn::Critical).is_err());
        let bad_ver = r#"{"version":"2.0.0","runs":[{"results":[]}]}"#;
        let ok_empty = r#"{"version":"2.1.0","runs":[{"results":[]}]}"#;
        assert!(compute_sarif_diff(bad_ver, ok_empty, DiffFailOn::Critical).is_err());
        assert!(compute_sarif_diff(ok_empty, r#"{"version":"2.1.0","runs":[]}"#, DiffFailOn::Critical).is_err());
        assert!(DiffFailOn::parse("invalid_sev").is_err());
    }

    #[test]
    fn test_sarif_diff_07_markdown_renderer_is_pure_ascii_and_contains_verdict() {
        let base_sarif = render_sarif_v2_1_0(&[]);
        let head_sarif = render_sarif_v2_1_0(&analyze_solana_source(
            "escrow.rs",
            "pub fn release_escrow_noncanonical(user: &Pubkey, bump_seed: u8, ix: &Instruction, accounts: &[AccountInfo]) -> ProgramResult { let signer_seeds: &[&[u8]] = &[b\"escrow\", user.as_ref(), &[bump_seed]]; invoke_signed(ix, accounts, &[signer_seeds]) }",
        ));
        let diff = compute_sarif_diff(&base_sarif, &head_sarif, DiffFailOn::High).unwrap();
        let md = render_sarif_diff_markdown(&diff);
        assert!(md.is_ascii());
        assert!(md.contains("FAIL_REGRESSION"));
        assert!(md.contains("`SG-V16-005`"));
    }

    #[test]
    fn test_sarif_diff_08_multiset_duplicate_finding_added_counts_as_one_new() {
        let base = r#"{
  "version": "2.1.0",
  "runs": [{
    "results": [
      {
        "ruleId": "SG-V16-001",
        "level": "error",
        "message": { "text": "Oracle bypass" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/oracle.rs" }, "region": { "startLine": 10, "startColumn": 5 } } }],
        "partialFingerprints": { "primaryLocationLineHash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
        "properties": { "severity": "CRITICAL", "symbol": "quote" }
      }
    ]
  }]
}"#;
        let head = r#"{
  "version": "2.1.0",
  "runs": [{
    "results": [
      {
        "ruleId": "SG-V16-001",
        "level": "error",
        "message": { "text": "Oracle bypass" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/oracle.rs" }, "region": { "startLine": 10, "startColumn": 5 } } }],
        "partialFingerprints": { "primaryLocationLineHash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
        "properties": { "severity": "CRITICAL", "symbol": "quote" }
      },
      {
        "ruleId": "SG-V16-001",
        "level": "error",
        "message": { "text": "Oracle bypass copy" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/oracle.rs" }, "region": { "startLine": 10, "startColumn": 5 } } }],
        "partialFingerprints": { "primaryLocationLineHash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
        "properties": { "severity": "CRITICAL", "symbol": "quote" }
      }
    ]
  }]
}"#;
        let diff = compute_sarif_diff(base, head, DiffFailOn::Critical).unwrap();
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.new_findings.len(), 1);
        assert!(!diff.gate_passed);
    }

    #[test]
    fn test_sarif_diff_09_external_sarif_without_fingerprints_and_windows_uri_normalized() {
        let base = r#"{
  "version": "2.1.0",
  "runs": [{
    "results": [
      {
        "ruleId": "EXT-001",
        "level": "warning",
        "message": { "text": "Legacy warning" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": ".\\programs\\vault\\src\\lib.rs" }, "region": { "startLine": 42, "startColumn": 1 } } }]
      }
    ]
  }]
}"#;
        let head = r#"{
  "version": "2.1.0",
  "runs": [{
    "results": [
      {
        "ruleId": "EXT-001",
        "level": "warning",
        "message": { "text": "Legacy warning" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "programs/vault/src/lib.rs" }, "region": { "startLine": 42, "startColumn": 1 } } }]
      }
    ]
  }]
}"#;
        let diff = compute_sarif_diff(base, head, DiffFailOn::Any).unwrap();
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.new_findings.len(), 0);
        assert_eq!(diff.fixed_findings.len(), 0);
        assert!(diff.gate_passed);
    }

    #[test]
    fn test_sarif_diff_10_diff_sha256_is_100pct_deterministic() {
        let base = render_sarif_v2_1_0(&[]);
        let head = render_sarif_v2_1_0(&analyze_solana_source(
            "oracle.rs",
            "pub fn q(o: &PythLazerFeed) -> u64 { o.get_ema_price_unchecked().unwrap().price as u64 }",
        ));
        let d1 = compute_sarif_diff(&base, &head, DiffFailOn::Critical).unwrap();
        let d2 = compute_sarif_diff(&base, &head, DiffFailOn::Critical).unwrap();
        assert_eq!(d1.diff_sha256, d2.diff_sha256);
        assert_eq!(d1.diff_sha256.len(), 64);
        assert_eq!(render_sarif_diff_json(&d1), render_sarif_diff_json(&d2));
    }
}
