// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Production Workspace Scanner (`--scan-dir`, `--exclude-tests`, `.solguardignore`,
//! Unified Workspace OASIS SARIF v2.1.0 Merger & 140-Byte SBF Attestation Generator).
//!
//! Zero external crates, zero `unsafe`, deterministic sorted POSIX path traversal.

use crate::sarif_benchmark::{all_v13_rules, analyze_solana_source, json_escape, render_sarif_v2_1_0};
use crate::solana_ir::{Finding, Severity};
use crate::{sha256_bytes, to_hex_lower};
use solguard_attest::{AttestError, SolguardAttestation};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Default directory & file patterns excluded when `--exclude-tests` is enabled.
pub const DEFAULT_TEST_EXCLUDES: &[&str] = &[
    "target/",
    "tests/",
    "test/",
    "test_utils/",
    "benches/",
    "examples/",
    "fuzz/",
    "rust-sdk/",
    "legacy-sdk/",
    "ts-sdk/",
    "*_test.rs",
    "*_tests.rs",
    "*_fixture.rs",
    "test_*.rs",
    "tests.rs",
    "test_utils.rs",
];

#[derive(Clone, Debug, Default)]
pub struct WorkspaceScanConfig {
    pub exclude_tests: bool,
    pub ignore_patterns: Vec<String>,
}

impl WorkspaceScanConfig {
    /// Loads `.solguardignore` from `root` (if present) and optional `extra_ignore_file`.
    pub fn load_for_root(
        root: &Path,
        exclude_tests: bool,
        extra_ignore_file: Option<&Path>,
    ) -> io::Result<Self> {
        let mut patterns = Vec::new();
        if exclude_tests {
            patterns.extend(DEFAULT_TEST_EXCLUDES.iter().map(|s| s.to_string()));
        }
        let default_ignore = root.join(".solguardignore");
        if default_ignore.is_file() {
            let content = fs::read_to_string(&default_ignore)?;
            patterns.extend(parse_ignore_lines(&content));
        }
        if let Some(extra) = extra_ignore_file {
            let content = fs::read_to_string(extra)?;
            patterns.extend(parse_ignore_lines(&content));
        }
        Ok(Self {
            exclude_tests,
            ignore_patterns: patterns,
        })
    }

    pub fn should_ignore(&self, rel_posix: &str) -> bool {
        // Always ignore Cargo build output & hidden VCS metadata directories
        if has_path_segment(rel_posix, ".git") || has_path_segment(rel_posix, "target") {
            return true;
        }
        for pat in &self.ignore_patterns {
            if pattern_matches(pat, rel_posix) {
                return true;
            }
        }
        false
    }
}

pub fn parse_ignore_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        out.push(trimmed.replace('\\', "/"));
    }
    out
}

fn has_path_segment(rel_posix: &str, seg: &str) -> bool {
    rel_posix.split('/').any(|s| s == seg)
}

/// Deterministic zero-dependency `.solguardignore` matcher supporting:
/// - Directory rules ending in `/` (matches any segment or relative prefix)
/// - Wildcard prefix/suffix globs (`*_test.rs`, `test_*.rs`, `foo*bar`)
/// - Exact filename or relative path match
pub fn pattern_matches(pattern: &str, rel_posix: &str) -> bool {
    let p = pattern.trim_start_matches("./");
    if p.is_empty() {
        return false;
    }
    if let Some(dir_name) = p.strip_suffix('/') {
        if dir_name.contains('/') {
            return rel_posix.starts_with(p) || rel_posix == dir_name;
        }
        return has_path_segment(rel_posix, dir_name);
    }
    let file_name = rel_posix.rsplit('/').next().unwrap_or(rel_posix);
    if p.contains('*') {
        if p.contains('/') {
            glob_match(p, rel_posix)
        } else {
            glob_match(p, file_name) || glob_match(p, rel_posix)
        }
    } else if p.contains('/') {
        rel_posix == p || rel_posix.starts_with(&format!("{}/", p))
    } else {
        file_name == p || has_path_segment(rel_posix, p)
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().collect();
    let t: Vec<u8> = text.bytes().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == b'?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Clone, Debug)]
pub struct WorkspaceScanReport {
    pub root_dir: String,
    pub exclude_tests: bool,
    pub files_discovered: usize,
    pub files_excluded: usize,
    pub files_scanned: usize,
    pub files_with_findings: usize,
    pub total_loc: usize,
    pub total_bytes: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub findings: Vec<Finding>,
    pub by_rule: BTreeMap<String, usize>,
    pub sarif_json: String,
    pub sarif_sha256_bytes: [u8; 32],
    pub sarif_sha256_hex: String,
}

impl WorkspaceScanReport {
    pub fn build_attestation(
        &self,
        authority: [u8; 32],
        target_program: [u8; 32],
        commit_sha: [u8; 20],
        bump: u8,
        slot: u64,
    ) -> Result<SolguardAttestation, AttestError> {
        let rule_count = all_v13_rules().len().min(u16::MAX as usize) as u16;
        let crit = self.critical_count.min(u16::MAX as usize) as u16;
        let high = self.high_count.min(u16::MAX as usize) as u16;
        SolguardAttestation::new(
            authority,
            target_program,
            commit_sha,
            self.sarif_sha256_bytes,
            rule_count,
            crit,
            high,
            bump,
            slot,
        )
    }
}

fn collect_rust_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        // Never follow symlinks outside workspace
        if entry.file_type()?.is_symlink() {
            continue;
        }
        entries.push(entry.path());
    }
    entries.sort();
    for path in entries {
        if path.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == ".git" || name == "target" || name == "node_modules" {
                continue;
            }
            collect_rust_files(root, &path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Recursively scans a Solana/Anchor workspace and merges all results into a single unified SARIF v2.1.0 report.
pub fn scan_workspace_dir(
    root: &Path,
    cfg: &WorkspaceScanConfig,
) -> io::Result<WorkspaceScanReport> {
    let mut discovered = Vec::new();
    collect_rust_files(root, root, &mut discovered)?;
    discovered.sort_by(|a, b| a.0.cmp(&b.0));

    let files_discovered = discovered.len();
    let mut files_excluded = 0usize;
    let mut files_scanned = 0usize;
    let mut files_with_findings = 0usize;
    let mut total_loc = 0usize;
    let mut total_bytes = 0usize;
    let mut all_findings: Vec<Finding> = Vec::new();

    for (rel_posix, abs_path) in discovered {
        if cfg.should_ignore(&rel_posix) {
            files_excluded += 1;
            continue;
        }
        let src = match fs::read_to_string(&abs_path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        files_scanned += 1;
        total_bytes += src.len();
        total_loc += src.lines().count();
        let file_findings = analyze_solana_source(&rel_posix, &src);
        if !file_findings.is_empty() {
            files_with_findings += 1;
            all_findings.extend(file_findings);
        }
    }

    all_findings.sort_by(|a, b| {
        a.file_uri
            .cmp(&b.file_uri)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(b.rule_id))
            .then(a.symbol.cmp(&b.symbol))
    });

    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
    for f in &all_findings {
        match f.severity {
            Severity::Critical => critical_count += 1,
            Severity::High => high_count += 1,
            Severity::Medium => medium_count += 1,
            Severity::Low => low_count += 1,
        }
        *by_rule.entry(f.rule_id.to_string()).or_insert(0) += 1;
    }

    let sarif_json = render_sarif_v2_1_0(&all_findings);
    let sarif_sha256_bytes = sha256_bytes(sarif_json.as_bytes());
    let sarif_sha256_hex = to_hex_lower(&sarif_sha256_bytes);

    Ok(WorkspaceScanReport {
        root_dir: root.to_string_lossy().replace('\\', "/"),
        exclude_tests: cfg.exclude_tests,
        files_discovered,
        files_excluded,
        files_scanned,
        files_with_findings,
        total_loc,
        total_bytes,
        critical_count,
        high_count,
        medium_count,
        low_count,
        findings: all_findings,
        by_rule,
        sarif_json,
        sarif_sha256_bytes,
        sarif_sha256_hex,
    })
}

pub fn render_workspace_json(rep: &WorkspaceScanReport) -> String {
    let mut s = String::with_capacity(8192);
    s.push_str("{\n");
    s.push_str("  \"tool\": \"SolGuard-CLI\",\n");
    s.push_str("  \"version\": \"1.3.0\",\n");
    s.push_str(&format!("  \"rule_count\": {},\n", all_v13_rules().len()));
    s.push_str(&format!("  \"exclude_tests\": {},\n", rep.exclude_tests));
    s.push_str(&format!("  \"files_discovered\": {},\n", rep.files_discovered));
    s.push_str(&format!("  \"files_excluded\": {},\n", rep.files_excluded));
    s.push_str(&format!("  \"files_scanned\": {},\n", rep.files_scanned));
    s.push_str(&format!(
        "  \"files_with_findings\": {},\n",
        rep.files_with_findings
    ));
    s.push_str(&format!("  \"total_loc\": {},\n", rep.total_loc));
    s.push_str(&format!("  \"total_bytes\": {},\n", rep.total_bytes));
    s.push_str(&format!("  \"total_findings\": {},\n", rep.findings.len()));
    s.push_str(&format!(
        "  \"by_severity\": {{ \"CRITICAL\": {}, \"HIGH\": {}, \"MEDIUM\": {}, \"LOW\": {} }},\n",
        rep.critical_count, rep.high_count, rep.medium_count, rep.low_count
    ));
    s.push_str("  \"by_rule\": {");
    for (idx, (k, v)) in rep.by_rule.iter().enumerate() {
        if idx > 0 {
            s.push_str(", ");
        }
        s.push_str(&format!("\"{}\": {}", json_escape(k), v));
    }
    s.push_str("},\n");
    s.push_str(&format!(
        "  \"sarif_sha256\": \"{}\",\n",
        rep.sarif_sha256_hex
    ));
    s.push_str("  \"findings\": [\n");
    for (idx, f) in rep.findings.iter().enumerate() {
        let comma = if idx + 1 < rep.findings.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"file\":\"{}\",\"line\":{},\"column\":{},\"rule_id\":\"{}\",\"severity\":\"{}\",\"symbol\":\"{}\",\"message\":\"{}\",\"fingerprint\":\"{}\"}}{}\n",
            json_escape(&f.file_uri),
            f.line,
            f.column,
            json_escape(f.rule_id),
            f.severity.as_str(),
            json_escape(&f.symbol),
            json_escape(&f.message),
            f.fingerprint_sha256,
            comma
        ));
    }
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

pub fn render_workspace_markdown(rep: &WorkspaceScanReport) -> String {
    let mut s = String::with_capacity(4096);
    s.push_str("# SolGuard CLI v1.3.0 -- Workspace Security Report\n\n");
    s.push_str(&format!(
        "- **Files Scanned**: `{}` (Discovered: `{}`, Excluded: `{}`, `exclude_tests={}`)\n",
        rep.files_scanned, rep.files_discovered, rep.files_excluded, rep.exclude_tests
    ));
    s.push_str(&format!(
        "- **Total Findings**: `{}` (`CRITICAL: {}`, `HIGH: {}`, `MEDIUM: {}`, `LOW: {}`)\n",
        rep.findings.len(),
        rep.critical_count,
        rep.high_count,
        rep.medium_count,
        rep.low_count
    ));
    s.push_str(&format!("- **Unified SARIF SHA-256**: `{}`\n\n", rep.sarif_sha256_hex));
    if rep.findings.is_empty() {
        s.push_str("No findings detected.\n");
    } else {
        s.push_str("| File | Line | Rule | Severity | Message |\n");
        s.push_str("| :--- | :---: | :---: | :---: | :--- |\n");
        for f in &rep.findings {
            s.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | {} |\n",
                f.file_uri,
                f.line,
                f.rule_id,
                f.severity.as_str(),
                f.message.replace('|', "/")
            ));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ws_01_solguardignore_matching() {
        let cfg = WorkspaceScanConfig {
            exclude_tests: true,
            ignore_patterns: DEFAULT_TEST_EXCLUDES.iter().map(|s| s.to_string()).collect(),
        };
        assert!(cfg.should_ignore("tests/integration_swap.rs"));
        assert!(cfg.should_ignore("rust-sdk/whirlpool/src/lib.rs"));
        assert!(cfg.should_ignore("programs/vault/src/math_test.rs"));
        assert!(cfg.should_ignore("programs/vault/src/test_helpers.rs"));
        assert!(!cfg.should_ignore("programs/whirlpool/src/instructions/swap.rs"));
        assert!(!cfg.should_ignore("programs/vault/src/lib.rs"));
    }

    #[test]
    fn test_ws_02_custom_ignore_lines() {
        let raw = "# comment\nlegacy/\n*_generated.rs\nsrc/mocks/fake.rs\n";
        let pats = parse_ignore_lines(raw);
        let cfg = WorkspaceScanConfig {
            exclude_tests: false,
            ignore_patterns: pats,
        };
        assert!(cfg.should_ignore("legacy/old.rs"));
        assert!(cfg.should_ignore("src/idl_generated.rs"));
        assert!(cfg.should_ignore("src/mocks/fake.rs"));
        assert!(!cfg.should_ignore("src/lib.rs"));
    }

    #[test]
    fn test_ws_03_workspace_scan_and_140b_attestation_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "sg_v12_ws_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("programs/app/src")).unwrap();
        fs::create_dir_all(tmp.join("tests")).unwrap();

        fs::write(
            tmp.join("programs/app/src/lib.rs"),
            r#"use anchor_lang::prelude::*;
#[program]
pub mod app {
    use super::*;
    pub fn log_msg(ctx: Context<LogMsg>) -> ProgramResult {
        msg!("GM {}", ctx.accounts.authority.key());
        Ok(())
    }
}
#[derive(Accounts)]
pub struct LogMsg<'info> { authority: Signer<'info> }
"#,
        )
        .unwrap();

        fs::write(
            tmp.join("tests/bad_test.rs"),
            r#"use anchor_lang::prelude::*;
#[program]
pub mod bad {
    use super::*;
    pub fn log_msg(ctx: Context<LogMsg>) -> ProgramResult {
        msg!("GM {}", ctx.accounts.authority.key());
        Ok(())
    }
}
#[derive(Accounts)]
pub struct LogMsg<'info> { authority: AccountInfo<'info> }
"#,
        )
        .unwrap();

        let cfg_raw = WorkspaceScanConfig::load_for_root(&tmp, false, None).unwrap();
        let rep_raw = scan_workspace_dir(&tmp, &cfg_raw).unwrap();
        assert_eq!(rep_raw.files_scanned, 2);
        assert_eq!(rep_raw.critical_count, 1);

        let cfg_prod = WorkspaceScanConfig::load_for_root(&tmp, true, None).unwrap();
        let rep_prod = scan_workspace_dir(&tmp, &cfg_prod).unwrap();
        assert_eq!(rep_prod.files_scanned, 1);
        assert_eq!(rep_prod.files_excluded, 1);
        assert_eq!(rep_prod.critical_count, 0);

        let att = rep_prod
            .build_attestation([0x11; 32], [0x22; 32], [0x33; 20], 254, 42)
            .unwrap();
        let bytes = att.to_bytes();
        assert_eq!(bytes.len(), 140);
        assert!(att.clean_critical_gate_passed());
        assert_eq!(att.sarif_sha256, rep_prod.sarif_sha256_bytes);

        let _ = fs::remove_dir_all(&tmp);
    }
}
