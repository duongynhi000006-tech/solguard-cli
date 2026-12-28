// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v10.0.0 -- Zero-Dependency Pure-Rust Full-Byte 8-Bit SBF CPI-Authority, PDA-Seed,
//! LUT/Sysvar, CEI Ordering, Account-Lifecycle & 22-Detector Structural Hazard Provenance Solana Static Security Scanner (`352` Rules / `72` Suites Mega-Milestone +
//! Deterministic Week-2 `solguard-attest` Verification Artifact `SGATTEST-W2-V100`).
//!
//! Commands:
//!   solguard-v100-cli --version
//!   solguard-v100-cli --rules
//!   solguard-v100-cli --self-test
//!   solguard-v100-cli --scan-file <path> [--idl <idl.json>] [--format json|sarif|markdown|lsp-json]
//!                    [--emit-patch <path.patch>]
//!   solguard-v100-cli --scan-dir <dir> [--exclude-tests] [--ignore-file <path>]
//!                    [--format json|sarif|markdown|lsp-json] [--sarif-out <path>] [--lsp-out <path>]
//!                    [--emit-patch <path.patch>]
//!                    [--attest-out <path> --program-id <hex32> --commit-sha <hex20>
//!                     [--authority <hex32>] [--bump <u8>] [--slot <u64>]]
//!                    [--fail-on critical|high|none]
//!   solguard-v100-cli --sarif-diff <base.sarif> <head.sarif>
//!                    [--format json|markdown] [--out <path>]
//!                    [--fail-on critical|high|medium|low|any|none]
//!   solguard-v100-cli --emit-week2-attestation <out.json> --manifest-json <manifest.json>
//!   solguard-v100-cli --verify-week2-attestation <artifact.json>

use solguard_attest::week2_artifact::{Week2AttestEntryInput, Week2VerificationArtifact};
use solguard_attest::week2_v70_artifact::{Week2V70VerificationArtifact, WEEK2_V70_ARTIFACT_SCHEMA};
use solguard_attest::week2_v80_artifact::{Week2V80VerificationArtifact, WEEK2_V80_ARTIFACT_SCHEMA};
use solguard_attest::week2_v90_artifact::{Week2V90VerificationArtifact, WEEK2_V90_ARTIFACT_SCHEMA};
use solguard_attest::week2_v100_artifact::{
    default_week2_v100_registry_program_id, Week2V100VerificationArtifact, WEEK2_V100_ARTIFACT_SCHEMA,
};
use solguard_attest::{parse_hex_fixed, to_hex_lower, ATTESTATION_ACCOUNT_LEN};
use solguard_core::sarif_benchmark::{
    all_v100_rules, analyze_solana_source, render_findings_json, render_findings_markdown,
    render_sarif_v2_1_0_for_source, run_corpus_benchmark,
};
use solguard_core::solana_ir::ParsedSource;
use solguard_core::v15_idl_token2022_analyzer::{
    analyze_anchor_idl_workspace, parse_json, JsonValue,
};
use solguard_core::v15_sarif_lsp_exporter::render_lsp_diagnostics_json;
use solguard_core::v16_sarif_diff_engine::{
    compute_sarif_diff, render_sarif_diff_json, render_sarif_diff_markdown, DiffFailOn,
};
use solguard_core::v18_sarif_fixes_and_patch::{build_sarif_fixes_map, emit_unified_diff_patch};
use solguard_core::workspace_scanner::{
    render_workspace_json, render_workspace_markdown, scan_workspace_dir, WorkspaceScanConfig,
};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

const SENSITIVE_OUT_TOKENS: &[&str] = &[
    "kaggle",
    "token",
    "secret",
    "key",
    "env",
    "cred",
    "passwd",
];

const SECRET_DOT_SEGMENTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".crunchdao",
];

const PROTECTED_OUT_PREFIXES: &[&str] = &[
    "/etc", "/root", "/run", "/usr", "/bin", "/sbin", "/lib", "/proc", "/sys", "/dev", "/boot",
    "/var/lib",
];

const PROTECTED_IN_PREFIXES: &[&str] = &[
    "/root", "/run", "/etc/shadow", "/proc", "/sys",
];

const TMP_ENV_VARS: &[&str] = &["TMPDIR", "TEMP", "TMP"];

const BANNED_PAID_GPU_ENV_KEYS: &[&str] = &[
    concat!("VAST_API_", "KEY"),
    concat!("VASTAI_API_", "KEY"),
    "VAST_CONTAINERLABEL",
    concat!("RUNPOD_API_", "KEY"),
    "RUNPOD_POD_ID",
    concat!("LAMBDA_API_", "KEY"),
    concat!("LAMBDA_CLOUD_API_", "KEY"),
    concat!("MODAL_TOKEN_", "ID"),
    concat!("MODAL_TOKEN_", "SECRET"),
    concat!("PAPERSPACE_API_", "KEY"),
    concat!("PRIME_INTELLECT_API_", "KEY"),
    concat!("TENSORDOCK_API_", "KEY"),
    concat!("FLUIDSTACK_API_", "KEY"),
];

fn validate_no_paid_gpu_env() -> Result<(), String> {
    for key in BANNED_PAID_GPU_ENV_KEYS {
        if let Some(val) = env::var_os(key) {
            if !val.to_string_lossy().trim().is_empty() {
                return Err(format!(
                    "Paid-GPU environment key blocked (zero-cost CPU scanner only): {}",
                    key
                ));
            }
        }
    }
    Ok(())
}

fn lexical_posix_norm(raw: &str) -> String {
    let s = raw.replace('\\', "/");
    let is_abs = s.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn validate_safe_tmp_env() -> Result<(), String> {
    for var in TMP_ENV_VARS {
        let Some(raw_os) = env::var_os(var) else {
            continue;
        };
        let Some(raw) = raw_os.to_str() else {
            return Err(format!("Env {} contains non-UTF-8 bytes", var));
        };
        if raw.is_empty() {
            continue;
        }
        if raw.trim().is_empty()
            || raw != raw.trim()
            || !raw.is_ascii()
            || raw.contains('\0')
            || raw.contains('\n')
            || raw.contains('\r')
        {
            return Err(format!(
                "Invalid whitespace-padded, non-ASCII, or control-character env {}",
                var
            ));
        }
        let norm = lexical_posix_norm(raw);
        for pfx in PROTECTED_OUT_PREFIXES {
            if norm == *pfx || norm.starts_with(&format!("{}/", pfx)) {
                return Err(format!(
                    "Protected system prefix blocked in env {}: {}",
                    var, raw
                ));
            }
        }
        let path = Path::new(raw);
        let mut prefix = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::ParentDir => {
                    return Err(format!("Path traversal blocked in env {}: {}", var, raw));
                }
                Component::Normal(seg) => {
                    let low = seg.to_string_lossy().to_ascii_lowercase();
                    for tok in SENSITIVE_OUT_TOKENS {
                        if low.contains(tok) {
                            return Err(format!(
                                "Sensitive segment '{}' blocked in env {}: {}",
                                tok, var, raw
                            ));
                        }
                    }
                    for dseg in SECRET_DOT_SEGMENTS {
                        if low == *dseg || low.starts_with(&format!("{}.", dseg)) {
                            return Err(format!(
                                "Secret dotfile segment '{}' blocked in env {}: {}",
                                dseg, var, raw
                            ));
                        }
                    }
                    if low.ends_with("_stage") {
                        return Err(format!(
                            "Sealed stage directory segment blocked in env {}: {}",
                            var, raw
                        ));
                    }
                }
                _ => {}
            }
            prefix.push(comp);
            match fs::symlink_metadata(&prefix) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "Refusing symlink in env {} prefix: {}",
                            var,
                            prefix.display()
                        ));
                    }
                    if meta.is_dir() && prefix.join("SHA256SUMS.txt").exists() {
                        return Err(format!(
                            "Sealed manifest directory blocked in env {}: {}",
                            var,
                            prefix.display()
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "Refusing inaccessible env {} prefix {}: {}",
                        var,
                        prefix.display(),
                        e
                    ));
                }
            }
        }
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "Env {} must be a real directory (not symlink or regular file): {}",
                        var, raw
                    ));
                }
                if meta.permissions().readonly() {
                    return Err(format!("Read-only directory blocked in env {}: {}", var, raw));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if (meta.mode() & 0o222) == 0 {
                        return Err(format!(
                            "Unwritable directory mode blocked in env {}: {}",
                            var, raw
                        ));
                    }
                }
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let probe = path.join(format!(".sg_v100_tmp_probe_{}_{}", process::id(), nanos));
                match OpenOptions::new().write(true).create_new(true).open(&probe) {
                    Ok(f) => {
                        drop(f);
                        let _ = fs::remove_file(&probe);
                    }
                    Err(e) => {
                        return Err(format!(
                            "Unwritable directory blocked in env {} ({}): {}",
                            var, raw, e
                        ));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut anc = path.to_path_buf();
                while let Some(parent) = anc.parent() {
                    if parent.as_os_str().is_empty() || parent == anc {
                        break;
                    }
                    anc = parent.to_path_buf();
                    if anc.exists() {
                        break;
                    }
                }
                if !anc.exists() || !anc.is_dir() {
                    return Err(format!(
                        "Unwritable/missing ancestor for env {}: {}",
                        var, raw
                    ));
                }
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let probe = anc.join(format!(".sg_v100_tmp_probe_{}_{}", process::id(), nanos));
                match OpenOptions::new().write(true).create_new(true).open(&probe) {
                    Ok(f) => {
                        drop(f);
                        let _ = fs::remove_file(&probe);
                    }
                    Err(e2) => {
                        return Err(format!(
                            "Unwritable ancestor directory blocked in env {} ({}): {}",
                            var, raw, e2
                        ));
                    }
                }
            }
            Err(e) => {
                return Err(format!(
                    "Inaccessible directory blocked in env {} ({}): {}",
                    var, raw, e
                ));
            }
        }
    }
    Ok(())
}

fn validate_safe_in_path(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty()
        || raw.as_ref() != raw.trim()
        || !raw.is_ascii()
        || raw.contains('\0')
        || raw.contains('\n')
        || raw.contains('\r')
    {
        return Err("Invalid empty, whitespace-padded, non-ASCII, or control-character input path".to_string());
    }
    let norm = lexical_posix_norm(&raw);
    for pfx in PROTECTED_IN_PREFIXES {
        if norm == *pfx || norm.starts_with(&format!("{}/", pfx)) {
            return Err(format!("Protected system input path blocked: {}", raw));
        }
    }
    Ok(())
}

fn validate_safe_out_path(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty()
        || raw.as_ref() != raw.trim()
        || !raw.is_ascii()
        || raw.contains('\0')
        || raw.contains('\n')
        || raw.contains('\r')
    {
        return Err("Invalid empty, whitespace-padded, non-ASCII, or control-character output path".to_string());
    }
    let norm = lexical_posix_norm(&raw);
    for pfx in PROTECTED_OUT_PREFIXES {
        if norm == *pfx || norm.starts_with(&format!("{}/", pfx)) {
            return Err(format!("Protected system output path blocked: {}", raw));
        }
    }
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(format!("Path traversal blocked in output path: {}", raw));
            }
            Component::Normal(seg) => {
                let low = seg.to_string_lossy().to_ascii_lowercase();
                for tok in SENSITIVE_OUT_TOKENS {
                    if low.contains(tok) {
                        return Err(format!(
                            "Sensitive path segment '{}' blocked in output path: {}",
                            tok, raw
                        ));
                    }
                }
                for dseg in SECRET_DOT_SEGMENTS {
                    if low == *dseg || low.starts_with(&format!("{}.", dseg)) {
                        return Err(format!(
                            "Secret dotfile segment '{}' blocked in output path: {}",
                            dseg, raw
                        ));
                    }
                }
            }
            _ => {}
        }
        prefix.push(comp);
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Refusing symlink in output path prefix: {}",
                        prefix.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Refusing inaccessible output path prefix {}: {}",
                    prefix.display(),
                    e
                ));
            }
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(format!("Refusing symlink or directory output target: {}", raw));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("Refusing inaccessible output target {}: {}", raw, e));
        }
    }
    Ok(())
}

fn print_usage() {
    eprintln!(
        "SolGuard CLI v10.0.0 (352 Solana Security Rules across 72 Suites Mega-Milestone + V100SbfCpiAuthorityEngine + Deterministic Week-2 solguard-attest Artifact SGATTEST-W2-V100)\n\
Usage:\n\
  solguard-v100-cli --version\n\
  solguard-v100-cli --rules\n\
  solguard-v100-cli --self-test\n\
  solguard-v100-cli --scan-file <path> [--idl <idl.json>] [--format json|sarif|markdown|lsp-json] [--emit-patch <path.patch>]\n\
  solguard-v100-cli --scan-dir <dir> [--exclude-tests] [--ignore-file <path>] [--format json|sarif|markdown|lsp-json] [--sarif-out <path>] [--lsp-out <path>] [--emit-patch <path.patch>] [--attest-out <path> --program-id <64-hex> --commit-sha <40-hex> [--authority <64-hex>] [--bump <u8>] [--slot <u64>]] [--fail-on critical|high|none]\n\
  solguard-v100-cli --sarif-diff <base.sarif> <head.sarif> [--format json|markdown] [--out <path>] [--fail-on critical|high|medium|low|any|none]\n\
  solguard-v100-cli --emit-week2-attestation <out.json> --manifest-json <manifest.json>\n\
  solguard-v100-cli --verify-week2-attestation <artifact.json>"
    );
}

fn parse_week2_manifest_and_emit(
    manifest_path: &Path,
    out_path: &Path,
) -> Result<Week2V100VerificationArtifact, String> {
    let raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("Failed reading manifest {}: {}", manifest_path.display(), e))?;
    let root = parse_json(&raw).map_err(|e| format!("Invalid manifest JSON: {:?}", e))?;

    let reg = if let Some(s) = root.get("registry_program_id").and_then(JsonValue::as_str) {
        parse_hex_fixed::<32>(s).map_err(|_| "Invalid registry_program_id hex".to_string())?
    } else {
        default_week2_v100_registry_program_id()
    };
    let st_sarif_hex = root
        .get("self_test_sarif_sha256")
        .and_then(JsonValue::as_str)
        .ok_or("Missing self_test_sarif_sha256")?;
    let st_corpus_hex = root
        .get("self_test_corpus_sha256")
        .and_then(JsonValue::as_str)
        .ok_or("Missing self_test_corpus_sha256")?;
    let st_sarif =
        parse_hex_fixed::<32>(st_sarif_hex).map_err(|_| "Invalid self_test_sarif_sha256")?;
    let st_corpus =
        parse_hex_fixed::<32>(st_corpus_hex).map_err(|_| "Invalid self_test_corpus_sha256")?;

    let arr = root
        .get("entries")
        .and_then(JsonValue::as_array)
        .ok_or("Missing entries array")?;
    let mut inputs = Vec::with_capacity(arr.len());
    for item in arr {
        let label = item
            .get("label")
            .and_then(JsonValue::as_str)
            .ok_or("Missing entry label")?
            .to_string();
        let authority = parse_hex_fixed::<32>(
            item.get("authority")
                .and_then(JsonValue::as_str)
                .ok_or("Missing entry authority")?,
        )
        .map_err(|_| "Invalid entry authority")?;
        let target_program = parse_hex_fixed::<32>(
            item.get("target_program")
                .and_then(JsonValue::as_str)
                .ok_or("Missing entry target_program")?,
        )
        .map_err(|_| "Invalid entry target_program")?;
        let commit_sha = parse_hex_fixed::<20>(
            item.get("commit_sha")
                .and_then(JsonValue::as_str)
                .ok_or("Missing entry commit_sha")?,
        )
        .map_err(|_| "Invalid entry commit_sha")?;
        let sarif_sha256 = parse_hex_fixed::<32>(
            item.get("sarif_sha256")
                .and_then(JsonValue::as_str)
                .ok_or("Missing entry sarif_sha256")?,
        )
        .map_err(|_| "Invalid entry sarif_sha256")?;
        let rule_count_i = item
            .get("rule_count")
            .and_then(JsonValue::as_i64)
            .ok_or("Missing entry rule_count")?;
        let rule_count = u16::try_from(rule_count_i).map_err(|_| "Out-of-range rule_count")?;
        let critical_count_i = item
            .get("critical_count")
            .and_then(JsonValue::as_i64)
            .ok_or("Missing entry critical_count")?;
        let critical_count =
            u16::try_from(critical_count_i).map_err(|_| "Out-of-range critical_count")?;
        let high_count_i = item
            .get("high_count")
            .and_then(JsonValue::as_i64)
            .ok_or("Missing entry high_count")?;
        let high_count = u16::try_from(high_count_i).map_err(|_| "Out-of-range high_count")?;
        let bump_i = item
            .get("bump")
            .and_then(JsonValue::as_i64)
            .ok_or("Missing entry bump")?;
        let bump = u8::try_from(bump_i).map_err(|_| "Out-of-range bump")?;
        let slot_i = item
            .get("slot")
            .and_then(JsonValue::as_i64)
            .ok_or("Missing entry slot")?;
        let slot = u64::try_from(slot_i).map_err(|_| "Out-of-range slot")?;
        inputs.push(Week2AttestEntryInput {
            label,
            authority,
            target_program,
            commit_sha,
            sarif_sha256,
            rule_count,
            critical_count,
            high_count,
            bump,
            slot,
        });
    }

    let art = Week2V100VerificationArtifact::build(reg, st_sarif, st_corpus, &inputs)
        .map_err(|e| format!("Failed building Week-2 V10.0 attestation artifact: {:?}", e))?;
    let payload = art.to_canonical_json();
    write_output_file(out_path, payload.as_bytes())
        .map_err(|e| format!("Failed writing Week-2 V10.0 artifact {}: {}", out_path.display(), e))?;
    Ok(art)
}

fn main() {
    if let Err(e) = validate_no_paid_gpu_env() {
        eprintln!("{}", e);
        process::exit(2);
    }
    if let Err(e) = validate_safe_tmp_env() {
        eprintln!("{}", e);
        process::exit(2);
    }

    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(2);
    }

    match args[1].as_str() {
        "--version" => {
            println!("solguard-v100-cli 10.0.0 ({} rules)", all_v100_rules().len());
        }
        "--rules" => {
            for r in all_v100_rules() {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    r.id,
                    r.default_severity.as_str(),
                    r.cwe,
                    r.category.as_str(),
                    r.short_description
                );
            }
        }
        "--self-test" => {
            let rep = run_corpus_benchmark();
            if rep.false_positives != 0
                || rep.false_negatives != 0
                || rep.clean_corpus_false_positives != 0
                || rep.precision_bps != 10_000
                || rep.recall_bps != 10_000
            {
                eprintln!(
                    "SELF-TEST FAILED: fp={} fn={} clean_fp={} prec={} rec={}",
                    rep.false_positives,
                    rep.false_negatives,
                    rep.clean_corpus_false_positives,
                    rep.precision_bps,
                    rep.recall_bps
                );
                process::exit(1);
            }
            println!(
                "{{\"ok\":true,\"tool\":\"SolGuard-CLI\",\"version\":\"10.0.0\",\"rules\":{},\"fixtures\":{},\"tp\":{},\"fp\":{},\"fn\":{},\"tn\":{},\"precision_bps\":{},\"recall_bps\":{},\"sarif_sha256\":\"{}\",\"corpus_benchmark_sha256\":\"{}\"}}",
                all_v100_rules().len(),
                rep.total_fixtures,
                rep.true_positives,
                rep.false_positives,
                rep.false_negatives,
                rep.true_negatives,
                rep.precision_bps,
                rep.recall_bps,
                rep.sarif_sha256,
                rep.corpus_benchmark_sha256
            );
        }
        "--emit-week2-attestation" => {
            if args.len() != 5 || args[3] != "--manifest-json" {
                eprintln!("Usage: solguard-v100-cli --emit-week2-attestation <out.json> --manifest-json <manifest.json>");
                process::exit(2);
            }
            let out_p = PathBuf::from(&args[2]);
            let man_p = PathBuf::from(&args[4]);
            if let Err(e) = validate_safe_out_path(&out_p) {
                eprintln!("{}", e);
                process::exit(2);
            }
            if let Err(e) = validate_safe_in_path(&man_p) {
                eprintln!("{}", e);
                process::exit(2);
            }
            match parse_week2_manifest_and_emit(&man_p, &out_p) {
                Ok(art) => {
                    println!(
                        "{{\"ok\":true,\"schema\":\"{}\",\"version\":\"{}\",\"rule_count\":{},\"analyzer_suites\":{},\"entries_verified\":{},\"devnet_program_deployed\":{},\"artifact_bundle_sha256\":\"{}\"}}",
                        art.schema,
                        art.version,
                        art.rule_count,
                        art.analyzer_suites,
                        art.entries.len(),
                        art.devnet_program_deployed,
                        to_hex_lower(&art.artifact_bundle_sha256)
                    );
                }
                Err(e) => {
                    eprintln!("{}", e);
                    process::exit(2);
                }
            }
        }
        "--verify-week2-attestation" => {
            if args.len() != 3 {
                eprintln!("Usage: solguard-v100-cli --verify-week2-attestation <artifact.json>");
                process::exit(2);
            }
            let art_p = PathBuf::from(&args[2]);
            if let Err(e) = validate_safe_in_path(&art_p) {
                eprintln!("{}", e);
                process::exit(2);
            }
            let raw = match fs::read_to_string(&art_p) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed reading Week-2 artifact {}: {}", art_p.display(), e);
                    process::exit(2);
                }
            };
            if raw.contains(WEEK2_V100_ARTIFACT_SCHEMA) {
                match Week2V100VerificationArtifact::from_json_and_verify(&raw) {
                    Ok(art) => {
                        let clean_cnt = art
                            .entries
                            .iter()
                            .filter(|e| e.clean_critical_gate_passed && !e.revoked)
                            .count();
                        println!(
                            "{{\"ok\":true,\"schema\":\"{}\",\"version\":\"{}\",\"rule_count\":{},\"analyzer_suites\":{},\"entries_verified\":{},\"clean_gate_entries\":{},\"devnet_program_deployed\":{},\"artifact_bundle_sha256\":\"{}\"}}",
                            art.schema,
                            art.version,
                            art.rule_count,
                            art.analyzer_suites,
                            art.entries.len(),
                            clean_cnt,
                            art.devnet_program_deployed,
                            to_hex_lower(&art.artifact_bundle_sha256)
                        );
                    }
                    Err(e) => {
                        eprintln!("WEEK2_V100_ATTESTATION_VERIFY_FAILED: {:?}", e);
                        process::exit(2);
                    }
                }
            } else if raw.contains(WEEK2_V90_ARTIFACT_SCHEMA) {
                match Week2V90VerificationArtifact::from_json_and_verify(&raw) {
                    Ok(art) => {
                        let clean_cnt = art
                            .entries
                            .iter()
                            .filter(|e| e.clean_critical_gate_passed && !e.revoked)
                            .count();
                        println!(
                            "{{\"ok\":true,\"schema\":\"{}\",\"version\":\"{}\",\"rule_count\":{},\"analyzer_suites\":{},\"entries_verified\":{},\"clean_gate_entries\":{},\"devnet_program_deployed\":{},\"artifact_bundle_sha256\":\"{}\"}}",
                            art.schema,
                            art.version,
                            art.rule_count,
                            art.analyzer_suites,
                            art.entries.len(),
                            clean_cnt,
                            art.devnet_program_deployed,
                            to_hex_lower(&art.artifact_bundle_sha256)
                        );
                    }
                    Err(e) => {
                        eprintln!("WEEK2_V90_ATTESTATION_VERIFY_FAILED: {:?}", e);
                        process::exit(2);
                    }
                }
            } else if raw.contains(WEEK2_V80_ARTIFACT_SCHEMA) {
                match Week2V80VerificationArtifact::from_json_and_verify(&raw) {
                    Ok(art) => {
                        let clean_cnt = art
                            .entries
                            .iter()
                            .filter(|e| e.clean_critical_gate_passed && !e.revoked)
                            .count();
                        println!(
                            "{{\"ok\":true,\"schema\":\"{}\",\"version\":\"{}\",\"rule_count\":{},\"analyzer_suites\":{},\"entries_verified\":{},\"clean_gate_entries\":{},\"devnet_program_deployed\":{},\"artifact_bundle_sha256\":\"{}\"}}",
                            art.schema,
                            art.version,
                            art.rule_count,
                            art.analyzer_suites,
                            art.entries.len(),
                            clean_cnt,
                            art.devnet_program_deployed,
                            to_hex_lower(&art.artifact_bundle_sha256)
                        );
                    }
                    Err(e) => {
                        eprintln!("WEEK2_V80_ATTESTATION_VERIFY_FAILED: {:?}", e);
                        process::exit(2);
                    }
                }
            } else if raw.contains(WEEK2_V70_ARTIFACT_SCHEMA) {
                match Week2V70VerificationArtifact::from_json_and_verify(&raw) {
                    Ok(art) => {
                        let clean_cnt = art
                            .entries
                            .iter()
                            .filter(|e| e.clean_critical_gate_passed && !e.revoked)
                            .count();
                        println!(
                            "{{\"ok\":true,\"schema\":\"{}\",\"version\":\"{}\",\"rule_count\":{},\"analyzer_suites\":{},\"entries_verified\":{},\"clean_gate_entries\":{},\"devnet_program_deployed\":{},\"artifact_bundle_sha256\":\"{}\"}}",
                            art.schema,
                            art.version,
                            art.rule_count,
                            art.analyzer_suites,
                            art.entries.len(),
                            clean_cnt,
                            art.devnet_program_deployed,
                            to_hex_lower(&art.artifact_bundle_sha256)
                        );
                    }
                    Err(e) => {
                        eprintln!("WEEK2_V70_ATTESTATION_VERIFY_FAILED: {:?}", e);
                        process::exit(2);
                    }
                }
            } else {
                match Week2VerificationArtifact::from_json_and_verify(&raw) {
                    Ok(art) => {
                        let clean_cnt = art
                            .entries
                            .iter()
                            .filter(|e| e.clean_critical_gate_passed && !e.revoked)
                            .count();
                        println!(
                            "{{\"ok\":true,\"schema\":\"{}\",\"version\":\"{}\",\"rule_count\":{},\"analyzer_suites\":{},\"entries_verified\":{},\"clean_gate_entries\":{},\"devnet_program_deployed\":{},\"artifact_bundle_sha256\":\"{}\"}}",
                            art.schema,
                            art.version,
                            art.rule_count,
                            art.analyzer_suites,
                            art.entries.len(),
                            clean_cnt,
                            art.devnet_program_deployed,
                            to_hex_lower(&art.artifact_bundle_sha256)
                        );
                    }
                    Err(e) => {
                        eprintln!("WEEK2_ATTESTATION_VERIFY_FAILED: {:?}", e);
                        process::exit(2);
                    }
                }
            }
        }
        "--scan-file" => {
            if args.len() < 3 {
                eprintln!("Missing file path after --scan-file");
                process::exit(2);
            }
            let path = &args[2];
            if let Err(e) = validate_safe_in_path(Path::new(path)) {
                eprintln!("{}", e);
                process::exit(2);
            }
            let mut fmt = "json".to_string();
            let mut idl_path: Option<String> = None;
            let mut patch_out: Option<PathBuf> = None;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--format" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing value after --format");
                            process::exit(2);
                        }
                        fmt = args[i + 1].clone();
                        i += 2;
                    }
                    "--idl" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing path after --idl");
                            process::exit(2);
                        }
                        idl_path = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--emit-patch" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing path after --emit-patch");
                            process::exit(2);
                        }
                        patch_out = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    other => {
                        eprintln!("Unknown flag for --scan-file: {}", other);
                        print_usage();
                        process::exit(2);
                    }
                }
            }

            if let Some(ref ip) = idl_path {
                if let Err(e) = validate_safe_in_path(Path::new(ip)) {
                    eprintln!("{}", e);
                    process::exit(2);
                }
            }
            if let Some(ref pp) = patch_out {
                if let Err(e) = validate_safe_out_path(pp) {
                    eprintln!("{}", e);
                    process::exit(2);
                }
            }

            let src = match fs::read_to_string(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read {}: {}", path, e);
                    process::exit(2);
                }
            };
            let norm_uri = path.replace('\\', "/");
            let mut findings = analyze_solana_source(&norm_uri, &src);
            if let Some(ref ip) = idl_path {
                let idl_raw = match fs::read_to_string(ip) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Failed to read IDL {}: {}", ip, e);
                        process::exit(2);
                    }
                };
                let parsed = ParsedSource::parse(&norm_uri, &src);
                let idl_rep =
                    analyze_anchor_idl_workspace(&[parsed], &[(ip.clone(), idl_raw)]);
                findings.extend(idl_rep.findings);
                findings.sort_by(|a, b| {
                    a.file_uri
                        .cmp(&b.file_uri)
                        .then(a.line.cmp(&b.line))
                        .then(a.column.cmp(&b.column))
                        .then(a.rule_id.cmp(b.rule_id))
                        .then(a.symbol.cmp(&b.symbol))
                });
                findings.dedup_by(|a, b| {
                    a.file_uri == b.file_uri
                        && a.line == b.line
                        && a.rule_id == b.rule_id
                        && a.symbol == b.symbol
                });
            }

            if let Some(ref pp) = patch_out {
                let mut src_map = BTreeMap::new();
                src_map.insert(norm_uri.clone(), src.clone());
                let fixes_map = build_sarif_fixes_map(&src_map, &findings);
                let patch_rep = emit_unified_diff_patch(&src_map, &findings, &fixes_map);
                if let Err(e) = write_output_file(pp, patch_rep.unified_diff.as_bytes()) {
                    eprintln!("Failed writing unified-diff patch to {}: {}", pp.display(), e);
                    process::exit(2);
                }
            }

            match fmt.as_str() {
                "sarif" => print!("{}", render_sarif_v2_1_0_for_source(&norm_uri, &src, &findings)),
                "lsp-json" => print!("{}", render_lsp_diagnostics_json(&all_v100_rules(), &findings)),
                "markdown" => print!("{}", render_findings_markdown(&norm_uri, &findings)),
                "json" => print!("{}", render_findings_json(&norm_uri, &findings)),
                other => {
                    eprintln!("Unsupported format: {}", other);
                    process::exit(2);
                }
            }
        }
        "--sarif-diff" => {
            if args.len() < 4 {
                eprintln!("Expected <base.sarif> <head.sarif> after --sarif-diff");
                print_usage();
                process::exit(2);
            }
            let base_path = PathBuf::from(&args[2]);
            let head_path = PathBuf::from(&args[3]);
            if let Err(e) = validate_safe_in_path(&base_path) {
                eprintln!("{}", e);
                process::exit(2);
            }
            if let Err(e) = validate_safe_in_path(&head_path) {
                eprintln!("{}", e);
                process::exit(2);
            }
            let mut fmt = "json".to_string();
            let mut out_path: Option<PathBuf> = None;
            let mut fail_on_str = "high".to_string();
            let mut i = 4usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--format" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing value after --format");
                            process::exit(2);
                        }
                        fmt = args[i + 1].clone();
                        i += 2;
                    }
                    "--out" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing path after --out");
                            process::exit(2);
                        }
                        out_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--fail-on" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing threshold after --fail-on");
                            process::exit(2);
                        }
                        fail_on_str = args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        eprintln!("Unknown flag for --sarif-diff: {}", other);
                        print_usage();
                        process::exit(2);
                    }
                }
            }

            let fail_on = match DiffFailOn::parse(&fail_on_str) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{}", e);
                    process::exit(2);
                }
            };
            match fmt.as_str() {
                "json" | "markdown" => {}
                other => {
                    eprintln!("Unsupported --sarif-diff format: {}", other);
                    process::exit(2);
                }
            }
            if let Some(ref op) = out_path {
                if let Err(e) = validate_safe_out_path(op) {
                    eprintln!("{}", e);
                    process::exit(2);
                }
            }

            let base_raw = match fs::read_to_string(&base_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read base SARIF {}: {}", base_path.display(), e);
                    process::exit(2);
                }
            };
            let head_raw = match fs::read_to_string(&head_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read head SARIF {}: {}", head_path.display(), e);
                    process::exit(2);
                }
            };

            let diff = match compute_sarif_diff(&base_raw, &head_raw, fail_on) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("SARIF diff error: {}", e);
                    process::exit(2);
                }
            };

            let rendered = if fmt == "markdown" {
                render_sarif_diff_markdown(&diff)
            } else {
                render_sarif_diff_json(&diff)
            };

            if let Some(ref op) = out_path {
                if let Err(e) = write_output_file(op, rendered.as_bytes()) {
                    eprintln!("Failed writing SARIF diff to {}: {}", op.display(), e);
                    process::exit(2);
                }
            }
            print!("{}", rendered);

            if !diff.gate_passed {
                process::exit(1);
            }
        }
        "--scan-dir" => {
            if args.len() < 3 {
                eprintln!("Missing directory path after --scan-dir");
                process::exit(2);
            }
            let root = PathBuf::from(&args[2]);
            if let Err(e) = validate_safe_in_path(&root) {
                eprintln!("{}", e);
                process::exit(2);
            }
            let mut exclude_tests = false;
            let mut ignore_file: Option<PathBuf> = None;
            let mut fmt = "json".to_string();
            let mut sarif_out: Option<PathBuf> = None;
            let mut lsp_out: Option<PathBuf> = None;
            let mut patch_out: Option<PathBuf> = None;
            let mut attest_out: Option<PathBuf> = None;
            let mut program_id_hex: Option<String> = None;
            let mut commit_sha_hex: Option<String> = None;
            let mut authority_hex: Option<String> = None;
            let mut bump: u8 = 255;
            let mut slot: u64 = 0;
            let mut fail_on = "none".to_string();

            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--exclude-tests" => {
                        exclude_tests = true;
                        i += 1;
                    }
                    "--ignore-file" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing path after --ignore-file");
                            process::exit(2);
                        }
                        ignore_file = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--format" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing value after --format");
                            process::exit(2);
                        }
                        fmt = args[i + 1].clone();
                        i += 2;
                    }
                    "--sarif-out" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing path after --sarif-out");
                            process::exit(2);
                        }
                        sarif_out = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--lsp-out" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing path after --lsp-out");
                            process::exit(2);
                        }
                        lsp_out = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--emit-patch" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing path after --emit-patch");
                            process::exit(2);
                        }
                        patch_out = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--attest-out" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing path after --attest-out");
                            process::exit(2);
                        }
                        attest_out = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--program-id" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing 64-hex after --program-id");
                            process::exit(2);
                        }
                        program_id_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--commit-sha" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing 40-hex after --commit-sha");
                            process::exit(2);
                        }
                        commit_sha_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--authority" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing 64-hex after --authority");
                            process::exit(2);
                        }
                        authority_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--bump" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing u8 after --bump");
                            process::exit(2);
                        }
                        bump = args[i + 1].parse::<u8>().unwrap_or_else(|_| {
                            eprintln!("Invalid --bump value");
                            process::exit(2);
                        });
                        i += 2;
                    }
                    "--slot" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing u64 after --slot");
                            process::exit(2);
                        }
                        slot = args[i + 1].parse::<u64>().unwrap_or_else(|_| {
                            eprintln!("Invalid --slot value");
                            process::exit(2);
                        });
                        i += 2;
                    }
                    "--fail-on" => {
                        if i + 1 >= args.len() {
                            eprintln!("Missing threshold after --fail-on");
                            process::exit(2);
                        }
                        fail_on = args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        eprintln!("Unknown flag: {}", other);
                        print_usage();
                        process::exit(2);
                    }
                }
            }

            match fmt.as_str() {
                "json" | "sarif" | "markdown" | "lsp-json" => {}
                other => {
                    eprintln!("Unsupported format: {}", other);
                    process::exit(2);
                }
            }
            match fail_on.as_str() {
                "none" | "critical" | "high" => {}
                other => {
                    eprintln!("Unsupported --fail-on value: {}", other);
                    process::exit(2);
                }
            }

            if let Some(ref ig) = ignore_file {
                if let Err(e) = validate_safe_in_path(ig) {
                    eprintln!("{}", e);
                    process::exit(2);
                }
            }

            for opt_p in [
                sarif_out.as_ref(),
                lsp_out.as_ref(),
                patch_out.as_ref(),
                attest_out.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if let Err(e) = validate_safe_out_path(opt_p) {
                    eprintln!("{}", e);
                    process::exit(2);
                }
            }

            let cfg = match WorkspaceScanConfig::load_for_root(
                &root,
                exclude_tests,
                ignore_file.as_deref(),
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Failed to load scan config for {}: {}", root.display(), e);
                    process::exit(2);
                }
            };
            let rep = match scan_workspace_dir(&root, &cfg) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Workspace scan failed: {}", e);
                    process::exit(2);
                }
            };

            if let Some(ref sp) = sarif_out {
                if let Err(e) = write_output_file(sp, rep.sarif_json.as_bytes()) {
                    eprintln!("Failed writing SARIF to {}: {}", sp.display(), e);
                    process::exit(2);
                }
            }

            if let Some(ref lp) = lsp_out {
                if let Err(e) = write_output_file(lp, rep.lsp_json.as_bytes()) {
                    eprintln!("Failed writing LSP JSON to {}: {}", lp.display(), e);
                    process::exit(2);
                }
            }

            if let Some(ref pp) = patch_out {
                if let Err(e) = write_output_file(pp, rep.patch_unified_diff.as_bytes()) {
                    eprintln!("Failed writing unified-diff patch to {}: {}", pp.display(), e);
                    process::exit(2);
                }
            }

            if let Some(ref ap) = attest_out {
                let target_hex = program_id_hex.unwrap_or_else(|| "0".repeat(64));
                let commit_hex = commit_sha_hex.unwrap_or_else(|| "0".repeat(40));
                let auth_hex = authority_hex.unwrap_or_else(|| "0".repeat(64));
                let target_program = parse_hex_fixed::<32>(&target_hex).unwrap_or_else(|_| {
                    eprintln!("Invalid --program-id (expected 64 hex chars)");
                    process::exit(2);
                });
                let commit_sha = parse_hex_fixed::<20>(&commit_hex).unwrap_or_else(|_| {
                    eprintln!("Invalid --commit-sha (expected 40 hex chars)");
                    process::exit(2);
                });
                let authority = parse_hex_fixed::<32>(&auth_hex).unwrap_or_else(|_| {
                    eprintln!("Invalid --authority (expected 64 hex chars)");
                    process::exit(2);
                });
                let att = rep
                    .build_attestation(authority, target_program, commit_sha, bump, slot)
                    .unwrap_or_else(|e| {
                        eprintln!("Failed to build 140B attestation: {:?}", e);
                        process::exit(2);
                    });
                let raw = att.to_bytes();
                assert_eq!(raw.len(), ATTESTATION_ACCOUNT_LEN);
                let json = format!(
                    "{{\n  \"layout_bytes\": {},\n  \"discriminator\": \"SGATTEST\",\n  \"authority\": \"{}\",\n  \"target_program\": \"{}\",\n  \"commit_sha\": \"{}\",\n  \"sarif_sha256\": \"{}\",\n  \"rule_count\": {},\n  \"critical_count\": {},\n  \"high_count\": {},\n  \"bump\": {},\n  \"flags\": {},\n  \"clean_critical_gate_passed\": {},\n  \"slot\": {},\n  \"raw_140b_hex\": \"{}\",\n  \"state_sha256\": \"{}\"\n}}\n",
                    raw.len(),
                    to_hex_lower(&att.authority),
                    to_hex_lower(&att.target_program),
                    to_hex_lower(&att.commit_sha),
                    to_hex_lower(&att.sarif_sha256),
                    att.rule_count,
                    att.critical_count,
                    att.high_count,
                    att.bump,
                    att.flags,
                    att.clean_critical_gate_passed(),
                    att.slot,
                    to_hex_lower(&raw),
                    to_hex_lower(&att.state_sha256()),
                );
                if let Err(e) = write_output_file(ap, json.as_bytes()) {
                    eprintln!("Failed writing attestation to {}: {}", ap.display(), e);
                    process::exit(2);
                }
            }

            match fmt.as_str() {
                "sarif" => print!("{}", rep.sarif_json),
                "lsp-json" => print!("{}", rep.lsp_json),
                "markdown" => print!("{}", render_workspace_markdown(&rep)),
                "json" => print!("{}", render_workspace_json(&rep)),
                other => {
                    eprintln!("Unsupported format: {}", other);
                    process::exit(2);
                }
            }

            match fail_on.as_str() {
                "critical" if rep.critical_count > 0 => process::exit(1),
                "high" if rep.critical_count > 0 || rep.high_count > 0 => process::exit(1),
                "none" | "critical" | "high" => {}
                other => {
                    eprintln!("Unsupported --fail-on value: {}", other);
                    process::exit(2);
                }
            }
        }
        _ => {
            print_usage();
            process::exit(2);
        }
    }
}

/// Atomically writes output bytes via sibling temp file, strict `0o644` permissions on Unix,
/// and atomic `fs::rename` so outputs are never half-written or overly permissive.
fn write_output_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("solguard_out");
    let tmp_path = parent.join(format!(".{}.tmp.{}.{}", fname, process::id(), nanos));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}
