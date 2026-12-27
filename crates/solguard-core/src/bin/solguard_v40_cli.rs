// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v4.0.0 -- Zero-Dependency Pure-Rust Solana Static Security Scanner
//! (`202` Rules / `42` Suites Bicentennial Milestone incl. Suite 38 Pyth Pull v2 / Wormhole
//! Accumulator VAA / Switchboard On-Demand TEE & VRF / Dual-Oracle Circuit Breaker,
//! Suite 39 Token-2022 Confidential Transfers v2 / Confidential Mint-Burn / CPI Guard Lock /
//! Required Memo + Scaled-UI / Default-Frozen & Group Member Pointer,
//! Suite 40 Compressed NFT Bubblegum v2 Leaf & Collection / Light ZK Compression v2 Groth16 &
//! Compressed-Token Pool / cNFT Escrow Concurrent Merkle Nonce,
//! Suite 41 Solana Actions/Blinks Domain & Durable-Nonce / Anchor v0.31 InitSpace & Realloc /
//! emit_cpi! Event Authority / remaining_accounts InterfaceAccount Cosplay,
//! Suite 42 SVM Agave v2 ALUT Freeze & Deactivation / ComputeBudget Priority-Fee Griefing /
//! BPF Upgradeable Buffer / StakeProgram v4 Lockup / Loaded-Account Data Size & CPI Depth
//! + Suites 1..37),
//! Day-1 `TMPDIR`/`TEMP`/`TMP` & `13/13` Paid-GPU Environment Guard, Machine-Applicable OASIS SARIF v2.1.0
//! `results[].fixes[]` + `--emit-patch` Unified-Diff Remediation Engine & Semantic SARIF Diff PR Gate.
//!
//! Commands:
//!   solguard-v40-cli --version
//!   solguard-v40-cli --rules
//!   solguard-v40-cli --self-test
//!   solguard-v40-cli --scan-file <path> [--idl <idl.json>] [--format json|sarif|markdown|lsp-json]
//!                    [--emit-patch <path.patch>]
//!   solguard-v40-cli --scan-dir <dir> [--exclude-tests] [--ignore-file <path>]
//!                    [--format json|sarif|markdown|lsp-json] [--sarif-out <path>] [--lsp-out <path>]
//!                    [--emit-patch <path.patch>]
//!                    [--attest-out <path> --program-id <hex32> --commit-sha <hex20>
//!                     [--authority <hex32>] [--bump <u8>] [--slot <u64>]]
//!                    [--fail-on critical|high|none]
//!   solguard-v40-cli --sarif-diff <base.sarif> <head.sarif>
//!                    [--format json|markdown] [--out <path>]
//!                    [--fail-on critical|high|medium|low|any|none]

use solguard_attest::{parse_hex_fixed, to_hex_lower, ATTESTATION_ACCOUNT_LEN};
use solguard_core::sarif_benchmark::{
    all_v40_rules, analyze_solana_source, render_findings_json, render_findings_markdown,
    render_sarif_v2_1_0_for_source, run_corpus_benchmark,
};
use solguard_core::solana_ir::ParsedSource;
use solguard_core::v15_idl_token2022_analyzer::analyze_anchor_idl_workspace;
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

/// Day-1 fail-closed environment guard for `TMPDIR` / `TEMP` / `TMP`:
/// blocks whitespace-padded, non-ASCII, control characters, path traversal (`..`),
/// protected system prefixes (including `//root`, `///run`, `//etc`), restricted/secret segments,
/// symlinks in any prefix, regular files, and unwritable (`chmod 0o555` / RO bind) directories.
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
                let probe = path.join(format!(".sg_v40_tmp_probe_{}_{}", process::id(), nanos));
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
                let probe = anc.join(format!(".sg_v40_tmp_probe_{}_{}", process::id(), nanos));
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

/// Lexical pre-lstat guard for input paths so privileged paths like `/root` or `/run`
/// fail closed (`rc=2`) BEFORE any `lstat`/`open` syscall executes under `uid=65534`.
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

/// Lexical pre-lstat + symlink/traversal/sensitive-segment guard for ALL output paths.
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
        "SolGuard CLI v4.0.0 (202 Solana Security Rules across 42 Suites Bicentennial Milestone incl. Suite 38 Pyth Pull v2/Wormhole VAA/Switchboard On-Demand TEE & VRF/Dual-Oracle Breaker, Suite 39 Token-2022 Confidential Transfers v2/Mint-Burn/CPI Guard Lock/Memo+Scaled-UI/Default-Frozen Group, Suite 40 cNFT Bubblegum v2/Light ZK Compression v2/cNFT Escrow Nonce, Suite 41 Solana Actions/Blinks Domain & Nonce/Anchor v0.31 InitSpace/emit_cpi!/remaining_accounts Cosplay, Suite 42 SVM Agave v2 ALUT/ComputeBudget/BPF Upgradeable/Stake v4/Loaded-Data CPI + Suites 1..37, Day-1 TMPDIR/TEMP/TMP & 13/13 Paid-GPU Env Guard, Machine-Applicable OASIS SARIF 2.1.0 results[].fixes[] & --emit-patch Unified-Diff Engine, Semantic SARIF Diff PR Gate, LSP 3.17 JSON, 140B SBF Attestation)\n\
Usage:\n\
  solguard-v40-cli --version\n\
  solguard-v40-cli --rules\n\
  solguard-v40-cli --self-test\n\
  solguard-v40-cli --scan-file <path> [--idl <idl.json>] [--format json|sarif|markdown|lsp-json] [--emit-patch <path.patch>]\n\
  solguard-v40-cli --scan-dir <dir> [--exclude-tests] [--ignore-file <path>] [--format json|sarif|markdown|lsp-json] [--sarif-out <path>] [--lsp-out <path>] [--emit-patch <path.patch>] [--attest-out <path> --program-id <64-hex> --commit-sha <40-hex> [--authority <64-hex>] [--bump <u8>] [--slot <u64>]] [--fail-on critical|high|none]\n\
  solguard-v40-cli --sarif-diff <base.sarif> <head.sarif> [--format json|markdown] [--out <path>] [--fail-on critical|high|medium|low|any|none]"
    );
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
            println!("solguard-v40-cli 4.0.0 ({} rules)", all_v40_rules().len());
        }
        "--rules" => {
            for r in all_v40_rules() {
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
                "{{\"ok\":true,\"tool\":\"SolGuard-CLI\",\"version\":\"4.0.0\",\"rules\":{},\"fixtures\":{},\"tp\":{},\"fp\":{},\"fn\":{},\"tn\":{},\"precision_bps\":{},\"recall_bps\":{},\"sarif_sha256\":\"{}\",\"corpus_benchmark_sha256\":\"{}\"}}",
                all_v40_rules().len(),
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
                "lsp-json" => print!("{}", render_lsp_diagnostics_json(&all_v40_rules(), &findings)),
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

fn write_output_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, bytes)
}
