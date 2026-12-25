// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! SolGuard CLI v1.4.0 -- Zero-Dependency Pure-Rust Solana Static Security Scanner.
//!
//! Commands:
//!   solguard-v14-cli --version
//!   solguard-v14-cli --rules
//!   solguard-v14-cli --self-test
//!   solguard-v14-cli --scan-file <path> [--format json|sarif|markdown]
//!   solguard-v14-cli --scan-dir <dir> [--exclude-tests] [--ignore-file <path>]
//!                    [--format json|sarif|markdown] [--sarif-out <path>]
//!                    [--attest-out <path> --program-id <hex32> --commit-sha <hex20>
//!                     [--authority <hex32>] [--bump <u8>] [--slot <u64>]]
//!                    [--fail-on critical|high|none]

use solguard_attest::{parse_hex_fixed, to_hex_lower, ATTESTATION_ACCOUNT_LEN};
use solguard_core::sarif_benchmark::{
    all_v14_rules, analyze_solana_source, render_findings_json, render_findings_markdown,
    render_sarif_v2_1_0, run_corpus_benchmark,
};
use solguard_core::workspace_scanner::{
    render_workspace_json, render_workspace_markdown, scan_workspace_dir, WorkspaceScanConfig,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

fn print_usage() {
    eprintln!(
        "SolGuard CLI v1.4.0 (62 Solana Security Rules across 14 Suites incl. Interprocedural Call-Graph & CPI Taint Propagation, 11/11 Sealevel Attacks, Unified SARIF v2.1.0, 140B SBF Attestation)\n\
Usage:\n\
  solguard-v14-cli --version\n\
  solguard-v14-cli --rules\n\
  solguard-v14-cli --self-test\n\
  solguard-v14-cli --scan-file <path> [--format json|sarif|markdown]\n\
  solguard-v14-cli --scan-dir <dir> [--exclude-tests] [--ignore-file <path>] [--format json|sarif|markdown] [--sarif-out <path>] [--attest-out <path> --program-id <64-hex> --commit-sha <40-hex> [--authority <64-hex>] [--bump <u8>] [--slot <u64>]] [--fail-on critical|high|none]"
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(2);
    }

    match args[1].as_str() {
        "--version" => {
            println!("solguard-v14-cli 1.4.0 ({} rules)", all_v14_rules().len());
        }
        "--rules" => {
            for r in all_v14_rules() {
                println!(
                    "{}\t{}\t{}\t{}",
                    r.id,
                    r.default_severity.as_str(),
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
                "{{\"ok\":true,\"tool\":\"SolGuard-CLI\",\"version\":\"1.4.0\",\"rules\":{},\"fixtures\":{},\"tp\":{},\"fp\":{},\"fn\":{},\"tn\":{},\"precision_bps\":{},\"recall_bps\":{},\"sarif_sha256\":\"{}\",\"corpus_benchmark_sha256\":\"{}\"}}",
                all_v14_rules().len(),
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
            let mut fmt = "json";
            if args.len() >= 5 && args[3] == "--format" {
                fmt = args[4].as_str();
            } else if args.len() != 3 {
                print_usage();
                process::exit(2);
            }
            let src = match fs::read_to_string(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read {}: {}", path, e);
                    process::exit(2);
                }
            };
            let findings = analyze_solana_source(path, &src);
            match fmt {
                "sarif" => print!("{}", render_sarif_v2_1_0(&findings)),
                "markdown" => print!("{}", render_findings_markdown(path, &findings)),
                "json" => print!("{}", render_findings_json(path, &findings)),
                _ => {
                    eprintln!("Unsupported format: {}", fmt);
                    process::exit(2);
                }
            }
        }
        "--scan-dir" => {
            if args.len() < 3 {
                eprintln!("Missing directory path after --scan-dir");
                process::exit(2);
            }
            let root = PathBuf::from(&args[2]);
            let mut exclude_tests = false;
            let mut ignore_file: Option<PathBuf> = None;
            let mut fmt = "json".to_string();
            let mut sarif_out: Option<PathBuf> = None;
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
                "json" | "sarif" | "markdown" => {}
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
                "markdown" => print!("{}", render_workspace_markdown(&rep)),
                "json" => print!("{}", render_workspace_json(&rep)),
                _ => {
                    eprintln!("Unsupported format: {}", fmt);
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
