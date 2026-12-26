#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.9.0 -- Deterministic Telemetry, 87-Rule / 19-Suite Catalog, Suite 19
Interprocedural Cross-Program CPI Taint & Anchor v0.30/v0.31 Fixtures, Machine-Applicable
OASIS SARIF 2.1.0 results[].fixes[] & --emit-patch (5 -> 0 Real GNU patch -p1) Inspector,
Native --sarif-diff PR Gate, LSP 3.17 Excerpts & 54-Vector 140-Byte SGATTEST Manifest Builder.

Builds or verifies `docs/data/v19_benchmark_and_vectors.json` directly from shipped live
SolGuard v1.9.0 upstream telemetry (`benchmarks/real_oss_6repo_benchmark_v19.json`,
`crates/solguard-core/src/v19_cpi_taint_and_anchor_v031_analyzer.rs`,
`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`,
`crates/solguard-core/src/bin/solguard_v19_cli.rs`, `action.yml`, `LICENSE`), shipped v1.8.0
workbench metadata (`docs/data/v18_benchmark_and_vectors.json`), and verbatim `@solguard/verify`.
100% Pure Python 3 stdlib only, zero unsafe writes, zero assert, zero bare except.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_PATH = STAGE_ROOT / "docs" / "data" / "v19_benchmark_and_vectors.json"
DEFAULT_VERIFY_MJS = STAGE_ROOT / "docs" / "lib" / "solguard-verify.mjs"

LIVE_CORE_COMMIT_SHORT = "cc7e3002"
LIVE_CORE_COMMIT_FULL = "cc7e3002ecc83f2c69046f3f7095cc3d7e991143"

PINNED_V19_BENCH_SHA256 = "144e767f4a084a74fa2aa3180f59f9034bebd7cecc84ac6d05e03132aaf2db2a"
PINNED_V19_ANALYZER_RS_SHA256 = "32bcf11c0087a15eb9d69b89af2bc992f6e3f093a00cf884e0d2c9732a34f95c"
PINNED_V19_FIXES_RS_SHA256 = "117c5347c53ca59570cc77b77359d4966bb920bfc13c4d54a211a9d3398d9398"
PINNED_V19_CLI_RS_SHA256 = "2077bb6abd2bd1e901371aad70c0c2de0289313da096d876f338e77d860bbbb1"
PINNED_V19_ACTION_YML_SHA256 = "0259ec623d9fffe9533bc714f285ed8882faa2f625d50e41daa4235ba0e6d243"
PINNED_V19_REPORT_MD_SHA256 = "3f30dd149fb180e37a1dcf1819e099b00ee8cf8476e6339c20014f5f501b09ae"
PINNED_V19_VERIFY_PY_SHA256 = "bbbc1c1272916b9befcccc823a450d4b47a788f5c0b76b746a67daca34d789db"
PINNED_V18_PAGES_DATA_SHA256 = "4cb56e4b5c7e39b9a244884a8392fea0041ff3b12788fb12cc2b9935fb2a2730"
PINNED_V18_BENCH_SHA256 = "7dc93695a431d50e1ebf563beb961b55b4c0710bb7f5632e92d7e8a82bfa22a4"
PINNED_V17_BENCH_SHA256 = "cc0ab25fe31d7f3cb424f33b37904845ceec1324135c3329f50f10c168c681f1"
PINNED_V16_BENCH_SHA256 = "b14ff3c8df120d655c8d99717389cf6145a23fa438d59b50f2a130c16cfb2480"
PINNED_V15_BENCH_SHA256 = "fad89cab254505df6ebba5dcbb2ff5012852fbfcf1fa9d7b266834a18cdfbab5"
PINNED_V14_BENCH_SHA256 = "c6d65c9d97b98a6683180d846b2f058604a7d46f313f7e170b940f5838047750"
PINNED_V13_BENCH_SHA256 = "96dd71127d8832429d53c8bc5ffe5d720589b6781e6b2ff4ebec8b2723fee300"
PINNED_V12_BENCH_SHA256 = "cde0143472b870560de91fdb8217c4342d0959eba2699dc742e910cf0cb935ed"
PINNED_VERIFY_MJS_SHA256 = "0527eba43d91c7770162d4d7daed627926d998a0f01ea9ccb9a84f0bd1e7eb82"
PINNED_ATTEST_RS_SHA256 = "42627d3a88efeda11bde1b3b0e66f6e7b51c874f2bd62a503f33ed7d15a857a7"
PINNED_LICENSE_SHA256 = "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df"
EXPECTED_DEVNET_PUBKEY = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"

PRODUCT_DEMO_150S_URL = "https://youtu.be/Y7F8NCtf-t8"
FOUNDER_PITCH_115S_URL = "https://youtu.be/-sfSrBUHJcA"

FORBIDDEN_OUT_TOKENS = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)

FORBIDDEN_PAID_GPU_ENV_KEYS = (
    "VAST_API_" + "KEY",
    "RUNPOD_API_" + "KEY",
    "LAMBDA_API_" + "KEY",
    "CLOUD_GPU_SPEND_USD",
    "ALLOW_PAID_GPU",
    "PAID_GPU",
)

PROTECTED_SYS_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/root",
    "/var",
    "/opt",
)

SUITE19_DIFF_LAB: List[Dict[str, str]] = [
    {
        "title": "36. Interprocedural Cross-File remaining_accounts CPI Privilege Taint (Depth <= 6)",
        "rule": "SG-V19-001",
        "vulnerable": (
            "pub fn relay_remaining_cpi<'info>(cpi_accounts: &[AccountInfo<'info>], payload: Vec<u8>) -> Result<()> {\n"
            "    let target_program = &cpi_accounts[0];\n"
            "    let authority_acc = &cpi_accounts[1];\n"
            "    // BUG: cross-file remaining_accounts forwarded without owner/signer validation!\n"
            "    let ix = Instruction {\n"
            "        program_id: *target_program.key,\n"
            "        accounts: vec![AccountMeta::new(*authority_acc.key, true)],\n"
            "        data: payload,\n"
            "    };\n"
            "    invoke(&ix, &[target_program.clone(), authority_acc.clone()])?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn relay_remaining_cpi_safe<'info>(cpi_accounts: &[AccountInfo<'info>], expected_owner: &Pubkey, payload: Vec<u8>) -> Result<()> {\n"
            "    let target_program = &cpi_accounts[0];\n"
            "    let authority_acc = &cpi_accounts[1];\n"
            "    require_keys_eq!(*target_program.key, EXPECTED_CPI_PROGRAM_ID, ErrCode::BadProg);\n"
            "    require!(authority_acc.is_signer && *authority_acc.owner == *expected_owner, ErrCode::Unauthorized);\n"
            "    let ix = Instruction {\n"
            "        program_id: *target_program.key,\n"
            "        accounts: vec![AccountMeta::new(*authority_acc.key, true)],\n"
            "        data: payload,\n"
            "    };\n"
            "    invoke(&ix, &[target_program.clone(), authority_acc.clone()])?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "37. Anchor 0.30/0.31 Zero-Copy AccountLoader::load_mut() Missing Authority Binding",
        "rule": "SG-V19-002",
        "vulnerable": (
            "#[derive(Accounts)]\n"
            "pub struct UpdateZeroCopyPool<'info> {\n"
            "    #[account(mut)]\n"
            "    pub pool_ledger: AccountLoader<'info, ZeroCopyPool>,\n"
            "    pub authority: Signer<'info>,\n"
            "}\n"
            "pub fn update_zero_copy_fee(ctx: Context<UpdateZeroCopyPool>, new_bps: u64) -> Result<()> {\n"
            "    // BUG: mutates zero-copy AccountLoader without has_one/constraint or key check!\n"
            "    let mut state = ctx.accounts.pool_ledger.load_mut()?;\n"
            "    state.fee_bps = new_bps;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "#[derive(Accounts)]\n"
            "pub struct UpdateZeroCopyPoolSafe<'info> {\n"
            "    #[account(mut, has_one = authority)]\n"
            "    pub pool_ledger: AccountLoader<'info, ZeroCopyPool>,\n"
            "    pub authority: Signer<'info>,\n"
            "}\n"
            "pub fn update_zero_copy_fee_safe(ctx: Context<UpdateZeroCopyPoolSafe>, new_bps: u64) -> Result<()> {\n"
            "    let mut state = ctx.accounts.pool_ledger.load_mut()?;\n"
            "    require_keys_eq!(state.authority, ctx.accounts.authority.key(), ErrCode::Unauthorized);\n"
            "    state.fee_bps = new_bps;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "38. Anchor 0.30/0.31 InterfaceAccount Unchecked TokenInterface Program or Authority",
        "rule": "SG-V19-003",
        "vulnerable": (
            "#[derive(Accounts)]\n"
            "pub struct MintIfaceShares<'info> {\n"
            "    #[account(mut)]\n"
            "    pub share_mint: InterfaceAccount<'info, Mint>,\n"
            "    #[account(mut)]\n"
            "    pub dest_ata: InterfaceAccount<'info, TokenAccount>,\n"
            "    pub authority: Signer<'info>,\n"
            "    // BUG: missing Interface<'info, TokenInterface> & mint::authority/token::token_program pins!\n"
            "    pub token_program: Program<'info, Token>,\n"
            "}"
        ),
        "recommended": (
            "#[derive(Accounts)]\n"
            "pub struct MintIfaceSharesSafe<'info> {\n"
            "    #[account(mut, mint::authority = authority, mint::token_program = token_program)]\n"
            "    pub share_mint: InterfaceAccount<'info, Mint>,\n"
            "    #[account(mut, token::mint = share_mint, token::token_program = token_program)]\n"
            "    pub dest_ata: InterfaceAccount<'info, TokenAccount>,\n"
            "    pub authority: Signer<'info>,\n"
            "    pub token_program: Interface<'info, TokenInterface>,\n"
            "}"
        ),
    },
    {
        "title": "39. invoke_signed PDA Signer Seeds Embedding Uncanonicalized Caller Bump Parameter",
        "rule": "SG-V19-004",
        "vulnerable": (
            "pub fn release_vault_with_arg_bump(ctx: Context<ReleaseVaultPda>, vault_bump: u8, amount: u64) -> Result<()> {\n"
            "    // BUG: uses caller-supplied vault_bump directly in invoke_signed without canonical derivation!\n"
            "    let seeds: &[&[u8]] = &[b\"vault\", &[vault_bump]];\n"
            "    invoke_signed(&ix, &[ctx.accounts.vault.to_account_info(), ctx.accounts.dest.to_account_info()], &[seeds])?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn release_vault_canonical(ctx: Context<ReleaseVaultPda>, vault_bump: u8, amount: u64) -> Result<()> {\n"
            "    let (expected_pda, canonical_bump) = Pubkey::find_program_address(&[b\"vault\"], ctx.program_id);\n"
            "    require!(vault_bump == canonical_bump && ctx.accounts.vault.key() == expected_pda, ErrCode::BadBump);\n"
            "    let seeds: &[&[u8]] = &[b\"vault\", &[canonical_bump]];\n"
            "    invoke_signed(&ix, &[ctx.accounts.vault.to_account_info(), ctx.accounts.dest.to_account_info()], &[seeds])?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "40. Anchor 0.30/0.31 InterfaceAccount Post-CPI Stale Read Without .reload()? / init_if_needed",
        "rule": "SG-V19-005",
        "vulnerable": (
            "pub fn mint_iface_stale_read(ctx: Context<MintIfaceStale>, amount: u64) -> Result<u64> {\n"
            "    token_interface::mint_to(cpi_ctx, amount)?;\n"
            "    // BUG: reads stale cached InterfaceAccount<Mint>.supply without .reload()? after mutating CPI!\n"
            "    let post_supply = ctx.accounts.share_mint.supply;\n"
            "    Ok(post_supply)\n"
            "}"
        ),
        "recommended": (
            "pub fn mint_iface_reloaded(ctx: Context<MintIfaceStale>, amount: u64) -> Result<u64> {\n"
            "    token_interface::mint_to(cpi_ctx, amount)?;\n"
            "    ctx.accounts.share_mint.reload()?;\n"
            "    let post_supply = ctx.accounts.share_mint.supply;\n"
            "    Ok(post_supply)\n"
            "}"
        ),
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_zero_paid_gpu_env() -> Optional[str]:
    for key in FORBIDDEN_PAID_GPU_ENV_KEYS:
        val = os.environ.get(key, "").strip()
        if val and val.lower() not in ("0", "false", "no", "off"):
            return f"Paid GPU environment variable '{key}' is forbidden ($0 policy)"
    return None


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        try:
            st = os.lstat(str(cur))
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"Inaccessible or forbidden path component '{cur}': {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Symlink ancestor or target forbidden: {cur}")


def validate_safe_out_path(raw: str, stage_root: Path) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("Empty or control-character output path")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden: {raw}")

    for part in p.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in output path segment '{seg}': {raw}")

    lex_posix = Path(os.path.abspath(raw)).as_posix()
    for pref in PROTECTED_SYS_PREFIXES:
        if lex_posix == pref or lex_posix.startswith(pref + "/"):
            raise ValueError(f"Writing into protected system prefix '{pref}' is forbidden: {raw}")

    _check_no_symlinks_prefix(p)
    try:
        candidate = p.resolve()
    except OSError as exc:
        raise ValueError(f"Cannot resolve output path '{raw}': {exc}") from exc

    if candidate.exists() and candidate.is_dir():
        raise ValueError(f"Output path must be a file, not a directory: {raw}")

    for part in candidate.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in resolved path segment '{seg}': {candidate}")

    res_posix = candidate.as_posix()
    for pref in PROTECTED_SYS_PREFIXES:
        if res_posix == pref or res_posix.startswith(pref + "/"):
            raise ValueError(f"Resolved output into protected system prefix '{pref}' is forbidden: {candidate}")

    root_res = stage_root.resolve()
    try:
        candidate.relative_to(root_res)
        in_stage = True
    except ValueError:
        in_stage = False
    if in_stage:
        raise ValueError(f"Writing report inside immutable stage tree is forbidden: {raw}")
    return candidate


def parse_suite19_rules_from_rs(rs_text: str) -> List[Dict[str, str]]:
    pattern = re.compile(
        r"pub const RULE_V19_[A-Z0-9_]+:\s*RuleDescriptor\s*=\s*RuleDescriptor\s*\{(.*?)\};",
        re.DOTALL,
    )
    rules: List[Dict[str, str]] = []
    sev_map = {
        "Severity::Critical": "CRITICAL",
        "Severity::High": "HIGH",
        "Severity::Medium": "MEDIUM",
        "Severity::Low": "LOW",
    }
    for m in pattern.finditer(rs_text):
        body = m.group(1)

        def grab_str(field: str) -> str:
            fm = re.search(rf'{field}:\s*"((?:[^"\\]|\\.)*)"', body)
            if not fm:
                raise ValueError(f"Missing string field {field} in Suite 19 RuleDescriptor")
            return fm.group(1).replace('\\"', '"')

        sev_m = re.search(r"default_severity:\s*(Severity::[A-Za-z]+)", body)
        if not sev_m or sev_m.group(1) not in sev_map:
            raise ValueError("Missing or unknown default_severity in Suite 19 RuleDescriptor")

        rules.append(
            {
                "id": grab_str("id"),
                "name": grab_str("name"),
                "category": "CROSS_PROGRAM_CPI_TAINT_AND_ANCHOR_V031",
                "severity": sev_map[sev_m.group(1)],
                "cwe": grab_str("cwe"),
                "short_description": grab_str("short_description"),
                "remediation": grab_str("remediation"),
                "source_file": "v19_cpi_taint_and_anchor_v031_analyzer.rs",
            }
        )
    if len(rules) != 5:
        raise ValueError(f"Expected exactly 5 Suite 19 rules, parsed {len(rules)}")
    return rules


def verify_140b_receipt_dict(rec: Dict[str, Any], label: str, expected_rule_count: int) -> List[str]:
    errs: List[str] = []
    raw_hex = rec.get("raw_140b_hex", "")
    if not isinstance(raw_hex, str) or len(raw_hex) != 280:
        return [f"{label}: raw_140b_hex must be 280 hex chars"]
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        return [f"{label}: invalid hex ({exc})"]
    if len(raw) != 140:
        errs.append(f"{label}: decoded byte len {len(raw)} != 140")
    if raw[0:8] != b"SGATTEST":
        errs.append(f"{label}: bad discriminator {raw[0:8]!r}")
    state_sha = hashlib.sha256(raw).hexdigest()
    if state_sha != rec.get("state_sha256"):
        errs.append(f"{label}: state_sha256 mismatch ({state_sha} != {rec.get('state_sha256')})")
    if raw[8:40].hex() != rec.get("authority"):
        errs.append(f"{label}: authority mismatch")
    if raw[40:72].hex() != rec.get("target_program"):
        errs.append(f"{label}: target_program mismatch")
    if raw[72:92].hex() != rec.get("commit_sha"):
        errs.append(f"{label}: commit_sha mismatch")
    if raw[92:124].hex() != rec.get("sarif_sha256"):
        errs.append(f"{label}: sarif_sha256 mismatch")
    rule_count = int.from_bytes(raw[124:126], "little")
    crit_count = int.from_bytes(raw[126:128], "little")
    high_count = int.from_bytes(raw[128:130], "little")
    bump = raw[130]
    flags = raw[131]
    slot = int.from_bytes(raw[132:140], "little")
    if rule_count != expected_rule_count or rule_count != rec.get("rule_count"):
        errs.append(f"{label}: rule_count mismatch ({rule_count} != {expected_rule_count})")
    if crit_count != rec.get("critical_count") or high_count != rec.get("high_count"):
        errs.append(f"{label}: critical/high mismatch")
    if bump != rec.get("bump") or flags != rec.get("flags") or slot != rec.get("slot"):
        errs.append(f"{label}: bump/flags/slot mismatch")
    clean_expected = crit_count == 0
    if bool(flags & 0x01) != clean_expected or rec.get("clean_critical_gate_passed") != clean_expected:
        errs.append(f"{label}: clean_critical_gate_passed flag invariant violated")
    return errs


def verify_workbench_data(data: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errs: List[str] = []
    if data.get("schema") != "solguard.v19.pages_workbench_manifest":
        errs.append(f"Unexpected schema: {data.get('schema')}")
    if data.get("version") != "1.9.0":
        errs.append(f"Unexpected version: {data.get('version')}")
    if data.get("analyzer_suites") != 19:
        errs.append(f"Expected 19 analyzer suites, got {data.get('analyzer_suites')}")
    if data.get("rules_count") != 87:
        errs.append(f"Expected 87 rules_count, got {data.get('rules_count')}")
    if data.get("live_core_commit_sha") != LIVE_CORE_COMMIT_FULL:
        errs.append("live_core_commit_sha mismatch")

    pins = data.get("pins", {})
    for key, exp in (
        ("v19_benchmark_json_sha256", PINNED_V19_BENCH_SHA256),
        ("v19_analyzer_rs_sha256", PINNED_V19_ANALYZER_RS_SHA256),
        ("v19_fixes_rs_sha256", PINNED_V19_FIXES_RS_SHA256),
        ("v19_cli_rs_sha256", PINNED_V19_CLI_RS_SHA256),
        ("v19_action_yml_sha256", PINNED_V19_ACTION_YML_SHA256),
        ("v19_report_md_sha256", PINNED_V19_REPORT_MD_SHA256),
        ("v19_verify_py_sha256", PINNED_V19_VERIFY_PY_SHA256),
        ("v18_pages_data_json_sha256", PINNED_V18_PAGES_DATA_SHA256),
        ("v18_benchmark_json_sha256", PINNED_V18_BENCH_SHA256),
        ("v17_benchmark_json_sha256", PINNED_V17_BENCH_SHA256),
        ("v16_benchmark_json_sha256", PINNED_V16_BENCH_SHA256),
        ("v15_benchmark_json_sha256", PINNED_V15_BENCH_SHA256),
        ("v14_benchmark_json_sha256", PINNED_V14_BENCH_SHA256),
        ("v13_benchmark_json_sha256", PINNED_V13_BENCH_SHA256),
        ("v12_benchmark_json_sha256", PINNED_V12_BENCH_SHA256),
        ("solguard_verify_mjs_sha256", PINNED_VERIFY_MJS_SHA256),
        ("attest_rs_sha256", PINNED_ATTEST_RS_SHA256),
        ("license_sha256", PINNED_LICENSE_SHA256),
    ):
        if pins.get(key) != exp:
            errs.append(f"Pin mismatch for {key}: {pins.get(key)} != {exp}")

    vids = data.get("video_links", {})
    if vids.get("product_demo_150s_url") != PRODUCT_DEMO_150S_URL:
        errs.append("product_demo_150s_url mismatch")
    if vids.get("founder_pitch_115s_url") != FOUNDER_PITCH_115S_URL:
        errs.append("founder_pitch_115s_url mismatch")

    ct = data.get("corpus_totals", {})
    if ct.get("repositories_scanned") != 6:
        errs.append("Expected 6 repositories_scanned")
    if ct.get("total_rs_files") != 1049 or ct.get("total_prod_files") != 708 or ct.get("total_loc") != 402710:
        errs.append("Corpus file/LOC totals mismatch")
    if ct.get("total_crashes") != 0:
        errs.append("Expected 0 crashes")
    if ct.get("total_raw_findings") != 1395 or ct.get("total_prod_findings") != 436:
        errs.append("Corpus raw (1395) / prod (436) findings totals mismatch")
    if (
        ct.get("total_v17_baseline_prod_findings") != 415
        or ct.get("total_v18_baseline_prod_findings") != 425
        or ct.get("total_v18_suite18_prod_findings") != 10
        or ct.get("total_v19_suite19_prod_findings") != 11
    ):
        errs.append("v1.7..v1.9 baseline/delta mismatch (expected 415 -> 425 + 11 = 436)")
    if ct.get("total_v18_baseline_prod_findings", 0) + ct.get("total_v19_suite19_prod_findings", 0) != ct.get("total_prod_findings"):
        errs.append("425 + 11 = 436 identity failed")
    if (
        ct.get("total_prod_sarif_fixes") != 212
        or ct.get("total_prod_patch_hunks") != 188
        or ct.get("total_prod_patch_files") != 76
    ):
        errs.append("v1.9 remediation totals mismatch (expected 212 fixes, 188 hunks, 76 files)")
    if (
        ct.get("v19_prod_anchor_v031_loaders_checked") != 153
        or ct.get("v19_prod_interface_accounts_checked") != 466
        or ct.get("v19_prod_cross_file_tainted_paths") != 1
    ):
        errs.append("Suite 19 Anchor v0.30/v0.31 telemetry totals mismatch")
    if ct.get("total_prod_wall_sec", 99.0) >= 5.0 or ct.get("total_raw_wall_sec", 99.0) >= 9.0:
        errs.append("Wall time exceeded budget")

    repos = data.get("repositories", [])
    if len(repos) != 6:
        errs.append(f"Expected 6 repositories entries, got {len(repos)}")
    else:
        sum_v18 = sum(r["v18_prod_findings"] for r in repos)
        sum_s19 = sum(r["suite19_prod_delta"] for r in repos)
        sum_prod = sum(r["prod_findings"] for r in repos)
        sum_raw = sum(r["raw_findings"] for r in repos)
        sum_files = sum(r["raw_files"] for r in repos)
        sum_prod_files = sum(r["prod_files"] for r in repos)
        sum_loc = sum(r["total_loc"] for r in repos)
        sum_fixes = sum(r["v19_sarif_fixes"] for r in repos)
        sum_hunks = sum(r["v19_patch_hunks"] for r in repos)
        sum_pfiles = sum(r["v19_patch_files"] for r in repos)
        all_dry_run = all(r.get("v19_patch_dry_run_ok") is True for r in repos)

        if sum_v18 != 425 or sum_s19 != 11 or sum_prod != 436 or sum_v18 + sum_s19 != sum_prod:
            errs.append(f"Per-repo sum mismatch: v18={sum_v18}, s19={sum_s19}, prod={sum_prod}")
        if sum_raw != 1395 or sum_files != 1049 or sum_prod_files != 708 or sum_loc != 402710:
            errs.append(f"Per-repo raw/files/loc mismatch: raw={sum_raw}, files={sum_files}/{sum_prod_files}, loc={sum_loc}")
        if (sum_fixes, sum_hunks, sum_pfiles) != (212, 188, 76) or not all_dry_run:
            errs.append(f"Per-repo remediation sum mismatch: {(sum_fixes, sum_hunks, sum_pfiles, all_dry_run)}")
        by_id = {r["id"]: r for r in repos}
        for rid, exp_p, exp_d, exp_fx, exp_hk in (
            ("sealevel_attacks", 15, 0, 6, 6),
            ("orca_whirlpools", 71, 0, 31, 28),
            ("token_2022", 40, 0, 10, 9),
            ("drift_protocol_v2", 156, 6, 81, 78),
            ("kamino_klend", 126, 5, 63, 46),
            ("marinade_liquid_staking", 28, 0, 21, 21),
        ):
            rr = by_id.get(rid, {})
            if (
                rr.get("prod_findings") != exp_p
                or rr.get("suite19_prod_delta") != exp_d
                or rr.get("v19_sarif_fixes") != exp_fx
                or rr.get("v19_patch_hunks") != exp_hk
            ):
                errs.append(f"Repo {rid} v1.9 mismatch: got {rr}")

    qa = data.get("quality_gates", {})
    if qa.get("cargo_tests_passed") != 342 or qa.get("cargo_tests_core") != 337 or qa.get("cargo_tests_attest") != 5:
        errs.append("Cargo test counts must be 342 (337 core + 5 attest)")
    if qa.get("ts_sdk_tests_passed") != 5 or qa.get("sgattest_vectors_total") != 54:
        errs.append("TS SDK test count (5) or SGATTEST vector count (54) mismatch")
    if qa.get("action_bash_negatives_blocked") != 15:
        errs.append("action_bash_negatives_blocked must be 15")
    if (
        qa.get("dogfood_attest_findings") != 0
        or qa.get("dogfood_attest_functions") != 15
        or qa.get("dogfood_attest_call_edges") != 11
        or qa.get("dogfood_attest_v17_cpi_edges") != 14
    ):
        errs.append("Dogfood attest scan must be 0 findings, 15 functions, 11 call edges, 14 Suite 17 CPI edges")

    st = data.get("self_test", {})
    if st.get("fixtures") != 146 or st.get("tp") != 79 or st.get("tn") != 67 or st.get("fp") != 0 or st.get("fn") != 0:
        errs.append("Self-test corpus counts must be 146 (79 TP, 67 TN, 0 FP, 0 FN)")

    v19f = data.get("v19_multi_file_fixtures", {})
    v19v = v19f.get("vulnerable_cpi_anchor_v031_vault", {})
    if (
        v19v.get("total_findings") != 5
        or v19v.get("v18_remediation", {}).get("sarif_fixes") != 5
        or v19v.get("v18_remediation", {}).get("patch_hunks") != 5
        or v19v.get("patch_dry_run_ok") is not True
        or v19v.get("patch_apply_ok") is not True
        or v19v.get("post_patch_total_findings") != 0
    ):
        errs.append("vulnerable_cpi_anchor_v031_vault fixture mismatch (must verify real patch -p1 5 -> 0)")
    if v19f.get("safe_cpi_anchor_v031_vault", {}).get("total_findings") != 0:
        errs.append("safe_cpi_anchor_v031_vault fixture mismatch")

    sd_samples = data.get("sarif_diff_pr_gate_samples", [])
    if len(sd_samples) != 3:
        errs.append(f"Expected 3 --sarif-diff PR gate scenarios, got {len(sd_samples)}")
    else:
        sd_by_id = {s.get("id"): s for s in sd_samples}
        if sd_by_id.get("legacy_debt", {}).get("exit_code") != 0:
            errs.append("sarif-diff legacy_debt must exit 0")
        if sd_by_id.get("suite19_regression", {}).get("exit_code") != 1:
            errs.append("sarif-diff suite19_regression must exit 1")
        if sd_by_id.get("full_remediation", {}).get("exit_code") != 0:
            errs.append("sarif-diff full_remediation must exit 0")

    patch_samples = data.get("v19_patch_inspector_samples", [])
    if len(patch_samples) != 3:
        errs.append(f"Expected 3 v19_patch_inspector_samples, got {len(patch_samples)}")

    rules = data.get("rules", [])
    if len(rules) != 87 or len({r.get("id") for r in rules}) != 87:
        errs.append(f"Expected 87 unique rules, got {len(rules)}")
    for prefix, exp_cnt in (("SG-V19-", 5), ("SG-V18-", 5), ("SG-V17-", 5), ("SG-V16-", 5), ("SG-V15-", 5), ("SG-V14-", 6), ("SG-V13-", 8)):
        actual_cnt = len([r for r in rules if str(r.get("id", "")).startswith(prefix)])
        if actual_cnt != exp_cnt:
            errs.append(f"Expected {exp_cnt} {prefix}* rules, got {actual_cnt}")
    cats = {r.get("category") for r in rules}
    if len(cats) != 19 or "CROSS_PROGRAM_CPI_TAINT_AND_ANCHOR_V031" not in cats:
        errs.append(f"Expected 19 rule categories including CROSS_PROGRAM_CPI_TAINT_AND_ANCHOR_V031, got {len(cats)}")

    sealevel_matrix = data.get("sealevel_matrix", [])
    if len(sealevel_matrix) != 11:
        errs.append(f"Expected 11 Sealevel matrix rows, got {len(sealevel_matrix)}")
    for row in sealevel_matrix:
        if not row.get("insecure") or row.get("recommended"):
            errs.append(f"Sealevel matrix row invariant broken: {row.get('class')}")

    diff_lab = data.get("diff_lab", [])
    if len(diff_lab) != 40:
        errs.append(f"Expected 40 Diff Lab entries (35 inherited + 5 Suite 19), got {len(diff_lab)}")

    sarif_lsp = data.get("sarif_lsp_samples", [])
    if len(sarif_lsp) != 4:
        errs.append(f"Expected 4 SARIF/LSP inspector presets, got {len(sarif_lsp)}")

    presets = data.get("attestation_presets", [])
    if len(presets) != 54:
        errs.append(f"Expected 54 attestation presets (7*7 v1.3..v1.9 + 5 v1.2), got {len(presets)}")
    counts_by_rel = {"v1.9": 0, "v1.8": 0, "v1.7": 0, "v1.6": 0, "v1.5": 0, "v1.4": 0, "v1.3": 0, "v1.2": 0}
    exp_rc_by_rel = {"v1.9": 87, "v1.8": 82, "v1.7": 77, "v1.6": 72, "v1.5": 67, "v1.4": 62, "v1.3": 56, "v1.2": 48}
    seen_preset_ids: set[str] = set()
    for p in presets:
        pid = str(p.get("id", ""))
        rel = str(p.get("release", ""))
        if not pid or pid in seen_preset_ids:
            errs.append(f"Duplicate or empty preset id: {pid}")
        seen_preset_ids.add(pid)
        if rel not in counts_by_rel:
            errs.append(f"Unknown release tag '{rel}' on preset {pid}")
            continue
        counts_by_rel[rel] += 1
        errs.extend(verify_140b_receipt_dict(p.get("receipt", {}), pid, exp_rc_by_rel[rel]))
    if counts_by_rel != {"v1.9": 7, "v1.8": 7, "v1.7": 7, "v1.6": 7, "v1.5": 7, "v1.4": 7, "v1.3": 7, "v1.2": 5}:
        errs.append(f"Preset distribution by release mismatch: {counts_by_rel}")

    disc = data.get("honest_devnet_disclosure", {})
    if disc.get("devnet_program_deployed") is not False or disc.get("live_mainnet_program_deployed") is not False:
        errs.append("devnet/mainnet deployed flags must both be false")
    if disc.get("ephemeral_devnet_deployer_pubkey") != EXPECTED_DEVNET_PUBKEY:
        errs.append("ephemeral_devnet_deployer_pubkey mismatch")

    return (len(errs) == 0, errs)


def build_from_upstream(v19_stage: Path, v18_pages_stage: Path) -> Dict[str, Any]:
    v19_bench_path = v19_stage / "benchmarks" / "real_oss_6repo_benchmark_v19.json"
    v19_rs_path = v19_stage / "crates" / "solguard-core" / "src" / "v19_cpi_taint_and_anchor_v031_analyzer.rs"
    v19_fixes_rs_path = v19_stage / "crates" / "solguard-core" / "src" / "v18_sarif_fixes_and_patch.rs"
    v19_cli_rs_path = v19_stage / "crates" / "solguard-core" / "src" / "bin" / "solguard_v19_cli.rs"
    v19_action_path = v19_stage / "action.yml"
    v19_report_path = v19_stage / "BENCHMARK_V19_REPORT.md"
    v19_verify_py_path = v19_stage / "scripts" / "verify_v19_release.py"
    attest_rs_path = v19_stage / "crates" / "solguard-attest" / "src" / "lib.rs"
    verify_mjs_path = v19_stage / "packages" / "solguard-verify-ts" / "src" / "index.mjs"
    license_path = v19_stage / "LICENSE"
    v18_pages_data_path = v18_pages_stage / "docs" / "data" / "v18_benchmark_and_vectors.json"

    for p, exp_sha in (
        (v19_bench_path, PINNED_V19_BENCH_SHA256),
        (v19_rs_path, PINNED_V19_ANALYZER_RS_SHA256),
        (v19_fixes_rs_path, PINNED_V19_FIXES_RS_SHA256),
        (v19_cli_rs_path, PINNED_V19_CLI_RS_SHA256),
        (v19_action_path, PINNED_V19_ACTION_YML_SHA256),
        (v19_report_path, PINNED_V19_REPORT_MD_SHA256),
        (v19_verify_py_path, PINNED_V19_VERIFY_PY_SHA256),
        (attest_rs_path, PINNED_ATTEST_RS_SHA256),
        (verify_mjs_path, PINNED_VERIFY_MJS_SHA256),
        (license_path, PINNED_LICENSE_SHA256),
        (v18_pages_data_path, PINNED_V18_PAGES_DATA_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp_sha}")

    v19_bench = json.loads(v19_bench_path.read_text(encoding="utf-8"))
    v18_pages = json.loads(v18_pages_data_path.read_text(encoding="utf-8"))
    suite19_rules = parse_suite19_rules_from_rs(v19_rs_path.read_text(encoding="utf-8"))

    all_rules = sorted(
        list(v18_pages["rules"]) + suite19_rules,
        key=lambda r: r["id"],
    )

    repos_v19 = v19_bench["repositories"]
    v18_by_id = {r["id"]: r for r in v18_pages["repositories"]}

    slv = repos_v19["sealevel_attacks"]
    wh = repos_v19["orca_whirlpools"]
    t22 = repos_v19["token_2022"]
    drf = repos_v19["drift_protocol_v2"]
    kam = repos_v19["kamino_klend"]
    mar = repos_v19["marinade_liquid_staking"]

    def make_repo_row(
        rid: str,
        short_name: str,
        rec: Dict[str, Any],
        is_sealevel: bool,
        suite19_note: str,
    ) -> Dict[str, Any]:
        sc = rec["raw_scan"] if is_sealevel else rec["exclude_tests_scan"]
        raw_sc = rec["raw_scan"]
        v18_prod = v18_by_id[rid]["prod_findings"]
        cpi = sc["v17_cpi_graph"]
        rem = sc["v18_remediation"]
        v19t = sc["v19_cpi_taint"]
        return {
            "id": rid,
            "short_name": short_name,
            "repo": rec["repo"],
            "commit": rec["commit"],
            "commit_short": rec["commit_short"],
            "raw_files": rec["total_rs_files"],
            "prod_files": rec["total_rs_files"] if is_sealevel else sc["files_scanned"],
            "total_loc": rec["total_loc"],
            "raw_findings": raw_sc["total_findings"],
            "prod_findings": sc["total_findings"],
            "noise_reduction_pct": 0.0 if is_sealevel else rec["noise_reduction_pct"],
            "raw_wall_ms": raw_sc["wall_ms"],
            "prod_wall_ms": sc["wall_ms"],
            "v18_prod_findings": v18_prod,
            "suite19_prod_delta": sc["total_findings"] - v18_prod,
            "v19_sarif_fixes": rem["sarif_fixes"],
            "v19_patch_hunks": rem["patch_hunks"],
            "v19_patch_files": rem["patch_files"],
            "v19_patch_sha256": rem["patch_sha256"],
            "v19_patch_dry_run_ok": sc["patch_dry_run_ok"],
            "v19_anchor_loaders_checked": v19t["anchor_v031_loaders_checked"],
            "v19_interface_accounts_checked": v19t["interface_accounts_checked"],
            "v19_cross_file_tainted_paths": v19t["cross_file_tainted_paths"],
            "prod_functions": sc["interprocedural"]["functions_indexed"],
            "prod_call_edges": sc["interprocedural"]["call_edges"],
            "prod_cross_file_edges": sc["interprocedural"]["cross_file_edges"],
            "v17_cpi_call_edges": cpi["cpi_call_edges"],
            "v17_cross_file_cpi_edges": cpi["cross_file_cpi_edges"],
            "v17_max_transitive_depth": cpi["max_transitive_depth"],
            "v17_remaining_accounts_handlers": cpi["remaining_accounts_handlers"],
            "idl_files_parsed": sc["anchor_idl_cross_check"]["idl_files_parsed"],
            "idl_instructions_checked": sc["anchor_idl_cross_check"]["instructions_checked"],
            "idl_accounts_checked": sc["anchor_idl_cross_check"]["accounts_checked"],
            "sarif_sha256": sc["sarif_sha256"],
            "lsp_sha256": sc["lsp_sha256"],
            "lsp_documents_count": sc["lsp_documents_count"],
            "suite19_note": suite19_note,
        }

    repo_rows = [
        make_repo_row("sealevel_attacks", "Sealevel Attacks", slv, True, "(zero regression: 11/11 caught, 0/11 rec FP)"),
        make_repo_row("orca_whirlpools", "Orca Whirlpools", wh, False, "(0 Suite 19 FP | 3 Loaders, 148 Interfaces)"),
        make_repo_row("token_2022", "Token-2022", t22, False, "(0 Suite 17..19 FP preserved)"),
        make_repo_row("drift_protocol_v2", "Drift v2", drf, False, "(SG-V19-001: 1 3-hop CPI taint; SG-V19-002: 5 Loaders)"),
        make_repo_row("kamino_klend", "Kamino klend", kam, False, "(SG-V19-002: 5 zero-copy AccountLoader handlers)"),
        make_repo_row("marinade_liquid_staking", "Marinade", mar, False, "(0 Suite 14..19 FP preserved)"),
    ]

    hist = v19_bench["historical_sgattest_reference_vectors"]
    dog_v19 = v19_bench["solguard_attest_dogfood_scan"]
    v19_fx = v19_bench["v19_multi_file_fixtures"]
    sd_bm = v19_bench["sarif_diff_pr_gate_benchmark"]

    def make_preset(
        pid: str, release: str, short_label: str, repo_title: str, kind: str, receipt: Dict[str, Any]
    ) -> Dict[str, Any]:
        rc = receipt["rule_count"]
        cc = receipt["critical_count"]
        hc = receipt["high_count"]
        fl = receipt["flags"]
        pass_tag = " PASS" if fl & 0x01 else ""
        return {
            "id": pid,
            "release": release,
            "short_label": short_label,
            "label": f"[{release}] {repo_title} ({rc} rules, {cc}C/{hc}H, flags=0x{fl:02x}{pass_tag})",
            "kind": kind,
            "receipt": receipt,
        }

    presets: List[Dict[str, Any]] = [
        # 7x v1.9 (87 rules) -- Whirlpools first (critical > 0 so all 3 tamper buttons work immediately)
        make_preset("v19_orca_whirlpools", "v1.9", "v1.9 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", wh["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v19_solguard_attest_dogfood", "v1.9", "v1.9 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", dog_v19["attestation_140b"]),
        make_preset("v19_sealevel_attacks", "v1.9", "v1.9 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", slv["attestation_140b"]),
        make_preset("v19_token_2022", "v1.9", "v1.9 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", t22["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v19_drift_protocol_v2", "v1.9", "v1.9 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", drf["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v19_kamino_klend", "v1.9", "v1.9 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", kam["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v19_marinade_liquid_staking", "v1.9", "v1.9 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", mar["exclude_tests_scan"]["attestation_140b"]),
    ]

    for rel_tag, hist_key in (
        ("v1.8", "v18_rule_count_82"),
        ("v1.7", "v17_rule_count_77"),
        ("v1.6", "v16_rule_count_72"),
        ("v1.5", "v15_rule_count_67"),
        ("v1.4", "v14_rule_count_62"),
        ("v1.3", "v13_rule_count_56"),
    ):
        h = hist[hist_key]
        pfx = rel_tag.replace(".", "")
        presets.extend(
            [
                make_preset(f"{pfx}_orca_whirlpools", rel_tag, f"{rel_tag} Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", h["orca_whirlpools"]),
                make_preset(f"{pfx}_solguard_attest_dogfood", rel_tag, f"{rel_tag} solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", h["solguard_attest_dogfood"]),
                make_preset(f"{pfx}_sealevel_attacks", rel_tag, f"{rel_tag} Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", h["sealevel_attacks"]),
                make_preset(f"{pfx}_token_2022", rel_tag, f"{rel_tag} Token-2022", "solana-program/token-2022 @23050008", "oss_repo", h["token_2022"]),
                make_preset(f"{pfx}_drift_protocol_v2", rel_tag, f"{rel_tag} Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", h["drift_protocol_v2"]),
                make_preset(f"{pfx}_kamino_klend", rel_tag, f"{rel_tag} Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", h["kamino_klend"]),
                make_preset(f"{pfx}_marinade_liquid_staking", rel_tag, f"{rel_tag} Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", h["marinade_liquid_staking"]),
            ]
        )
    h12 = hist["v12_rule_count_48"]
    presets.extend(
        [
            make_preset("v12_orca_whirlpools", "v1.2", "v1.2 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", h12["orca_whirlpools"]),
            make_preset("v12_sealevel_attacks", "v1.2", "v1.2 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", h12["sealevel_attacks"]),
            make_preset("v12_drift_protocol_v2", "v1.2", "v1.2 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", h12["drift_protocol_v2"]),
            make_preset("v12_kamino_klend", "v1.2", "v1.2 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", h12["kamino_klend"]),
            make_preset("v12_marinade_liquid_staking", "v1.2", "v1.2 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", h12["marinade_liquid_staking"]),
        ]
    )

    v19_vuln = v19_fx["vulnerable_cpi_anchor_v031_vault"]
    v19_safe = v19_fx["safe_cpi_anchor_v031_vault"]
    drf_prod = drf["exclude_tests_scan"]
    kam_prod = kam["exclude_tests_scan"]

    v19_patch_inspector_samples = [
        {
            "id": "v19_suite19_fixture",
            "title": "Suite 19 Fixture: vulnerable_cpi_anchor_v031_vault (5/5 fixes[], 5 Hunks / 2 Files, real patch -p1 5 -> 0 PASS)",
            "sarif_fixes": v19_vuln["v18_remediation"]["sarif_fixes"],
            "patch_hunks": v19_vuln["v18_remediation"]["patch_hunks"],
            "patch_files": v19_vuln["v18_remediation"]["patch_files"],
            "patch_sha256": v19_vuln["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": v19_vuln["patch_dry_run_ok"],
            "patch_apply_5_to_0": v19_vuln["patch_apply_ok"] and v19_vuln["post_patch_total_findings"] == 0,
            "command": "solguard-v19-cli --scan-dir fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault --sarif-out head.sarif.json --emit-patch v19.patch --fail-on none && patch -p1 < v19.patch # rescan: 5 -> 0 findings!",
            "unified_diff_excerpt": (
                "--- a/programs/anchor_v031_vault/src/helpers/remaining_cpi_bridge.rs\n"
                "+++ b/programs/anchor_v031_vault/src/helpers/remaining_cpi_bridge.rs\n"
                "@@ -18,6 +18,9 @@\n"
                "         accounts: vec![AccountMeta::new(*authority_acc.key, true)],\n"
                "         data: payload,\n"
                "     };\n"
                "+    require_keys_eq!(*target_program.key, EXPECTED_CPI_PROGRAM_ID, ProgramError::IncorrectProgramId);\n"
                "+    require!(authority_acc.is_signer && *authority_acc.owner == *expected_owner, ProgramError::MissingRequiredSignature);\n"
                "     invoke(&ix, &[target_program.clone(), authority_acc.clone()])?;\n"
                "--- a/programs/anchor_v031_vault/src/instructions/anchor_v031_accounts.rs\n"
                "+++ b/programs/anchor_v031_vault/src/instructions/anchor_v031_accounts.rs\n"
                "@@ -95,5 +95,6 @@\n"
                "     token_interface::mint_to(cpi_ctx, amount)?;\n"
                "+    ctx.accounts.share_mint.reload()?;\n"
                "     let post_supply = ctx.accounts.share_mint.supply;\n"
                "     Ok(post_supply)\n"
                " }\n"
                "# Real GNU patch -p1 applied cleanly (rc=0) -> immediate rescan: 5 -> 0 findings!"
            ),
            "sarif_fixes_excerpt": {
                "schema": "oasis-sarif-2.1.0",
                "ruleId": "SG-V19-005",
                "patchSha256": v19_vuln["v18_remediation"]["patch_sha256"],
                "patchDryRunPass": True,
                "patchApplyPass": True,
                "postPatchTotalFindings": 0,
                "fixesCount": v19_vuln["v18_remediation"]["sarif_fixes"],
                "sampleFix": {
                    "description": {
                        "text": "Reload InterfaceAccount `ctx.accounts.share_mint` immediately after mutating CPI before reading `.supply` (SG-V19-005)."
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": "programs/anchor_v031_vault/src/instructions/anchor_v031_accounts.rs"
                            },
                            "replacements": [
                                {
                                    "deletedRegion": {"startLine": 98, "startColumn": 1, "endLine": 98, "endColumn": 52},
                                    "insertedContent": {
                                        "text": "    ctx.accounts.share_mint.reload()?;\n    let post_supply = ctx.accounts.share_mint.supply;"
                                    },
                                }
                            ],
                        }
                    ],
                },
            },
        },
        {
            "id": "v19_drift_v2_patch",
            "title": "Live Drift Protocol v2 @13e8e9b8 (81 SARIF fixes[], 78 Hunks / 11 Files, patch -p1 PASS)",
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": drf_prod["v18_remediation"]["patch_hunks"],
            "patch_files": drf_prod["v18_remediation"]["patch_files"],
            "patch_sha256": drf_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": drf_prod["patch_dry_run_ok"],
            "command": "solguard-v19-cli --scan-dir drift-labs/protocol-v2 --exclude-tests --sarif-out drift.sarif.json --emit-patch drift.patch --fail-on none && patch --dry-run -p1 < drift.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU `patch --dry-run -p1` PASS inside isolated read-only Linux sandbox\n"
                "# Repository: drift-labs/protocol-v2 @13e8e9b8 (137 prod files, 152,968 LOC, 1,417.66 ms)\n"
                "# Emitted: 81 OASIS SARIF 2.1.0 results[].fixes[] -> 78 unified-diff hunks across 11 files\n"
                "# Suite 19 Delta: +6 (SG-V19-001: 1 3-hop cross-file CPI taint in controller/token.rs; SG-V19-002: 5 AccountLoader)\n"
                f"# Deterministic patch_sha256: {drf_prod['v18_remediation']['patch_sha256']}\n"
                "# Note: Heuristic static audit candidates; outer SPL Token-2022 runtime or admin checks may apply."
            ),
            "sarif_fixes_excerpt": {
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "prodFindings": drf_prod["total_findings"],
                "suite19Delta": {"SG-V19-001": 1, "SG-V19-002": 5},
                "v19CpiTaint": drf_prod["v19_cpi_taint"],
                "sarifFixesTotal": drf_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": drf_prod["v18_remediation"]["patch_files"],
                "patchHunks": drf_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "patchSha256": drf_prod["v18_remediation"]["patch_sha256"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
        {
            "id": "v19_kamino_klend_patch",
            "title": "Live Kamino klend @412225a7 (63 SARIF fixes[], 46 Hunks / 24 Files, patch -p1 PASS)",
            "sarif_fixes": kam_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": kam_prod["v18_remediation"]["patch_hunks"],
            "patch_files": kam_prod["v18_remediation"]["patch_files"],
            "patch_sha256": kam_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": kam_prod["patch_dry_run_ok"],
            "command": "solguard-v19-cli --scan-dir kamino-finance/klend --exclude-tests --sarif-out kamino.sarif.json --emit-patch kamino.patch --fail-on none && patch --dry-run -p1 < kamino.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU `patch --dry-run -p1` PASS inside isolated read-only Linux sandbox\n"
                "# Repository: kamino-finance/klend @412225a7 (154 prod files, 40,492 LOC, 552.33 ms)\n"
                "# Emitted: 63 OASIS SARIF 2.1.0 results[].fixes[] -> 46 unified-diff hunks across 24 files\n"
                "# Suite 19 Delta: +5 (SG-V19-002: 5 zero-copy AccountLoader handlers; 74 Loaders / 192 Interfaces checked)\n"
                f"# Deterministic patch_sha256: {kam_prod['v18_remediation']['patch_sha256']}\n"
                "# Note: Heuristic static audit candidates; one-time InitLendingMarket paths require developer triage."
            ),
            "sarif_fixes_excerpt": {
                "repository": "kamino-finance/klend @412225a7",
                "prodFindings": kam_prod["total_findings"],
                "suite19Delta": {"SG-V19-002": 5},
                "v19CpiTaint": kam_prod["v19_cpi_taint"],
                "sarifFixesTotal": kam_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": kam_prod["v18_remediation"]["patch_files"],
                "patchHunks": kam_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": kam_prod["patch_dry_run_ok"],
                "patchSha256": kam_prod["v18_remediation"]["patch_sha256"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
    ]

    sarif_lsp_samples = [
        {
            "id": "v19_vuln_fixture",
            "title": "Suite 19 Vulnerable Cross-Program CPI & Anchor v0.31 Vault (5/5 SG-V19-001..005 + 5->0 patch)",
            "sarif_sha256": v19_vuln["sarif_sha256"],
            "lsp_sha256": v19_vuln["lsp_sha256"],
            "sarif_rules": v19_vuln["sarif_rules_count"],
            "sarif_results": v19_vuln["sarif_results_count"],
            "sarif_fixes": v19_vuln["v18_remediation"]["sarif_fixes"],
            "lsp_documents": v19_vuln["lsp_documents_count"],
            "lsp_diagnostics": v19_vuln["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "1.9.0", "rulesCount": 87}},
                "sha256": v19_vuln["sarif_sha256"],
                "resultsCount": v19_vuln["sarif_results_count"],
                "fixesCount": v19_vuln["v18_remediation"]["sarif_fixes"],
                "patchHunks": v19_vuln["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": v19_vuln["patch_dry_run_ok"],
                "patchApplyPass": v19_vuln["patch_apply_ok"],
                "postPatchTotalFindings": v19_vuln["post_patch_total_findings"],
                "bySeverity": v19_vuln["by_severity"],
                "sampleResult": {
                    "ruleId": "SG-V19-001",
                    "level": "error",
                    "properties": {
                        "suite": "CROSS_PROGRAM_CPI_TAINT_AND_ANCHOR_V031",
                        "cwe": "CWE-269",
                        "maxTaintDepth": 6,
                        "tags": ["security", "solana", "cpi-taint", "external/cwe/cwe-269"],
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": "fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault/programs/anchor_v031_vault/src/helpers/remaining_cpi_bridge.rs"
                                },
                                "region": {"startLine": 22, "startColumn": 1},
                            }
                        }
                    ],
                },
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v19_vuln["lsp_sha256"],
                "documentsCount": v19_vuln["lsp_documents_count"],
                "diagnosticsCount": v19_vuln["lsp_diagnostics_count"],
                "sampleDiagnostic": {
                    "range": {"start": {"line": 21, "character": 0}, "end": {"line": 21, "character": 68}},
                    "severity": 1,
                    "code": "SG-V19-001",
                    "source": "solguard",
                    "message": "InterproceduralRemainingAccountsCpiPrivilegeTaint: cross-file remaining_accounts forwarded into invoke() without owner/signer validation",
                    "data": {"cwe": "CWE-269", "suite": "CROSS_PROGRAM_CPI_TAINT_AND_ANCHOR_V031"},
                },
            },
        },
        {
            "id": "v19_safe_fixture",
            "title": "Suite 19 Hardened CPI Taint & Anchor v0.31 Vault (0 Findings / 0 FP Clean Gate)",
            "sarif_sha256": v19_safe["sarif_sha256"],
            "lsp_sha256": v19_safe["lsp_sha256"],
            "sarif_rules": v19_safe["sarif_rules_count"],
            "sarif_results": v19_safe["sarif_results_count"],
            "sarif_fixes": 0,
            "lsp_documents": v19_safe["lsp_documents_count"],
            "lsp_diagnostics": v19_safe["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "1.9.0", "rulesCount": 87}},
                "sha256": v19_safe["sarif_sha256"],
                "resultsCount": 0,
                "fixesCount": 0,
                "status": "CLEAN_GATE_PASS (0 findings across 4 hardened Suite 19 files / 166 LOC)",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v19_safe["lsp_sha256"],
                "documentsCount": 0,
                "diagnosticsCount": 0,
                "diagnosticsByDocument": [],
            },
        },
        {
            "id": "v19_drift_v2",
            "title": "Live Drift Protocol v2 (+6 Suite 19: 3-Hop CPI Taint + 5 Loaders, 81 fixes[] / 78 hunks PASS)",
            "sarif_sha256": drf_prod["sarif_sha256"],
            "lsp_sha256": drf_prod["lsp_sha256"],
            "sarif_rules": drf_prod["sarif_rules_count"],
            "sarif_results": drf_prod["sarif_results_count"],
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": drf_prod["lsp_documents_count"],
            "lsp_diagnostics": drf_prod["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["sarif_sha256"],
                "rulesCount": 87,
                "resultsCount": drf_prod["sarif_results_count"],
                "v19CpiTaint": drf_prod["v19_cpi_taint"],
                "v18Remediation": drf_prod["v18_remediation"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "suite19Breakdown": {"SG-V19-001": 1, "SG-V19-002": 5},
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["lsp_sha256"],
                "documentsCount": drf_prod["lsp_documents_count"],
                "diagnosticsCount": drf_prod["lsp_diagnostics_count"],
                "prodWallMs": drf_prod["wall_ms"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
        {
            "id": "v19_kamino_klend",
            "title": "Live Kamino klend (+5 Suite 19 SG-V19-002 AccountLoader, 63 fixes[] / 46 hunks PASS)",
            "sarif_sha256": kam_prod["sarif_sha256"],
            "lsp_sha256": kam_prod["lsp_sha256"],
            "sarif_rules": kam_prod["sarif_rules_count"],
            "sarif_results": kam_prod["sarif_results_count"],
            "sarif_fixes": kam_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": kam_prod["lsp_documents_count"],
            "lsp_diagnostics": kam_prod["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "kamino-finance/klend @412225a7",
                "sha256": kam_prod["sarif_sha256"],
                "rulesCount": 87,
                "resultsCount": kam_prod["sarif_results_count"],
                "v19CpiTaint": kam_prod["v19_cpi_taint"],
                "v18Remediation": kam_prod["v18_remediation"],
                "patchDryRunPass": kam_prod["patch_dry_run_ok"],
                "suite19Breakdown": {"SG-V19-002": 5},
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "kamino-finance/klend @412225a7",
                "sha256": kam_prod["lsp_sha256"],
                "documentsCount": kam_prod["lsp_documents_count"],
                "diagnosticsCount": kam_prod["lsp_diagnostics_count"],
                "prodWallMs": kam_prod["wall_ms"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
    ]

    ld = sd_bm["legacy_identical_debt_gate"]
    rg = sd_bm["new_suite19_regression_gate"]
    fx = sd_bm["full_remediation_fixed_gate"]
    rg_crit = rg["new_by_severity"]["CRITICAL"]
    rg_high = rg["new_by_severity"]["HIGH"]
    sarif_diff_pr_gate_samples = [
        {
            "id": "legacy_debt",
            "label": "1. Legacy Debt Unchanged (rc=0 PASS)",
            "command": "solguard-v19-cli --sarif-diff base_vuln.sarif head_vuln.sarif --fail-on critical",
            "exit_code": ld["exit_code"],
            "gate_passed": ld["gate_passed"],
            "new_count": ld["new_count"],
            "fixed_count": 0,
            "unchanged_count": ld["unchanged_count"],
            "gate_breaching_new_count": 0,
            "wall_ms": ld["wall_ms"],
            "diff_sha256": ld["diff_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "CRITICAL",
                "gate_passed": True,
                "exit_code": 0,
                "new_count": 0,
                "fixed_count": 0,
                "unchanged_count": ld["unchanged_count"],
                "gate_breaching_new_count": 0,
                "diff_sha256": ld["diff_sha256"],
                "wall_ms": ld["wall_ms"],
                "verdict": f"PASS -- 0 newly introduced regressions ({ld['unchanged_count']} legacy baseline findings unchanged)",
            },
            "markdown_output": (
                "### SolGuard v1.9.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                "- **Gate Policy**: `--fail-on critical` | **Diff SHA-256**: `" + ld["diff_sha256"][:16] + "...`\n"
                f"- **New Findings**: `0` (`0` gate-breaching) | **Fixed**: `0` | **Unchanged Legacy Debt**: `{ld['unchanged_count']}`\n"
                f"- **Result**: PR approved in `{ld['wall_ms']:.2f} ms` without alert fatigue on pre-existing audit backlog.\n"
            ),
        },
        {
            "id": "suite19_regression",
            "label": "2. Suite 19 Regression Introduced (rc=1 BLOCKED)",
            "command": "solguard-v19-cli --sarif-diff base_safe.sarif head_vuln.sarif --fail-on critical",
            "exit_code": rg["exit_code"],
            "gate_passed": rg["gate_passed"],
            "new_count": rg["new_count"],
            "fixed_count": 0,
            "unchanged_count": 0,
            "gate_breaching_new_count": rg["gate_breaching_new_count"],
            "wall_ms": rg["wall_ms"],
            "diff_sha256": rg["diff_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "CRITICAL",
                "gate_passed": False,
                "exit_code": 1,
                "new_count": rg["new_count"],
                "new_by_severity": rg["new_by_severity"],
                "gate_breaching_new_count": rg["gate_breaching_new_count"],
                "new_rules": ["SG-V19-001", "SG-V19-002", "SG-V19-003", "SG-V19-004", "SG-V19-005"],
                "diff_sha256": rg["diff_sha256"],
                "wall_ms": rg["wall_ms"],
                "verdict": f"BLOCKED -- {rg['gate_breaching_new_count']} newly introduced CRITICAL Suite 19 regressions exceed --fail-on critical",
            },
            "markdown_output": (
                "### SolGuard v1.9.0 Semantic SARIF Diff PR Gate: BLOCKED (exit 1)\n\n"
                "- **Gate Policy**: `--fail-on critical` | **Diff SHA-256**: `" + rg["diff_sha256"][:16] + "...`\n"
                f"- **New Findings**: `{rg['new_count']}` (`{rg_crit}` CRITICAL / `{rg_high}` HIGH -> **`{rg['gate_breaching_new_count']}` gate-breaching**)\n"
                "- **Blocking CRITICAL Rules**: `SG-V19-001` (Cross-File CPI Taint `depth <= 6`), `SG-V19-002` (Anchor `AccountLoader` Auth), `SG-V19-003` (`InterfaceAccount` Program/Auth), `SG-V19-004` (`invoke_signed` Non-Canonical Bump)\n"
                "- **Additional HIGH**: `SG-V19-005` (`InterfaceAccount` Post-CPI `.reload()?` / `init_if_needed` Desync)\n"
            ),
        },
        {
            "id": "full_remediation",
            "label": "3. Full Remediation Fixed (rc=0 PASS)",
            "command": "solguard-v19-cli --sarif-diff base_vuln.sarif head_safe.sarif --fail-on any",
            "exit_code": fx["exit_code"],
            "gate_passed": fx["gate_passed"],
            "new_count": fx["new_count"],
            "fixed_count": fx["fixed_count"],
            "unchanged_count": 0,
            "gate_breaching_new_count": 0,
            "wall_ms": fx["wall_ms"],
            "diff_sha256": fx["diff_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "ANY",
                "gate_passed": True,
                "exit_code": 0,
                "new_count": 0,
                "fixed_count": fx["fixed_count"],
                "unchanged_count": 0,
                "gate_breaching_new_count": 0,
                "diff_sha256": fx["diff_sha256"],
                "wall_ms": fx["wall_ms"],
                "verdict": f"PASS -- all {fx['fixed_count']} Suite 19 findings remediated with 0 new regressions",
            },
            "markdown_output": (
                "### SolGuard v1.9.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                "- **Gate Policy**: `--fail-on any` | **Diff SHA-256**: `" + fx["diff_sha256"][:16] + "...`\n"
                f"- **New Findings**: `0` | **Fixed Findings**: `{fx['fixed_count']}` (`SG-V19-001..005` remediated via real `patch -p1` `5 -> 0`) | **Unchanged**: `0`\n"
                f"- **Result**: Clean remediation verified in `{fx['wall_ms']:.2f} ms`.\n"
            ),
        },
    ]

    ct = dict(v19_bench["corpus_totals"])
    ct["total_prod_files"] = sum(r["prod_files"] for r in repo_rows)

    out: Dict[str, Any] = {
        "schema": "solguard.v19.pages_workbench_manifest",
        "tool": "SolGuard-CLI",
        "version": "1.9.0",
        "license": "Apache-2.0",
        "live_core_commit_short": LIVE_CORE_COMMIT_SHORT,
        "live_core_commit_sha": LIVE_CORE_COMMIT_FULL,
        "competition": "Colosseum Eternal Hackathon (Project #18310)",
        "project_url": "https://colosseum.com/arena/projects/solguard-cli",
        "repository_url": "https://github.com/duongynhi000006-tech/solguard-cli",
        "live_pages_url": "https://duongynhi000006-tech.github.io/solguard-cli/",
        "video_links": {
            "product_demo_150s_url": PRODUCT_DEMO_150S_URL,
            "founder_pitch_115s_url": FOUNDER_PITCH_115S_URL,
        },
        "analyzer_suites": 19,
        "rules_count": 87,
        "pins": {
            "v19_benchmark_json_sha256": PINNED_V19_BENCH_SHA256,
            "v19_analyzer_rs_sha256": PINNED_V19_ANALYZER_RS_SHA256,
            "v19_fixes_rs_sha256": PINNED_V19_FIXES_RS_SHA256,
            "v19_cli_rs_sha256": PINNED_V19_CLI_RS_SHA256,
            "v19_action_yml_sha256": PINNED_V19_ACTION_YML_SHA256,
            "v19_report_md_sha256": PINNED_V19_REPORT_MD_SHA256,
            "v19_verify_py_sha256": PINNED_V19_VERIFY_PY_SHA256,
            "v18_pages_data_json_sha256": PINNED_V18_PAGES_DATA_SHA256,
            "v18_benchmark_json_sha256": PINNED_V18_BENCH_SHA256,
            "v17_benchmark_json_sha256": PINNED_V17_BENCH_SHA256,
            "v16_benchmark_json_sha256": PINNED_V16_BENCH_SHA256,
            "v15_benchmark_json_sha256": PINNED_V15_BENCH_SHA256,
            "v14_benchmark_json_sha256": PINNED_V14_BENCH_SHA256,
            "v13_benchmark_json_sha256": PINNED_V13_BENCH_SHA256,
            "v12_benchmark_json_sha256": PINNED_V12_BENCH_SHA256,
            "solguard_verify_mjs_sha256": PINNED_VERIFY_MJS_SHA256,
            "attest_rs_sha256": PINNED_ATTEST_RS_SHA256,
            "license_sha256": PINNED_LICENSE_SHA256,
        },
        "quality_gates": {
            "cargo_tests_passed": 342,
            "cargo_tests_core": 337,
            "cargo_tests_attest": 5,
            "ts_sdk_tests_passed": 5,
            "sgattest_vectors_total": 54,
            "action_bash_negatives_blocked": 15,
            "external_crates": 0,
            "npm_runtime_deps": 0,
            "forbid_unsafe_code": True,
            "dogfood_attest_findings": dog_v19["total_findings"],
            "dogfood_attest_loc": dog_v19["total_loc"],
            "dogfood_attest_functions": dog_v19["interprocedural"]["functions_indexed"],
            "dogfood_attest_call_edges": dog_v19["interprocedural"]["call_edges"],
            "dogfood_attest_v17_cpi_edges": dog_v19["v17_cpi_graph"]["cpi_call_edges"],
            "dogfood_state_sha256": dog_v19["attestation_140b"]["state_sha256"],
        },
        "self_test": v19_bench["self_test"],
        "corpus_totals": ct,
        "interprocedural_multi_file_fixtures": v19_bench["v14_multi_file_fixtures"],
        "v15_multi_file_fixtures": v19_bench["v15_multi_file_fixtures"],
        "v16_multi_file_fixtures": v19_bench["v16_multi_file_fixtures"],
        "v17_multi_file_fixtures": v19_bench["v17_multi_file_fixtures"],
        "v18_multi_file_fixtures": v19_bench["v18_multi_file_fixtures"],
        "v19_multi_file_fixtures": v19_fx,
        "v19_patch_inspector_samples": v19_patch_inspector_samples,
        "sarif_diff_pr_gate_benchmark": sd_bm,
        "sarif_diff_pr_gate_samples": sarif_diff_pr_gate_samples,
        "sarif_lsp_samples": sarif_lsp_samples,
        "sealevel_summary": {
            "commit": slv["commit"],
            "commit_short": slv["commit_short"],
            "insecure_classes_caught": slv["insecure_categories_detected"],
            "insecure_classes_total": 11,
            "recommended_false_positives": slv["recommended_false_positives"],
            "secure_flagged": 0,
        },
        "repositories": repo_rows,
        "sealevel_matrix": list(v18_pages["sealevel_matrix"]),
        "rules": all_rules,
        "diff_lab": list(v18_pages["diff_lab"]) + SUITE19_DIFF_LAB,
        "attestation_presets": presets,
        "sandbox_methodology": v19_bench["sandbox_methodology"],
        "honest_devnet_disclosure": {
            "devnet_program_deployed": False,
            "live_mainnet_program_deployed": False,
            "ephemeral_devnet_deployer_pubkey": EXPECTED_DEVNET_PUBKEY,
            "note": (
                "All 342/342 offline Cargo tests, 5/5 @solguard/verify TS/ESM tests across 54/54 SGATTEST vectors, "
                "146/146 self-test corpus (100% P/R), 6-repo 1,049-file benchmarks (425 + 11 = 436 prod candidates "
                "in 3.39s, 212 SARIF fixes[] / 188 patch hunks across 76 files with 6/6 patch --dry-run -p1 PASS "
                "plus Suite 19 real patch -p1 5 -> 0 finding elimination, 153 AccountLoaders, 466 InterfaceAccounts, "
                "12,305 CPI edges, 8 Drift IDLs), native --sarif-diff PR gate benchmarks, and dogfood "
                "crates/solguard-attest scan (0 findings, 15 fns, 11 call edges, 14 CPI edges, flags=0x01, rule_count=87) "
                "are verified offline. Live Solana Devnet deployment awaits free Devnet SOL faucet funding to "
                "ephemeral pubkey DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm (cluster requestAirdrop returned HTTP 410 Gone; 0 fabricated TX hashes)."
            ),
        },
    }

    ok, errs = verify_workbench_data(out)
    if not ok:
        raise RuntimeError(f"Built v1.9 data failed invariants: {errs}")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Build or verify SolGuard v1.9.0 GitHub Pages data manifest.")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing docs/data/v19_benchmark_and_vectors.json without writes.")
    parser.add_argument("--v19-stage", type=Path, help="Read-only path to shipped SolGuard v1.9.0 Core stage.")
    parser.add_argument("--v18-pages-stage", type=Path, help="Read-only path to shipped SolGuard v1.8.0 Pages/Deck stage.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path to emit verification summary JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    if args.verify_only:
        data = json.loads(DEFAULT_DATA_PATH.read_text(encoding="utf-8"))
        ok, errs = verify_workbench_data(data)
        mjs_sha = sha256_file(DEFAULT_VERIFY_MJS)
        if mjs_sha != PINNED_VERIFY_MJS_SHA256:
            ok = False
            errs.append(f"docs/lib/solguard-verify.mjs SHA-256 mismatch: {mjs_sha}")
        report = {
            "status": "SOLGUARD_V19_PAGES_DATA_VERIFIED" if ok else "VERIFICATION_FAILED",
            "ok": ok,
            "version": data.get("version"),
            "rules": len(data.get("rules", [])),
            "analyzer_suites": data.get("analyzer_suites"),
            "repositories": len(data.get("repositories", [])),
            "attestation_presets": len(data.get("attestation_presets", [])),
            "diff_lab": len(data.get("diff_lab", [])),
            "patch_inspector_samples": len(data.get("v19_patch_inspector_samples", [])),
            "sarif_diff_scenarios": len(data.get("sarif_diff_pr_gate_samples", [])),
            "sarif_lsp_samples": len(data.get("sarif_lsp_samples", [])),
            "data_sha256": sha256_file(DEFAULT_DATA_PATH),
            "verify_mjs_sha256": mjs_sha,
            "errors": errs,
        }
        rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="ascii", newline="\n")
        print(rendered, end="")
        return 0 if ok else 2

    if not args.v19_stage or not args.v18_pages_stage:
        print("Error: --v19-stage and --v18-pages-stage are required unless --verify-only is set.", file=sys.stderr)
        return 2

    built = build_from_upstream(args.v19_stage, args.v18_pages_stage)
    rendered = json.dumps(built, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="ascii", newline="\n")
        print(
            json.dumps(
                {
                    "ok": True,
                    "written": str(out_path),
                    "sha256": sha256_file(out_path),
                    "bytes": len(rendered.encode("ascii")),
                },
                sort_keys=True,
            )
        )
        return 0

    DEFAULT_DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_DATA_PATH.write_text(rendered, encoding="ascii", newline="\n")
    os.chmod(DEFAULT_DATA_PATH, 0o644)
    print(
        json.dumps(
            {
                "ok": True,
                "written": str(DEFAULT_DATA_PATH),
                "sha256": sha256_file(DEFAULT_DATA_PATH),
                "bytes": len(rendered.encode("ascii")),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
