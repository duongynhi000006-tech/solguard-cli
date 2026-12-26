#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v2.0.0 -- Deterministic Telemetry, 92-Rule / 20-Suite Catalog, Suite 20
Token-2022 Transfer-Hook/Confidential-Transfer, Cross-Instruction PDA Seed-Prefix Collision,
Versioned-Tx ALT Authority & Sysvar Instructions Fixtures, Machine-Applicable OASIS SARIF 2.1.0
results[].fixes[] & --emit-patch (5 -> 0 Real GNU patch -p1) Inspector, Native --sarif-diff PR
Gate, LSP 3.17 Excerpts & 61-Vector 140-Byte SGATTEST Manifest Builder.

Builds or verifies `docs/data/v20_benchmark_and_vectors.json` directly from pinned SolGuard
v2.0.0 upstream telemetry (`benchmarks/real_oss_6repo_benchmark_v20.json`,
`crates/solguard-core/src/v20_token2022_transfer_hook_and_pda_collision_analyzer.rs`,
`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`,
`crates/solguard-core/src/bin/solguard_v20_cli.rs`, `action.yml`, `BENCHMARK_V20_REPORT.md`,
`scripts/verify_v20_release.py`, `LICENSE`), shipped v1.9.0 workbench metadata
(`docs/data/v19_benchmark_and_vectors.json`), and verbatim `@solguard/verify`.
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
DEFAULT_DATA_PATH = STAGE_ROOT / "docs" / "data" / "v20_benchmark_and_vectors.json"
DEFAULT_VERIFY_MJS = STAGE_ROOT / "docs" / "lib" / "solguard-verify.mjs"

LIVE_REPO_BASELINE_COMMIT_SHORT = "cc7e3002"
CORE_RELEASE_TAG = "v2.0.0"

PINNED_V20_BENCH_SHA256 = "4a7ccf072cce319a18dadd980fc1f382be50203ef1ea600d8225411b90928761"
PINNED_V20_ANALYZER_RS_SHA256 = "64a94e3637420658ff3a41f8cd7295d3e009a3ed7eeb5b9c339825de0ebfa175"
PINNED_V20_FIXES_RS_SHA256 = "0cd10a036c8af43a7047d624ba84c3317e9fce64cb551ac35d8b1d6bfff7b77d"
PINNED_V20_CLI_RS_SHA256 = "01152cc1dc7913975a221f83d3b07078f6c2cc4e4b31842913a382afaffffa07"
PINNED_V20_ACTION_YML_SHA256 = "0fade4d909d89729072eb5c79ad0bbca15956e0279fee88965e6160d56002f86"
PINNED_V20_REPORT_MD_SHA256 = "4ad275dbd26d037ab7a726959ed499ba255d95d230ee8eb572d9a5a0bd995524"
PINNED_V20_VERIFY_PY_SHA256 = "eb9e9008aa00d9468b57a37e882dc9299d00574885e82613f3441b68a73edd18"
PINNED_V19_PAGES_DATA_SHA256 = "b9c15d3383848303d17d92c393a981d48b6c2b72827e48b9ab2747895308a1be"
PINNED_V19_BENCH_SHA256 = "144e767f4a084a74fa2aa3180f59f9034bebd7cecc84ac6d05e03132aaf2db2a"
PINNED_V18_BENCH_SHA256 = "7dc93695a431d50e1ebf563beb961b55b4c0710bb7f5632e92d7e8a82bfa22a4"
PINNED_V17_BENCH_SHA256 = "cc0ab25fe31d7f3cb424f33b37904845ceec1324135c3329f50f10c168c681f"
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

SUITE20_DIFF_LAB: List[Dict[str, str]] = [
    {
        "title": "41. Token-2022 Transfer-Hook Reentrancy & ExtraAccountMetaList PDA Spoof",
        "rule": "SG-V20-001",
        "vulnerable": (
            "pub fn on_transfer_hook(\n"
            "    vault_total: &mut u64,\n"
            "    hook_cpi: &AccountInfo,\n"
            "    amount: u64,\n"
            ") -> Result<()> {\n"
            "    // BUG: mutates state & calls transfer hook without ExtraAccountMetaList PDA or reentrancy lock!\n"
            "    *vault_total = vault_total.checked_add(amount).unwrap();\n"
            "    transfer_checked_with_transfer_hook(hook_cpi, amount)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn on_transfer_hook(\n"
            "    vault_total: &mut u64,\n"
            "    reentrancy_guard: &mut bool,\n"
            "    mint_key: &Pubkey,\n"
            "    extra_metas: &AccountInfo,\n"
            "    program_id: &Pubkey,\n"
            "    hook_cpi: &AccountInfo,\n"
            "    amount: u64,\n"
            ") -> Result<()> {\n"
            "    let expected_meta = get_extra_account_metas_address(mint_key, program_id);\n"
            "    require_keys_eq!(*extra_metas.key, expected_meta);\n"
            "    require!(!*reentrancy_guard, ProgramError::InvalidAccountData);\n"
            "    *reentrancy_guard = true;\n"
            "    *vault_total = vault_total.checked_add(amount).unwrap();\n"
            "    transfer_checked_with_transfer_hook(hook_cpi, amount)?;\n"
            "    *reentrancy_guard = false;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "42. Token-2022 Confidential-Transfer Auditor & ZK ElGamal ProofContextState Bypass",
        "rule": "SG-V20-002",
        "vulnerable": (
            "pub fn settle_confidential_withdraw(amount_ct: &[u8]) -> Result<()> {\n"
            "    // BUG: explicitly disables auditor_elgamal_pubkey and skips ZK ElGamal ProofContextState!\n"
            "    let auditor_elgamal_pubkey: Option<[u8; 32]> = None;\n"
            "    let _ = auditor_elgamal_pubkey;\n"
            "    withdraw_confidential(amount_ct, 0)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn settle_confidential_withdraw(\n"
            "    amount_ct: &[u8],\n"
            "    proof_ctx: &AccountInfo,\n"
            "    auditor_elgamal_pubkey: Option<[u8; 32]>,\n"
            ") -> Result<()> {\n"
            "    require!(auditor_elgamal_pubkey.is_some(), ProgramError::InvalidAccountData);\n"
            "    verify_proof_context(proof_ctx, &zk_elgamal_proof_program::ID)?;\n"
            "    withdraw_confidential(amount_ct, 1)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "43. Cross-Instruction PDA Seed-Prefix & Unseparated Variable-Length Seed Collision",
        "rule": "SG-V20-003",
        "vulnerable": (
            "pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {\n"
            "    let (pda, _bump) = Pubkey::find_program_address(&[b\"vault\", tenant_ns.as_bytes()], program_id);\n"
            "    pda\n"
            "}\n"
            "pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {\n"
            "    // BUG: reuses generic b\"vault\" prefix across distinct instructions with variable dynamic seeds!\n"
            "    let (pda, _bump) = Pubkey::find_program_address(&[b\"vault\", escrow_slug.as_bytes()], program_id);\n"
            "    pda\n"
            "}"
        ),
        "recommended": (
            "pub fn derive_deposit_vault_pda(program_id: &Pubkey, tenant_ns: &str) -> Pubkey {\n"
            "    let ns_len = (tenant_ns.len() as u16).to_le_bytes();\n"
            "    let (pda, _bump) = Pubkey::find_program_address(\n"
            "        &[b\"v20_deposit_vault\", &ns_len, b\":\", tenant_ns.as_bytes()],\n"
            "        program_id,\n"
            "    );\n"
            "    pda\n"
            "}\n"
            "pub fn derive_escrow_vault_pda(program_id: &Pubkey, escrow_slug: &str) -> Pubkey {\n"
            "    let slug_len = (escrow_slug.len() as u16).to_le_bytes();\n"
            "    let (pda, _bump) = Pubkey::find_program_address(\n"
            "        &[b\"v20_escrow_vault\", &slug_len, b\":\", escrow_slug.as_bytes()],\n"
            "        program_id,\n"
            "    );\n"
            "    pda\n"
            "}"
        ),
    },
    {
        "title": "44. Versioned-Transaction Address Lookup Table (ALT) Missing Authority / Immutability Pin",
        "rule": "SG-V20-004",
        "vulnerable": (
            "pub fn resolve_versioned_alt(alt_account: &AccountInfo) -> Result<usize> {\n"
            "    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);\n"
            "    // BUG: trusts ALT addresses without pinning table.meta.authority or frozen .is_none()!\n"
            "    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;\n"
            "    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);\n"
            "    Ok(table.addresses.len())\n"
            "}"
        ),
        "recommended": (
            "pub fn resolve_versioned_alt(alt_account: &AccountInfo, expected_authority: Pubkey) -> Result<usize> {\n"
            "    require_keys_eq!(*alt_account.owner, address_lookup_table::program::ID);\n"
            "    let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;\n"
            "    require!(table.meta.authority == Some(expected_authority), ProgramError::IllegalOwner);\n"
            "    require!(table.meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);\n"
            "    Ok(table.addresses.len())\n"
            "}"
        ),
    },
    {
        "title": "45. Sysvar Instructions Introspection Bypass (Missing program_id & Anti-CPI Stack Height)",
        "rule": "SG-V20-005",
        "vulnerable": (
            "pub fn authorize_via_prev_instruction(ix_sysvar: &AccountInfo) -> Result<()> {\n"
            "    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);\n"
            "    // BUG: omits prev_ix.program_id pinning and TRANSACTION_LEVEL_STACK_HEIGHT anti-CPI check!\n"
            "    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;\n"
            "    require!(prev_ix.data.starts_with(&[0x55, 0xaa, 0x01, 0x02]), ProgramError::InvalidInstructionData);\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn authorize_via_prev_instruction(ix_sysvar: &AccountInfo, expected_program_id: &Pubkey) -> Result<()> {\n"
            "    require!(sysvar::instructions::check_id(ix_sysvar.key), ProgramError::InvalidAccountData);\n"
            "    require!(get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ProgramError::PrivilegeEscalation);\n"
            "    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;\n"
            "    require_keys_eq!(prev_ix.program_id, *expected_program_id);\n"
            "    require!(prev_ix.data.starts_with(&[0x55, 0xaa, 0x01, 0x02]), ProgramError::InvalidInstructionData);\n"
            "    Ok(())\n"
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


def parse_suite20_rules_from_rs(rs_text: str) -> List[Dict[str, str]]:
    pattern = re.compile(
        r"pub const RULE_V20_[A-Z0-9_]+:\s*RuleDescriptor\s*=\s*RuleDescriptor\s*\{(.*?)\};",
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
                raise ValueError(f"Missing string field {field} in Suite 20 RuleDescriptor")
            return fm.group(1).replace('\\"', '"')

        sev_m = re.search(r"default_severity:\s*(Severity::[A-Za-z]+)", body)
        if not sev_m or sev_m.group(1) not in sev_map:
            raise ValueError("Missing or unknown default_severity in Suite 20 RuleDescriptor")

        rules.append(
            {
                "id": grab_str("id"),
                "name": grab_str("name"),
                "category": "TOKEN_2022_TRANSFER_HOOK_AND_PDA_COLLISION",
                "severity": sev_map[sev_m.group(1)],
                "cwe": grab_str("cwe"),
                "short_description": grab_str("short_description"),
                "remediation": grab_str("remediation"),
                "source_file": "v20_token2022_transfer_hook_and_pda_collision_analyzer.rs",
            }
        )
    if len(rules) != 5:
        raise ValueError(f"Expected exactly 5 Suite 20 rules, parsed {len(rules)}")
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
    if data.get("schema") != "solguard.v20.pages_workbench_manifest":
        errs.append(f"Unexpected schema: {data.get('schema')}")
    if data.get("version") != "2.0.0":
        errs.append(f"Unexpected version: {data.get('version')}")
    if data.get("analyzer_suites") != 20:
        errs.append(f"Expected 20 analyzer suites, got {data.get('analyzer_suites')}")
    if data.get("rules_count") != 92:
        errs.append(f"Expected 92 rules_count, got {data.get('rules_count')}")
    if data.get("core_release_tag") != CORE_RELEASE_TAG:
        errs.append("core_release_tag mismatch")

    pins = data.get("pins", {})
    for key, exp in (
        ("v20_benchmark_json_sha256", PINNED_V20_BENCH_SHA256),
        ("v20_analyzer_rs_sha256", PINNED_V20_ANALYZER_RS_SHA256),
        ("v20_fixes_rs_sha256", PINNED_V20_FIXES_RS_SHA256),
        ("v20_cli_rs_sha256", PINNED_V20_CLI_RS_SHA256),
        ("v20_action_yml_sha256", PINNED_V20_ACTION_YML_SHA256),
        ("v20_report_md_sha256", PINNED_V20_REPORT_MD_SHA256),
        ("v20_verify_py_sha256", PINNED_V20_VERIFY_PY_SHA256),
        ("v19_pages_data_json_sha256", PINNED_V19_PAGES_DATA_SHA256),
        ("v19_benchmark_json_sha256", PINNED_V19_BENCH_SHA256),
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
    if ct.get("total_raw_findings") != 1449 or ct.get("total_prod_findings") != 463:
        errs.append("Corpus raw (1449) / prod (463) findings totals mismatch")
    if (
        ct.get("total_v18_baseline_prod_findings") != 425
        or ct.get("total_v19_baseline_prod_findings") != 436
        or ct.get("total_v19_suite19_prod_findings") != 11
        or ct.get("total_v20_suite20_prod_findings") != 27
    ):
        errs.append("v1.8..v2.0 baseline/delta mismatch (expected 425 -> 436 + 27 = 463)")
    if ct.get("total_v19_baseline_prod_findings", 0) + ct.get("total_v20_suite20_prod_findings", 0) != ct.get("total_prod_findings"):
        errs.append("436 + 27 = 463 identity failed")
    if (
        ct.get("total_prod_sarif_fixes") != 239
        or ct.get("total_prod_patch_hunks") != 211
        or ct.get("total_prod_patch_files") != 80
    ):
        errs.append("v2.0 remediation totals mismatch (expected 239 fixes, 211 hunks, 80 files)")
    if (
        ct.get("v20_prod_transfer_hook_sites") != 5
        or ct.get("v20_prod_confidential_sites") != 21
        or ct.get("v20_prod_pda_seed_sites") != 53
        or ct.get("v20_prod_cross_ix_pda_collisions") != 0
        or ct.get("v20_prod_sysvar_ix_sites") != 1
    ):
        errs.append("Suite 20 telemetry totals mismatch")
    if ct.get("total_prod_wall_sec", 99.0) >= 5.0 or ct.get("total_raw_wall_sec", 99.0) >= 9.0:
        errs.append("Wall time exceeded budget")

    repos = data.get("repositories", [])
    if len(repos) != 6:
        errs.append(f"Expected 6 repositories entries, got {len(repos)}")
    else:
        sum_v19 = sum(r["v19_prod_findings"] for r in repos)
        sum_s20 = sum(r["suite20_prod_delta"] for r in repos)
        sum_prod = sum(r["prod_findings"] for r in repos)
        sum_raw = sum(r["raw_findings"] for r in repos)
        sum_files = sum(r["raw_files"] for r in repos)
        sum_prod_files = sum(r["prod_files"] for r in repos)
        sum_loc = sum(r["total_loc"] for r in repos)
        sum_fixes = sum(r["v20_sarif_fixes"] for r in repos)
        sum_hunks = sum(r["v20_patch_hunks"] for r in repos)
        sum_pfiles = sum(r["v20_patch_files"] for r in repos)
        all_dry_run = all(r.get("v20_patch_dry_run_ok") is True for r in repos)

        if sum_v19 != 436 or sum_s20 != 27 or sum_prod != 463 or sum_v19 + sum_s20 != sum_prod:
            errs.append(f"Per-repo sum mismatch: v19={sum_v19}, s20={sum_s20}, prod={sum_prod}")
        if sum_raw != 1449 or sum_files != 1049 or sum_prod_files != 708 or sum_loc != 402710:
            errs.append(f"Per-repo raw/files/loc mismatch: raw={sum_raw}, files={sum_files}/{sum_prod_files}, loc={sum_loc}")
        if (sum_fixes, sum_hunks, sum_pfiles) != (239, 211, 80) or not all_dry_run:
            errs.append(f"Per-repo remediation sum mismatch: {(sum_fixes, sum_hunks, sum_pfiles, all_dry_run)}")
        by_id = {r["id"]: r for r in repos}
        for rid, exp_p, exp_d, exp_fx, exp_hk in (
            ("sealevel_attacks", 15, 0, 6, 6),
            ("orca_whirlpools", 73, 2, 33, 28),
            ("token_2022", 63, 23, 33, 32),
            ("drift_protocol_v2", 158, 2, 83, 78),
            ("kamino_klend", 126, 0, 63, 46),
            ("marinade_liquid_staking", 28, 0, 21, 21),
        ):
            rr = by_id.get(rid, {})
            if (
                rr.get("prod_findings") != exp_p
                or rr.get("suite20_prod_delta") != exp_d
                or rr.get("v20_sarif_fixes") != exp_fx
                or rr.get("v20_patch_hunks") != exp_hk
            ):
                errs.append(f"Repo {rid} v2.0 mismatch: got {rr}")

    qa = data.get("quality_gates", {})
    if qa.get("cargo_tests_passed") != 352 or qa.get("cargo_tests_core") != 347 or qa.get("cargo_tests_attest") != 5:
        errs.append("Cargo test counts must be 352 (347 core + 5 attest)")
    if qa.get("ts_sdk_tests_passed") != 5 or qa.get("sgattest_vectors_total") != 61:
        errs.append("TS SDK test count (5) or SGATTEST vector count (61) mismatch")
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
    if st.get("fixtures") != 156 or st.get("tp") != 84 or st.get("tn") != 72 or st.get("fp") != 0 or st.get("fn") != 0:
        errs.append("Self-test corpus counts must be 156 (84 TP, 72 TN, 0 FP, 0 FN)")

    v20f = data.get("v20_multi_file_fixtures", {})
    v20v = v20f.get("vulnerable_v20_vault", {})
    if (
        v20v.get("total_findings") != 5
        or v20v.get("v18_remediation", {}).get("sarif_fixes") != 5
        or v20v.get("v18_remediation", {}).get("patch_hunks") != 3
        or v20v.get("v18_remediation", {}).get("patch_files") != 3
        or v20v.get("patch_dry_run_ok") is not True
        or v20v.get("patch_apply_ok") is not True
        or v20v.get("post_patch_total_findings") != 0
    ):
        errs.append("vulnerable_v20_vault fixture mismatch (must verify real patch -p1 5 -> 0)")
    if v20f.get("safe_v20_vault", {}).get("total_findings") != 0:
        errs.append("safe_v20_vault fixture mismatch")

    sd_samples = data.get("sarif_diff_pr_gate_samples", [])
    if len(sd_samples) != 3:
        errs.append(f"Expected 3 --sarif-diff PR gate scenarios, got {len(sd_samples)}")
    else:
        sd_by_id = {s.get("id"): s for s in sd_samples}
        if sd_by_id.get("legacy_debt", {}).get("exit_code") != 0:
            errs.append("sarif-diff legacy_debt must exit 0")
        if sd_by_id.get("suite20_regression", {}).get("exit_code") != 1:
            errs.append("sarif-diff suite20_regression must exit 1")
        if sd_by_id.get("full_remediation", {}).get("exit_code") != 0:
            errs.append("sarif-diff full_remediation must exit 0")

    patch_samples = data.get("v20_patch_inspector_samples", [])
    if len(patch_samples) != 3:
        errs.append(f"Expected 3 v20_patch_inspector_samples, got {len(patch_samples)}")

    rules = data.get("rules", [])
    if len(rules) != 92 or len({r.get("id") for r in rules}) != 92:
        errs.append(f"Expected 92 unique rules, got {len(rules)}")
    for prefix, exp_cnt in (
        ("SG-V20-", 5),
        ("SG-V19-", 5),
        ("SG-V18-", 5),
        ("SG-V17-", 5),
        ("SG-V16-", 5),
        ("SG-V15-", 5),
        ("SG-V14-", 6),
        ("SG-V13-", 8),
    ):
        actual_cnt = len([r for r in rules if str(r.get("id", "")).startswith(prefix)])
        if actual_cnt != exp_cnt:
            errs.append(f"Expected {exp_cnt} {prefix}* rules, got {actual_cnt}")
    cats = {r.get("category") for r in rules}
    if len(cats) != 20 or "TOKEN_2022_TRANSFER_HOOK_AND_PDA_COLLISION" not in cats:
        errs.append(f"Expected 20 rule categories including TOKEN_2022_TRANSFER_HOOK_AND_PDA_COLLISION, got {len(cats)}")

    sealevel_matrix = data.get("sealevel_matrix", [])
    if len(sealevel_matrix) != 11:
        errs.append(f"Expected 11 Sealevel matrix rows, got {len(sealevel_matrix)}")
    for row in sealevel_matrix:
        if not row.get("insecure") or row.get("recommended"):
            errs.append(f"Sealevel matrix row invariant broken: {row.get('class')}")

    diff_lab = data.get("diff_lab", [])
    if len(diff_lab) != 45:
        errs.append(f"Expected 45 Diff Lab entries (40 inherited + 5 Suite 20), got {len(diff_lab)}")

    sarif_lsp = data.get("sarif_lsp_samples", [])
    if len(sarif_lsp) != 4:
        errs.append(f"Expected 4 SARIF/LSP inspector presets, got {len(sarif_lsp)}")

    presets = data.get("attestation_presets", [])
    if len(presets) != 61:
        errs.append(f"Expected 61 attestation presets (8*7 v1.3..v2.0 + 5 v1.2), got {len(presets)}")
    counts_by_rel = {"v2.0": 0, "v1.9": 0, "v1.8": 0, "v1.7": 0, "v1.6": 0, "v1.5": 0, "v1.4": 0, "v1.3": 0, "v1.2": 0}
    exp_rc_by_rel = {"v2.0": 92, "v1.9": 87, "v1.8": 82, "v1.7": 77, "v1.6": 72, "v1.5": 67, "v1.4": 62, "v1.3": 56, "v1.2": 48}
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
    if counts_by_rel != {"v2.0": 7, "v1.9": 7, "v1.8": 7, "v1.7": 7, "v1.6": 7, "v1.5": 7, "v1.4": 7, "v1.3": 7, "v1.2": 5}:
        errs.append(f"Preset distribution by release mismatch: {counts_by_rel}")

    disc = data.get("honest_devnet_disclosure", {})
    if disc.get("devnet_program_deployed") is not False or disc.get("live_mainnet_program_deployed") is not False:
        errs.append("devnet/mainnet deployed flags must both be false")
    if disc.get("ephemeral_devnet_deployer_pubkey") != EXPECTED_DEVNET_PUBKEY:
        errs.append("ephemeral_devnet_deployer_pubkey mismatch")

    return (len(errs) == 0, errs)


def build_from_upstream(v20_stage: Path, v19_pages_stage: Path) -> Dict[str, Any]:
    v20_bench_path = v20_stage / "benchmarks" / "real_oss_6repo_benchmark_v20.json"
    v20_rs_path = v20_stage / "crates" / "solguard-core" / "src" / "v20_token2022_transfer_hook_and_pda_collision_analyzer.rs"
    v20_fixes_rs_path = v20_stage / "crates" / "solguard-core" / "src" / "v18_sarif_fixes_and_patch.rs"
    v20_cli_rs_path = v20_stage / "crates" / "solguard-core" / "src" / "bin" / "solguard_v20_cli.rs"
    v20_action_path = v20_stage / "action.yml"
    v20_report_path = v20_stage / "BENCHMARK_V20_REPORT.md"
    v20_verify_py_path = v20_stage / "scripts" / "verify_v20_release.py"
    attest_rs_path = v20_stage / "crates" / "solguard-attest" / "src" / "lib.rs"
    verify_mjs_path = v20_stage / "packages" / "solguard-verify-ts" / "src" / "index.mjs"
    license_path = v20_stage / "LICENSE"
    v19_pages_data_path = v19_pages_stage / "docs" / "data" / "v19_benchmark_and_vectors.json"

    for p, exp_sha in (
        (v20_bench_path, PINNED_V20_BENCH_SHA256),
        (v20_rs_path, PINNED_V20_ANALYZER_RS_SHA256),
        (v20_fixes_rs_path, PINNED_V20_FIXES_RS_SHA256),
        (v20_cli_rs_path, PINNED_V20_CLI_RS_SHA256),
        (v20_action_path, PINNED_V20_ACTION_YML_SHA256),
        (v20_report_path, PINNED_V20_REPORT_MD_SHA256),
        (v20_verify_py_path, PINNED_V20_VERIFY_PY_SHA256),
        (attest_rs_path, PINNED_ATTEST_RS_SHA256),
        (verify_mjs_path, PINNED_VERIFY_MJS_SHA256),
        (license_path, PINNED_LICENSE_SHA256),
        (v19_pages_data_path, PINNED_V19_PAGES_DATA_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp_sha}")

    v20_bench = json.loads(v20_bench_path.read_text(encoding="utf-8"))
    v19_pages = json.loads(v19_pages_data_path.read_text(encoding="utf-8"))
    suite20_rules = parse_suite20_rules_from_rs(v20_rs_path.read_text(encoding="utf-8"))

    all_rules = sorted(
        list(v19_pages["rules"]) + suite20_rules,
        key=lambda r: r["id"],
    )

    repos_v20 = v20_bench["repositories"]
    v19_by_id = {r["id"]: r for r in v19_pages["repositories"]}

    slv = repos_v20["sealevel_attacks"]
    wh = repos_v20["orca_whirlpools"]
    t22 = repos_v20["token_2022"]
    drf = repos_v20["drift_protocol_v2"]
    kam = repos_v20["kamino_klend"]
    mar = repos_v20["marinade_liquid_staking"]

    def make_repo_row(
        rid: str,
        short_name: str,
        rec: Dict[str, Any],
        is_sealevel: bool,
        suite20_note: str,
    ) -> Dict[str, Any]:
        sc = rec["raw_scan"] if is_sealevel else rec["exclude_tests_scan"]
        raw_sc = rec["raw_scan"]
        v19_prod = v19_by_id[rid]["prod_findings"]
        cpi = sc["v17_cpi_graph"]
        rem = sc["v18_remediation"]
        v19t = sc["v19_cpi_taint"]
        v20t = sc["v20_token2022_pda"]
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
            "v19_prod_findings": v19_prod,
            "suite20_prod_delta": sc["total_findings"] - v19_prod,
            "v20_sarif_fixes": rem["sarif_fixes"],
            "v20_patch_hunks": rem["patch_hunks"],
            "v20_patch_files": rem["patch_files"],
            "v20_patch_sha256": rem["patch_sha256"],
            "v20_patch_dry_run_ok": sc["patch_dry_run_ok"],
            "v20_transfer_hook_sites": v20t["transfer_hook_sites"],
            "v20_confidential_sites": v20t["confidential_sites"],
            "v20_pda_seed_sites": v20t["pda_seed_sites"],
            "v20_cross_ix_pda_collisions": v20t["cross_ix_pda_collisions"],
            "v20_alt_sites": v20t["alt_sites"],
            "v20_sysvar_ix_sites": v20t["sysvar_ix_sites"],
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
            "suite20_note": suite20_note,
        }

    repo_rows = [
        make_repo_row("sealevel_attacks", "Sealevel Attacks", slv, True, "(zero regression: 11/11 caught, 0/11 rec FP)"),
        make_repo_row("orca_whirlpools", "Orca Whirlpools", wh, False, "(SG-V20-001: 2 Token-2022 transfer-hook dispatch)"),
        make_repo_row("token_2022", "Token-2022", t22, False, "(SG-V20-001: 1; SG-V20-002: 21 CT; SG-V20-005: 1 sysvar)"),
        make_repo_row("drift_protocol_v2", "Drift v2", drf, False, "(SG-V20-001: 2 Token-2022 transfer-hook CPI wrappers)"),
        make_repo_row("kamino_klend", "Kamino klend", kam, False, "(0 Kamino Suite 20 FP | 29 PDA sites verified)"),
        make_repo_row("marinade_liquid_staking", "Marinade", mar, False, "(0 Marinade Suite 14..20 FP | 13 PDA sites)"),
    ]

    hist = v20_bench["historical_sgattest_reference_vectors"]
    dog_v20 = v20_bench["solguard_attest_dogfood_scan"]
    v20_fx = v20_bench["v20_multi_file_fixtures"]
    sd_bm = v20_bench["sarif_diff_pr_gate_benchmark"]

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
        # 7x v2.0 (92 rules) -- Whirlpools first (critical > 0 so all 3 tamper buttons work immediately)
        make_preset("v20_orca_whirlpools", "v2.0", "v2.0 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", wh["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v20_solguard_attest_dogfood", "v2.0", "v2.0 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", dog_v20["attestation_140b"]),
        make_preset("v20_sealevel_attacks", "v2.0", "v2.0 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", slv["attestation_140b"]),
        make_preset("v20_token_2022", "v2.0", "v2.0 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", t22["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v20_drift_protocol_v2", "v2.0", "v2.0 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", drf["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v20_kamino_klend", "v2.0", "v2.0 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", kam["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v20_marinade_liquid_staking", "v2.0", "v2.0 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", mar["exclude_tests_scan"]["attestation_140b"]),
    ]

    for rel_tag, hist_key in (
        ("v1.9", "v19_rule_count_87"),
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

    v20_vuln = v20_fx["vulnerable_v20_vault"]
    v20_safe = v20_fx["safe_v20_vault"]
    t22_prod = t22["exclude_tests_scan"]
    drf_prod = drf["exclude_tests_scan"]

    v20_patch_inspector_samples = [
        {
            "id": "v20_suite20_fixture",
            "title": "Suite 20 Fixture: vulnerable_v20_vault (5/5 fixes[], 3 Hunks / 3 Files, real patch -p1 5 -> 0 PASS)",
            "sarif_fixes": v20_vuln["v18_remediation"]["sarif_fixes"],
            "patch_hunks": v20_vuln["v18_remediation"]["patch_hunks"],
            "patch_files": v20_vuln["v18_remediation"]["patch_files"],
            "patch_sha256": v20_vuln["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": v20_vuln["patch_dry_run_ok"],
            "patch_apply_5_to_0": v20_vuln["patch_apply_ok"] and v20_vuln["post_patch_total_findings"] == 0,
            "command": "solguard-v20-cli --scan-dir fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault --sarif-out head.sarif.json --emit-patch v20.patch --fail-on none && patch -p1 < v20.patch # rescan: 5 -> 0 findings!",
            "unified_diff_excerpt": (
                "--- a/programs/v20_vault/src/instructions/token2022_hook_and_ct.rs\n"
                "+++ b/programs/v20_vault/src/instructions/token2022_hook_and_ct.rs\n"
                "@@ -10,12 +10,17 @@\n"
                "+    let _expected_extra_metas = get_extra_account_metas_address(&mint_key, program_id);\n"
                "+    require_keys_eq!(*extra_metas.key, _expected_extra_metas);\n"
                "+    require!(extra_metas.owner == program_id && !reentrancy_guard, ProgramError::InvalidAccountData);\n"
                "     transfer_checked_with_transfer_hook(hook_cpi, amount)?;\n"
                "-    let auditor_elgamal_pubkey: Option<[u8; 32]> = None;\n"
                "+    let auditor_elgamal_pubkey: Option<[u8; 32]> = Some(expected_auditor_pubkey);\n"
                "+    require!(auditor_elgamal_pubkey.is_some(), ProgramError::InvalidAccountData);\n"
                "+    verify_proof_context(proof_ctx, &zk_elgamal_proof_program::ID)?;\n"
                "--- a/programs/v20_vault/src/instructions/pda_and_alt.rs\n"
                "+++ b/programs/v20_vault/src/instructions/pda_and_alt.rs\n"
                "@@ -10,12 +10,13 @@\n"
                "-    let (pda, _bump) = Pubkey::find_program_address(&[b\"vault\", escrow_slug.as_bytes()], program_id);\n"
                "+    let (pda, _bump) = Pubkey::find_program_address(&[b\"v20_derive_escrow_vault_pda\", escrow_slug.as_bytes()], program_id);\n"
                "     let table = AddressLookupTable::deserialize(&alt_account.data.borrow())?;\n"
                "+    require!(table.meta.authority == Some(expected_authority) && table.meta.deactivation_slot == u64::MAX, ProgramError::IllegalOwner);\n"
                "--- a/programs/v20_vault/src/instructions/sysvar_introspect.rs\n"
                "+++ b/programs/v20_vault/src/instructions/sysvar_introspect.rs\n"
                "@@ -5,6 +5,8 @@\n"
                "+    require!(sysvar::instructions::check_id(ix_sysvar.key) && get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ProgramError::PrivilegeEscalation);\n"
                "     let prev_ix = get_instruction_relative(-1, ix_sysvar)?;\n"
                "+    require_keys_eq!(prev_ix.program_id, expected_program_id);\n"
                "# Real GNU patch -p1 applied cleanly (rc=0) -> immediate rescan: 5 -> 0 findings!"
            ),
            "sarif_fixes_excerpt": {
                "schema": "oasis-sarif-2.1.0",
                "ruleId": "SG-V20-005",
                "patchSha256": v20_vuln["v18_remediation"]["patch_sha256"],
                "patchDryRunPass": True,
                "patchApplyPass": True,
                "postPatchTotalFindings": 0,
                "fixesCount": v20_vuln["v18_remediation"]["sarif_fixes"],
                "sampleFix": {
                    "description": {
                        "text": "Enforce sysvar::instructions::check_id, top-level TRANSACTION_LEVEL_STACK_HEIGHT, and prev_ix.program_id pinning in authorize_via_prev_instruction (SG-V20-005)."
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": "programs/v20_vault/src/instructions/sysvar_introspect.rs"
                            },
                            "replacements": [
                                {
                                    "deletedRegion": {"startLine": 8, "startColumn": 1, "endLine": 8, "endColumn": 57},
                                    "insertedContent": {
                                        "text": "    require!(sysvar::instructions::check_id(ix_sysvar.key) && get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT, ProgramError::PrivilegeEscalation);\n    let prev_ix = get_instruction_relative(-1, ix_sysvar)?;\n    require_keys_eq!(prev_ix.program_id, expected_program_id);"
                                    },
                                }
                            ],
                        }
                    ],
                },
            },
        },
        {
            "id": "v20_token2022_patch",
            "title": "Live solana-program/token-2022 @23050008 (33 SARIF fixes[], 32 Hunks / 11 Files, patch -p1 PASS)",
            "sarif_fixes": t22_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": t22_prod["v18_remediation"]["patch_hunks"],
            "patch_files": t22_prod["v18_remediation"]["patch_files"],
            "patch_sha256": t22_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": t22_prod["patch_dry_run_ok"],
            "command": "solguard-v20-cli --scan-dir solana-program/token-2022 --exclude-tests --sarif-out token2022.sarif.json --emit-patch token2022.patch --fail-on none && patch --dry-run -p1 < token2022.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                "# Repository: solana-program/token-2022 @23050008 (165 prod files, 89,148 LOC, 558.10 ms)\n"
                "# Emitted: 33 OASIS SARIF 2.1.0 results[].fixes[] -> 32 unified-diff hunks across 11 files\n"
                "# Suite 20 Delta: +23 (SG-V20-001: 1 transfer-hook; SG-V20-002: 21 confidential-transfer; SG-V20-005: 1 sysvar)\n"
                f"# Deterministic patch_sha256: {t22_prod['v18_remediation']['patch_sha256']}\n"
                "# Note: Heuristic static audit candidates; internal Token-2022 proof helpers verify ZK proofs in adjacent modules."
            ),
            "sarif_fixes_excerpt": {
                "repository": "solana-program/token-2022 @23050008",
                "prodFindings": t22_prod["total_findings"],
                "suite20Delta": {"SG-V20-001": 1, "SG-V20-002": 21, "SG-V20-005": 1},
                "v20Token2022Pda": t22_prod["v20_token2022_pda"],
                "sarifFixesTotal": t22_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": t22_prod["v18_remediation"]["patch_files"],
                "patchHunks": t22_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": t22_prod["patch_dry_run_ok"],
                "patchSha256": t22_prod["v18_remediation"]["patch_sha256"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
        {
            "id": "v20_drift_v2_patch",
            "title": "Live Drift Protocol v2 @13e8e9b8 (83 SARIF fixes[], 78 Hunks / 11 Files, patch -p1 PASS)",
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": drf_prod["v18_remediation"]["patch_hunks"],
            "patch_files": drf_prod["v18_remediation"]["patch_files"],
            "patch_sha256": drf_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": drf_prod["patch_dry_run_ok"],
            "command": "solguard-v20-cli --scan-dir drift-labs/protocol-v2 --exclude-tests --sarif-out drift.sarif.json --emit-patch drift.patch --fail-on none && patch --dry-run -p1 < drift.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                "# Repository: drift-labs/protocol-v2 @13e8e9b8 (137 prod files, 152,968 LOC, 934.37 ms)\n"
                "# Emitted: 83 OASIS SARIF 2.1.0 results[].fixes[] -> 78 unified-diff hunks across 11 files\n"
                "# Suite 20 Delta: +2 (SG-V20-001: 2 Token-2022 transfer-hook CPI wrappers; 7 PDA sites verified 0 FP)\n"
                f"# Deterministic patch_sha256: {drf_prod['v18_remediation']['patch_sha256']}\n"
                "# Note: Heuristic static audit candidates; outer SPL Token-2022 runtime validation may apply."
            ),
            "sarif_fixes_excerpt": {
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "prodFindings": drf_prod["total_findings"],
                "suite20Delta": {"SG-V20-001": 2},
                "v20Token2022Pda": drf_prod["v20_token2022_pda"],
                "sarifFixesTotal": drf_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": drf_prod["v18_remediation"]["patch_files"],
                "patchHunks": drf_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "patchSha256": drf_prod["v18_remediation"]["patch_sha256"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
    ]

    sarif_lsp_samples = [
        {
            "id": "v20_vuln_fixture",
            "title": "Suite 20 Vulnerable Token-2022 Hook/CT, PDA, ALT & Sysvar Vault (5/5 SG-V20-001..005 + 5->0 patch)",
            "sarif_sha256": v20_vuln["sarif_sha256"],
            "lsp_sha256": v20_vuln["lsp_sha256"],
            "sarif_rules": v20_vuln["sarif_rules_count"],
            "sarif_results": v20_vuln["sarif_results_count"],
            "sarif_fixes": v20_vuln["v18_remediation"]["sarif_fixes"],
            "lsp_documents": v20_vuln["lsp_documents_count"],
            "lsp_diagnostics": v20_vuln["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "2.0.0", "rulesCount": 92}},
                "sha256": v20_vuln["sarif_sha256"],
                "resultsCount": v20_vuln["sarif_results_count"],
                "fixesCount": v20_vuln["v18_remediation"]["sarif_fixes"],
                "patchHunks": v20_vuln["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": v20_vuln["patch_dry_run_ok"],
                "patchApplyPass": v20_vuln["patch_apply_ok"],
                "postPatchTotalFindings": v20_vuln["post_patch_total_findings"],
                "bySeverity": v20_vuln["by_severity"],
                "sampleResult": {
                    "ruleId": "SG-V20-001",
                    "level": "error",
                    "properties": {
                        "suite": "TOKEN_2022_TRANSFER_HOOK_AND_PDA_COLLISION",
                        "cwe": "CWE-841",
                        "tags": ["security", "solana", "token-2022", "transfer-hook", "external/cwe/cwe-841"],
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": "fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault/programs/v20_vault/src/instructions/token2022_hook_and_ct.rs"
                                },
                                "region": {"startLine": 13, "startColumn": 5},
                            }
                        }
                    ],
                },
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v20_vuln["lsp_sha256"],
                "documentsCount": v20_vuln["lsp_documents_count"],
                "diagnosticsCount": v20_vuln["lsp_diagnostics_count"],
                "sampleDiagnostic": {
                    "range": {"start": {"line": 12, "character": 4}, "end": {"line": 12, "character": 59}},
                    "severity": 1,
                    "code": "SG-V20-001",
                    "source": "solguard",
                    "message": "Token2022TransferHookReentrancyAndExtraAccountMetasSpoof: transfer-hook handler lacks ExtraAccountMetaList PDA pinning and reentrancy lock",
                    "data": {"cwe": "CWE-841", "suite": "TOKEN_2022_TRANSFER_HOOK_AND_PDA_COLLISION"},
                },
            },
        },
        {
            "id": "v20_safe_fixture",
            "title": "Suite 20 Hardened Token-2022 Hook/CT, PDA, ALT & Sysvar Vault (0 Findings / 0 FP Clean Gate)",
            "sarif_sha256": v20_safe["sarif_sha256"],
            "lsp_sha256": v20_safe["lsp_sha256"],
            "sarif_rules": v20_safe["sarif_rules_count"],
            "sarif_results": v20_safe["sarif_results_count"],
            "sarif_fixes": 0,
            "lsp_documents": v20_safe["lsp_documents_count"],
            "lsp_diagnostics": v20_safe["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "2.0.0", "rulesCount": 92}},
                "sha256": v20_safe["sarif_sha256"],
                "resultsCount": 0,
                "fixesCount": 0,
                "status": "CLEAN_GATE_PASS (0 findings across 3 hardened Suite 20 files / 77 LOC)",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v20_safe["lsp_sha256"],
                "documentsCount": 0,
                "diagnosticsCount": 0,
                "diagnosticsByDocument": [],
            },
        },
        {
            "id": "v20_token_2022",
            "title": "Live solana-program/token-2022 (+23 Suite 20: 1 Hook, 21 CT, 1 Sysvar; 33 fixes[] / 32 hunks PASS)",
            "sarif_sha256": t22_prod["sarif_sha256"],
            "lsp_sha256": t22_prod["lsp_sha256"],
            "sarif_rules": t22_prod["sarif_rules_count"],
            "sarif_results": t22_prod["sarif_results_count"],
            "sarif_fixes": t22_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": t22_prod["lsp_documents_count"],
            "lsp_diagnostics": t22_prod["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "solana-program/token-2022 @23050008",
                "sha256": t22_prod["sarif_sha256"],
                "rulesCount": 92,
                "resultsCount": t22_prod["sarif_results_count"],
                "v20Token2022Pda": t22_prod["v20_token2022_pda"],
                "v18Remediation": t22_prod["v18_remediation"],
                "patchDryRunPass": t22_prod["patch_dry_run_ok"],
                "suite20Breakdown": {"SG-V20-001": 1, "SG-V20-002": 21, "SG-V20-005": 1},
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "solana-program/token-2022 @23050008",
                "sha256": t22_prod["lsp_sha256"],
                "documentsCount": t22_prod["lsp_documents_count"],
                "diagnosticsCount": t22_prod["lsp_diagnostics_count"],
                "prodWallMs": t22_prod["wall_ms"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
        {
            "id": "v20_drift_v2",
            "title": "Live Drift Protocol v2 (+2 Suite 20 SG-V20-001 Transfer-Hook CPI; 83 fixes[] / 78 hunks PASS)",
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
                "rulesCount": 92,
                "resultsCount": drf_prod["sarif_results_count"],
                "v20Token2022Pda": drf_prod["v20_token2022_pda"],
                "v18Remediation": drf_prod["v18_remediation"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "suite20Breakdown": {"SG-V20-001": 2},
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
    ]

    ld = sd_bm["legacy_identical_debt_gate"]
    rg = sd_bm["new_suite20_regression_gate"]
    fx = sd_bm["full_remediation_fixed_gate"]
    rg_crit = rg["new_by_severity"]["CRITICAL"]
    rg_high = rg["new_by_severity"]["HIGH"]
    sarif_diff_pr_gate_samples = [
        {
            "id": "legacy_debt",
            "label": "1. Legacy Debt Unchanged (rc=0 PASS)",
            "command": "solguard-v20-cli --sarif-diff base_vuln.sarif head_vuln.sarif --fail-on critical",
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
                "### SolGuard v2.0.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                "- **Gate Policy**: `--fail-on critical` | **Diff SHA-256**: `" + ld["diff_sha256"][:16] + "...`\n"
                f"- **New Findings**: `0` (`0` gate-breaching) | **Fixed**: `0` | **Unchanged Legacy Debt**: `{ld['unchanged_count']}`\n"
                f"- **Result**: PR approved in `{ld['wall_ms']:.2f} ms` without alert fatigue on pre-existing audit backlog.\n"
            ),
        },
        {
            "id": "suite20_regression",
            "label": "2. Suite 20 Regression Introduced (rc=1 BLOCKED)",
            "command": "solguard-v20-cli --sarif-diff base_safe.sarif head_vuln.sarif --fail-on critical",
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
                "new_rules": ["SG-V20-001", "SG-V20-002", "SG-V20-003", "SG-V20-004", "SG-V20-005"],
                "diff_sha256": rg["diff_sha256"],
                "wall_ms": rg["wall_ms"],
                "verdict": f"BLOCKED -- {rg['gate_breaching_new_count']} newly introduced CRITICAL Suite 20 regressions exceed --fail-on critical",
            },
            "markdown_output": (
                "### SolGuard v2.0.0 Semantic SARIF Diff PR Gate: BLOCKED (exit 1)\n\n"
                "- **Gate Policy**: `--fail-on critical` | **Diff SHA-256**: `" + rg["diff_sha256"][:16] + "...`\n"
                f"- **New Findings**: `{rg['new_count']}` (`{rg_crit}` CRITICAL / `{rg_high}` HIGH -> **`{rg['gate_breaching_new_count']}` gate-breaching**)\n"
                "- **Blocking CRITICAL Rules**: `SG-V20-001` (Token-2022 Transfer-Hook Reentrancy/ExtraMetas), `SG-V20-002` (Confidential-Transfer Auditor/ElGamal ZK Bypass), `SG-V20-005` (Sysvar Instructions Introspection Bypass)\n"
                "- **Additional HIGH**: `SG-V20-003` (Cross-Ix PDA Seed-Prefix Collision), `SG-V20-004` (Versioned-Tx ALT Authority Spoof)\n"
            ),
        },
        {
            "id": "full_remediation",
            "label": "3. Full Remediation Fixed (rc=0 PASS)",
            "command": "solguard-v20-cli --sarif-diff base_vuln.sarif head_safe.sarif --fail-on any",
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
                "verdict": f"PASS -- all {fx['fixed_count']} Suite 20 findings remediated with 0 new regressions",
            },
            "markdown_output": (
                "### SolGuard v2.0.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                "- **Gate Policy**: `--fail-on any` | **Diff SHA-256**: `" + fx["diff_sha256"][:16] + "...`\n"
                f"- **New Findings**: `0` | **Fixed Findings**: `{fx['fixed_count']}` (`SG-V20-001..005` remediated via real `patch -p1` `5 -> 0`) | **Unchanged**: `0`\n"
                f"- **Result**: Clean remediation verified in `{fx['wall_ms']:.2f} ms`.\n"
            ),
        },
    ]

    ct = dict(v20_bench["corpus_totals"])
    ct["total_prod_files"] = sum(r["prod_files"] for r in repo_rows)

    out: Dict[str, Any] = {
        "schema": "solguard.v20.pages_workbench_manifest",
        "tool": "SolGuard-CLI",
        "version": "2.0.0",
        "core_release_tag": CORE_RELEASE_TAG,
        "live_repo_baseline_commit_short": LIVE_REPO_BASELINE_COMMIT_SHORT,
        "license": "Apache-2.0",
        "competition": "Colosseum Eternal Hackathon (Project #18310)",
        "project_url": "https://colosseum.com/arena/projects/solguard-cli",
        "repository_url": "https://github.com/duongynhi000006-tech/solguard-cli",
        "live_pages_url": "https://duongynhi000006-tech.github.io/solguard-cli/",
        "video_links": {
            "product_demo_150s_url": PRODUCT_DEMO_150S_URL,
            "founder_pitch_115s_url": FOUNDER_PITCH_115S_URL,
        },
        "analyzer_suites": 20,
        "rules_count": 92,
        "pins": {
            "v20_benchmark_json_sha256": PINNED_V20_BENCH_SHA256,
            "v20_analyzer_rs_sha256": PINNED_V20_ANALYZER_RS_SHA256,
            "v20_fixes_rs_sha256": PINNED_V20_FIXES_RS_SHA256,
            "v20_cli_rs_sha256": PINNED_V20_CLI_RS_SHA256,
            "v20_action_yml_sha256": PINNED_V20_ACTION_YML_SHA256,
            "v20_report_md_sha256": PINNED_V20_REPORT_MD_SHA256,
            "v20_verify_py_sha256": PINNED_V20_VERIFY_PY_SHA256,
            "v19_pages_data_json_sha256": PINNED_V19_PAGES_DATA_SHA256,
            "v19_benchmark_json_sha256": PINNED_V19_BENCH_SHA256,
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
            "cargo_tests_passed": 352,
            "cargo_tests_core": 347,
            "cargo_tests_attest": 5,
            "ts_sdk_tests_passed": 5,
            "sgattest_vectors_total": 61,
            "action_bash_negatives_blocked": 15,
            "external_crates": 0,
            "npm_runtime_deps": 0,
            "forbid_unsafe_code": True,
            "dogfood_attest_findings": dog_v20["total_findings"],
            "dogfood_attest_loc": dog_v20["total_loc"],
            "dogfood_attest_functions": dog_v20["interprocedural"]["functions_indexed"],
            "dogfood_attest_call_edges": dog_v20["interprocedural"]["call_edges"],
            "dogfood_attest_v17_cpi_edges": dog_v20["v17_cpi_graph"]["cpi_call_edges"],
            "dogfood_state_sha256": dog_v20["attestation_140b"]["state_sha256"],
        },
        "self_test": v20_bench["self_test"],
        "corpus_totals": ct,
        "interprocedural_multi_file_fixtures": v20_bench["v14_multi_file_fixtures"],
        "v15_multi_file_fixtures": v20_bench["v15_multi_file_fixtures"],
        "v16_multi_file_fixtures": v20_bench["v16_multi_file_fixtures"],
        "v17_multi_file_fixtures": v20_bench["v17_multi_file_fixtures"],
        "v18_multi_file_fixtures": v20_bench["v18_multi_file_fixtures"],
        "v19_multi_file_fixtures": v20_bench["v19_multi_file_fixtures"],
        "v20_multi_file_fixtures": v20_fx,
        "v20_patch_inspector_samples": v20_patch_inspector_samples,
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
        "sealevel_matrix": list(v19_pages["sealevel_matrix"]),
        "rules": all_rules,
        "diff_lab": list(v19_pages["diff_lab"]) + SUITE20_DIFF_LAB,
        "attestation_presets": presets,
        "sandbox_methodology": v20_bench["sandbox_methodology"],
        "honest_devnet_disclosure": {
            "devnet_program_deployed": False,
            "live_mainnet_program_deployed": False,
            "ephemeral_devnet_deployer_pubkey": EXPECTED_DEVNET_PUBKEY,
            "note": (
                "All 352/352 offline Cargo tests, 5/5 @solguard/verify TS/ESM tests across 61/61 SGATTEST vectors, "
                "156/156 self-test corpus (100% P/R), 6-repo 1,049-file benchmarks (436 + 27 = 463 prod candidates "
                "in 2.74s, 239 SARIF fixes[] / 211 patch hunks across 80 files with 6/6 patch --dry-run -p1 PASS "
                "plus Suite 19 & Suite 20 real patch -p1 5 -> 0 finding elimination, 53 production PDA seed sites "
                "with 0 cross-instruction PDA FPs, 0 Kamino Suite 20 FP, 0 Marinade Suite 14..20 FP, 12,305 CPI edges, "
                "8 Drift IDLs), native --sarif-diff PR gate benchmarks, and dogfood crates/solguard-attest scan "
                "(0 findings, 15 fns, 11 call edges, 14 CPI edges, flags=0x01, rule_count=92) are verified offline. "
                "Live Solana Devnet deployment awaits free Devnet SOL faucet funding to ephemeral pubkey "
                "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm (cluster requestAirdrop returned HTTP 410 Gone; 0 fabricated TX hashes)."
            ),
        },
    }

    ok, errs = verify_workbench_data(out)
    if not ok:
        raise RuntimeError(f"Built v2.0 data failed invariants: {errs}")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Build or verify SolGuard v2.0.0 GitHub Pages data manifest.")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing docs/data/v20_benchmark_and_vectors.json without writes.")
    parser.add_argument("--v20-stage", type=Path, help="Read-only path to SolGuard v2.0.0 Core stage.")
    parser.add_argument("--v19-pages-stage", type=Path, help="Read-only path to shipped SolGuard v1.9.0 Pages/Deck stage.")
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
            "status": "SOLGUARD_V20_PAGES_DATA_VERIFIED" if ok else "VERIFICATION_FAILED",
            "ok": ok,
            "version": data.get("version"),
            "rules": len(data.get("rules", [])),
            "analyzer_suites": data.get("analyzer_suites"),
            "repositories": len(data.get("repositories", [])),
            "attestation_presets": len(data.get("attestation_presets", [])),
            "diff_lab": len(data.get("diff_lab", [])),
            "patch_inspector_samples": len(data.get("v20_patch_inspector_samples", [])),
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

    if not args.v20_stage or not args.v19_pages_stage:
        print("Error: --v20-stage and --v19-pages-stage are required unless --verify-only is set.", file=sys.stderr)
        return 2

    built = build_from_upstream(args.v20_stage, args.v19_pages_stage)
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
